//! The OS's console: standard input, output and error of the main process, and how the
//! embedder feeds and reads them (`docs/arch.md` §5.5; `docs/arch-plan.md` M7-06).
//!
//! Each of the three is either fixed or a stream. Input is the bytes the OS was created with,
//! then, when there is one, a [`ConsoleInput`] the embedder writes through its
//! [`ConsoleWriter`]. Output and error are each either captured (kept, charged to the OS, and
//! returned when the OS ends) or a [`ConsoleOutput`] the embedder reads through its
//! [`ConsoleReader`]. Streams are bounded ([`CONSOLE_STREAM_CAPACITY`]) and their buffers are
//! charged to the OS for as long as it runs; window size and host signals do not travel in
//! them but are events of the OS's own (`docs/arch.md` §4.6).

#![forbid(unsafe_code)]

mod kernel;
mod stream;
#[cfg(test)]
mod tests;

use std::sync::Arc;

use tokio::sync::Notify;
use wasmos_abi::Errno;
use wasmos_abi::linux::{EPOLLRDHUP, EPOLLRDNORM, EPOLLWRNORM, POLLHUP, POLLIN, POLLOUT};

use crate::budget::{BudgetGuard, BudgetedVec, MemoryBudget};
use crate::event::{NetWakeQueue, WaitQueue};

pub use stream::{
    CONSOLE_STREAM_CAPACITY, ConsoleClosed, ConsoleInput, ConsoleOutput, ConsoleReader,
    ConsoleWriter, console_input, console_output,
};

/// Where one of standard output and error goes.
enum Sink {
    /// Kept until the OS ends, charged to it.
    Capture(BudgetedVec),
    /// Read by the embedder as it is written.
    Stream(ConsoleOutput),
}

impl Sink {
    fn room(&self) -> usize {
        match self {
            Self::Capture(_) => usize::MAX,
            Self::Stream(out) => out.stream.room(),
        }
    }

    fn push(&mut self, data: &[u8]) -> Result<usize, Errno> {
        match self {
            Self::Capture(buf) => {
                buf.try_extend_from_slice(data).map_err(|_| Errno::Enospc)?;
                Ok(data.len())
            }
            Self::Stream(out) => Ok(out.stream.push(data)),
        }
    }

    fn captured(&self) -> &[u8] {
        match self {
            Self::Capture(buf) => buf.as_slice(),
            Self::Stream(_) => &[],
        }
    }

    /// A stream whose reader may still take bytes a guest waits to write.
    fn may_drain(&self) -> bool {
        match self {
            Self::Capture(_) => false,
            Self::Stream(out) => out.stream.host_open() && !out.stream.is_empty(),
        }
    }

    fn close(&self) {
        if let Self::Stream(out) = self {
            out.stream.close_os_end();
        }
    }
}

/// The streams of a console, as the embedder configured them.
#[derive(Default)]
pub struct ConsoleStreams {
    /// Input there from the start, read before [`Self::input`].
    pub stdin: Vec<u8>,
    /// Input while the OS runs; without it, input ends after [`Self::stdin`].
    pub input: Option<ConsoleInput>,
    /// Standard output as it is written; without it, captured.
    pub stdout: Option<ConsoleOutput>,
    /// Standard error as it is written; without it, captured. A terminal has no standard error
    /// of its own: descriptor 2 is the terminal, whose output is [`Self::stdout`].
    pub stderr: Option<ConsoleOutput>,
}

/// The console of an OS (`KernelState::console`).
pub struct ConsoleState {
    stdin_data: Vec<u8>,
    stdin_pos: usize,
    input: Option<ConsoleInput>,
    stdout: Sink,
    stderr: Sink,
    /// Readers of descriptor 0 when it is not a terminal wait here.
    pub stdin_wq: WaitQueue,
    /// Writers of descriptor 1 when it is not a terminal wait here.
    pub stdout_wq: WaitQueue,
    /// Writers of descriptor 2 when it is not a terminal wait here.
    pub stderr_wq: WaitQueue,
    /// The end of input has been given to the terminal's line discipline.
    eof_fed: bool,
    /// The charge for the streams' buffers, released when the OS ends.
    charge: Option<BudgetGuard>,
}

impl ConsoleState {
    /// A console whose input is `stdin` and whose output and error are captured.
    #[must_use]
    pub fn captured(budget: &Arc<MemoryBudget>, stdin: Vec<u8>) -> Self {
        Self {
            stdin_data: stdin,
            stdin_pos: 0,
            input: None,
            stdout: Sink::Capture(BudgetedVec::new(Arc::clone(budget))),
            stderr: Sink::Capture(BudgetedVec::new(Arc::clone(budget))),
            stdin_wq: WaitQueue::new(),
            stdout_wq: WaitQueue::new(),
            stderr_wq: WaitQueue::new(),
            eof_fed: false,
            charge: None,
        }
    }

    /// A console of `streams`, whose guests are woken from the embedder's side through
    /// `wakes`. With a terminal, `tty_wq` is where its readers and writers wait. Each stream's
    /// buffer is charged to `budget` now: `ENOMEM` when they do not fit.
    pub fn new(
        budget: &Arc<MemoryBudget>,
        streams: ConsoleStreams,
        wakes: &NetWakeQueue,
        tty_wq: Option<&WaitQueue>,
    ) -> Result<Self, Errno> {
        let mut console = Self::captured(budget, streams.stdin);
        let count = [streams.input.is_some(), streams.stdout.is_some(), streams.stderr.is_some()]
            .into_iter()
            .filter(|&live| live)
            .count();
        let bytes = u64::try_from(count.saturating_mul(CONSOLE_STREAM_CAPACITY))
            .map_err(|_| Errno::Enomem)?;
        if bytes > 0 {
            console.charge = Some(budget.try_reserve(bytes)?);
        }
        if let Some(input) = streams.input {
            let wq = tty_wq.unwrap_or(&console.stdin_wq).clone();
            input.stream.bind(wakes.clone(), wq);
            console.input = Some(input);
        }
        if let Some(out) = streams.stdout {
            let wq = tty_wq.unwrap_or(&console.stdout_wq).clone();
            out.stream.bind(wakes.clone(), wq);
            console.stdout = Sink::Stream(out);
        }
        if let Some(err) = streams.stderr {
            err.stream.bind(wakes.clone(), console.stderr_wq.clone());
            console.stderr = Sink::Stream(err);
        }
        Ok(console)
    }

    /// Whether input comes while the OS runs.
    #[must_use]
    pub fn has_live_input(&self) -> bool {
        self.input.is_some()
    }

    /// What wakes the OS's console task when input comes or ends.
    #[must_use]
    pub fn input_notify(&self) -> Option<Arc<Notify>> {
        self.input.as_ref().map(|i| i.stream.os_notify())
    }

    /// Standard output kept so far, when it is captured.
    #[must_use]
    pub fn captured_stdout(&self) -> &[u8] {
        self.stdout.captured()
    }

    /// Standard error kept so far, when it is captured.
    #[must_use]
    pub fn captured_stderr(&self) -> &[u8] {
        self.stderr.captured()
    }

    /// Bytes of captured output and error, which the OS is charged for.
    #[must_use]
    pub fn captured_len(&self) -> usize {
        self.captured_stdout().len().saturating_add(self.captured_stderr().len())
    }

    /// Up to `max` bytes of standard input when it is not a terminal: what it started with,
    /// then the stream. `None` when the stream is empty and its writer is still there.
    pub fn read_stdin(&mut self, max: usize) -> Option<Vec<u8>> {
        if max == 0 {
            return Some(Vec::new());
        }
        let rest = self.stdin_data.get(self.stdin_pos..).unwrap_or(&[]);
        if !rest.is_empty() {
            let out = rest.get(..max.min(rest.len())).unwrap_or(&[]).to_vec();
            self.stdin_pos = self.stdin_pos.saturating_add(out.len());
            return Some(out);
        }
        let Some(input) = &self.input else {
            return Some(Vec::new());
        };
        let bytes = input.stream.take(max);
        if !bytes.is_empty() || input.stream.at_eof() {
            return Some(bytes);
        }
        None
    }

    /// Takes up to `max` bytes of the input stream, for the terminal's line discipline.
    pub(crate) fn take_input(&mut self, max: usize) -> Vec<u8> {
        self.input.as_ref().map_or_else(Vec::new, |i| i.stream.take(max))
    }

    /// The input stream has ended and its end is not yet given to the line discipline.
    pub(crate) fn take_input_eof(&mut self) -> bool {
        let at_eof = self.input.as_ref().is_some_and(|i| i.stream.at_eof());
        if at_eof && !self.eof_fed {
            self.eof_fed = true;
            return true;
        }
        false
    }

    /// Bytes of standard input a read takes without waiting (`FIONREAD`).
    #[must_use]
    pub fn stdin_readable(&self) -> usize {
        let fixed = self.stdin_data.len().saturating_sub(self.stdin_pos);
        fixed.saturating_add(self.input.as_ref().map_or(0, |i| i.stream.len()))
    }

    /// `poll` events of standard input when it is not a terminal, as of a pipe's reading end.
    #[must_use]
    pub fn stdin_events(&self) -> u32 {
        let has_data = self.stdin_readable() > 0;
        let ended = self.input.as_ref().is_none_or(|i| !i.stream.host_open());
        let mut ev = 0;
        if has_data {
            ev |= POLLIN | EPOLLRDNORM;
        }
        if ended {
            ev |= POLLIN | EPOLLRDHUP;
            if !has_data {
                ev |= POLLHUP;
            }
        }
        ev
    }

    fn sink(&self, stderr: bool) -> &Sink {
        if stderr { &self.stderr } else { &self.stdout }
    }

    /// How many bytes standard output (or error) takes without waiting.
    #[must_use]
    pub fn output_room(&self, stderr: bool) -> usize {
        self.sink(stderr).room()
    }

    /// `poll` events of standard output (or error) when it is not a terminal.
    #[must_use]
    pub fn output_events(&self, stderr: bool) -> u32 {
        if self.output_room(stderr) > 0 { POLLOUT | EPOLLWRNORM } else { 0 }
    }

    /// Gives as much of `data` as fits to standard output (or error). `ENOSPC` when a capture
    /// is over the OS's memory limit.
    pub fn push_output(&mut self, stderr: bool, data: &[u8]) -> Result<usize, Errno> {
        if stderr { self.stderr.push(data) } else { self.stdout.push(data) }
    }

    /// Whether the embedder may still let a waiting guest go on: input may come, or a reader
    /// may take output a guest waits to add to.
    #[must_use]
    pub fn keeps_alive(&self) -> bool {
        self.input.as_ref().is_some_and(|i| i.stream.host_open())
            || self.stdout.may_drain()
            || self.stderr.may_drain()
    }

    /// The OS has ended: readers get what is left and then the end, the writer an error, and
    /// the streams' charge is released. What a stream still holds is the reader's.
    pub fn close(&mut self) {
        if let Some(input) = &self.input {
            input.stream.close_os_end();
        }
        self.stdout.close();
        self.stderr.close();
        self.charge = None;
    }
}

impl Drop for ConsoleState {
    fn drop(&mut self) {
        self.close();
    }
}

//! The console's streams: bounded queues of bytes between an OS and its embedder
//! (`docs/arch.md` §5.5; `docs/arch-plan.md` M7-06).
//!
//! A stream has two ends. The OS's end is in [`super::ConsoleState`] and is used under the
//! kernel lock; the embedder's end is a [`ConsoleReader`] (standard output or error) or a
//! [`ConsoleWriter`] (standard input), which never take the kernel lock. A stream holds at most
//! [`CONSOLE_STREAM_CAPACITY`] bytes: a guest writing to a full output waits, or gets `EAGAIN`,
//! until the reader takes some, and the writer of a full input waits until the guest reads. The
//! embedder's end wakes the guests through the OS's [`NetWakeQueue`], as a host socket does.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::Notify;
use wasmos_abi::linux::{EPOLLRDHUP, EPOLLRDNORM, EPOLLWRNORM, POLLHUP, POLLIN, POLLOUT};

use crate::event::{NetWakeQueue, WaitQueue};

/// Most bytes one console stream holds (Linux's pipe capacity, and a pty's output buffer).
pub const CONSOLE_STREAM_CAPACITY: usize = 65_536;

struct Inner {
    buf: VecDeque<u8>,
    /// The embedder's end is held: the reader of an output, the writer of an input.
    host_open: bool,
    /// The OS's end is open: from the start until the OS ends.
    os_open: bool,
    /// Where the guests that wait on this stream are woken from the embedder's side, once an
    /// OS has the stream.
    wake: Option<(NetWakeQueue, WaitQueue)>,
    /// Most bytes the stream has held at once.
    high_water: usize,
}

struct Shared {
    inner: Mutex<Inner>,
    /// Wakes the embedder's end: bytes to read, room to write, or the OS has ended.
    host: Notify,
    /// Wakes the OS's console task: input came, or its writer closed.
    os: Arc<Notify>,
}

/// One console stream, shared by its two ends.
#[derive(Clone)]
pub(crate) struct ConsoleStream {
    shared: Arc<Shared>,
}

impl fmt::Debug for ConsoleStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let inner = self.lock();
        f.debug_struct("ConsoleStream")
            .field("len", &inner.buf.len())
            .field("host_open", &inner.host_open)
            .field("os_open", &inner.os_open)
            .finish()
    }
}

impl ConsoleStream {
    fn new() -> Self {
        Self {
            shared: Arc::new(Shared {
                inner: Mutex::new(Inner {
                    buf: VecDeque::new(),
                    host_open: true,
                    os_open: true,
                    wake: None,
                    high_water: 0,
                }),
                host: Notify::new(),
                os: Arc::new(Notify::new()),
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.shared.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Wakes the guests waiting on the stream with `events`, from outside the kernel lock. The
    /// embedder's end calls it with the stream still locked: a change of the stream and the
    /// wake-up for it are seen together.
    fn wake_guests(inner: &Inner, events: u32) {
        if let Some((queue, wq)) = &inner.wake {
            queue.push(wq.clone(), events);
        }
    }

    // --- The OS's end, under the kernel lock ---------------------------------------------

    /// Gives the stream to an OS: the guests that wait on it wait on `wq`, and the embedder's
    /// end wakes them through `queue`.
    pub(crate) fn bind(&self, queue: NetWakeQueue, wq: WaitQueue) {
        self.lock().wake = Some((queue, wq));
    }

    /// Bytes held.
    #[must_use]
    pub(crate) fn len(&self) -> usize {
        self.lock().buf.len()
    }

    /// Whether the stream holds no byte.
    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether the embedder's end is still held.
    #[must_use]
    pub(crate) fn host_open(&self) -> bool {
        self.lock().host_open
    }

    /// How many bytes an output takes now. Without a reader it takes everything and drops it.
    pub(crate) fn room(&self) -> usize {
        let inner = self.lock();
        if inner.host_open {
            CONSOLE_STREAM_CAPACITY.saturating_sub(inner.buf.len())
        } else {
            usize::MAX
        }
    }

    /// Adds as much of `data` as fits to an output and wakes the reader; with no reader, drops
    /// it all. Returns how much was taken.
    pub(crate) fn push(&self, data: &[u8]) -> usize {
        let mut inner = self.lock();
        if !inner.host_open {
            return data.len();
        }
        let n = data.len().min(CONSOLE_STREAM_CAPACITY.saturating_sub(inner.buf.len()));
        inner.buf.extend(data.iter().take(n));
        inner.high_water = inner.high_water.max(inner.buf.len());
        drop(inner);
        if n > 0 {
            self.shared.host.notify_waiters();
        }
        n
    }

    /// Takes up to `max` bytes of input and wakes the writer.
    pub(crate) fn take(&self, max: usize) -> Vec<u8> {
        let mut inner = self.lock();
        let n = max.min(inner.buf.len());
        let out: Vec<u8> = inner.buf.drain(..n).collect();
        drop(inner);
        if n > 0 {
            self.shared.host.notify_waiters();
        }
        out
    }

    /// The input has ended: its writer closed and every byte was read.
    #[must_use]
    pub(crate) fn at_eof(&self) -> bool {
        let inner = self.lock();
        !inner.host_open && inner.buf.is_empty()
    }

    /// The OS has ended: a reader gets what is left and then the end, a writer an error.
    pub(crate) fn close_os_end(&self) {
        self.lock().os_open = false;
        self.shared.host.notify_waiters();
    }

    /// What wakes the OS's console task when input comes or its writer closes.
    #[must_use]
    pub(crate) fn os_notify(&self) -> Arc<Notify> {
        Arc::clone(&self.shared.os)
    }

    /// Most bytes the stream has held at once.
    #[must_use]
    pub fn high_water(&self) -> usize {
        self.lock().high_water
    }
}

/// A new standard input: the end the embedder writes, and the end that goes into the OS's
/// configuration.
#[must_use]
pub fn console_input() -> (ConsoleWriter, ConsoleInput) {
    let stream = ConsoleStream::new();
    (ConsoleWriter { stream: stream.clone() }, ConsoleInput { stream })
}

/// A new standard output or error: the end that goes into the OS's configuration, and the end
/// the embedder reads.
#[must_use]
pub fn console_output() -> (ConsoleOutput, ConsoleReader) {
    let stream = ConsoleStream::new();
    (ConsoleOutput { stream: stream.clone() }, ConsoleReader { stream })
}

/// The OS's end of a standard input, made by [`console_input`]. Dropping it, as the OS does
/// when it ends, makes the writer fail.
pub struct ConsoleInput {
    pub(crate) stream: ConsoleStream,
}

/// The OS's end of a standard output or error, made by [`console_output`]. Dropping it, as the
/// OS does when it ends, is the end of the stream for its reader.
pub struct ConsoleOutput {
    pub(crate) stream: ConsoleStream,
}

impl fmt::Debug for ConsoleInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ConsoleInput").field(&self.stream).finish()
    }
}

impl fmt::Debug for ConsoleOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ConsoleOutput").field(&self.stream).finish()
    }
}

impl Drop for ConsoleInput {
    fn drop(&mut self) {
        self.stream.close_os_end();
    }
}

impl Drop for ConsoleOutput {
    fn drop(&mut self) {
        self.stream.close_os_end();
    }
}

/// The OS has ended, so its standard input takes no more bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsoleClosed;

impl fmt::Display for ConsoleClosed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the OS's console has closed")
    }
}

impl std::error::Error for ConsoleClosed {}

/// The embedder's end of a standard output or error. Dropping it drops what the guest writes
/// from then on, so a guest never waits on a reader that is gone.
pub struct ConsoleReader {
    stream: ConsoleStream,
}

impl fmt::Debug for ConsoleReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ConsoleReader").field(&self.stream).finish()
    }
}

impl ConsoleReader {
    /// Takes every byte held, and wakes the guests waiting for room.
    fn take_all(&self) -> Option<Vec<u8>> {
        let mut inner = self.stream.lock();
        if inner.buf.is_empty() {
            return None;
        }
        let out: Vec<u8> = inner.buf.drain(..).collect();
        // Queued before the stream is let go of, so whoever sees it empty sees the wake-up
        // pending too (the run queue's deadlock check).
        ConsoleStream::wake_guests(&inner, POLLOUT | EPOLLWRNORM);
        Some(out)
    }

    /// The bytes written since the last read, waiting for some when there are none. `None` once
    /// the OS has ended and everything it wrote was read.
    pub async fn recv(&mut self) -> Option<Vec<u8>> {
        loop {
            let notified = self.stream.shared.host.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(out) = self.take_all() {
                return Some(out);
            }
            if !self.stream.lock().os_open {
                return None;
            }
            notified.await;
        }
    }

    /// The bytes written since the last read, if there are any.
    pub fn try_recv(&mut self) -> Option<Vec<u8>> {
        self.take_all()
    }

    /// Everything the guest writes until the OS ends.
    pub async fn read_to_end(mut self) -> Vec<u8> {
        let mut out = Vec::new();
        while let Some(chunk) = self.recv().await {
            out.extend_from_slice(&chunk);
        }
        out
    }

    /// Most bytes the stream has held at once.
    #[must_use]
    pub fn high_water(&self) -> usize {
        self.stream.high_water()
    }
}

impl Drop for ConsoleReader {
    fn drop(&mut self) {
        let mut inner = self.stream.lock();
        inner.host_open = false;
        inner.buf.clear();
        ConsoleStream::wake_guests(&inner, POLLOUT | EPOLLWRNORM);
    }
}

/// The embedder's end of a standard input. Closing or dropping it is the end of input.
pub struct ConsoleWriter {
    stream: ConsoleStream,
}

impl fmt::Debug for ConsoleWriter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ConsoleWriter").field(&self.stream).finish()
    }
}

impl ConsoleWriter {
    /// Adds as much of `data` as fits now. Fails once the OS has ended.
    pub fn try_write(&self, data: &[u8]) -> Result<usize, ConsoleClosed> {
        let mut inner = self.stream.lock();
        if !inner.os_open || !inner.host_open {
            return Err(ConsoleClosed);
        }
        let n = data.len().min(CONSOLE_STREAM_CAPACITY.saturating_sub(inner.buf.len()));
        inner.buf.extend(data.iter().take(n));
        inner.high_water = inner.high_water.max(inner.buf.len());
        if n > 0 {
            ConsoleStream::wake_guests(&inner, POLLIN | EPOLLRDNORM);
        }
        drop(inner);
        if n > 0 {
            self.stream.shared.os.notify_one();
        }
        Ok(n)
    }

    /// Adds all of `data`, waiting while the input is full. Fails once the OS has ended.
    pub async fn write_all(&self, data: &[u8]) -> Result<(), ConsoleClosed> {
        let mut rest = data;
        while !rest.is_empty() {
            let notified = self.stream.shared.host.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let n = self.try_write(rest)?;
            rest = rest.get(n..).unwrap_or(&[]);
            if n == 0 {
                notified.await;
            }
        }
        Ok(())
    }

    /// Ends the input: the guest reads what is left, then end of file.
    pub fn close(&self) {
        let mut inner = self.stream.lock();
        if !inner.host_open {
            return;
        }
        inner.host_open = false;
        ConsoleStream::wake_guests(&inner, POLLIN | POLLHUP | EPOLLRDHUP);
        drop(inner);
        self.stream.shared.os.notify_one();
    }

    /// Most bytes the stream has held at once.
    #[must_use]
    pub fn high_water(&self) -> usize {
        self.stream.high_water()
    }
}

impl Drop for ConsoleWriter {
    fn drop(&mut self) {
        self.close();
    }
}

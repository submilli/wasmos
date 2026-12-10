//! The console's part of [`KernelState`]: what a guest writes to it, and input passed through
//! the terminal's line discipline (`docs/arch.md` §5.5).

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{EPOLLRDHUP, EPOLLRDNORM, POLLHUP, POLLIN};

use super::CONSOLE_STREAM_CAPACITY;
use crate::state::KernelState;
use crate::tty::WinSize;

impl KernelState {
    /// Gives as much of `data` as fits now to standard output, or to standard error, through
    /// the terminal's output processing when `through_tty`. Returns how many bytes of `data`
    /// were taken: 0 when the stream is full and the writer has to wait. `ENOSPC` when a
    /// capture is over the OS's memory limit.
    pub fn console_write(
        &mut self,
        stderr: bool,
        through_tty: bool,
        data: &[u8],
    ) -> Result<usize, Errno> {
        let room = self.console.output_room(stderr);
        if room == 0 || data.is_empty() {
            return Ok(0);
        }
        if !through_tty {
            let n = data.len().min(room);
            return self.console.push_output(stderr, data.get(..n).unwrap_or(&[]));
        }
        let (used, formatted) = self.tty.format_output_bounded(data, room);
        self.console.push_output(stderr, &formatted)?;
        Ok(used)
    }

    /// Feeds terminal input through the line discipline: echo to the output (dropped where it
    /// does not fit), signals from `ISIG` keys, and a wake for readers.
    pub fn apply_tty_input(&mut self, bytes: &[u8]) {
        let feed = self.tty.feed_input(bytes);
        if !feed.echo_bytes.is_empty() {
            let room = self.console.output_room(false);
            let echo = feed.echo_bytes.get(..room.min(feed.echo_bytes.len())).unwrap_or(&[]);
            let _ = self.console.push_output(false, echo);
        }
        for (pgid, sig) in feed.pgid_signals {
            self.send_signal_to_pgid(pgid, sig);
        }
        if self.tty.can_read_immediately() {
            let wq = self.tty_wq.clone();
            let _ = self.notify_wq(&wq, POLLIN | EPOLLRDNORM);
        }
    }

    /// Moves what the terminal has room for from the input stream into its line discipline,
    /// and passes on the end of input once the stream is drained. Runs when input comes and
    /// after a read of the terminal frees room.
    pub fn pump_console_input(&mut self) {
        if !self.tty.enabled {
            return;
        }
        loop {
            let room = self.tty.input_room().min(CONSOLE_STREAM_CAPACITY);
            if room == 0 {
                break;
            }
            let bytes = self.console.take_input(room);
            if bytes.is_empty() {
                break;
            }
            self.apply_tty_input(&bytes);
        }
        if self.console.take_input_eof() {
            self.apply_tty_eof();
        }
    }

    pub fn apply_tty_resize(&mut self, ws: WinSize) {
        if let Some((pgid, sig)) = self.tty.set_winsize(ws) {
            self.send_signal_to_pgid(pgid, sig);
        }
    }

    pub fn apply_tty_eof(&mut self) {
        self.tty.host_eof = true;
        let wq = self.tty_wq.clone();
        let _ = self.notify_wq(&wq, POLLIN | POLLHUP | EPOLLRDHUP);
    }
}

//! Unix98 pseudo-terminal pairs (`/dev/ptmx` and `/dev/pts/<n>`): the engine-free state of a
//! pair and the table of open pairs. What a pair does to processes (signals, the controlling
//! terminal, wake-ups, the `/dev/pts` node) is in `pty_kernel.rs`.
//!
//! The slave side is a [`Tty`], the same line discipline as the console: bytes written to the
//! master are the slave's input, and what the slave writes, after output processing, is what
//! the master reads. Echo goes to the master too.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_abi::linux::{EPOLLRDNORM, EPOLLWRNORM, POLLERR, POLLHUP, POLLIN, POLLOUT};

use super::Tty;
use crate::budget::{BudgetGuard, MemoryBudget};
use crate::event::WaitQueue;

/// Input the slave's line discipline holds, as Linux's `N_TTY_BUF_SIZE`.
pub const PTY_INPUT_CAP: usize = 4096;
/// Slave output not yet read from the master. Linux buffers up to 64 KiB here.
pub const PTY_OUTPUT_CAP: usize = 65_536;
/// Index of the first pair. `/dev/pts/0` is the session console.
pub const PTY_FIRST_INDEX: u32 = 1;
/// Most pairs open at once, as Linux's default `kernel.pty.max`.
pub const PTY_MAX_PAIRS: usize = 4096;

/// Readiness of a slave after the master hung up (Linux's `hung_up_tty_poll`).
pub const PTY_HUNG_UP_EVENTS: u32 =
    POLLIN | POLLOUT | POLLERR | POLLHUP | EPOLLRDNORM | EPOLLWRNORM;

/// One pseudo-terminal pair.
pub struct PtyPair {
    /// The slave terminal: line discipline, termios, window size, session and foreground group.
    pub term: Tty,
    /// Slave output waiting to be read from the master.
    out: VecDeque<u8>,
    /// Set at creation; the slave cannot be opened until `TIOCSPTLCK` clears it.
    pub locked: bool,
    /// Open file descriptions of the master and of the slave.
    pub master_refs: u32,
    pub slave_refs: u32,
    slave_opened: bool,
    pub master_wq: WaitQueue,
    pub slave_wq: WaitQueue,
    _charge: BudgetGuard,
}

/// What a write to the master did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct MasterWrite {
    pub written: usize,
    /// `(pgid, signo)` raised by `ISIG` characters.
    pub signals: Vec<(i32, u8)>,
    /// Whether echo was queued for the master to read.
    pub echoed: bool,
}

impl PtyPair {
    fn new(budget: &Arc<MemoryBudget>) -> Result<Self, Errno> {
        let cap = PTY_INPUT_CAP.saturating_add(PTY_OUTPUT_CAP);
        let charge = budget.try_reserve(u64::try_from(cap).unwrap_or(u64::MAX))?;
        let mut term = Tty::new(true, true);
        term.session_sid = 0;
        term.fg_pgid = 0;
        term.input_limit = PTY_INPUT_CAP;
        Ok(Self {
            term,
            out: VecDeque::new(),
            locked: true,
            master_refs: 0,
            slave_refs: 0,
            slave_opened: false,
            master_wq: WaitQueue::new(),
            slave_wq: WaitQueue::new(),
            _charge: charge,
        })
    }

    /// The master has closed: the slave is hung up.
    #[must_use]
    pub fn hung_up(&self) -> bool {
        self.master_refs == 0
    }

    /// The slave was opened and every description of it has closed since.
    #[must_use]
    pub fn slave_closed(&self) -> bool {
        self.slave_opened && self.slave_refs == 0
    }

    pub(super) fn attach(&mut self, master: bool) {
        if master {
            self.master_refs = self.master_refs.saturating_add(1);
        } else {
            self.slave_refs = self.slave_refs.saturating_add(1);
            self.slave_opened = true;
        }
    }

    /// Feeds `data` through the slave's line discipline, as much as its input has room for.
    pub fn master_write(&mut self, data: &[u8]) -> MasterWrite {
        let mut res = MasterWrite::default();
        while res.written < data.len() {
            let room = self.term.input_room();
            if room == 0 {
                break;
            }
            let end = res.written.saturating_add(room).min(data.len());
            let fed = self.term.feed_input(data.get(res.written..end).unwrap_or(&[]));
            res.written = end;
            let echo_room = PTY_OUTPUT_CAP.saturating_sub(self.out.len());
            res.echoed |= !fed.echo_bytes.is_empty() && echo_room > 0;
            self.out.extend(fed.echo_bytes.iter().take(echo_room));
            res.signals.extend(fed.pgid_signals);
        }
        res
    }

    /// Queues slave output for the master after `OPOST` processing; returns the bytes taken.
    pub fn slave_write(&mut self, data: &[u8]) -> usize {
        let room = PTY_OUTPUT_CAP.saturating_sub(self.out.len());
        let (used, bytes) = self.term.format_output_bounded(data, room);
        self.out.extend(bytes);
        used
    }

    /// Up to `max_len` bytes of slave output. `None` means wait; `EIO` once the slave closed
    /// and nothing is left, as Linux.
    pub fn master_read(&mut self, max_len: usize) -> Result<Option<Vec<u8>>, Errno> {
        if max_len == 0 {
            return Ok(Some(Vec::new()));
        }
        if self.out.is_empty() {
            return if self.slave_closed() { Err(Errno::Eio) } else { Ok(None) };
        }
        let take = max_len.min(self.out.len());
        Ok(Some(self.out.drain(..take).collect()))
    }

    /// Up to `max_len` bytes of slave input. `None` means wait; end of file once hung up.
    pub fn slave_read(&mut self, max_len: usize) -> Option<Vec<u8>> {
        if self.hung_up() {
            return Some(Vec::new());
        }
        self.term.try_read(max_len)
    }

    #[must_use]
    pub fn master_readable_len(&self) -> usize {
        self.out.len()
    }

    #[must_use]
    pub fn master_poll(&self) -> u32 {
        let mut ev = 0;
        if !self.out.is_empty() {
            ev |= POLLIN | EPOLLRDNORM;
        }
        if self.slave_closed() {
            ev |= POLLHUP;
        }
        if self.term.input_room() > 0 {
            ev |= POLLOUT | EPOLLWRNORM;
        }
        ev
    }

    #[must_use]
    pub fn slave_poll(&self) -> u32 {
        if self.hung_up() {
            return PTY_HUNG_UP_EVENTS;
        }
        let mut ev = 0;
        if self.term.can_read_immediately() {
            ev |= POLLIN | EPOLLRDNORM;
        }
        if self.out.len() < PTY_OUTPUT_CAP {
            ev |= POLLOUT | EPOLLWRNORM;
        }
        ev
    }

    /// `TCFLSH`: drops unread input (`TCIFLUSH`), unread output (`TCOFLUSH`) or both.
    pub fn flush(&mut self, input: bool, output: bool) {
        if input {
            let termios = self.term.termios;
            self.term.apply_termios(termios, true);
        }
        if output {
            self.out.clear();
        }
    }

    /// Hangs the slave up: its pending input is dropped and its reads return end of file.
    pub(super) fn hang_up(&mut self) {
        let termios = self.term.termios;
        self.term.apply_termios(termios, true);
        self.term.host_eof = true;
        self.term.session_sid = 0;
        self.term.fg_pgid = 0;
    }
}

/// The pairs open in an OS, by index.
#[derive(Default)]
pub struct PtyTable {
    pairs: BTreeMap<u32, PtyPair>,
}

impl PtyTable {
    /// Creates a locked pair at the lowest free index; `ENOSPC` past [`PTY_MAX_PAIRS`].
    pub fn alloc(&mut self, budget: &Arc<MemoryBudget>) -> Result<u32, Errno> {
        if self.pairs.len() >= PTY_MAX_PAIRS {
            return Err(Errno::Enospc);
        }
        let mut idx = PTY_FIRST_INDEX;
        while self.pairs.contains_key(&idx) {
            idx = idx.checked_add(1).ok_or(Errno::Enospc)?;
        }
        self.pairs.insert(idx, PtyPair::new(budget)?);
        Ok(idx)
    }

    #[must_use]
    pub fn get(&self, idx: u32) -> Option<&PtyPair> {
        self.pairs.get(&idx)
    }

    pub fn get_mut(&mut self, idx: u32) -> Option<&mut PtyPair> {
        self.pairs.get_mut(&idx)
    }

    /// Drops the pair once neither side has an open file description.
    pub fn remove_if_unused(&mut self, idx: u32) -> bool {
        let unused = self
            .pairs
            .get(&idx)
            .is_some_and(|p| p.master_refs == 0 && p.slave_refs == 0);
        if unused {
            self.pairs.remove(&idx);
        }
        unused
    }

    /// The pair whose slave is the controlling terminal of session `sid`.
    #[must_use]
    pub fn ctty_of(&self, sid: i32) -> Option<u32> {
        if sid <= 0 {
            return None;
        }
        self.pairs
            .iter()
            .find_map(|(&idx, p)| (p.term.session_sid == sid && !p.hung_up()).then_some(idx))
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.pairs.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pairs.is_empty()
    }
}

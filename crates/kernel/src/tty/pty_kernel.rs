//! What pseudo-terminal pairs (`pty.rs`) do to the rest of the kernel: opening `/dev/ptmx`,
//! `/dev/pts/<n>` and `/dev/tty`, the controlling terminal of a session, hangup, and the
//! wake-ups and signals that reads and writes cause.

use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_abi::linux::{EPOLLRDHUP, EPOLLRDNORM, EPOLLWRNORM, POLLERR, POLLHUP, POLLIN, POLLOUT};

use super::WinSize;
use crate::event::WaitQueue;
use crate::fd::OpenFileKind;
use crate::signal::{SIGCONT, SIGHUP};
use crate::state::KernelState;
use crate::vfs::CharDevice;

/// Every readiness bit: what a waiter is woken with when a side closes.
const ALL_EVENTS: u32 =
    POLLIN | POLLOUT | POLLERR | POLLHUP | EPOLLRDNORM | EPOLLWRNORM | EPOLLRDHUP;

impl KernelState {
    /// The open file description kind for opening character device `dev` in session `sid`.
    /// `/dev/ptmx` creates a pair and returns its master; `/dev/tty` is the session's pty when
    /// it has one, else the console.
    pub fn open_char_device(&mut self, dev: CharDevice, sid: i32) -> Result<OpenFileKind, Errno> {
        match dev {
            CharDevice::Tty => Ok(OpenFileKind::Tty),
            CharDevice::CurrentTty => match self.ptys.ctty_of(sid) {
                Some(idx) => self.pty_slave_kind(idx),
                None => Ok(OpenFileKind::Tty),
            },
            CharDevice::Ptmx => {
                let idx = self.ptys.alloc(&Arc::clone(&self.budget))?;
                self.vfs.add_pts(idx);
                Ok(OpenFileKind::PtyMaster(idx))
            }
            CharDevice::PtySlave(idx) => self.pty_slave_kind(idx),
            CharDevice::Null | CharDevice::Zero | CharDevice::Full | CharDevice::Urandom => {
                Ok(OpenFileKind::CharDev(dev))
            }
        }
    }

    /// Checks that slave `idx` can be opened: `EIO` while it is locked or after the master
    /// closed, as Linux's `pty_open`.
    pub fn pty_slave_kind(&self, idx: u32) -> Result<OpenFileKind, Errno> {
        let pair = self.ptys.get(idx).ok_or(Errno::Enoent)?;
        if pair.locked || pair.hung_up() {
            return Err(Errno::Eio);
        }
        Ok(OpenFileKind::PtySlave(idx))
    }

    /// Whether session `sid` has a controlling terminal.
    #[must_use]
    pub fn session_has_ctty(&self, sid: i32) -> bool {
        self.ptys.ctty_of(sid).is_some() || (self.tty.enabled && self.tty.session_sid == sid)
    }

    /// Makes slave `idx` the controlling terminal of the session led by `pid`, with `pgid` in
    /// the foreground, if `pid` leads a session that has none and no session has `idx`.
    pub fn pty_acquire_ctty(&mut self, idx: u32, pid: i32, pgid: i32) -> bool {
        if self.session_has_ctty(pid) {
            return false;
        }
        match self.ptys.get_mut(idx) {
            Some(pair) if pair.term.session_sid == 0 && !pair.hung_up() => {
                pair.term.session_sid = pid;
                pair.term.fg_pgid = pgid;
                true
            }
            _ => false,
        }
    }

    /// Open-time controlling-terminal rule: a session leader without one that opens a slave
    /// without `O_NOCTTY` gets it.
    pub fn pty_open_acquires_ctty(&mut self, kind: &OpenFileKind, pid: i32) {
        let OpenFileKind::PtySlave(idx) = *kind else {
            return;
        };
        let Some((sid, pgid)) = self.processes.get(&pid).map(|p| (p.sid, p.pgid)) else {
            return;
        };
        if sid == pid {
            let _ = self.pty_acquire_ctty(idx, pid, pgid);
        }
    }

    /// Counts a new open file description of a pty side; returns that side's wait queue.
    pub(crate) fn pty_attach(&mut self, kind: &OpenFileKind) -> Option<WaitQueue> {
        let (idx, master) = pty_side(kind)?;
        let pair = self.ptys.get_mut(idx)?;
        pair.attach(master);
        Some(if master { pair.master_wq.clone() } else { pair.slave_wq.clone() })
    }

    /// The last reference to an open file description of a pty side went away.
    pub(crate) fn pty_release(&mut self, kind: &OpenFileKind) {
        let Some((idx, master)) = pty_side(kind) else {
            return;
        };
        let Some(pair) = self.ptys.get_mut(idx) else {
            return;
        };
        if master {
            pair.master_refs = pair.master_refs.saturating_sub(1);
            if pair.master_refs == 0 {
                self.pty_hang_up(idx);
            }
        } else {
            pair.slave_refs = pair.slave_refs.saturating_sub(1);
            if pair.slave_refs == 0 {
                let wq = pair.master_wq.clone();
                let _ = self.notify_wq(&wq, ALL_EVENTS);
            }
        }
        let _ = self.ptys.remove_if_unused(idx);
    }

    /// A master `kind` made by `open_char_device` that never got a description.
    pub(crate) fn pty_release_unowned(&mut self, kind: &OpenFileKind) {
        if let OpenFileKind::PtyMaster(idx) = *kind {
            if self.ptys.remove_if_unused(idx) {
                self.vfs.remove_pts(idx);
            }
        }
    }

    /// Linux's hangup of a slave whose master closed: `/dev/pts/<n>` goes away, the session
    /// loses its controlling terminal and its leader gets `SIGHUP` and `SIGCONT`.
    fn pty_hang_up(&mut self, idx: u32) {
        self.vfs.remove_pts(idx);
        let Some(pair) = self.ptys.get_mut(idx) else {
            return;
        };
        let leader = pair.term.session_sid;
        pair.hang_up();
        let (slave_wq, master_wq) = (pair.slave_wq.clone(), pair.master_wq.clone());
        if leader > 0 && self.processes.contains_key(&leader) {
            self.send_signal_to_pid(leader, SIGHUP);
            self.send_signal_to_pid(leader, SIGCONT);
        }
        let _ = self.notify_wq(&slave_wq, ALL_EVENTS);
        let _ = self.notify_wq(&master_wq, ALL_EVENTS);
    }

    /// Reads from a side. `Ok(None)`: nothing yet, the caller waits.
    pub fn pty_read(&mut self, idx: u32, master: bool, max_len: usize) -> Result<Option<Vec<u8>>, Errno> {
        let pair = self.ptys.get_mut(idx).ok_or(Errno::Ebadf)?;
        let got = if master { pair.master_read(max_len)? } else { pair.slave_read(max_len) };
        let peer = if master { pair.slave_wq.clone() } else { pair.master_wq.clone() };
        if got.as_ref().is_some_and(|b| !b.is_empty()) {
            let _ = self.notify_wq(&peer, POLLOUT | EPOLLWRNORM);
        }
        Ok(got)
    }

    /// Writes to a side as much as fits; 0 means the caller waits. `EIO` on a hung-up slave,
    /// and on the master while no description of the slave is open, as Linux's `n_tty_write`.
    pub fn pty_write(&mut self, idx: u32, master: bool, data: &[u8]) -> Result<usize, Errno> {
        let pair = self.ptys.get_mut(idx).ok_or(Errno::Ebadf)?;
        if master && pair.slave_refs == 0 {
            return Err(Errno::Eio);
        }
        if !master {
            if pair.hung_up() {
                return Err(Errno::Eio);
            }
            let n = pair.slave_write(data);
            let wq = pair.master_wq.clone();
            if n > 0 {
                let _ = self.notify_wq(&wq, POLLIN | EPOLLRDNORM);
            }
            return Ok(n);
        }
        let res = pair.master_write(data);
        let readable = pair.term.can_read_immediately();
        let (slave_wq, master_wq) = (pair.slave_wq.clone(), pair.master_wq.clone());
        for (pgid, sig) in res.signals {
            self.send_signal_to_pgid(pgid, sig);
        }
        if readable {
            let _ = self.notify_wq(&slave_wq, POLLIN | EPOLLRDNORM);
        }
        if res.echoed {
            let _ = self.notify_wq(&master_wq, POLLIN | EPOLLRDNORM);
        }
        Ok(res.written)
    }

    /// `TIOCSWINSZ` on either side: the slave's size; `SIGWINCH` to its foreground group.
    pub fn pty_set_winsize(&mut self, idx: u32, ws: WinSize) -> Result<(), Errno> {
        let pair = self.ptys.get_mut(idx).ok_or(Errno::Ebadf)?;
        if let Some((pgid, sig)) = pair.term.set_winsize(ws) {
            self.send_signal_to_pgid(pgid, sig);
        }
        Ok(())
    }

    /// Linux's `disassociate_ctty` for a session: `SIGHUP` (and `SIGCONT` unless the leader
    /// is exiting) to the foreground group, and the session has no controlling terminal.
    pub fn pty_disassociate_session(&mut self, sid: i32, exiting: bool) {
        let Some(pair) = self.ptys.ctty_of(sid).and_then(|idx| self.ptys.get_mut(idx)) else {
            return;
        };
        let pgid = std::mem::replace(&mut pair.term.fg_pgid, 0);
        pair.term.session_sid = 0;
        if pgid > 0 {
            self.send_signal_to_pgid(pgid, SIGHUP);
            if !exiting {
                self.send_signal_to_pgid(pgid, SIGCONT);
            }
        }
    }
}

/// The pair and side (`true` for the master) of a pty description.
#[must_use]
pub fn pty_side(kind: &OpenFileKind) -> Option<(u32, bool)> {
    match *kind {
        OpenFileKind::PtyMaster(idx) => Some((idx, true)),
        OpenFileKind::PtySlave(idx) => Some((idx, false)),
        _ => None,
    }
}

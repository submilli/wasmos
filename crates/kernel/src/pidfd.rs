//! Process file descriptors (`pidfd_open`, `CLONE_PIDFD`, `pidfd_send_signal`, `pidfd_getfd`,
//! `waitid(P_PIDFD)`).
//!
//! Each open `pidfd` description owns an entry in [`PidFdTable`] whose [`WaitQueue`] wakes
//! `poll`/`ppoll`/`pselect6`/`epoll` waiters when the target process exits. Its memory cost is
//! charged through [`crate::fd::OpenFileKind::held_bytes`] (`PIDFD_BYTES`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use wasmos_abi::Errno;
use wasmos_abi::linux::{EPOLLRDNORM, O_NONBLOCK, O_RDWR, POLLIN};

use crate::event::WaitQueue;
use crate::fd::{MAX_FD_TABLE_SIZE, OpenFileKind};
use crate::state::KernelState;

/// One `pidfd` object behind an [`OpenFileKind::PidFd`] open file description.
pub struct PidFd {
    pub pid: i32,
    pub exited: bool,
    pub wq: WaitQueue,
}

/// All live `pidfd` objects in an OS, indexed by object ID and by watched PID.
#[derive(Default)]
pub struct PidFdTable {
    next_id: u64,
    entries: BTreeMap<u64, PidFd>,
    by_pid: BTreeMap<i32, Vec<u64>>,
}

impl PidFdTable {
    pub fn insert(&mut self, pid: i32, exited: bool) -> u64 {
        self.next_id = self.next_id.saturating_add(1);
        let id = self.next_id;
        self.entries.insert(id, PidFd { pid, exited, wq: WaitQueue::new() });
        if !exited {
            self.by_pid.entry(pid).or_default().push(id);
        }
        id
    }

    #[must_use]
    pub fn get(&self, id: u64) -> Option<&PidFd> {
        self.entries.get(&id)
    }

    pub fn remove(&mut self, id: u64) -> Option<PidFd> {
        let pfd = self.entries.remove(&id)?;
        if let Some(ids) = self.by_pid.get_mut(&pfd.pid) {
            ids.retain(|&entry_id| entry_id != id);
            if ids.is_empty() {
                self.by_pid.remove(&pfd.pid);
            }
        }
        Some(pfd)
    }

    /// Marks every live `pidfd` watching `pid` as exited and returns their wait queues to wake.
    pub fn mark_exited(&mut self, pid: i32) -> Vec<WaitQueue> {
        let Some(ids) = self.by_pid.remove(&pid) else {
            return Vec::new();
        };
        let mut wqs = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(pfd) = self.entries.get_mut(&id) {
                pfd.exited = true;
                wqs.push(pfd.wq.clone());
            }
        }
        wqs
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl KernelState {
    /// Allocates the lowest unused descriptor `>= min_fd` in `tid`'s table, respecting `pid`'s
    /// `RLIMIT_NOFILE` and any in-flight async-open reservations.
    pub fn alloc_fd_for_thread(&self, pid: i32, tid: i32, min_fd: i32) -> Result<i32, Errno> {
        let p = self.processes.get(&pid).ok_or(Errno::Esrch)?;
        let table_id = self.thread_fd_table(tid).ok_or(Errno::Esrch)?;
        let fds = self.fd_tables.get(&table_id).map(|t| &t.fds).ok_or(Errno::Esrch)?;
        let cap = p.fd_limit().clamp(0, MAX_FD_TABLE_SIZE);
        let mut cand = min_fd.max(0);
        while cand < cap {
            if !fds.contains_key(&cand) && !self.fs_async.is_table_fd_reserved(table_id, cand) {
                return Ok(cand);
            }
            cand = cand.saturating_add(1);
        }
        Err(Errno::Emfile)
    }

    /// Creates a charged open file description for a `pidfd` watching `target_pid`.
    /// On `ENOMEM`, the [`PidFd`] entry is removed automatically by [`Self::alloc_ofd`].
    pub fn prepare_pidfd(
        &mut self,
        target_pid: i32,
        exited: bool,
        nonblock: bool,
    ) -> Result<u64, Errno> {
        let id = self.pidfds.insert(target_pid, exited);
        let status = O_RDWR | if nonblock { O_NONBLOCK } else { 0 };
        self.alloc_ofd(OpenFileKind::PidFd(id), status)
    }

    /// Marks every `pidfd` watching `pid` readable and wakes poll/epoll waiters.
    pub fn notify_pidfds_exit(&mut self, pid: i32) {
        for wq in self.pidfds.mark_exited(pid) {
            let _ = self.notify_wq(&wq, POLLIN | EPOLLRDNORM);
        }
    }

    /// Extra `/proc/<pid>/fdinfo/<fd>` lines for a `pidfd`, matching Linux `pidfd_show_fdinfo`.
    #[must_use]
    pub fn pidfd_info(&self, id: u64) -> String {
        let Some(pfd) = self.pidfds.get(id) else {
            return String::new();
        };
        if self.processes.contains_key(&pfd.pid) || self.zombies.contains_key(&pfd.pid) {
            format!("Pid:\t{}\nNSpid:\t{}\n", pfd.pid, pfd.pid)
        } else {
            "Pid:\t-1\n".to_string()
        }
    }
}

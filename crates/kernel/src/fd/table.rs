//! Reference-counted descriptor tables (`struct files_struct`), shared by threads created
//! with `CLONE_FILES` and separated when a thread is created without it or calls
//! `unshare(CLONE_FILES)`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use wasmos_abi::Errno;

use super::ops::FdEntry;
use crate::state::KernelState;

/// Identifier of one reference-counted descriptor table in [`KernelState::fd_tables`].
///
/// `FdTableId::NONE` (`0`) is an unattached placeholder for synthetic test threads; allocated
/// tables are numbered from `1`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FdTableId(pub u64);

impl FdTableId {
    pub const NONE: Self = Self(0);

    #[must_use]
    pub const fn is_none(self) -> bool {
        self.0 == 0
    }
}

/// One descriptor table (`files_struct`), held by one or more threads of a process.
pub struct FdTable {
    pub fds: BTreeMap<i32, FdEntry>,
    pub ref_count: u32,
}

impl KernelState {
    /// Installs `fds` (whose descriptions already carry one charged reference per entry) as a
    /// fresh descriptor table with `ref_count == 1`.
    pub fn alloc_fd_table(&mut self, fds: BTreeMap<i32, FdEntry>) -> FdTableId {
        let raw = self.next_fd_table_id.max(1);
        self.next_fd_table_id = raw.saturating_add(1);
        let id = FdTableId(raw);
        self.fd_tables.insert(id, FdTable { fds, ref_count: 1 });
        id
    }

    /// Takes another thread's share of existing descriptor table `id` (`CLONE_FILES`).
    pub fn share_fd_table(&mut self, id: FdTableId) -> Result<FdTableId, Errno> {
        let table = self.fd_tables.get_mut(&id).ok_or(Errno::Esrch)?;
        table.ref_count = table.ref_count.saturating_add(1);
        Ok(id)
    }

    /// Shares `tid`'s descriptor table (`CLONE_FILES`).
    pub fn share_thread_fd_table(&mut self, tid: i32) -> Result<FdTableId, Errno> {
        let id = self.thread_fd_table(tid).ok_or(Errno::Esrch)?;
        self.share_fd_table(id)
    }

    /// Duplicates descriptor table `id` into an independent table with `ref_count == 1`,
    /// charging [`crate::charge::FD_BYTES`] for each open descriptor (`ENOMEM` leaves nothing).
    pub fn clone_fd_table(&mut self, id: FdTableId) -> Result<FdTableId, Errno> {
        let fds = self.fd_tables.get(&id).ok_or(Errno::Esrch)?.fds.clone();
        self.retain_fd_table(&fds)?;
        Ok(self.alloc_fd_table(fds))
    }

    /// Duplicates `tid`'s descriptor table (`clone` with `CLONE_THREAD` and without `CLONE_FILES`).
    pub fn clone_thread_fd_table(&mut self, tid: i32) -> Result<FdTableId, Errno> {
        let id = self.thread_fd_table(tid).ok_or(Errno::Esrch)?;
        self.clone_fd_table(id)
    }

    /// `unshare(CLONE_FILES)` on `tid`: a no-op when `tid` already owns its table alone, else
    /// replaces `tid`'s table with an independent copy.
    pub fn unshare_thread_files(&mut self, tid: i32) -> Result<(), Errno> {
        let id = self.thread_fd_table(tid).ok_or(Errno::Esrch)?;
        let ref_count = self.fd_tables.get(&id).ok_or(Errno::Esrch)?.ref_count;
        if ref_count <= 1 {
            return Ok(());
        }
        let new_id = self.clone_fd_table(id)?;
        if let Some(t) = self.threads.get_mut(&tid) {
            t.fd_table = new_id;
        }
        self.put_fd_table(id);
        Ok(())
    }

    /// Drops one thread's share of `id`. When the last holder leaves, releases all POSIX record
    /// locks owned by `id` and closes every descriptor in the table.
    pub fn put_fd_table(&mut self, id: FdTableId) {
        if id.is_none() {
            return;
        }
        let mut drop_fds = None;
        if let Some(table) = self.fd_tables.get_mut(&id) {
            table.ref_count = table.ref_count.saturating_sub(1);
            if table.ref_count == 0 {
                drop_fds = self.fd_tables.remove(&id).map(|t| t.fds);
            }
        }
        if let Some(fds) = drop_fds {
            self.release_all_locks_for_owner(id.0);
            self.release_fd_table(fds);
        }
    }

    /// Holds an extra reference to `tid`'s descriptor table on `pid` until `retire_process`
    /// runs, so off-thread `MAP_SHARED` writeback finishes before exit closes pipes or files.
    pub fn defer_thread_fd_table(&mut self, pid: i32, tid: i32) {
        let Some(id) = self.thread_fd_table(tid) else {
            return;
        };
        if self.share_fd_table(id).is_ok() {
            if let Some(p) = self.processes.get_mut(&pid) {
                p.dying_fd_tables.push(id);
            }
        }
    }

    /// Closes every `FD_CLOEXEC` descriptor in `id` on `execve`, releasing POSIX record locks
    /// and open-file-description references as Linux `do_close_on_exec` does.
    pub fn close_cloexec_in_table(&mut self, id: FdTableId) {
        let cloexec: Vec<(i32, u64)> = self
            .fd_tables
            .get(&id)
            .map(|t| {
                t.fds
                    .iter()
                    .filter(|(_, e)| e.cloexec)
                    .map(|(&fd, e)| (fd, e.ofd_id))
                    .collect()
            })
            .unwrap_or_default();
        for (fd, ofd_id) in cloexec {
            if let Some(t) = self.fd_tables.get_mut(&id) {
                t.fds.remove(&fd);
            }
            self.release_locks_on_fd_close(id.0, ofd_id);
            self.release_ofd(ofd_id);
        }
    }

    pub fn active_fd_table_id(&self) -> Result<FdTableId, Errno> {
        self.thread_fd_table(self.current_tid).ok_or(Errno::Esrch)
    }

    pub fn active_fds(&self) -> Result<&BTreeMap<i32, FdEntry>, Errno> {
        let id = self.active_fd_table_id()?;
        self.fd_tables.get(&id).map(|t| &t.fds).ok_or(Errno::Esrch)
    }

    pub fn active_fds_mut(&mut self) -> Result<&mut BTreeMap<i32, FdEntry>, Errno> {
        let id = self.active_fd_table_id()?;
        self.fd_tables.get_mut(&id).map(|t| &mut t.fds).ok_or(Errno::Esrch)
    }

    #[must_use]
    pub fn thread_fd_table(&self, tid: i32) -> Option<FdTableId> {
        self.threads.get(&tid).map(|t| t.fd_table).filter(|id| !id.is_none())
    }

    #[must_use]
    pub fn thread_fds(&self, tid: i32) -> Option<&BTreeMap<i32, FdEntry>> {
        let id = self.thread_fd_table(tid)?;
        self.fd_tables.get(&id).map(|t| &t.fds)
    }

    pub fn thread_fds_mut(&mut self, tid: i32) -> Option<&mut BTreeMap<i32, FdEntry>> {
        let id = self.thread_fd_table(tid)?;
        self.fd_tables.get_mut(&id).map(|t| &mut t.fds)
    }

    /// Descriptor table of `pid`'s main thread (or its first live thread in synthetic tests).
    #[must_use]
    pub fn proc_fds(&self, pid: i32) -> Option<&BTreeMap<i32, FdEntry>> {
        let tid = self.primary_fd_tid(pid)?;
        self.thread_fds(tid)
    }

    pub fn proc_fds_mut(&mut self, pid: i32) -> Option<&mut BTreeMap<i32, FdEntry>> {
        let tid = self.primary_fd_tid(pid)?;
        self.thread_fds_mut(tid)
    }

    fn primary_fd_tid(&self, pid: i32) -> Option<i32> {
        if self.thread_fd_table(pid).is_some() {
            return Some(pid);
        }
        self.processes
            .get(&pid)?
            .threads
            .iter()
            .copied()
            .find(|&t| self.thread_fd_table(t).is_some())
    }
}

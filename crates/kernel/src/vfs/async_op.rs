//! Asynchronous host bind-mount operation queue (`FsAsyncQueue`) and result types (`HostFsResult`).
//!
//! Ensures host bind-mount I/O (`HostDir`, `HostFile`) runs on Tokio's blocking thread pool outside the
//! per-OS `Mutex<KernelState>` while keeping in-memory `OverlayTmpFs` / `ProcFs` / `DevFs`
//! paths strictly synchronous.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Condvar, Mutex, PoisonError};

use wasmos_abi::Errno;
use wasmos_abi::wire::{DirEntry, Flock, KStat};

use super::host_fs::{HostFileMapping, HostFileRef, HostNode};
pub use super::resolve_scope::PathSeg;
use crate::budget::BudgetGuard;
use crate::event::{NetWakeQueue, WaitQueue};
use crate::fd::FdTableId;

/// Lightweight one-shot completion barrier for an in-flight off-thread host filesystem task,
/// allowing process teardown to await already-dispatched `munmap`/`execve` writebacks off-lock.
#[derive(Clone, Debug)]
pub struct OpDoneSignal(Arc<(Mutex<bool>, Condvar)>);

impl OpDoneSignal {
    #[must_use]
    pub fn new() -> Self {
        Self(Arc::new((Mutex::new(false), Condvar::new())))
    }

    pub fn signal(&self) {
        let mut done = self.0.0.lock().unwrap_or_else(PoisonError::into_inner);
        *done = true;
        self.0.1.notify_all();
    }

    #[must_use]
    pub fn is_done(&self) -> bool {
        *self.0.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn wait(&self) {
        let mut done = self.0.0.lock().unwrap_or_else(PoisonError::into_inner);
        while !*done {
            done = self.0.1.wait(done).unwrap_or_else(PoisonError::into_inner);
        }
    }
}

impl Default for OpDoneSignal {
    fn default() -> Self {
        Self::new()
    }
}

/// Extracted bind-backed `MAP_SHARED` sub-range queued for chunked async `sys_munmap` writeback.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingBindFlush {
    pub start: u64,
    pub end: u64,
    pub path: String,
    pub host: Option<HostFileRef>,
    pub file_off: u64,
}

struct MunmapState {
    pid: i32,
    claims: Vec<(u64, u64)>,
    flushes: VecDeque<PendingBindFlush>,
}

/// Self-contained remaining path traversal inside a host bind mount.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BindPathPlan {
    pub start_path: String,
    pub remaining: Vec<PathSeg>,
    pub follow_last: bool,
    pub symlinks_used: usize,
}

/// Outcome of pure-in-memory path resolution before touching any host bind mount.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PathPlan {
    /// Completely resolved in memory (`OverlayTmpFs` / `ProcFs` / `DevFs`) — zero host filesystem calls.
    Local(String),
    /// Entered a host bind mount; continue traversal off-thread via [`super::BindTable::resolve_plan`].
    Bind(BindPathPlan),
}

/// Outcome of walking a [`BindPathPlan`] across host bind mounts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BindWalkResult {
    /// Finished all segments strictly inside a host bind mount.
    InBind(String),
    /// A `..` segment (lexical or via an in-mount relative symlink) popped above a mount root;
    /// resume traversal in `Vfs` (`OverlayTmpFs` / `ProcFs` / `DevFs`) with `remaining`.
    Escaped {
        cur: String,
        remaining: Vec<PathSeg>,
        follow_last: bool,
        symlinks_used: usize,
    },
}

/// Fully resolved normalized target classified by backing layer (`Local` vs. `Bind`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolvedTargetPath {
    Local(String),
    Bind(String),
}

/// Result produced by an offloaded host bind-mount operation.
#[derive(Debug)]
pub enum HostFsResult {
    Resolved(String),
    Escaped {
        cur: String,
        remaining: Vec<PathSeg>,
        follow_last: bool,
        symlinks_used: usize,
    },
    TwoPathStep {
        first_done: Option<ResolvedTargetPath>,
        second_plan: Option<PathPlan>,
        cur: String,
        remaining: Vec<PathSeg>,
        follow_last: bool,
        symlinks_used: usize,
    },
    TwoPathDone {
        old: ResolvedTargetPath,
        new: ResolvedTargetPath,
    },
    Stat(KStat),
    ReadBytes {
        bytes: Vec<u8>,
        requested: usize,
        _guard: BudgetGuard,
    },
    ReadShared {
        norm_path: String,
        bytes: Arc<[u8]>,
        _guard: Option<BudgetGuard>,
    },
    WriteDone {
        written: usize,
        new_end: u64,
    },
    ReadLink(String),
    ReadDir {
        entries: Vec<DirEntry>,
        _guard: BudgetGuard,
    },
    /// A whole directory listing, where [`Self::ReadDir`] is one page of it.
    ReadDirAll { entries: Vec<DirEntry>, guard: BudgetGuard },
    OpenBind {
        norm_path: String,
        is_dir: bool,
        /// The file's inode as `stat` reports it, for `/proc/<pid>/fdinfo`.
        ino: u64,
        /// `O_CREAT` made the file, for inotify's `IN_CREATE`.
        created: bool,
        /// The host file or directory the description holds; `None` for a directory made up
        /// above a nested mount point, and for what only names an entry.
        node: Option<HostNode>,
    },
    Unit,
    /// A host file opened to be mapped shared, or `None` if it has to be copied instead.
    Mapping(Option<HostFileMapping>),
    /// A two-path bind operation finished on these paths; `is_dir` if it moved a directory.
    PairDone { old: String, new: String, is_dir: bool },
}

/// Shared completion slot populated by the off-thread host filesystem blocking task.
pub type HostFsResultSlot = Arc<Mutex<Option<Result<HostFsResult, Errno>>>>;

/// Slot tracking one in-flight off-thread host-FS operation for a guest thread.
pub struct PendingFsOp {
    pub wq: WaitQueue,
    pub slot: HostFsResultSlot,
    pub done: OpDoneSignal,
}

pub type UtimesSnapshot = (Option<(i64, i64)>, Option<(i64, i64)>);

/// Per-OS registry of in-flight asynchronous host bind-mount operations.
///
/// Keyed by `tid` so idle-deadlock detection checks only currently blocked FS threads
/// (O(in-flight ops), never scanning `KernelState::threads`).
pub struct FsAsyncQueue {
    wake_queue: NetWakeQueue,
    pending: BTreeMap<i32, PendingFsOp>,
    /// Budget-guarded result preserved across `SyscallControl::GrowMemory` re-entry (`sys_mmap`).
    stashed: BTreeMap<i32, HostFsResult>,
    /// Retained open-file-description ID pinned for the duration of an async FD syscall.
    pinned_ofds: BTreeMap<i32, u64>,
    /// Snapshotted `symlinkat` target string preserved across multi-hop bind escapes.
    symlink_targets: BTreeMap<i32, String>,
    /// Snapshotted `utimensat` timestamp pair preserved across multi-hop bind escapes.
    utimes: BTreeMap<i32, UtimesSnapshot>,
    /// Per-`tid` in-flight `sys_munmap` VMA claims and extracted bind `MAP_SHARED` flush ranges.
    munmap_states: BTreeMap<i32, MunmapState>,
    /// Per-`tid` owning `pid` for an in-flight `sys_msync` bind writeback chunk.
    msync_pids: BTreeMap<i32, i32>,
    /// Pre-reserved `(table, fd)` slot held by `tid` across async `sys_openat`.
    reserved_fds: BTreeMap<i32, (FdTableId, i32)>,
    /// Active `(table, fd)` reservations so sibling FD allocations and `dup3` skip in-flight slots.
    reserved_table_fds: BTreeSet<(FdTableId, i32)>,
    /// Snapshotted `Flock` struct preserved across async `SEEK_END` `stat` in `fcntl`.
    flock_snaps: BTreeMap<i32, Flock>,
}

impl FsAsyncQueue {
    #[must_use]
    pub fn new(wake_queue: NetWakeQueue) -> Self {
        Self {
            wake_queue,
            pending: BTreeMap::new(),
            stashed: BTreeMap::new(),
            pinned_ofds: BTreeMap::new(),
            symlink_targets: BTreeMap::new(),
            utimes: BTreeMap::new(),
            munmap_states: BTreeMap::new(),
            msync_pids: BTreeMap::new(),
            reserved_fds: BTreeMap::new(),
            reserved_table_fds: BTreeSet::new(),
            flock_snaps: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn wake_queue(&self) -> &NetWakeQueue {
        &self.wake_queue
    }

    #[must_use]
    pub fn has_pending(&self, tid: i32) -> bool {
        self.pending.contains_key(&tid)
    }

    #[must_use]
    pub fn has_active_waiters(&self, is_active: impl Fn(i32) -> bool) -> bool {
        self.pending.keys().copied().any(is_active)
    }

    #[must_use]
    pub fn peek_op(&self, tid: i32) -> Option<(WaitQueue, HostFsResultSlot)> {
        self.pending
            .get(&tid)
            .map(|op| (op.wq.clone(), Arc::clone(&op.slot)))
    }

    pub fn insert_op(&mut self, tid: i32, op: PendingFsOp) {
        self.pending.insert(tid, op);
    }

    pub fn remove_pending(&mut self, tid: i32) {
        self.pending.remove(&tid);
    }

    pub fn stash_result(&mut self, tid: i32, res: HostFsResult) {
        self.stashed.insert(tid, res);
    }

    pub fn take_stashed(&mut self, tid: i32) -> Option<HostFsResult> {
        self.stashed.remove(&tid)
    }

    #[must_use]
    pub fn pinned_ofd(&self, tid: i32) -> Option<u64> {
        self.pinned_ofds.get(&tid).copied()
    }

    /// Pins `ofd_id` for `tid` if none is pinned yet; returns `true` when newly inserted.
    pub fn insert_pinned_ofd(&mut self, tid: i32, ofd_id: u64) -> bool {
        if self.pinned_ofds.contains_key(&tid) {
            return false;
        }
        self.pinned_ofds.insert(tid, ofd_id);
        true
    }

    #[must_use]
    pub fn symlink_target(&self, tid: i32) -> Option<&str> {
        self.symlink_targets.get(&tid).map(String::as_str)
    }

    pub fn set_symlink_target(&mut self, tid: i32, target: String) {
        self.symlink_targets.insert(tid, target);
    }

    #[must_use]
    pub fn utimes(&self, tid: i32) -> Option<UtimesSnapshot> {
        self.utimes.get(&tid).copied()
    }

    pub fn set_utimes(&mut self, tid: i32, val: UtimesSnapshot) {
        self.utimes.insert(tid, val);
    }

    pub fn set_munmap_state(
        &mut self,
        tid: i32,
        pid: i32,
        claims: Vec<(u64, u64)>,
        flushes: VecDeque<PendingBindFlush>,
    ) {
        if claims.is_empty() && flushes.is_empty() {
            self.munmap_states.remove(&tid);
        } else {
            self.munmap_states.insert(tid, MunmapState { pid, claims, flushes });
        }
    }

    #[must_use]
    pub fn has_munmap_state(&self, tid: i32) -> bool {
        self.munmap_states.contains_key(&tid)
    }

    pub fn pop_munmap_flush(&mut self, tid: i32) -> Option<PendingBindFlush> {
        self.munmap_states.get_mut(&tid)?.flushes.pop_front()
    }

    pub fn push_front_munmap_flush(&mut self, tid: i32, item: PendingBindFlush) {
        if let Some(st) = self.munmap_states.get_mut(&tid) {
            st.flushes.push_front(item);
        }
    }

    pub fn trim_munmap_flushes_for_pid(
        &mut self,
        pid: i32,
        rs: u64,
        re: u64,
        claim_rs: u64,
        claim_re: u64,
    ) {
        for st in self.munmap_states.values_mut().filter(|s| s.pid == pid) {
            if re > rs {
                let old = std::mem::take(&mut st.flushes);
                for f in old {
                    if f.end <= rs || f.start >= re {
                        st.flushes.push_back(f);
                        continue;
                    }
                    if f.start < rs {
                        st.flushes.push_back(PendingBindFlush {
                            start: f.start,
                            end: rs,
                            path: f.path.clone(),
                            host: f.host.clone(),
                            file_off: f.file_off,
                        });
                    }
                    if f.end > re {
                        st.flushes.push_back(PendingBindFlush {
                            start: re,
                            end: f.end,
                            path: f.path,
                            host: f.host,
                            file_off: f.file_off.saturating_add(re.saturating_sub(f.start)),
                        });
                    }
                }
            }
            if claim_re > claim_rs {
                let old_claims = std::mem::take(&mut st.claims);
                for (cs, clen) in old_claims {
                    let ce = cs.saturating_add(clen);
                    if ce <= claim_rs || cs >= claim_re {
                        st.claims.push((cs, clen));
                        continue;
                    }
                    if cs < claim_rs {
                        st.claims.push((cs, claim_rs.saturating_sub(cs)));
                    }
                    if ce > claim_re {
                        st.claims.push((claim_re, ce.saturating_sub(claim_re)));
                    }
                }
            }
        }
    }

    pub fn take_munmap_claims(&mut self, tid: i32) -> Option<Vec<(u64, u64)>> {
        self.munmap_states
            .remove(&tid)
            .map(|st| st.claims)
            .filter(|c| !c.is_empty())
    }

    pub fn set_msync_pid(&mut self, tid: i32, pid: i32) {
        self.msync_pids.insert(tid, pid);
    }

    /// Drains all un-popped bind-mount `munmap` writeback ranges for `pid` and collects completion
    /// signals for any currently in-flight `munmap`/`msync` chunk tasks belonging to `pid`'s threads.
    pub fn drain_munmap_teardown_for_pid(
        &mut self,
        pid: i32,
    ) -> (Vec<PendingBindFlush>, Vec<OpDoneSignal>) {
        let mut remaining = Vec::new();
        let mut inflight = Vec::new();
        for (&tid, st) in &mut self.munmap_states {
            if st.pid != pid {
                continue;
            }
            remaining.extend(st.flushes.drain(..));
            if let Some(op) = self.pending.get(&tid) {
                if !op.done.is_done() {
                    inflight.push(op.done.clone());
                }
            }
        }
        for (&tid, &mpid) in &self.msync_pids {
            if mpid != pid {
                continue;
            }
            if let Some(op) = self.pending.get(&tid) {
                if !op.done.is_done() {
                    inflight.push(op.done.clone());
                }
            }
        }
        (remaining, inflight)
    }

    #[must_use]
    pub fn reserved_fd(&self, tid: i32) -> Option<i32> {
        self.reserved_fds.get(&tid).map(|&(_, fd)| fd)
    }

    pub fn set_reserved_fd(&mut self, tid: i32, table: FdTableId, fd: i32) {
        if let Some(prev) = self.reserved_fds.insert(tid, (table, fd)) {
            self.reserved_table_fds.remove(&prev);
        }
        self.reserved_table_fds.insert((table, fd));
    }

    pub fn take_reserved_fd(&mut self, tid: i32) -> Option<i32> {
        let (table, fd) = self.reserved_fds.remove(&tid)?;
        self.reserved_table_fds.remove(&(table, fd));
        Some(fd)
    }

    #[must_use]
    pub fn is_table_fd_reserved(&self, table: FdTableId, fd: i32) -> bool {
        self.reserved_table_fds.contains(&(table, fd))
    }

    #[must_use]
    pub fn flock_snap(&self, tid: i32) -> Option<Flock> {
        self.flock_snaps.get(&tid).copied()
    }

    pub fn set_flock_snap(&mut self, tid: i32, fl: Flock) {
        self.flock_snaps.insert(tid, fl);
    }

    /// Clears async FS state for `tid` (optionally retaining `reserved_fds` during `FifoOpen` or
    /// preserving in-progress `munmap`/`msync` flush state until `take_bind_shared_mmap_teardown` runs).
    pub fn clear_tid_opts(
        &mut self,
        tid: i32,
        keep_reserved_fd: bool,
        preserve_munmap: bool,
    ) -> (Option<u64>, Option<Vec<(u64, u64)>>) {
        let keep_mmap_flush = preserve_munmap
            && (self.munmap_states.contains_key(&tid) || self.msync_pids.contains_key(&tid));
        if !keep_mmap_flush {
            self.pending.remove(&tid);
            self.msync_pids.remove(&tid);
        }
        self.stashed.remove(&tid);
        self.symlink_targets.remove(&tid);
        self.utimes.remove(&tid);
        self.flock_snaps.remove(&tid);
        if !keep_reserved_fd {
            if let Some(tf) = self.reserved_fds.remove(&tid) {
                self.reserved_table_fds.remove(&tf);
            }
        }
        let claims = if keep_mmap_flush {
            None
        } else {
            self.munmap_states
                .remove(&tid)
                .map(|st| st.claims)
                .filter(|c| !c.is_empty())
        };
        (self.pinned_ofds.remove(&tid), claims)
    }

    pub fn clear_tid(&mut self, tid: i32) -> (Option<u64>, Option<Vec<(u64, u64)>>) {
        self.clear_tid_opts(tid, false, false)
    }
}

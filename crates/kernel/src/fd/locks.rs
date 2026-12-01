//! POSIX advisory byte-range record locks (`fcntl` `F_GETLK` / `F_SETLK` / `F_SETLKW`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    F_GETLK, F_RDLCK, F_SETLK, F_SETLKW, F_UNLCK, F_WRLCK, O_ACCMODE, O_RDONLY, O_WRONLY,
    POLLIN, SEEK_CUR, SEEK_END, SEEK_SET,
};
use wasmos_abi::wire::Flock;

use crate::event::WaitQueue;
use crate::fd::OpenFileKind;
use crate::state::KernelState;
use crate::syscall::fs_async::{AsyncFsStep, dispatch_bind_stat, lookup_or_pinned_ofd};
use crate::syscall::seam::{SyscallBlockState, SyscallCtx, SyscallOutcome};
use crate::vfs::path::hash_ino;

/// Unique file identity `(st_dev, st_ino)` for advisory record locks.
pub type InodeKey = (u64, u64);

/// A single normalized half-open lock range `[start, end)` (`end == u64::MAX` means to EOF).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileLockEntry {
    pub pid: i32,
    pub kind: i16,
    pub start: u64,
    pub end: u64,
}

impl FileLockEntry {
    fn conflicts_with(&self, pid: i32, kind: i16, start: u64, end: u64) -> bool {
        self.pid != pid
            && self.start < end
            && start < self.end
            && (self.kind == F_WRLCK || kind == F_WRLCK)
    }
}

/// Kernel-wide table of POSIX advisory record locks and per-inode [`WaitQueue`]s keyed by `(dev, ino)`.
#[derive(Clone, Debug, Default)]
pub struct FileLockTable {
    by_inode: BTreeMap<InodeKey, Vec<FileLockEntry>>,
    waiters: BTreeMap<InodeKey, WaitQueue>,
}

impl FileLockTable {
    pub fn wait_queue_for(&mut self, key: InodeKey) -> WaitQueue {
        self.waiters.entry(key).or_default().clone()
    }

    pub fn take_wake_queue(&mut self, key: InodeKey) -> Option<WaitQueue> {
        if self.by_inode.contains_key(&key) {
            self.waiters.get(&key).cloned()
        } else {
            self.waiters.remove(&key)
        }
    }
    #[must_use]
    pub fn get_conflict(
        &self,
        key: InodeKey,
        pid: i32,
        kind: i16,
        start: u64,
        end: u64,
    ) -> Option<FileLockEntry> {
        self.by_inode
            .get(&key)?
            .iter()
            .copied()
            .find(|e| e.conflicts_with(pid, kind, start, end))
    }

    /// Applies `F_RDLCK`, `F_WRLCK`, or `F_UNLCK` for `(pid, [start, end))`.
    /// Returns `Ok(true)` if any existing lock was released or downgraded (waiters should wake).
    pub fn set_lock(
        &mut self,
        key: InodeKey,
        pid: i32,
        kind: i16,
        start: u64,
        end: u64,
    ) -> Result<bool, Errno> {
        if kind != F_UNLCK && self.get_conflict(key, pid, kind, start, end).is_some() {
            return Err(Errno::Eagain);
        }
        let entries = self.by_inode.entry(key).or_default();
        let mut next = Vec::with_capacity(entries.len().saturating_add(2));
        let mut released_or_downgraded = false;

        for e in entries.drain(..) {
            if e.pid != pid || e.end <= start || end <= e.start {
                next.push(e);
                continue;
            }
            if kind == F_UNLCK || (e.kind == F_WRLCK && kind == F_RDLCK) {
                released_or_downgraded = true;
            }
            if e.start < start {
                next.push(FileLockEntry { pid, kind: e.kind, start: e.start, end: start });
            }
            if e.end > end {
                next.push(FileLockEntry { pid, kind: e.kind, start: end, end: e.end });
            }
        }
        if kind != F_UNLCK {
            next.push(FileLockEntry { pid, kind, start, end });
        }

        next.sort_by_key(|e| (e.pid, e.start, e.end));
        let mut merged: Vec<FileLockEntry> = Vec::with_capacity(next.len());
        for cur in next {
            if let Some(prev) = merged.last_mut() {
                if prev.pid == cur.pid && prev.kind == cur.kind && prev.end >= cur.start {
                    prev.end = prev.end.max(cur.end);
                    continue;
                }
            }
            merged.push(cur);
        }

        if merged.is_empty() {
            self.by_inode.remove(&key);
        } else {
            self.by_inode.insert(key, merged);
        }
        Ok(released_or_downgraded)
    }

    /// Releases every lock held by `pid` on `key` (POSIX `close(2)` semantics).
    pub fn release_for_inode(&mut self, key: InodeKey, pid: i32) -> bool {
        let Some(entries) = self.by_inode.get_mut(&key) else {
            return false;
        };
        let before = entries.len();
        entries.retain(|e| e.pid != pid);
        let removed = entries.len() != before;
        if entries.is_empty() {
            self.by_inode.remove(&key);
        }
        removed
    }

    /// Releases every lock held by `pid` across all inodes (process exit), returning affected keys.
    pub fn release_for_pid(&mut self, pid: i32) -> Vec<InodeKey> {
        let mut woken = Vec::new();
        let keys: Vec<InodeKey> = self.by_inode.keys().copied().collect();
        for key in keys {
            if self.release_for_inode(key, pid) {
                woken.push(key);
            }
        }
        woken
    }
}

/// Resolves POSIX `(l_whence, l_start, l_len)` into half-open `[start, end)` (`end == u64::MAX` => EOF).
pub fn compute_lock_range(
    l_whence: i16,
    l_start: i64,
    l_len: i64,
    cur_off: u64,
    file_size: i64,
) -> Result<(u64, u64), Errno> {
    let base = match l_whence {
        SEEK_SET => 0_i64,
        SEEK_CUR => i64::try_from(cur_off).map_err(|_| Errno::Eoverflow)?,
        SEEK_END => file_size,
        _ => return Err(Errno::Einval),
    };
    let raw_start = base.checked_add(l_start).ok_or(Errno::Eoverflow)?;
    if l_len == 0 {
        let start = u64::try_from(raw_start).map_err(|_| Errno::Einval)?;
        Ok((start, u64::MAX))
    } else if l_len > 0 {
        let start = u64::try_from(raw_start).map_err(|_| Errno::Einval)?;
        let raw_end = raw_start.checked_add(l_len).ok_or(Errno::Eoverflow)?;
        let end = u64::try_from(raw_end).map_err(|_| Errno::Eoverflow)?;
        Ok((start, end))
    } else {
        let start_i64 = raw_start.checked_add(l_len).ok_or(Errno::Einval)?;
        let start = u64::try_from(start_i64).map_err(|_| Errno::Einval)?;
        let end = u64::try_from(raw_start).map_err(|_| Errno::Einval)?;
        Ok((start, end))
    }
}

/// Computes `(dev, ino)` lock key and current offset without touching `HostFs` for bind mounts.
pub(crate) fn resolve_ofd_inode_key(kernel: &KernelState, ofd_id: u64) -> Option<(InodeKey, u64)> {
    let ofd = kernel.open_files.get(&ofd_id)?;
    match &ofd.kind {
        OpenFileKind::VfsFile { path, offset, .. } => {
            if kernel.vfs.is_bind_path(path) {
                return Some(((0, hash_ino(path)), *offset));
            }
            let view = kernel.build_proc_view();
            let st = kernel.vfs.stat(path, &view).ok()?;
            Some(((st.dev, st.ino), *offset))
        }
        _ => Some(((0, ofd_id), 0)),
    }
}

impl KernelState {
    /// Releases all POSIX advisory locks held by `pid` on the inode of `ofd_id` and wakes waiters.
    pub fn release_locks_on_fd_close(&mut self, pid: i32, ofd_id: u64) {
        if let Some((key, _)) = resolve_ofd_inode_key(self, ofd_id) {
            if self.file_locks.release_for_inode(key, pid) {
                if let Some(wq) = self.file_locks.take_wake_queue(key) {
                    let _ = self.notify_wq(&wq, POLLIN);
                }
            }
        }
    }

    /// Releases all POSIX advisory locks held by `pid` (on process exit) and wakes waiters.
    pub fn release_all_locks_for_pid(&mut self, pid: i32) {
        let keys = self.file_locks.release_for_pid(pid);
        for key in keys {
            if let Some(wq) = self.file_locks.take_wake_queue(key) {
                let _ = self.notify_wq(&wq, POLLIN);
            }
        }
    }
}

/// Handles `fcntl(fd, F_GETLK | F_SETLK | F_SETLKW, struct flock *)`.
pub fn fcntl_record_lock(
    ctx: &mut SyscallCtx<'_>,
    fd: i32,
    cmd: i32,
    arg_ptr: u64,
) -> SyscallOutcome {
    let pid = ctx.kernel.current_pid;
    if let SyscallBlockState::LockWait {
        key,
        kind,
        start,
        end,
    } = ctx.block_state()
    {
        let out = apply_record_lock(ctx, key, pid, cmd, kind, start, end);
        if out != SyscallOutcome::Block {
            ctx.kernel.clear_fs_async_tid(ctx.tid);
        }
        return out;
    }

    let mut fl = match ctx.kernel.fs_async.flock_snap(ctx.tid) {
        Some(cached) => cached,
        None => match ctx.read_struct::<Flock>(arg_ptr) {
            Ok(v) => v,
            Err(e) => return SyscallOutcome::err(e),
        },
    };
    if !matches!(fl.l_type, F_RDLCK | F_WRLCK | F_UNLCK)
        || (cmd == F_GETLK && fl.l_type == F_UNLCK)
    {
        ctx.kernel.clear_fs_async_tid(ctx.tid);
        return SyscallOutcome::err(Errno::Einval);
    }

    let (ofd_id, _, status_flags) = match lookup_or_pinned_ofd(ctx.kernel, ctx.tid, fd) {
        Ok(v) => v,
        Err(e) => {
            ctx.kernel.clear_fs_async_tid(ctx.tid);
            return SyscallOutcome::err(e);
        }
    };

    if matches!(cmd, F_SETLK | F_SETLKW) {
        let acc = status_flags & O_ACCMODE;
        if (fl.l_type == F_RDLCK && acc == O_WRONLY) || (fl.l_type == F_WRLCK && acc == O_RDONLY) {
            ctx.kernel.clear_fs_async_tid(ctx.tid);
            return SyscallOutcome::err(Errno::Ebadf);
        }
    }

    let Some((key, cur_off)) = resolve_ofd_inode_key(ctx.kernel, ofd_id) else {
        ctx.kernel.clear_fs_async_tid(ctx.tid);
        return SyscallOutcome::err(Errno::Ebadf);
    };
    let file_size = if fl.l_whence == SEEK_END {
        let bind_path = ctx.kernel.open_files.get(&ofd_id).and_then(|o| match &o.kind {
            OpenFileKind::VfsFile { path, .. } if ctx.kernel.vfs.is_bind_path(path) => {
                Some(path.clone())
            }
            _ => None,
        });
        if let Some(path) = bind_path {
            ctx.kernel.fs_async.set_flock_snap(ctx.tid, fl);
            match dispatch_bind_stat(ctx, ofd_id, path) {
                AsyncFsStep::Blocked => return SyscallOutcome::Block,
                AsyncFsStep::Ready(Ok(st)) => {
                    ctx.kernel.clear_fs_async_tid(ctx.tid);
                    st.size
                }
                AsyncFsStep::Ready(Err(e)) => {
                    ctx.kernel.clear_fs_async_tid(ctx.tid);
                    return SyscallOutcome::err(e);
                }
            }
        } else {
            let view = ctx.kernel.build_proc_view();
            match ctx.kernel.open_files.get(&ofd_id).map(|o| &o.kind) {
                Some(OpenFileKind::VfsFile { path, .. }) => match ctx.kernel.vfs.stat(path, &view) {
                    Ok(st) => st.size,
                    Err(e) => {
                        ctx.kernel.clear_fs_async_tid(ctx.tid);
                        return SyscallOutcome::err(e);
                    }
                },
                _ => 0,
            }
        }
    } else {
        0
    };
    let (start, end) = match compute_lock_range(fl.l_whence, fl.l_start, fl.l_len, cur_off, file_size) {
        Ok(r) => r,
        Err(e) => {
            ctx.kernel.clear_fs_async_tid(ctx.tid);
            return SyscallOutcome::err(e);
        }
    };

    if cmd == F_GETLK {
        if let Some(c) = ctx.kernel.file_locks.get_conflict(key, pid, fl.l_type, start, end) {
            fl.l_type = c.kind;
            fl.l_whence = SEEK_SET;
            fl.l_start = i64::try_from(c.start).unwrap_or(i64::MAX);
            fl.l_len = if c.end == u64::MAX {
                0
            } else {
                i64::try_from(c.end.saturating_sub(c.start)).unwrap_or(i64::MAX)
            };
            fl.l_pid = c.pid;
        } else {
            fl.l_type = F_UNLCK;
        }
        ctx.kernel.clear_fs_async_tid(ctx.tid);
        return ctx.write_struct(arg_ptr, &fl).map(|()| 0).into();
    }

    let out = apply_record_lock(ctx, key, pid, cmd, fl.l_type, start, end);
    if out != SyscallOutcome::Block {
        ctx.kernel.clear_fs_async_tid(ctx.tid);
    }
    out
}

fn apply_record_lock(
    ctx: &mut SyscallCtx<'_>,
    key: InodeKey,
    pid: i32,
    cmd: i32,
    kind: i16,
    start: u64,
    end: u64,
) -> SyscallOutcome {
    match ctx.kernel.file_locks.set_lock(key, pid, kind, start, end) {
        Ok(woke) => {
            if woke {
                if let Some(wq) = ctx.kernel.file_locks.take_wake_queue(key) {
                    let _ = ctx.kernel.notify_wq(&wq, POLLIN);
                }
            }
            SyscallOutcome::ok(0)
        }
        Err(Errno::Eagain) if cmd == F_SETLKW => {
            if let Some(sig_out) = ctx.check_signals_for_wait(false) {
                return sig_out;
            }
            ctx.set_block_state(SyscallBlockState::LockWait {
                key,
                kind,
                start,
                end,
            });
            let wq = ctx.kernel.file_locks.wait_queue_for(key);
            ctx.block_on_wq(&wq, POLLIN)
        }
        Err(e) => SyscallOutcome::err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn posix_record_locks_handle_conflicts_splits_coalescing_and_release() {
        let mut tbl = FileLockTable::default();
        let key = (1, 100);

        // PID 1 takes a write lock on [10, 30).
        assert_eq!(tbl.set_lock(key, 1, F_WRLCK, 10, 30), Ok(false));
        // PID 2 sees a conflict on [20, 40) and fails F_SETLK with EAGAIN.
        let c = tbl.get_conflict(key, 2, F_RDLCK, 20, 40);
        assert_eq!(c, Some(FileLockEntry { pid: 1, kind: F_WRLCK, start: 10, end: 30 }));
        assert_eq!(tbl.set_lock(key, 2, F_RDLCK, 20, 40), Err(Errno::Eagain));

        // PID 1 punches a hole [15, 25) by unlocking -> splits into [10, 15) and [25, 30).
        assert_eq!(tbl.set_lock(key, 1, F_UNLCK, 15, 25), Ok(true));
        assert_eq!(tbl.get_conflict(key, 2, F_WRLCK, 15, 25), None);
        assert_eq!(tbl.set_lock(key, 2, F_WRLCK, 15, 25), Ok(false));

        // PID 1 downgrades [25, 30) to read lock -> PID 2 can also share a read lock there.
        assert_eq!(tbl.set_lock(key, 1, F_RDLCK, 25, 30), Ok(true));
        assert_eq!(tbl.set_lock(key, 2, F_RDLCK, 25, 40), Ok(false));

        // Closing any fd of PID 1 on `key` releases all PID 1 locks on `key`, leaving PID 2's intact.
        assert!(tbl.release_for_inode(key, 1));
        assert_eq!(tbl.get_conflict(key, 3, F_WRLCK, 10, 15), None);
        assert_eq!(
            tbl.get_conflict(key, 3, F_RDLCK, 15, 25),
            Some(FileLockEntry { pid: 2, kind: F_WRLCK, start: 15, end: 25 })
        );

        // Releasing PID 2 on exit clears all remaining locks.
        assert_eq!(tbl.release_for_pid(2), vec![key]);
        assert_eq!(tbl.get_conflict(key, 3, F_WRLCK, 0, u64::MAX), None);
    }

    #[test]
    fn compute_lock_range_handles_zero_positive_and_negative_len() {
        assert_eq!(compute_lock_range(SEEK_SET, 10, 0, 5, 100), Ok((10, u64::MAX)));
        assert_eq!(compute_lock_range(SEEK_CUR, 5, 20, 10, 100), Ok((15, 35)));
        assert_eq!(compute_lock_range(SEEK_END, 0, -10, 0, 50), Ok((40, 50)));
        assert_eq!(compute_lock_range(SEEK_SET, 5, -10, 0, 50), Err(Errno::Einval));
        assert_eq!(compute_lock_range(99, 0, 0, 0, 50), Err(Errno::Einval));
    }
}

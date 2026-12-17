//! POSIX advisory byte-range record locks (`fcntl` `F_GETLK` / `F_SETLK` / `F_SETLKW`)
//! backed by [`crate::vfs::InodeLocks`] on VFS inodes (`docs/arch-plan.md` M6-04).

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    F_GETLK, F_RDLCK, F_SETLK, F_SETLKW, F_UNLCK, F_WRLCK, O_ACCMODE, O_RDONLY, O_WRONLY,
    POLLIN, SEEK_CUR, SEEK_END, SEEK_SET,
};
use wasmos_abi::wire::Flock;

use crate::fd::{OpenFileKind, VfsFileTarget};
use crate::state::KernelState;
use crate::syscall::fs_async::{AsyncFsStep, dispatch_bind_stat, lookup_or_pinned_ofd};
use crate::syscall::seam::{SyscallBlockState, SyscallCtx, SyscallOutcome};
use crate::vfs::VfsLockKey;
use crate::vfs::path::hash_ino;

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

/// Computes the [`VfsLockKey`] and current file offset of `ofd_id` without asking the host.
pub(crate) fn resolve_ofd_lock_key(kernel: &KernelState, ofd_id: u64) -> Option<(VfsLockKey, u64)> {
    let ofd = kernel.open_files.get(&ofd_id)?;
    match &ofd.kind {
        OpenFileKind::VfsFile {
            target: VfsFileTarget::Inode { ino, .. },
            offset,
            ..
        } => Some((VfsLockKey::Inode(*ino), *offset)),
        OpenFileKind::VfsFile {
            target: VfsFileTarget::Path(path),
            offset,
            ..
        } => {
            if kernel.vfs.is_bind_path(path) {
                let ext = if ofd.ino != 0 {
                    (u64::from(kernel.vfs.mount_id_of(path)), ofd.ino)
                } else {
                    (0, hash_ino(path))
                };
                return Some((VfsLockKey::External(ext), *offset));
            }
            let dev = u64::from(kernel.vfs.mount_id_of(path));
            let ino = kernel.vfs.ino_without_view(path, ofd.ino);
            Some((VfsLockKey::External((dev, ino)), *offset))
        }
        _ => Some((VfsLockKey::External((0, ofd_id)), 0)),
    }
}

impl KernelState {
    /// Releases all POSIX advisory locks held by descriptor table `owner` (`FdTableId::0`,
    /// Linux `fl_owner_t`) on the inode of `ofd_id` and wakes waiters.
    pub fn release_locks_on_fd_close(&mut self, owner: u64, ofd_id: u64) {
        if let Some((key, _)) = resolve_ofd_lock_key(self, ofd_id) {
            if let Some(wq) = self.vfs.release_locks_for_key(key, owner) {
                let _ = self.notify_wq(&wq, POLLIN);
            }
        }
    }

    /// Releases all POSIX advisory locks held by descriptor table `owner` when the table is
    /// destroyed and wakes waiters.
    pub fn release_all_locks_for_owner(&mut self, owner: u64) {
        let queues = self.vfs.release_all_locks_for_owner(owner);
        for wq in queues {
            let _ = self.notify_wq(&wq, POLLIN);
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
    let Ok(owner) = ctx.kernel.active_fd_table_id().map(|id| id.0) else {
        return SyscallOutcome::err(Errno::Esrch);
    };
    if let SyscallBlockState::LockWait {
        key,
        kind,
        start,
        end,
    } = ctx.block_state()
    {
        let out = apply_record_lock(ctx, key, owner, pid, cmd, kind, start, end);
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

    let Some((key, cur_off)) = resolve_ofd_lock_key(ctx.kernel, ofd_id) else {
        ctx.kernel.clear_fs_async_tid(ctx.tid);
        return SyscallOutcome::err(Errno::Ebadf);
    };
    let file_size = if fl.l_whence == SEEK_END {
        let target = ctx.kernel.open_files.get(&ofd_id).and_then(|o| match &o.kind {
            OpenFileKind::VfsFile { target, .. } => Some(target.clone()),
            _ => None,
        });
        match target {
            Some(VfsFileTarget::Inode { ino, .. }) => match ctx.kernel.vfs.stat_inode(ino) {
                Ok(st) => st.size,
                Err(e) => {
                    ctx.kernel.clear_fs_async_tid(ctx.tid);
                    return SyscallOutcome::err(e);
                }
            },
            Some(VfsFileTarget::Path(path)) if ctx.kernel.vfs.is_bind_path(&path) => {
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
            }
            Some(VfsFileTarget::Path(path)) => {
                let view = ctx.kernel.build_proc_view();
                match ctx.kernel.vfs.stat(&path, &view) {
                    Ok(st) => st.size,
                    Err(e) => {
                        ctx.kernel.clear_fs_async_tid(ctx.tid);
                        return SyscallOutcome::err(e);
                    }
                }
            }
            None => 0,
        }
    } else {
        0
    };
    let (start, end) =
        match compute_lock_range(fl.l_whence, fl.l_start, fl.l_len, cur_off, file_size) {
            Ok(r) => r,
            Err(e) => {
                ctx.kernel.clear_fs_async_tid(ctx.tid);
                return SyscallOutcome::err(e);
            }
        };

    if cmd == F_GETLK {
        if let Some(c) = ctx.kernel.vfs.get_lock_conflict(key, owner, fl.l_type, start, end) {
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

    let out = apply_record_lock(ctx, key, owner, pid, cmd, fl.l_type, start, end);
    if out != SyscallOutcome::Block {
        ctx.kernel.clear_fs_async_tid(ctx.tid);
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn apply_record_lock(
    ctx: &mut SyscallCtx<'_>,
    key: VfsLockKey,
    owner: u64,
    pid: i32,
    cmd: i32,
    kind: i16,
    start: u64,
    end: u64,
) -> SyscallOutcome {
    match ctx.kernel.vfs.set_lock(key, owner, pid, kind, start, end) {
        Ok(woke) => {
            if woke {
                if let Some(wq) = ctx.kernel.vfs.take_lock_wake_queue(key) {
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
            let wq = ctx.kernel.vfs.lock_wait_queue(key);
            ctx.block_on_wq(&wq, POLLIN)
        }
        Err(e) => SyscallOutcome::err(e),
    }
}

#[cfg(test)]
mod tests {
    use wasmos_abi::linux::O_RDWR;

    use super::*;
    use crate::budget::MemoryBudget;
    use crate::vfs::{BaseImage, FileLockEntry, OverlayOpen, Vfs};

    #[test]
    fn vfs_inode_locks_handle_conflicts_splits_coalescing_and_release() {
        let mut vfs = Vfs::from_base_image(&BaseImage::new(), MemoryBudget::new(1 << 20));
        assert_eq!(vfs.ensure_file("/lockfile", 0o644, false, false), Ok(()));
        let Ok(OverlayOpen::Inode { ino, .. }) = vfs.open_overlay("/lockfile", O_RDWR, 0) else {
            return;
        };
        let key = VfsLockKey::Inode(ino);

        // Owner 1 (PID 1) takes a write lock on [10, 30).
        assert_eq!(vfs.set_lock(key, 1, 1, F_WRLCK, 10, 30), Ok(false));
        // Owner 2 (PID 2) sees a conflict on [20, 40) and fails F_SETLK with EAGAIN.
        let c = vfs.get_lock_conflict(key, 2, F_RDLCK, 20, 40);
        assert_eq!(c, Some(FileLockEntry { owner: 1, pid: 1, kind: F_WRLCK, start: 10, end: 30 }));
        assert_eq!(vfs.set_lock(key, 2, 2, F_RDLCK, 20, 40), Err(Errno::Eagain));

        // Owner 1 punches a hole [15, 25) by unlocking -> splits into [10, 15) and [25, 30).
        assert_eq!(vfs.set_lock(key, 1, 1, F_UNLCK, 15, 25), Ok(true));
        assert_eq!(vfs.get_lock_conflict(key, 2, F_WRLCK, 15, 25), None);
        assert_eq!(vfs.set_lock(key, 2, 2, F_WRLCK, 15, 25), Ok(false));

        // Owner 1 downgrades [25, 30) to read lock -> Owner 2 can also share a read lock there.
        assert_eq!(vfs.set_lock(key, 1, 1, F_RDLCK, 25, 30), Ok(true));
        assert_eq!(vfs.set_lock(key, 2, 2, F_RDLCK, 25, 40), Ok(false));

        // Closing any fd of Owner 1 on `key` releases all Owner 1 locks on `key`, leaving Owner 2's intact.
        let _ = vfs.release_locks_for_key(key, 1);
        assert_eq!(vfs.get_lock_conflict(key, 3, F_WRLCK, 10, 15), None);
        assert_eq!(
            vfs.get_lock_conflict(key, 3, F_RDLCK, 15, 25),
            Some(FileLockEntry { owner: 2, pid: 2, kind: F_WRLCK, start: 15, end: 25 })
        );

        // Releasing Owner 2 on exit clears all remaining locks.
        let _ = vfs.release_all_locks_for_owner(2);
        assert_eq!(vfs.get_lock_conflict(key, 3, F_WRLCK, 0, u64::MAX), None);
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

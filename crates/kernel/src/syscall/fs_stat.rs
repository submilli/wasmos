//! VFS metadata, directory-reading, symlink-target, and filesystem-stat syscalls.

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{AT_EMPTY_PATH, AT_SYMLINK_NOFOLLOW, UTIME_NOW, UTIME_OMIT};
use wasmos_abi::wire::inotify::IN_ATTRIB;
use wasmos_abi::wire::{KStat, StatFs, Timespec};

use super::lookup_proc_fd_ofd;
use crate::fd::{OpenFileKind, VfsFileTarget};
use crate::inotify::hooks::FsChange;
use crate::syscall::fs_async::{
    AsyncFsStep, dispatch_bind_stat, dispatch_bind_unit, dispatch_path_at,
    dispatch_unit_path_op, lookup_or_pinned_ofd,
};
use crate::syscall::seam::{SyscallCtx, SyscallOutcome};
use crate::vfs::HostFsResult;

pub fn dispatch_fstat(ctx: &mut SyscallCtx<'_>, fd: i32) -> AsyncFsStep<KStat> {
    let (ofd_id, kind, _) = match lookup_or_pinned_ofd(ctx.kernel, ctx.tid, fd) {
        Ok(v) => v,
        Err(e) => return AsyncFsStep::Ready(Err(e)),
    };
    dispatch_fstat_ofd(ctx, ofd_id, kind)
}

fn dispatch_fstat_ofd(ctx: &mut SyscallCtx<'_>, ofd_id: u64, kind: OpenFileKind) -> AsyncFsStep<KStat> {
    if let OpenFileKind::VfsFile {
        target: VfsFileTarget::Path(path),
        ..
    } = kind
    {
        if ctx.kernel.vfs.is_bind_path(&path) {
            return dispatch_bind_stat(ctx, ofd_id, path);
        }
    }
    AsyncFsStep::Ready(crate::fd::fstat_ofd(ctx.kernel, ofd_id))
}

pub fn dispatch_stat_at(
    ctx: &mut SyscallCtx<'_>,
    dirfd: i32,
    path_ptr: u64,
    follow: bool,
) -> AsyncFsStep<KStat> {
    let step = dispatch_path_at(
        ctx,
        dirfd,
        path_ptr,
        follow,
        |binds, norm| binds.stat_path(&norm).map(HostFsResult::Stat),
        |c, norm, view| {
            if follow {
                if let Some(ofd_res) =
                    lookup_proc_fd_ofd(c.kernel, &norm, view.current_pid, view.current_tid)
                {
                    return ofd_res.map(|id| HostFsResult::Resolved(id.to_string()));
                }
            }
            c.kernel.vfs.stat(&norm, view).map(HostFsResult::Stat)
        },
    );
    match step {
        AsyncFsStep::Blocked => AsyncFsStep::Blocked,
        AsyncFsStep::Ready(Ok(HostFsResult::Stat(st))) => AsyncFsStep::Ready(Ok(st)),
        AsyncFsStep::Ready(Ok(HostFsResult::Resolved(ofd_str))) => match ofd_str.parse::<u64>() {
            Ok(ofd_id) => match ctx.kernel.open_files.get(&ofd_id).map(|o| o.kind.clone()) {
                Some(kind) => dispatch_fstat_ofd(ctx, ofd_id, kind),
                None => AsyncFsStep::Ready(Err(Errno::Ebadf)),
            },
            Err(_) => AsyncFsStep::Ready(Err(Errno::Ebadf)),
        },
        AsyncFsStep::Ready(Ok(_)) => AsyncFsStep::Ready(Err(Errno::Eio)),
        AsyncFsStep::Ready(Err(e)) => AsyncFsStep::Ready(Err(e)),
    }
}

pub fn sys_readlinkat(
    ctx: &mut SyscallCtx<'_>,
    dirfd: i32,
    path_ptr: u64,
    buf_ptr: u64,
    bufsiz: u64,
) -> SyscallOutcome {
    let step = dispatch_path_at(
        ctx,
        dirfd,
        path_ptr,
        false,
        |binds, norm| binds.readlink_path(&norm).map(HostFsResult::ReadLink),
        |c, norm, view| {
            let target = c.kernel.vfs.readlink(&norm, view)?;
            c.kernel.vfs.touch_path_atime(&norm);
            Ok(HostFsResult::ReadLink(target))
        },
    );
    let target = match step {
        AsyncFsStep::Blocked => return SyscallOutcome::Block,
        AsyncFsStep::Ready(Ok(HostFsResult::ReadLink(t))) => t,
        AsyncFsStep::Ready(Ok(_)) => return SyscallOutcome::err(Errno::Eio),
        AsyncFsStep::Ready(Err(e)) => return SyscallOutcome::err(e),
    };
    let max = usize::try_from(bufsiz).unwrap_or(usize::MAX);
    let bytes = target.as_bytes();
    let take = bytes.len().min(max);
    ctx.mem
        .copy_out(buf_ptr, bytes.get(..take).unwrap_or(&[]))
        .map(|()| i64::try_from(take).unwrap_or(0))
        .into()
}

fn stat_at_async(ctx: &mut SyscallCtx<'_>, dirfd: i32, path_ptr: u64, flags: i32) -> AsyncFsStep<KStat> {
    if ctx.kernel.fs_async.pinned_ofd(ctx.tid).is_some() {
        return dispatch_fstat(ctx, dirfd);
    }
    if !ctx.kernel.fs_async.has_pending(ctx.tid)
        && (flags & AT_EMPTY_PATH) != 0
        && ctx.mem.read_cstr(path_ptr).is_ok_and(|s| s.is_empty())
    {
        return dispatch_fstat(ctx, dirfd);
    }
    let follow = (flags & AT_SYMLINK_NOFOLLOW) == 0;
    dispatch_stat_at(ctx, dirfd, path_ptr, follow)
}

pub fn sys_fstat(ctx: &mut SyscallCtx<'_>, fd: i32, stat_ptr: u64) -> SyscallOutcome {
    let out = match dispatch_fstat(ctx, fd) {
        AsyncFsStep::Blocked => SyscallOutcome::Block,
        AsyncFsStep::Ready(res) => res
            .and_then(|kstat| ctx.write_struct(stat_ptr, &kstat))
            .map(|()| 0)
            .into(),
    };
    if out != SyscallOutcome::Block {
        ctx.kernel.clear_fs_async_tid(ctx.tid);
    }
    out
}

pub fn sys_newfstatat(
    ctx: &mut SyscallCtx<'_>,
    dirfd: i32,
    path_ptr: u64,
    stat_ptr: u64,
    flags: i32,
) -> SyscallOutcome {
    let out = match stat_at_async(ctx, dirfd, path_ptr, flags) {
        AsyncFsStep::Blocked => SyscallOutcome::Block,
        AsyncFsStep::Ready(res) => res
            .and_then(|kstat| ctx.write_struct(stat_ptr, &kstat))
            .map(|()| 0)
            .into(),
    };
    if out != SyscallOutcome::Block {
        ctx.kernel.clear_fs_async_tid(ctx.tid);
    }
    out
}

pub fn sys_statx(
    ctx: &mut SyscallCtx<'_>,
    dirfd: i32,
    path_ptr: u64,
    flags: i32,
    statx_ptr: u64,
) -> SyscallOutcome {
    let out = match stat_at_async(ctx, dirfd, path_ptr, flags) {
        AsyncFsStep::Blocked => SyscallOutcome::Block,
        AsyncFsStep::Ready(res) => res
            .and_then(|kstat| ctx.mem.copy_out(statx_ptr, &kstat.encode_statx()))
            .map(|()| 0)
            .into(),
    };
    if out != SyscallOutcome::Block {
        ctx.kernel.clear_fs_async_tid(ctx.tid);
    }
    out
}

pub fn sys_statfs(ctx: &mut SyscallCtx<'_>, buf_ptr: u64) -> SyscallOutcome {
    let total_blocks = ctx.kernel.budget.limit() >> 12;
    let used_blocks = ctx.kernel.budget.used() >> 12;
    let statfs = StatFs::tmpfs(total_blocks, total_blocks.saturating_sub(used_blocks));
    ctx.write_struct(buf_ptr, &statfs).map(|()| 0).into()
}

pub fn sys_sync(_ctx: &SyscallCtx<'_>) -> SyscallOutcome {
    SyscallOutcome::ok(0)
}

pub fn sys_fsync(_ctx: &SyscallCtx<'_>, _fd: i32) -> SyscallOutcome {
    SyscallOutcome::ok(0)
}

fn check_advisory_file_fd(ctx: &SyscallCtx<'_>, fd: i32) -> Result<(), Errno> {
    let fds = ctx.kernel.active_fds()?;
    let entry = fds.get(&fd).ok_or(Errno::Ebadf)?;
    let ofd = ctx.kernel.open_files.get(&entry.ofd_id).ok_or(Errno::Ebadf)?;
    match ofd.kind {
        OpenFileKind::PipeRead(_) | OpenFileKind::PipeWrite(_) | OpenFileKind::PipeRdWr(_) | OpenFileKind::Socket(_) => {
            Err(Errno::Espipe)
        }
        _ => Ok(()),
    }
}

pub fn sys_sync_file_range(
    ctx: &SyscallCtx<'_>,
    fd: i32,
    offset: i64,
    nbytes: i64,
    flags: u32,
) -> SyscallOutcome {
    if offset < 0 || nbytes < 0 || (flags & !0x7) != 0 {
        return SyscallOutcome::err(Errno::Einval);
    }
    check_advisory_file_fd(ctx, fd).map(|()| 0).into()
}

pub fn sys_fadvise64(
    ctx: &SyscallCtx<'_>,
    fd: i32,
    _offset: i64,
    len: i64,
    advice: i32,
) -> SyscallOutcome {
    if len < 0 || !(0..=5).contains(&advice) {
        return SyscallOutcome::err(Errno::Einval);
    }
    check_advisory_file_fd(ctx, fd).map(|()| 0).into()
}

fn validate_utimens_nsec(nsec: i64) -> Result<(), Errno> {
    if nsec == UTIME_NOW || nsec == UTIME_OMIT || (0..1_000_000_000).contains(&nsec) {
        Ok(())
    } else {
        Err(Errno::Einval)
    }
}

pub fn sys_utimensat(
    ctx: &mut SyscallCtx<'_>,
    dirfd: i32,
    path_ptr: u64,
    times_ptr: u64,
    flags: i32,
) -> SyscallOutcome {
    if !ctx.kernel.fs_async.has_pending(ctx.tid) && (flags & !AT_SYMLINK_NOFOLLOW) != 0 {
        return SyscallOutcome::err(Errno::Einval);
    }
    let now_dur = ctx.kernel.clock.realtime();
    let now = (
        i64::try_from(now_dur.as_secs()).unwrap_or(i64::MAX),
        i64::from(now_dur.subsec_nanos()),
    );
    let resolve_ts = |ts: Timespec| -> Result<Option<(i64, i64)>, Errno> {
        validate_utimens_nsec(ts.nsecs)?;
        Ok(match ts.nsecs {
            UTIME_OMIT => None,
            UTIME_NOW => Some(now),
            _ => Some((ts.secs, ts.nsecs)),
        })
    };
    let (new_atime, new_mtime) = if ctx.kernel.fs_async.has_pending(ctx.tid) {
        ctx.kernel.fs_async.utimes(ctx.tid).unwrap_or((Some(now), Some(now)))
    } else {
        let parsed = if times_ptr == 0 {
            Ok((Some(now), Some(now)))
        } else {
            (|| -> Result<_, Errno> {
                let atime = ctx.read_struct::<Timespec>(times_ptr)?;
                let mtime_ptr = times_ptr.checked_add(16).ok_or(Errno::Efault)?;
                let mtime = ctx.read_struct::<Timespec>(mtime_ptr)?;
                Ok((resolve_ts(atime)?, resolve_ts(mtime)?))
            })()
        };
        match parsed {
            Ok(v) => {
                ctx.kernel.fs_async.set_utimes(ctx.tid, v);
                v
            }
            Err(e) => return SyscallOutcome::err(e),
        }
    };
    if path_ptr == 0 || ctx.kernel.fs_async.pinned_ofd(ctx.tid).is_some() {
        let (ofd_id, target) = match lookup_or_pinned_ofd(ctx.kernel, ctx.tid, dirfd) {
            Ok((id, OpenFileKind::VfsFile { target, .. }, _)) => (id, target),
            Ok(_) => {
                ctx.kernel.clear_fs_async_tid(ctx.tid);
                return SyscallOutcome::ok(0);
            }
            Err(e) => {
                ctx.kernel.clear_fs_async_tid(ctx.tid);
                return SyscallOutcome::err(e);
            }
        };
        return match target {
            VfsFileTarget::Inode { ino, dentry } => {
                ctx.kernel.clear_fs_async_tid(ctx.tid);
                ctx.kernel
                    .vfs
                    .set_inode_times(ino, new_atime, new_mtime)
                    .map(|()| {
                        ctx.kernel.fsn_inode_event(ino, dentry, IN_ATTRIB);
                        0
                    })
                    .into()
            }
            VfsFileTarget::Path(path) => {
                if ctx.kernel.vfs.is_bind_path(&path) {
                    let host = ctx.kernel.ofd_host(ofd_id);
                    let out = dispatch_bind_unit(
                        ctx,
                        (ofd_id, &path.clone(), FsChange::Attrib),
                        move |binds| match &host {
                            Some(_) if binds.is_read_only(&path) => Err(Errno::Erofs),
                            Some(node) => node.metadata().map(|_| ()),
                            None => binds.touch_path(&path, false),
                        },
                    );
                    if out != SyscallOutcome::Block {
                        ctx.kernel.clear_fs_async_tid(ctx.tid);
                    }
                    return out;
                }
                ctx.kernel.clear_fs_async_tid(ctx.tid);
                ctx.kernel
                    .vfs
                    .set_times(&path, new_atime, new_mtime)
                    .map(|()| {
                        ctx.kernel.fsn_changed(&path, FsChange::Attrib, None);
                        0
                    })
                    .into()
            }
        };
    }
    let follow = (flags & AT_SYMLINK_NOFOLLOW) == 0;
    let out = dispatch_unit_path_op(
        ctx,
        (dirfd, path_ptr, follow),
        FsChange::Attrib,
        |binds, norm| binds.touch_path(norm, false),
        move |c, norm, _| {
            c.kernel.vfs.set_times(norm, new_atime, new_mtime)?;
            Ok(0)
        },
    );
    if out != SyscallOutcome::Block {
        ctx.kernel.clear_fs_async_tid(ctx.tid);
    }
    out
}

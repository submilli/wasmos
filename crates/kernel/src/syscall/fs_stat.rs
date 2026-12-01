//! VFS metadata, directory-reading, symlink-target, and filesystem-stat syscalls.

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{AT_EMPTY_PATH, AT_SYMLINK_NOFOLLOW, UTIME_NOW, UTIME_OMIT};
use wasmos_abi::wire::{KStat, StatFs, Timespec, encode_dirent64};

use super::{lookup_fd_kind, parse_proc_self_fd};
use crate::fd::OpenFileKind;
use crate::syscall::fs_async::{
    AsyncFsStep, acquire_ofd_pos, dispatch_bind_stat, dispatch_bind_unit, dispatch_path_at,
    dispatch_unit_path_op, lookup_or_pinned_ofd, run_host_fs_op_pinned,
};
use crate::syscall::seam::{SyscallCtx, SyscallOutcome};
use crate::vfs::HostFsResult;

pub fn dispatch_fstat(ctx: &mut SyscallCtx<'_>, fd: i32) -> AsyncFsStep<KStat> {
    let (ofd_id, kind, _) = match lookup_or_pinned_ofd(ctx.kernel, ctx.tid, fd) {
        Ok(v) => v,
        Err(e) => return AsyncFsStep::Ready(Err(e)),
    };
    if let OpenFileKind::VfsFile { path, .. } = kind {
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
                if let Some(target_fd) = parse_proc_self_fd(&norm, view.current_pid) {
                    return Ok(HostFsResult::Resolved(target_fd.to_string()));
                }
            }
            c.kernel.vfs.stat(&norm, view).map(HostFsResult::Stat)
        },
    );
    match step {
        AsyncFsStep::Blocked => AsyncFsStep::Blocked,
        AsyncFsStep::Ready(Ok(HostFsResult::Stat(st))) => AsyncFsStep::Ready(Ok(st)),
        AsyncFsStep::Ready(Ok(HostFsResult::Resolved(fd_str))) => match fd_str.parse::<i32>() {
            Ok(target_fd) => dispatch_fstat(ctx, target_fd),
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
        |c, norm, view| c.kernel.vfs.readlink(&norm, view).map(HostFsResult::ReadLink),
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

const MAX_GETDENTS_CHUNK: usize = 65_536;

fn encode_dirent64_page(
    page: &[wasmos_abi::wire::DirEntry],
    base_idx: usize,
    max_bytes: usize,
) -> (Vec<u8>, usize) {
    let mut out = Vec::new();
    let mut local_idx = 0_usize;
    while let Some(ent) = page.get(local_idx) {
        let name_bytes = ent.name.as_bytes();
        let reclen = 19_usize.saturating_add(name_bytes.len()).saturating_add(8) & !7_usize;
        let Ok(reclen_u16) = u16::try_from(reclen) else {
            break;
        };
        if out.len().saturating_add(reclen) > max_bytes {
            break;
        }
        let abs_next = base_idx.saturating_add(local_idx).saturating_add(1);
        let next_off = i64::try_from(abs_next).unwrap_or(i64::MAX);
        out.extend_from_slice(&ent.ino.to_le_bytes());
        out.extend_from_slice(&next_off.to_le_bytes());
        out.extend_from_slice(&reclen_u16.to_le_bytes());
        out.push(ent.dtype);
        out.extend_from_slice(name_bytes);
        let pad = reclen.saturating_sub(19_usize.saturating_add(name_bytes.len()));
        out.resize(out.len().saturating_add(pad), 0);
        local_idx = local_idx.saturating_add(1);
    }
    (out, base_idx.saturating_add(local_idx))
}

pub fn sys_getdents64(ctx: &mut SyscallCtx<'_>, fd: i32, dirp: u64, count: u64) -> SyscallOutcome {
    let ofd_id = match lookup_fd_kind(ctx.kernel, ctx.tid, fd) {
        Ok((id, OpenFileKind::VfsFile { .. })) => id,
        Ok(_) => return SyscallOutcome::err(Errno::Enotdir),
        Err(e) => return SyscallOutcome::err(e),
    };
    if let Err(out) = acquire_ofd_pos(ctx, ofd_id) {
        return out;
    }
    let out = (|| -> SyscallOutcome {
        let Some((path, start_idx)) = ctx.kernel.open_files.get(&ofd_id).and_then(|o| match &o.kind {
            OpenFileKind::VfsFile { path, dir_index, .. } => Some((path.clone(), *dir_index)),
            _ => None,
        }) else {
            return SyscallOutcome::err(Errno::Ebadf);
        };
        let max_bytes = usize::try_from(count).unwrap_or(usize::MAX);
        let eff_bytes = max_bytes.min(MAX_GETDENTS_CHUNK);
        let (encoded, next_idx) = if ctx.kernel.vfs.is_bind_path(&path) {
            let Some(binds) = ctx.kernel.vfs.bind_snapshot() else {
                return SyscallOutcome::err(Errno::Enoent);
            };
            match run_host_fs_op_pinned(ctx, Some(ofd_id), move || {
                let (entries, guard) =
                    binds.readdir_page_budgeted(&path, start_idx, eff_bytes)?;
                Ok(HostFsResult::ReadDir { entries, _guard: guard })
            }) {
                AsyncFsStep::Blocked => return SyscallOutcome::Block,
                AsyncFsStep::Ready(Ok(HostFsResult::ReadDir { entries, _guard })) => {
                    if entries.is_empty() {
                        return SyscallOutcome::ok(0);
                    }
                    encode_dirent64_page(&entries, start_idx, eff_bytes)
                }
                AsyncFsStep::Ready(Ok(_)) => return SyscallOutcome::err(Errno::Eio),
                AsyncFsStep::Ready(Err(e)) => return SyscallOutcome::err(e),
            }
        } else {
            let view = ctx.kernel.build_proc_view();
            let entries = match ctx.kernel.vfs.readdir(&path, &view) {
                Ok(e) => e,
                Err(e) => return SyscallOutcome::err(e),
            };
            if start_idx >= entries.len() {
                return SyscallOutcome::ok(0);
            }
            encode_dirent64(&entries, start_idx, eff_bytes)
        };
        if encoded.is_empty() {
            return SyscallOutcome::err(Errno::Einval);
        }
        if let Err(e) = ctx.mem.copy_out(dirp, &encoded) {
            return SyscallOutcome::err(e);
        }
        if let Some(ofd) = ctx.kernel.open_files.get_mut(&ofd_id) {
            if let OpenFileKind::VfsFile { dir_index, .. } = &mut ofd.kind {
                *dir_index = next_idx;
            }
        }
        SyscallOutcome::ok(i64::try_from(encoded.len()).unwrap_or(0))
    })();
    if out != SyscallOutcome::Block {
        ctx.kernel.clear_fs_async_tid(ctx.tid);
    }
    out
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
        let (ofd_id, path) = match lookup_or_pinned_ofd(ctx.kernel, ctx.tid, dirfd) {
            Ok((id, OpenFileKind::VfsFile { path, .. }, _)) => (id, path),
            Ok(_) => {
                ctx.kernel.clear_fs_async_tid(ctx.tid);
                return SyscallOutcome::ok(0);
            }
            Err(e) => {
                ctx.kernel.clear_fs_async_tid(ctx.tid);
                return SyscallOutcome::err(e);
            }
        };
        if ctx.kernel.vfs.is_bind_path(&path) {
            let out = dispatch_bind_unit(ctx, ofd_id, move |binds| binds.chmod_path(&path, false));
            if out != SyscallOutcome::Block {
                ctx.kernel.clear_fs_async_tid(ctx.tid);
            }
            return out;
        }
        ctx.kernel.clear_fs_async_tid(ctx.tid);
        return ctx
            .kernel
            .vfs
            .set_times(&path, new_atime, new_mtime)
            .map(|()| 0)
            .into();
    }
    let follow = (flags & AT_SYMLINK_NOFOLLOW) == 0;
    let out = dispatch_unit_path_op(
        ctx,
        dirfd,
        path_ptr,
        follow,
        |binds, norm| binds.chmod_path(norm, false),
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

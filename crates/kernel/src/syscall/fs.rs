//! Engine-free Linux VFS path, directory-mutation, and `openat` syscall handlers (`syscall::fs`).
//!
//! Metadata, `stat*`, `statfs`, and `readlinkat` live in [`stat`]; `getdents64` in [`getdents`].

#![forbid(unsafe_code)]

#[path = "fs_fifo.rs"]
pub(super) mod fifo;
#[path = "fs_open.rs"]
mod open;
#[path = "fs_getdents.rs"]
mod getdents;
#[path = "fs_stat.rs"]
mod stat;
#[path = "fs_rename.rs"]
mod rename;
#[path = "fs_openat2.rs"]
mod openat2;
#[cfg(test)]
#[path = "fs_tests.rs"]
mod tests;
#[cfg(test)]
#[path = "fs_open_rename_tests.rs"]
mod open_rename_tests;
#[cfg(test)]
#[path = "fs_rename_tests.rs"]
mod rename_tests;
#[cfg(test)]
#[path = "fs_bind_identity_tests.rs"]
mod bind_identity_tests;
#[cfg(test)]
#[path = "fs_getdents_tests.rs"]
mod getdents_tests;

pub use self::fifo::sys_mknodat;
pub(super) use self::open::{parse_proc_self_fd, report_open};
pub use self::open::sys_openat;
pub use self::openat2::sys_openat2;
pub use self::rename::{sys_renameat, sys_renameat2};
pub use self::getdents::sys_getdents64;
pub use self::stat::{
    sys_fstat, sys_fsync, sys_newfstatat, sys_readlinkat, sys_statfs, sys_statx,
    sys_sync, sys_utimensat,
};

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    AT_EMPTY_PATH, AT_FDCWD, AT_REMOVEDIR, AT_SYMLINK_FOLLOW, AT_SYMLINK_NOFOLLOW, O_ACCMODE,
    O_RDWR, O_WRONLY, S_IFDIR, S_IFLNK, S_IFMT,
};

use self::stat::dispatch_stat_at;
use super::fs_async::{
    AsyncFsStep, dispatch_bind_stat, dispatch_bind_unit, dispatch_path_at, dispatch_two_path_at,
    dispatch_unit_path_op, lookup_or_pinned_ofd, plan_at_initial,
};
use super::seam::{SyscallCtx, SyscallOutcome};
use crate::fd::OpenFileKind;
use crate::inotify::hooks::FsChange;
use crate::state::KernelState;
use crate::vfs::{BindPathPlan, BindTable, HostFsResult, PathPlan};

pub(super) fn lookup_fd_kind(
    kernel: &KernelState,
    tid: i32,
    fd: i32,
) -> Result<(u64, OpenFileKind), Errno> {
    let (ofd_id, kind, _) = lookup_or_pinned_ofd(kernel, tid, fd)?;
    Ok((ofd_id, kind))
}

pub fn sys_xattr(_ctx: &SyscallCtx<'_>) -> SyscallOutcome {
    SyscallOutcome::err(Errno::Eopnotsupp)
}

pub fn sys_flock(_ctx: &SyscallCtx<'_>, _fd: i32, _op: i32) -> SyscallOutcome {
    SyscallOutcome::ok(0)
}

pub fn sys_getcwd(ctx: &mut SyscallCtx<'_>, buf: u64, size: u64) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let mut cwd_bytes = ctx.kernel.active_proc()?.cwd.as_bytes().to_vec();
        cwd_bytes.push(0);
        let needed = u64::try_from(cwd_bytes.len()).map_err(|_| Errno::Erange)?;
        if size < needed {
            return Err(Errno::Erange);
        }
        ctx.mem.copy_out(buf, &cwd_bytes)?;
        Ok(i64::try_from(needed).unwrap_or(0))
    })();
    res.into()
}

pub fn sys_chdir(ctx: &mut SyscallCtx<'_>, path_ptr: u64) -> SyscallOutcome {
    let step = dispatch_path_at(
        ctx,
        AT_FDCWD,
        path_ptr,
        true,
        |binds, norm| {
            if (binds.stat_path(&norm)?.mode & S_IFMT) != S_IFDIR {
                return Err(Errno::Enotdir);
            }
            Ok(HostFsResult::Resolved(norm))
        },
        |c, norm, view| {
            if (c.kernel.vfs.stat(&norm, view)?.mode & S_IFMT) != S_IFDIR {
                return Err(Errno::Enotdir);
            }
            Ok(HostFsResult::Resolved(norm))
        },
    );
    match step {
        AsyncFsStep::Blocked => SyscallOutcome::Block,
        AsyncFsStep::Ready(Ok(HostFsResult::Resolved(norm))) => {
            ctx.kernel.active_proc_mut().map(|p| { p.cwd = norm; 0 }).into()
        }
        AsyncFsStep::Ready(Ok(_)) => SyscallOutcome::err(Errno::Eio),
        AsyncFsStep::Ready(Err(e)) => SyscallOutcome::err(e),
    }
}

pub fn sys_fchdir(ctx: &mut SyscallCtx<'_>, fd: i32) -> SyscallOutcome {
    let out = (|| -> SyscallOutcome {
        let (ofd_id, path) = match lookup_fd_kind(ctx.kernel, ctx.tid, fd) {
            Ok((id, OpenFileKind::VfsFile { path, .. })) => (id, path),
            Ok(_) => return SyscallOutcome::err(Errno::Enotdir),
            Err(e) => return SyscallOutcome::err(e),
        };
        let st = if ctx.kernel.vfs.is_bind_path(&path) {
            match dispatch_bind_stat(ctx, ofd_id, path.clone()) {
                AsyncFsStep::Blocked => return SyscallOutcome::Block,
                AsyncFsStep::Ready(Ok(s)) => s,
                AsyncFsStep::Ready(Err(e)) => return SyscallOutcome::err(e),
            }
        } else {
            let view = ctx.kernel.build_proc_view();
            match ctx.kernel.vfs.stat(&path, &view) {
                Ok(s) => s,
                Err(e) => return SyscallOutcome::err(e),
            }
        };
        if (st.mode & S_IFMT) != S_IFDIR {
            return SyscallOutcome::err(Errno::Enotdir);
        }
        ctx.kernel.active_proc_mut().map(|p| { p.cwd = path; 0 }).into()
    })();
    if out != SyscallOutcome::Block {
        ctx.kernel.clear_fs_async_tid(ctx.tid);
    }
    out
}

pub fn sys_faccessat(
    ctx: &mut SyscallCtx<'_>,
    dirfd: i32,
    path_ptr: u64,
    mode: i32,
    flags: i32,
) -> SyscallOutcome {
    let out = match dispatch_stat_at(ctx, dirfd, path_ptr, (flags & AT_SYMLINK_NOFOLLOW) == 0) {
        AsyncFsStep::Blocked => SyscallOutcome::Block,
        AsyncFsStep::Ready(Ok(st)) => {
            if (mode & 1) != 0 && (st.mode & S_IFMT) != S_IFDIR && (st.mode & 0o111) == 0 {
                SyscallOutcome::err(Errno::Eacces)
            } else {
                SyscallOutcome::ok(0)
            }
        }
        AsyncFsStep::Ready(Err(e)) => SyscallOutcome::err(e),
    };
    if out != SyscallOutcome::Block {
        ctx.kernel.clear_fs_async_tid(ctx.tid);
    }
    out
}

pub fn sys_mkdirat(ctx: &mut SyscallCtx<'_>, dirfd: i32, path_ptr: u64, mode: i32) -> SyscallOutcome {
    let umask = match ctx.kernel.active_proc() {
        Ok(p) => p.umask,
        Err(e) => return SyscallOutcome::err(e),
    };
    let mode_u32 = u32::try_from(mode & 0o7777).unwrap_or(0o755) & !umask;
    dispatch_unit_path_op(
        ctx,
        (dirfd, path_ptr, false),
        FsChange::Create { dir: true },
        move |binds, norm| binds.mkdir_path(norm, mode_u32),
        |c, norm, _| {
            c.kernel.vfs.mkdir(norm, mode_u32)?;
            Ok(0)
        },
    )
}

pub fn sys_unlinkat(ctx: &mut SyscallCtx<'_>, dirfd: i32, path_ptr: u64, flags: i32) -> SyscallOutcome {
    let rmdir = (flags & AT_REMOVEDIR) != 0;
    let open = ctx.kernel.open_bind_paths();
    dispatch_unit_path_op(
        ctx,
        (dirfd, path_ptr, false),
        FsChange::Delete { dir: rmdir },
        move |binds, norm| binds.unlink_keeping_open(norm, rmdir, &open),
        |c, norm, _| {
            if !rmdir && c.kernel.vfs_path_is_open(norm) {
                match c.kernel.vfs.move_to_unlinked(norm) {
                    Ok(hidden_path) => {
                        c.kernel.retarget_vfs_paths(norm, &hidden_path);
                        return Ok(0);
                    }
                    Err(Errno::Exdev | Errno::Einval) => return Ok(0),
                    Err(e) => return Err(e),
                }
            }
            c.kernel.vfs.unlink(norm, rmdir)?;
            c.kernel.gc_dropped_fifos();
            Ok(0)
        },
    )
}

pub fn sys_symlinkat(
    ctx: &mut SyscallCtx<'_>,
    target_ptr: u64,
    newdirfd: i32,
    link_ptr: u64,
) -> SyscallOutcome {
    let target = if ctx.kernel.fs_async.has_pending(ctx.tid) {
        ctx.kernel.fs_async.symlink_target(ctx.tid).unwrap_or("").to_string()
    } else {
        match ctx.mem.read_cstr(target_ptr) {
            Ok(s) => {
                ctx.kernel.fs_async.set_symlink_target(ctx.tid, s.clone());
                s
            }
            Err(e) => return SyscallOutcome::err(e),
        }
    };
    let target_local = target.clone();
    let out = dispatch_unit_path_op(
        ctx,
        (newdirfd, link_ptr, false),
        FsChange::Create { dir: false },
        move |binds, link_norm| binds.symlink_path(&target, link_norm),
        move |c, link_norm, _| {
            c.kernel.vfs.symlink(&target_local, link_norm)?;
            Ok(0)
        },
    );
    if out != SyscallOutcome::Block {
        ctx.kernel.clear_fs_async_tid(ctx.tid);
    }
    out
}

pub fn sys_linkat(
    ctx: &mut SyscallCtx<'_>,
    olddirfd: i32,
    old_ptr: u64,
    newdirfd: i32,
    new_ptr: u64,
    flags: i32,
) -> SyscallOutcome {
    if !ctx.kernel.fs_async.has_pending(ctx.tid)
        && (flags & !(AT_SYMLINK_FOLLOW | AT_EMPTY_PATH)) != 0
    {
        return SyscallOutcome::err(Errno::Einval);
    }
    let follow_old = (flags & AT_SYMLINK_FOLLOW) != 0;
    dispatch_two_path_at(
        ctx,
        false,
        (|c: &mut SyscallCtx<'_>| {
            if (flags & AT_EMPTY_PATH) != 0 && c.mem.read_cstr(old_ptr)?.is_empty() {
                return match lookup_fd_kind(c.kernel, c.tid, olddirfd)? {
                    (_, OpenFileKind::VfsFile { path, .. }) => {
                        if c.kernel.vfs.is_bind_path(&path) {
                            Ok(PathPlan::Bind(BindPathPlan {
                                start_path: path,
                                remaining: Vec::new(),
                                follow_last: false,
                                symlinks_used: 0,
                            }))
                        } else {
                            Ok(PathPlan::Local(path))
                        }
                    }
                    _ => Err(Errno::Enoent),
                };
            }
            plan_at_initial(c, olddirfd, old_ptr, follow_old).map(|(p, _)| p)
        }, |c: &mut SyscallCtx<'_>| plan_at_initial(c, newdirfd, new_ptr, false).map(|(p, _)| p)),
        (|binds: &BindTable, o: &str, n: &str| binds.link_paths(o, n).map(|()| false), |k: &mut KernelState, o: &str, n: &str, _| k.fsn_linked(o, n)),
        |c, o, n| {
            c.kernel.vfs.link(o, n)?;
            c.kernel.fsn_linked(o, n);
            Ok(0)
        },
    )
}

pub fn sys_truncate(ctx: &mut SyscallCtx<'_>, path_ptr: u64, len: u64) -> SyscallOutcome {
    if len > ctx.kernel.vfs.budget_limit() {
        return SyscallOutcome::err(Errno::Enospc);
    }
    dispatch_unit_path_op(
        ctx,
        (AT_FDCWD, path_ptr, true),
        FsChange::Modify,
        move |binds, norm| binds.truncate_path(norm, len),
        |c, norm, _| {
            c.kernel.vfs.truncate_file(norm, len)?;
            Ok(0)
        },
    )
}

pub fn sys_ftruncate(ctx: &mut SyscallCtx<'_>, fd: i32, len: u64) -> SyscallOutcome {
    let out = (|| -> SyscallOutcome {
        let (ofd_id, kind, status_flags) = match lookup_or_pinned_ofd(ctx.kernel, ctx.tid, fd) {
            Ok(v) => v,
            Err(e) => return SyscallOutcome::err(e),
        };
        let acc = status_flags & O_ACCMODE;
        if acc != O_WRONLY && acc != O_RDWR {
            return SyscallOutcome::err(Errno::Einval);
        }
        let OpenFileKind::VfsFile { path, .. } = kind else {
            return SyscallOutcome::err(Errno::Einval);
        };
        if len > ctx.kernel.vfs.budget_limit() {
            return SyscallOutcome::err(Errno::Enospc);
        }
        if ctx.kernel.vfs.is_bind_path(&path) {
            return dispatch_bind_unit(ctx, (ofd_id, &path.clone(), FsChange::Modify), move |binds| binds.truncate_path(&path, len));
        }
        let res = ctx.kernel.vfs.truncate_file(&path, len);
        res.map(|()| ctx.kernel.fsn_changed(&path, FsChange::Modify, None)).map(|()| 0).into()
    })();
    if out != SyscallOutcome::Block {
        ctx.kernel.clear_fs_async_tid(ctx.tid);
    }
    out
}

/// `fallocate(fd, mode, offset, len)`. Mode 0 and `FALLOC_FL_KEEP_SIZE` reserve the range,
/// which here only means growing the file for mode 0; punching holes, zeroing and collapsing
/// ranges are `EOPNOTSUPP`, which callers take to mean the filesystem lacks them.
pub fn sys_fallocate(ctx: &mut SyscallCtx<'_>, fd: i32, mode: i32, offset: i64, len: i64) -> SyscallOutcome {
    const FALLOC_FL_KEEP_SIZE: i32 = 1;
    let res = (|| -> Result<i64, Errno> {
        let (_, kind, status_flags) = lookup_or_pinned_ofd(ctx.kernel, ctx.tid, fd)?;
        let acc = status_flags & O_ACCMODE;
        if acc != O_WRONLY && acc != O_RDWR {
            return Err(Errno::Ebadf);
        }
        let path = match kind {
            OpenFileKind::VfsFile { path, .. } => path,
            OpenFileKind::PipeRead(_) | OpenFileKind::PipeWrite(_) | OpenFileKind::PipeRdWr(_) => {
                return Err(Errno::Espipe);
            }
            _ => return Err(Errno::Enodev),
        };
        if offset < 0 || len <= 0 {
            return Err(Errno::Einval);
        }
        // A file's size is an `off_t`: an end past the largest one is too big.
        let end = offset.checked_add(len).and_then(|end| u64::try_from(end).ok()).ok_or(Errno::Efbig)?;
        if mode & !FALLOC_FL_KEEP_SIZE != 0 {
            return Err(Errno::Eopnotsupp);
        }
        if end > ctx.kernel.vfs.budget_limit() {
            return Err(Errno::Enospc);
        }
        if mode == 0 {
            ctx.kernel.vfs.allocate_file(&path, end)?;
            ctx.kernel.fsn_changed(&path, FsChange::Modify, None);
        }
        Ok(0)
    })();
    let out = res.into();
    ctx.kernel.clear_fs_async_tid(ctx.tid);
    out
}

pub fn sys_fchmod(ctx: &mut SyscallCtx<'_>, fd: i32, mode: i32) -> SyscallOutcome {
    let mode_u32 = u32::try_from(mode & 0o7777).unwrap_or(0o644);
    let out = (|| -> SyscallOutcome {
        let (ofd_id, path) = match lookup_fd_kind(ctx.kernel, ctx.tid, fd) {
            Ok((id, OpenFileKind::VfsFile { path, .. })) => (id, path),
            Ok(_) => return SyscallOutcome::ok(0),
            Err(e) => return SyscallOutcome::err(e),
        };
        if ctx.kernel.vfs.is_bind_path(&path) {
            return dispatch_bind_unit(ctx, (ofd_id, &path.clone(), FsChange::Attrib), move |binds| binds.chmod_path(&path, mode_u32, true));
        }
        let res = ctx.kernel.vfs.chmod(&path, mode_u32);
        res.map(|()| ctx.kernel.fsn_changed(&path, FsChange::Attrib, None)).map(|()| 0).into()
    })();
    if out != SyscallOutcome::Block {
        ctx.kernel.clear_fs_async_tid(ctx.tid);
    }
    out
}

/// `fchmodat`, and `fchmodat2` with its `flags`: under `AT_SYMLINK_NOFOLLOW` a symlink is
/// `EOPNOTSUPP` and anything else changes as without it, as on Linux.
pub fn sys_fchmodat(
    ctx: &mut SyscallCtx<'_>,
    dirfd: i32,
    path_ptr: u64,
    mode: i32,
    flags: i32,
) -> SyscallOutcome {
    if (flags & !AT_SYMLINK_NOFOLLOW) != 0 {
        return SyscallOutcome::err(Errno::Einval);
    }
    let follow = (flags & AT_SYMLINK_NOFOLLOW) == 0;
    let mode_u32 = u32::try_from(mode & 0o7777).unwrap_or(0o644);
    dispatch_unit_path_op(
        ctx,
        (dirfd, path_ptr, follow),
        FsChange::Attrib,
        move |binds, norm| binds.chmod_path(norm, mode_u32, follow),
        move |c, norm, view| {
            if !follow && c.kernel.vfs.stat(norm, view).is_ok_and(|st| (st.mode & S_IFMT) == S_IFLNK) {
                return Err(Errno::Eopnotsupp);
            }
            c.kernel.vfs.chmod(norm, mode_u32)?;
            Ok(0)
        },
    )
}

/// Owners are not kept (the guest is root), but a watch still sees `IN_ATTRIB`.
pub fn sys_fchown(ctx: &mut SyscallCtx<'_>, fd: i32, _uid: i32, _gid: i32) -> SyscallOutcome {
    if let Ok((_, OpenFileKind::VfsFile { path, .. })) = lookup_fd_kind(ctx.kernel, ctx.tid, fd) {
        ctx.kernel.fsn_changed(&path, FsChange::Attrib, None);
    }
    SyscallOutcome::ok(0)
}

pub fn sys_fchownat(
    _ctx: &SyscallCtx<'_>,
    _dirfd: i32,
    _path_ptr: u64,
    _uid: i32,
    _gid: i32,
    _flags: i32,
) -> SyscallOutcome {
    SyscallOutcome::ok(0)
}

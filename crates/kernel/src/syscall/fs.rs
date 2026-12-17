//! Engine-free Linux VFS path, directory-mutation, and `openat` syscall handlers (`syscall::fs`).
//!
//! Metadata, `stat*`, `statfs`, and `readlinkat` live in [`stat`]; `getdents64` in [`getdents`].

#![forbid(unsafe_code)]

#[path = "fs_attr.rs"]
mod attr;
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

pub use self::attr::{
    sys_fallocate, sys_fchmod, sys_fchmodat, sys_fchown, sys_fchownat, sys_ftruncate, sys_truncate,
};
pub use self::fifo::sys_mknodat;
pub(super) use self::open::{lookup_proc_fd_ofd, parse_proc_self_fd, report_open};
pub use self::open::sys_openat;
pub use self::openat2::sys_openat2;
pub use self::rename::{sys_renameat, sys_renameat2};
pub use self::getdents::sys_getdents64;
pub use self::stat::{
    sys_fadvise64, sys_fstat, sys_fsync, sys_newfstatat, sys_readlinkat, sys_statfs, sys_statx,
    sys_sync, sys_sync_file_range, sys_utimensat,
};

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    AT_EMPTY_PATH, AT_FDCWD, AT_REMOVEDIR, AT_SYMLINK_FOLLOW, AT_SYMLINK_NOFOLLOW, S_IFDIR, S_IFMT,
};

use self::stat::dispatch_stat_at;
use super::fs_async::{
    AsyncFsStep, dispatch_bind_stat, dispatch_path_at, dispatch_two_path_at,
    dispatch_unit_path_op, lookup_or_pinned_ofd, plan_at_initial,
};
use super::seam::{SyscallCtx, SyscallOutcome};
use crate::fd::{OpenFileKind, VfsFileTarget};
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
        let (ofd_id, target) = match lookup_fd_kind(ctx.kernel, ctx.tid, fd) {
            Ok((id, OpenFileKind::VfsFile { target, .. })) => (id, target),
            Ok(_) => return SyscallOutcome::err(Errno::Enotdir),
            Err(e) => return SyscallOutcome::err(e),
        };
        let path = match target {
            VfsFileTarget::Inode { ino, dentry } => {
                if !ctx.kernel.vfs.inode_is_dir(ino) {
                    return SyscallOutcome::err(Errno::Enotdir);
                }
                let Some(live) = ctx.kernel.vfs.dentry_live_path(dentry) else {
                    return SyscallOutcome::err(Errno::Enoent);
                };
                return ctx.kernel.active_proc_mut().map(|p| { p.cwd = live; 0 }).into();
            }
            VfsFileTarget::Path(path) => path,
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
                    (_, OpenFileKind::VfsFile { target: VfsFileTarget::Inode { ino, .. }, .. }) => {
                        Ok(PathPlan::Local(format!("inode:{ino}")))
                    }
                    (_, OpenFileKind::VfsFile { target: VfsFileTarget::Path(path), .. }) => {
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
            if let Some(ino) = o.strip_prefix("inode:").and_then(|s| s.parse::<u64>().ok()) {
                c.kernel.vfs.link_inode(ino, n)?;
                c.kernel.fsn_linked("", n);
                return Ok(0);
            }
            c.kernel.vfs.link(o, n)?;
            c.kernel.fsn_linked(o, n);
            Ok(0)
        },
    )
}

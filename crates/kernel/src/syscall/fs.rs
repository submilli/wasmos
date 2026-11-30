//! Engine-free Linux VFS path, directory-mutation, and `openat` syscall handlers (`syscall::fs`).
//!
//! Metadata, `stat*`, `statfs`, `getdents64`, and `readlinkat` live in [`stat`].

#![forbid(unsafe_code)]

#[path = "fs_fifo.rs"]
mod fifo;
#[path = "fs_stat.rs"]
mod stat;
pub use self::fifo::sys_mknodat;
pub use self::stat::{
    sys_fstat, sys_fsync, sys_getdents64, sys_newfstatat, sys_readlinkat, sys_statfs, sys_statx,
    sys_sync, sys_utimensat,
};

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    AT_EMPTY_PATH, AT_FDCWD, AT_REMOVEDIR, AT_SYMLINK_FOLLOW, AT_SYMLINK_NOFOLLOW, O_ACCMODE,
    O_CLOEXEC, O_CREAT, O_DIRECTORY, O_EXCL, O_NOFOLLOW, O_RDWR, O_TRUNC, O_WRONLY, S_IFDIR,
    S_IFLNK, S_IFMT,
};

use super::seam::{SyscallCtx, SyscallOutcome};
use super::{resolve_at, resolve_dirfd_base};
use crate::fd::{FdEntry, MAX_FD_TABLE_SIZE, OpenFileKind};
use crate::state::KernelState;
use crate::vfs::{CharDevice, ResolvedTarget};

pub(super) fn parse_proc_self_fd(norm: &str, current_pid: i32) -> Option<i32> {
    let suffix = norm
        .strip_prefix(&format!("/proc/{current_pid}/fd/"))
        .or_else(|| norm.strip_prefix("/proc/self/fd/"))?;
    suffix.parse::<i32>().ok()
}

pub(super) fn lookup_fd_kind(kernel: &KernelState, fd: i32) -> Result<(u64, &OpenFileKind), Errno> {
    let ofd_id = kernel.active_proc()?.fds.get(&fd).ok_or(Errno::Ebadf)?.ofd_id;
    let ofd = kernel.open_files.get(&ofd_id).ok_or(Errno::Ebadf)?;
    Ok((ofd_id, &ofd.kind))
}

fn dup_fd_into_proc(
    kernel: &mut KernelState,
    oldfd: i32,
    min_fd: i32,
    cloexec: bool,
) -> Result<i64, Errno> {
    if !(0..MAX_FD_TABLE_SIZE).contains(&min_fd) {
        return Err(Errno::Einval);
    }
    let ofd_id = kernel.active_proc()?.fds.get(&oldfd).ok_or(Errno::Ebadf)?.ofd_id;
    let newfd = kernel.active_proc()?.alloc_fd(min_fd)?;
    kernel.retain_ofd(ofd_id);
    kernel.active_proc_mut()?.fds.insert(newfd, FdEntry { ofd_id, cloexec });
    Ok(i64::from(newfd))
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
    let res = (|| -> Result<i64, Errno> {
        let (norm, view) = resolve_at(ctx, AT_FDCWD, path_ptr, true)?;
        if (ctx.kernel.vfs.stat(&norm, &view)?.mode & S_IFMT) != S_IFDIR {
            return Err(Errno::Enotdir);
        }
        ctx.kernel.active_proc_mut()?.cwd = norm;
        Ok(0)
    })();
    res.into()
}

pub fn sys_fchdir(ctx: &mut SyscallCtx<'_>, fd: i32) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let path = resolve_dirfd_base(ctx.kernel, fd)?;
        let view = ctx.kernel.build_proc_view();
        if (ctx.kernel.vfs.stat(&path, &view)?.mode & S_IFMT) != S_IFDIR {
            return Err(Errno::Enotdir);
        }
        ctx.kernel.active_proc_mut()?.cwd = path;
        Ok(0)
    })();
    res.into()
}

pub fn sys_faccessat(
    ctx: &SyscallCtx<'_>,
    dirfd: i32,
    path_ptr: u64,
    mode: i32,
    flags: i32,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let (norm, view) = resolve_at(ctx, dirfd, path_ptr, (flags & AT_SYMLINK_NOFOLLOW) == 0)?;
        let st = ctx.kernel.vfs.stat(&norm, &view)?;
        if (mode & 1) != 0 && (st.mode & S_IFMT) != S_IFDIR && (st.mode & 0o111) == 0 {
            return Err(Errno::Eacces);
        }
        Ok(0)
    })();
    res.into()
}

pub fn sys_mkdirat(ctx: &mut SyscallCtx<'_>, dirfd: i32, path_ptr: u64, mode: i32) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let (norm, _) = resolve_at(ctx, dirfd, path_ptr, false)?;
        let umask = ctx.kernel.active_proc()?.umask;
        let mode_u32 = u32::try_from(mode & 0o7777).unwrap_or(0o755) & !umask;
        ctx.kernel.vfs.mkdir(&norm, mode_u32)?;
        Ok(0)
    })();
    res.into()
}

pub fn sys_unlinkat(ctx: &mut SyscallCtx<'_>, dirfd: i32, path_ptr: u64, flags: i32) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let (norm, _) = resolve_at(ctx, dirfd, path_ptr, false)?;
        let rmdir = (flags & AT_REMOVEDIR) != 0;
        if !rmdir {
            let has_open_refs = ctx.kernel.open_files.values().any(|o| {
                o.ref_count > 0 && matches!(&o.kind, OpenFileKind::VfsFile { path, .. } if path == &norm)
            });
            if has_open_refs {
                match ctx.kernel.vfs.move_to_unlinked(&norm) {
                    Ok(hidden_path) => {
                        for ofd in ctx.kernel.open_files.values_mut() {
                            if let OpenFileKind::VfsFile { path, .. } = &mut ofd.kind {
                                if path == &norm {
                                    *path = hidden_path.clone();
                                }
                            }
                        }
                        return Ok(0);
                    }
                    Err(Errno::Exdev | Errno::Einval) => return Ok(0),
                    Err(e) => return Err(e),
                }
            }
        }
        ctx.kernel.vfs.unlink(&norm, rmdir)?;
        ctx.kernel.gc_dropped_fifos();
        Ok(0)
    })();
    res.into()
}

pub fn sys_symlinkat(
    ctx: &mut SyscallCtx<'_>,
    target_ptr: u64,
    newdirfd: i32,
    link_ptr: u64,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let target = ctx.mem.read_cstr(target_ptr)?;
        let (link_norm, _) = resolve_at(ctx, newdirfd, link_ptr, false)?;
        ctx.kernel.vfs.symlink(&target, &link_norm)?;
        Ok(0)
    })();
    res.into()
}

pub fn sys_linkat(
    ctx: &mut SyscallCtx<'_>,
    olddirfd: i32,
    old_ptr: u64,
    newdirfd: i32,
    new_ptr: u64,
    flags: i32,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        if (flags & !(AT_SYMLINK_FOLLOW | AT_EMPTY_PATH)) != 0 {
            return Err(Errno::Einval);
        }
        let old_norm = if (flags & AT_EMPTY_PATH) != 0 && ctx.mem.read_cstr(old_ptr)?.is_empty() {
            match lookup_fd_kind(ctx.kernel, olddirfd)?.1 {
                OpenFileKind::VfsFile { path, .. } => path.clone(),
                _ => return Err(Errno::Enoent),
            }
        } else {
            let follow_old = (flags & AT_SYMLINK_FOLLOW) != 0;
            resolve_at(ctx, olddirfd, old_ptr, follow_old)?.0
        };
        let (new_norm, _) = resolve_at(ctx, newdirfd, new_ptr, false)?;
        ctx.kernel.vfs.link(&old_norm, &new_norm)?;
        Ok(0)
    })();
    res.into()
}

pub fn sys_renameat(
    ctx: &mut SyscallCtx<'_>,
    olddirfd: i32,
    old_ptr: u64,
    newdirfd: i32,
    new_ptr: u64,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let (old_norm, _) = resolve_at(ctx, olddirfd, old_ptr, false)?;
        let (new_norm, _) = resolve_at(ctx, newdirfd, new_ptr, false)?;
        ctx.kernel.vfs.rename(&old_norm, &new_norm)?;
        ctx.kernel.gc_dropped_fifos();
        Ok(0)
    })();
    res.into()
}

pub fn sys_truncate(ctx: &mut SyscallCtx<'_>, path_ptr: u64, len: u64) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let (norm, _) = resolve_at(ctx, AT_FDCWD, path_ptr, true)?;
        ctx.kernel.vfs.truncate_file(&norm, len)?;
        Ok(0)
    })();
    res.into()
}

pub fn sys_ftruncate(ctx: &mut SyscallCtx<'_>, fd: i32, len: u64) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let path = match lookup_fd_kind(ctx.kernel, fd)?.1 {
            OpenFileKind::VfsFile { path, .. } => path.clone(),
            _ => return Err(Errno::Einval),
        };
        ctx.kernel.vfs.truncate_file(&path, len)?;
        Ok(0)
    })();
    res.into()
}

pub fn sys_fchmod(ctx: &mut SyscallCtx<'_>, fd: i32, mode: i32) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let path = match lookup_fd_kind(ctx.kernel, fd)?.1 {
            OpenFileKind::VfsFile { path, .. } => path.clone(),
            _ => return Ok(0),
        };
        let mode_u32 = u32::try_from(mode & 0o7777).unwrap_or(0o644);
        ctx.kernel.vfs.chmod(&path, mode_u32)?;
        Ok(0)
    })();
    res.into()
}

pub fn sys_fchmodat(
    ctx: &mut SyscallCtx<'_>,
    dirfd: i32,
    path_ptr: u64,
    mode: i32,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let (norm, _) = resolve_at(ctx, dirfd, path_ptr, true)?;
        let mode_u32 = u32::try_from(mode & 0o7777).unwrap_or(0o644);
        ctx.kernel.vfs.chmod(&norm, mode_u32)?;
        Ok(0)
    })();
    res.into()
}

pub fn sys_fchown(_ctx: &SyscallCtx<'_>, _fd: i32, _uid: i32, _gid: i32) -> SyscallOutcome {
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

pub fn sys_openat(
    ctx: &mut SyscallCtx<'_>,
    dirfd: i32,
    path_ptr: u64,
    flags: i32,
    mode: i32,
) -> SyscallOutcome {
    if let Some(out) = fifo::resume_fifo_open(ctx, flags) {
        return out;
    }
    let res = (|| -> Result<SyscallOutcome, Errno> {
        let (creat, excl, nofollow) = (
            (flags & O_CREAT) != 0,
            (flags & O_EXCL) != 0,
            (flags & O_NOFOLLOW) != 0,
        );
        let (norm, view) = resolve_at(ctx, dirfd, path_ptr, !nofollow && !(creat && excl))?;
        let cloexec = (flags & O_CLOEXEC) != 0;
        let accmode = flags & O_ACCMODE;
        let wants_write = accmode == O_WRONLY || accmode == O_RDWR;
        let (trunc, must_dir) = ((flags & O_TRUNC) != 0, (flags & O_DIRECTORY) != 0);

        if let Some(target_fd) = parse_proc_self_fd(&norm, view.current_pid) {
            return dup_fd_into_proc(ctx.kernel, target_fd, 0, cloexec).map(SyscallOutcome::ok);
        }
        if nofollow
            && !(creat && excl)
            && ctx.kernel.vfs.stat(&norm, &view).is_ok_and(|st| (st.mode & S_IFMT) == S_IFLNK)
        {
            return Err(Errno::Eloop);
        }

        if creat {
            let umask = ctx.kernel.active_proc()?.umask;
            let eff_mode = u32::try_from(mode & 0o7777).unwrap_or(0o666) & !umask;
            ctx.kernel.vfs.ensure_file(&norm, eff_mode, trunc && wants_write, excl)?;
        } else if trunc && wants_write {
            let lookup = ctx.kernel.vfs.lookup(&norm, &view)?;
            if matches!(lookup, ResolvedTarget::VfsPath(_) | ResolvedTarget::HostBind { .. }) {
                ctx.kernel.vfs.truncate_file(&norm, 0)?;
            }
        }

        let kind = match ctx.kernel.vfs.lookup(&norm, &view)? {
            ResolvedTarget::Fifo(pipe_id) => {
                if must_dir {
                    return Err(Errno::Enotdir);
                }
                return Ok(fifo::open_fifo(ctx, pipe_id, flags, cloexec));
            }
            ResolvedTarget::CharDev(CharDevice::Tty) => OpenFileKind::Tty,
            ResolvedTarget::CharDev(dev) => OpenFileKind::CharDev(dev),
            _ => {
                let is_dir = (ctx.kernel.vfs.stat(&norm, &view)?.mode & S_IFMT) == S_IFDIR;
                if must_dir && !is_dir {
                    return Err(Errno::Enotdir);
                }
                if is_dir && wants_write {
                    return Err(Errno::Eisdir);
                }
                OpenFileKind::VfsFile { path: norm, offset: 0, dir_index: 0 }
            }
        };

        let fd = ctx.kernel.active_proc()?.alloc_fd(0)?;
        let ofd_id = ctx.kernel.alloc_ofd(kind, flags);
        ctx.kernel.active_proc_mut()?.fds.insert(fd, FdEntry { ofd_id, cloexec });
        Ok(SyscallOutcome::ok(i64::from(fd)))
    })();
    match res {
        Ok(out) => out,
        Err(e) => SyscallOutcome::err(e),
    }
}

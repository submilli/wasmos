//! `openat` syscall handler with async host bind-mount offloading, direct overlay inode opens,
//! and `/proc/self/fd` reopening/duping.

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    O_ACCMODE, O_CLOEXEC, O_CREAT, O_DIRECTORY, O_EXCL, O_NOCTTY, O_NOFOLLOW, O_RDWR, O_TRUNC,
    O_WRONLY, S_IFDIR, S_IFLNK, S_IFMT,
};
use wasmos_abi::wire::inotify::{IN_MODIFY, IN_OPEN};

use super::fifo;
use crate::fd::{FdEntry, MAX_FD_TABLE_SIZE, OpenFileKind, VfsFileTarget};
use crate::inotify::hooks::FsChange;
use crate::state::KernelState;
use crate::syscall::fs_async::{AsyncFsStep, dispatch_path_at_resolve};
use crate::syscall::seam::{SyscallCtx, SyscallOutcome};
use crate::vfs::{HostFsResult, OverlayOpen, ResolvedTarget, SysFs};

pub(crate) fn parse_proc_self_fd(norm: &str, current_pid: i32, current_tid: i32) -> Option<i32> {
    let suffix = norm
        .strip_prefix(&format!("/proc/{current_pid}/fd/"))
        .or_else(|| norm.strip_prefix("/proc/self/fd/"))
        .or_else(|| norm.strip_prefix(&format!("/proc/{current_pid}/task/{current_tid}/fd/")))
        .or_else(|| norm.strip_prefix("/proc/thread-self/fd/"))?;
    suffix.parse::<i32>().ok()
}

pub(crate) fn lookup_proc_fd_ofd(
    kernel: &KernelState,
    norm: &str,
    current_pid: i32,
    current_tid: i32,
) -> Option<Result<u64, Errno>> {
    if let Some(suffix) = norm
        .strip_prefix(&format!("/proc/{current_pid}/fd/"))
        .or_else(|| norm.strip_prefix("/proc/self/fd/"))
    {
        let fd = suffix.parse::<i32>().ok()?;
        return Some(
            kernel
                .proc_fds(current_pid)
                .and_then(|fds| fds.get(&fd))
                .map(|e| e.ofd_id)
                .ok_or(Errno::Ebadf),
        );
    }
    let (tid, fd_str) = if let Some(s) = norm.strip_prefix("/proc/thread-self/fd/") {
        (current_tid, s)
    } else {
        let rest = norm.strip_prefix(&format!("/proc/{current_pid}/task/"))?;
        let (tid_str, fd_str) = rest.split_once("/fd/")?;
        (tid_str.parse::<i32>().ok()?, fd_str)
    };
    let fd = fd_str.parse::<i32>().ok()?;
    if !kernel.threads.get(&tid).is_some_and(|t| t.pid == current_pid) {
        return Some(Err(Errno::Enoent));
    }
    Some(
        kernel
            .thread_fds(tid)
            .and_then(|fds| fds.get(&fd))
            .map(|e| e.ofd_id)
            .ok_or(Errno::Ebadf),
    )
}

fn dup_ofd_into_thread(
    kernel: &mut KernelState,
    tid: i32,
    ofd_id: u64,
    min_fd: i32,
    cloexec: bool,
) -> Result<i64, Errno> {
    if !(0..MAX_FD_TABLE_SIZE).contains(&min_fd) {
        return Err(Errno::Einval);
    }
    let newfd = match kernel.fs_async.take_reserved_fd(tid).filter(|&f| f >= min_fd) {
        Some(f) => f,
        None => kernel.alloc_proc_fd(min_fd)?,
    };
    kernel.retain_ofd(ofd_id)?;
    kernel
        .thread_fds_mut(tid)
        .ok_or(Errno::Esrch)?
        .insert(newfd, FdEntry { ofd_id, cloexec });
    Ok(i64::from(newfd))
}

fn reopen_proc_fd_ofd(
    ctx: &mut SyscallCtx<'_>,
    ofd_id: u64,
    flags: i32,
    cloexec: bool,
) -> Result<SyscallOutcome, Errno> {
    let accmode = flags & O_ACCMODE;
    let wants_write = accmode == O_WRONLY || accmode == O_RDWR;
    let (creat, excl, nofollow, trunc, must_dir) = (
        (flags & O_CREAT) != 0,
        (flags & O_EXCL) != 0,
        (flags & O_NOFOLLOW) != 0,
        (flags & O_TRUNC) != 0,
        (flags & O_DIRECTORY) != 0,
    );
    if creat && excl {
        return Err(Errno::Eexist);
    }
    if nofollow {
        return Err(Errno::Eloop);
    }
    let inode_target = ctx.kernel.open_files.get(&ofd_id).and_then(|o| match &o.kind {
        OpenFileKind::VfsFile {
            target: VfsFileTarget::Inode { ino, dentry },
            ..
        } => Some((*ino, *dentry)),
        _ => None,
    });
    if let Some((ino, dentry)) = inode_target {
        let is_dir = ctx.kernel.vfs.inode_is_dir(ino);
        if must_dir && !is_dir {
            return Err(Errno::Enotdir);
        }
        if is_dir && (wants_write || trunc) {
            return Err(Errno::Eisdir);
        }
        if trunc && wants_write {
            ctx.kernel.vfs.truncate_inode(ino, 0)?;
        }
        let out = finish_open_kind(ctx, OpenFileKind::vfs_inode(ino, dentry), flags, cloexec);
        if let SyscallOutcome::Done(fd) = out {
            if fd >= 0 {
                if trunc && wants_write {
                    ctx.kernel.fsn_inode_event(ino, dentry, IN_MODIFY);
                }
                ctx.kernel.fsn_inode_event(ino, dentry, IN_OPEN);
            }
        }
        return Ok(out);
    }
    dup_ofd_into_thread(ctx.kernel, ctx.tid, ofd_id, 0, cloexec).map(SyscallOutcome::ok)
}

fn finish_open_kind(
    ctx: &mut SyscallCtx<'_>,
    kind: OpenFileKind,
    flags: i32,
    cloexec: bool,
) -> SyscallOutcome {
    let out: SyscallOutcome = (|| -> Result<i64, Errno> {
        let fd = match ctx.kernel.fs_async.take_reserved_fd(ctx.tid) {
            Some(f) => f,
            None => ctx
                .kernel
                .alloc_proc_fd(0)
                .inspect_err(|_| ctx.kernel.release_unowned_kind(&kind))?,
        };
        let pty = matches!(kind, OpenFileKind::PtyMaster(_) | OpenFileKind::PtySlave(_))
            .then(|| kind.clone())
            .filter(|_| (flags & O_NOCTTY) == 0);
        let ofd_id = ctx.kernel.alloc_ofd(kind, flags)?;
        if let Some(pty) = pty {
            ctx.kernel.pty_open_acquires_ctty(&pty, ctx.pid);
        }
        ctx.kernel.active_fds_mut()?.insert(fd, FdEntry { ofd_id, cloexec });
        Ok(i64::from(fd))
    })()
    .into();
    ctx.kernel.clear_fs_async_tid(ctx.tid);
    out
}

/// inotify: `IN_CREATE` for a file `O_CREAT` made, else `IN_MODIFY` for one `O_TRUNC`
/// emptied, then `IN_OPEN`, once `open` returned descriptor `fd`.
pub(crate) fn report_open(k: &mut KernelState, path: &str, created: bool, flags: i32, fd: i64) {
    if fd < 0 {
        return;
    }
    let accmode = flags & O_ACCMODE;
    if created {
        k.fsn_changed(path, FsChange::Create { dir: false }, None);
    } else if flags & O_TRUNC != 0 && (accmode == O_WRONLY || accmode == O_RDWR) {
        k.fsn_changed(path, FsChange::Modify, None);
    }
    k.fsn_event(path, IN_OPEN);
}

pub fn sys_openat(
    ctx: &mut SyscallCtx<'_>,
    dirfd: i32,
    path_ptr: u64,
    flags: i32,
    mode: i32,
) -> SyscallOutcome {
    open_resolve(ctx, (dirfd, path_ptr, 0), flags, mode)
}

/// `openat`, and `openat2` with its `RESOLVE_*` flags in `resolve` (checked by the caller).
pub(super) fn open_resolve(
    ctx: &mut SyscallCtx<'_>,
    (dirfd, path_ptr, resolve): (i32, u64, u64),
    flags: i32,
    mode: i32,
) -> SyscallOutcome {
    if let Some(out) = fifo::resume_fifo_open(ctx, flags) {
        if out != SyscallOutcome::Block {
            ctx.kernel.clear_fs_async_tid(ctx.tid);
        }
        return out;
    }
    let eff_mode = match ctx.kernel.active_proc() {
        Ok(p) => u32::try_from(mode & 0o7777).unwrap_or(0o666) & !p.umask,
        Err(e) => return SyscallOutcome::err(e),
    };
    if let Err(e) = ctx.kernel.reserve_open_fd(ctx.tid) {
        return SyscallOutcome::err(e);
    }
    let cloexec = (flags & O_CLOEXEC) != 0;
    let (creat, excl, nofollow) = (
        (flags & O_CREAT) != 0,
        (flags & O_EXCL) != 0,
        (flags & O_NOFOLLOW) != 0,
    );
    let step = dispatch_path_at_resolve(
        ctx,
        (dirfd, path_ptr, resolve),
        !nofollow && !(creat && excl),
        move |binds, norm| binds.open_resolved(norm, flags, eff_mode),
        |_c, norm, _view| Ok(HostFsResult::Resolved(norm)),
    );
    let norm = match step {
        AsyncFsStep::Blocked => return SyscallOutcome::Block,
        AsyncFsStep::Ready(Err(e)) => {
            ctx.kernel.clear_fs_async_tid(ctx.tid);
            return SyscallOutcome::err(e);
        }
        AsyncFsStep::Ready(Ok(HostFsResult::OpenBind { norm_path, ino, created, node, .. })) => {
            let path = norm_path.clone();
            let out = finish_open_kind(ctx, OpenFileKind::vfs_path(norm_path), flags, cloexec);
            if let SyscallOutcome::Done(fd) = out {
                ctx.kernel.note_open_host(i32::try_from(fd).unwrap_or(-1), ino, node);
                report_open(ctx.kernel, &path, created, flags, fd);
            }
            return out;
        }
        AsyncFsStep::Ready(Ok(HostFsResult::Resolved(n))) => n,
        AsyncFsStep::Ready(Ok(_)) => {
            ctx.kernel.clear_fs_async_tid(ctx.tid);
            return SyscallOutcome::err(Errno::Eio);
        }
    };

    let res = (|| -> Result<SyscallOutcome, Errno> {
        if ctx.kernel.vfs.is_overlay_path(&norm) {
            return match ctx.kernel.vfs.open_overlay(&norm, flags, eff_mode)? {
                OverlayOpen::Fifo { pipe_id } => Ok(fifo::open_fifo(ctx, pipe_id, flags, cloexec)),
                OverlayOpen::Inode { ino, dentry, created } => {
                    let out =
                        finish_open_kind(ctx, OpenFileKind::vfs_inode(ino, dentry), flags, cloexec);
                    if let SyscallOutcome::Done(fd) = out {
                        report_open(ctx.kernel, &norm, created, flags, fd);
                    }
                    Ok(out)
                }
            };
        }

        let view = ctx.kernel.build_proc_view();
        if let Some(ofd_res) = lookup_proc_fd_ofd(ctx.kernel, &norm, view.current_pid, view.current_tid) {
            return reopen_proc_fd_ofd(ctx, ofd_res?, flags, cloexec);
        }
        let accmode = flags & O_ACCMODE;
        let wants_write = accmode == O_WRONLY || accmode == O_RDWR;
        let (trunc, must_dir) = ((flags & O_TRUNC) != 0, (flags & O_DIRECTORY) != 0);
        if nofollow
            && !(creat && excl)
            && ctx.kernel.vfs.stat(&norm, &view).is_ok_and(|st| (st.mode & S_IFMT) == S_IFLNK)
        {
            return Err(Errno::Eloop);
        }
        let created = creat
            && !must_dir
            && ctx.kernel.inotify.has_watches()
            && ctx.kernel.vfs.stat(&norm, &view).is_err();
        let opened = norm.clone();
        if creat && must_dir {
            if excl && ctx.kernel.vfs.stat(&norm, &view).is_ok() {
                return Err(Errno::Eexist);
            }
        } else if creat {
            ctx.kernel.vfs.ensure_file(&norm, eff_mode, trunc && wants_write, excl)?;
        }

        let lookup = ctx.kernel.vfs.lookup(&norm, &view)?;
        let kind = match lookup {
            ResolvedTarget::Fifo(pipe_id) => {
                if must_dir {
                    return Err(Errno::Enotdir);
                }
                return Ok(fifo::open_fifo(ctx, pipe_id, flags, cloexec));
            }
            ResolvedTarget::CharDev(dev) => {
                if must_dir {
                    return Err(Errno::Enotdir);
                }
                let sid = ctx.kernel.active_proc()?.sid;
                ctx.kernel.open_char_device(dev, sid)?
            }
            _ => {
                let is_dir = (ctx.kernel.vfs.stat(&norm, &view)?.mode & S_IFMT) == S_IFDIR;
                if must_dir && !is_dir {
                    return Err(Errno::Enotdir);
                }
                if is_dir && (wants_write || trunc) {
                    return Err(Errno::Eisdir);
                }
                if (wants_write || trunc) && SysFs::is_sys_path(&norm) {
                    return Err(Errno::Erofs);
                }
                OpenFileKind::vfs_path(norm)
            }
        };

        let out = finish_open_kind(ctx, kind, flags, cloexec);
        if let SyscallOutcome::Done(fd) = out {
            report_open(ctx.kernel, &opened, created, flags, fd);
        }
        Ok(out)
    })();
    match res {
        Ok(out) => {
            if out != SyscallOutcome::Block {
                ctx.kernel.clear_fs_async_tid(ctx.tid);
            }
            out
        }
        Err(e) => {
            ctx.kernel.clear_fs_async_tid(ctx.tid);
            SyscallOutcome::err(e)
        }
    }
}

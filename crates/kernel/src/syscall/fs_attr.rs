//! File size (`truncate`, `ftruncate`, `fallocate`), permission (`fchmod`, `fchmodat`), and
//! ownership (`fchown`, `fchownat`) syscall handlers.

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    AT_FDCWD, AT_SYMLINK_NOFOLLOW, O_ACCMODE, O_RDWR, O_WRONLY, S_IFLNK, S_IFMT,
};
use wasmos_abi::wire::inotify::{IN_ATTRIB, IN_MODIFY};

use super::lookup_fd_kind;
use crate::fd::{OpenFileKind, VfsFileTarget};
use crate::inotify::hooks::FsChange;
use crate::syscall::fs_async::{dispatch_bind_unit, dispatch_unit_path_op, lookup_or_pinned_ofd};
use crate::syscall::seam::{SyscallCtx, SyscallOutcome};
use crate::vfs::BindTable;

pub fn sys_truncate(ctx: &mut SyscallCtx<'_>, path_ptr: u64, len: u64) -> SyscallOutcome {
    if i64::from_ne_bytes(len.to_ne_bytes()) < 0 {
        return SyscallOutcome::err(Errno::Einval);
    }
    if let Err(e) = ctx.kernel.fsize_check(len) {
        return SyscallOutcome::err(e);
    }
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
        let OpenFileKind::VfsFile { target, .. } = kind else {
            return SyscallOutcome::err(Errno::Einval);
        };
        if i64::from_ne_bytes(len.to_ne_bytes()) < 0 {
            return SyscallOutcome::err(Errno::Einval);
        }
        if let Err(e) = ctx.kernel.fsize_check(len) {
            return SyscallOutcome::err(e);
        }
        if len > ctx.kernel.vfs.budget_limit() {
            return SyscallOutcome::err(Errno::Enospc);
        }
        match target {
            VfsFileTarget::Inode { ino, dentry } => ctx
                .kernel
                .vfs
                .truncate_inode(ino, len)
                .map(|()| {
                    ctx.kernel.fsn_inode_event(ino, dentry, IN_MODIFY);
                    0
                })
                .into(),
            VfsFileTarget::Path(path) => {
                if ctx.kernel.vfs.is_bind_path(&path) {
                    let host = ctx.kernel.ofd_host_file(ofd_id);
                    return dispatch_bind_unit(
                        ctx,
                        (ofd_id, &path.clone(), FsChange::Modify),
                        move |binds| match &host {
                            Some(file) => file.set_len(len),
                            None => binds.truncate_path(&path, len),
                        },
                    );
                }
                ctx.kernel
                    .vfs
                    .truncate_file(&path, len)
                    .map(|()| {
                        ctx.kernel.fsn_changed(&path, FsChange::Modify, None);
                        0
                    })
                    .into()
            }
        }
    })();
    if out != SyscallOutcome::Block {
        ctx.kernel.clear_fs_async_tid(ctx.tid);
    }
    out
}

/// `fallocate(fd, mode, offset, len)`. Mode 0 and `FALLOC_FL_KEEP_SIZE` reserve the range,
/// which here only means growing the file for mode 0; punching holes, zeroing and collapsing
/// ranges are `EOPNOTSUPP`, which callers take to mean the filesystem lacks them.
pub fn sys_fallocate(
    ctx: &mut SyscallCtx<'_>,
    fd: i32,
    mode: i32,
    offset: i64,
    len: i64,
) -> SyscallOutcome {
    const FALLOC_FL_KEEP_SIZE: i32 = 1;
    let res = (|| -> Result<i64, Errno> {
        let (_, kind, status_flags) = lookup_or_pinned_ofd(ctx.kernel, ctx.tid, fd)?;
        let acc = status_flags & O_ACCMODE;
        if acc != O_WRONLY && acc != O_RDWR {
            return Err(Errno::Ebadf);
        }
        let target = match kind {
            OpenFileKind::VfsFile { target, .. } => target,
            OpenFileKind::PipeRead(_) | OpenFileKind::PipeWrite(_) | OpenFileKind::PipeRdWr(_) => {
                return Err(Errno::Espipe);
            }
            _ => return Err(Errno::Enodev),
        };
        if offset < 0 || len <= 0 {
            return Err(Errno::Einval);
        }
        let end = offset
            .checked_add(len)
            .and_then(|end| u64::try_from(end).ok())
            .ok_or(Errno::Efbig)?;
        if mode & !FALLOC_FL_KEEP_SIZE != 0 {
            return Err(Errno::Eopnotsupp);
        }
        if mode == 0 {
            ctx.kernel.fsize_check(end)?;
        }
        if end > ctx.kernel.vfs.budget_limit() {
            return Err(Errno::Enospc);
        }
        if mode == 0 {
            match target {
                VfsFileTarget::Inode { ino, dentry } => {
                    ctx.kernel.vfs.allocate_inode(ino, end)?;
                    ctx.kernel.fsn_inode_event(ino, dentry, IN_MODIFY);
                }
                VfsFileTarget::Path(path) => {
                    ctx.kernel.vfs.allocate_file(&path, end)?;
                    ctx.kernel.fsn_changed(&path, FsChange::Modify, None);
                }
            }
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
        let (ofd_id, target) = match lookup_fd_kind(ctx.kernel, ctx.tid, fd) {
            Ok((id, OpenFileKind::VfsFile { target, .. })) => (id, target),
            Ok(_) => return SyscallOutcome::ok(0),
            Err(e) => return SyscallOutcome::err(e),
        };
        match target {
            VfsFileTarget::Inode { ino, dentry } => ctx
                .kernel
                .vfs
                .chmod_inode(ino, mode_u32)
                .map(|()| {
                    ctx.kernel.fsn_inode_event(ino, dentry, IN_ATTRIB);
                    0
                })
                .into(),
            VfsFileTarget::Path(path) => {
                if ctx.kernel.vfs.is_bind_path(&path) {
                    let host = ctx.kernel.ofd_host(ofd_id);
                    return dispatch_bind_unit(
                        ctx,
                        (ofd_id, &path.clone(), FsChange::Attrib),
                        move |binds| match &host {
                            Some(_) if binds.is_read_only(&path) => Err(Errno::Erofs),
                            Some(node) => BindTable::chmod_node(node, mode_u32),
                            None => binds.chmod_path(&path, mode_u32, true),
                        },
                    );
                }
                ctx.kernel
                    .vfs
                    .chmod(&path, mode_u32)
                    .map(|()| {
                        ctx.kernel.fsn_changed(&path, FsChange::Attrib, None);
                        0
                    })
                    .into()
            }
        }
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
            if !follow && c.kernel.vfs.stat(norm, view).is_ok_and(|st| (st.mode & S_IFMT) == S_IFLNK)
            {
                return Err(Errno::Eopnotsupp);
            }
            c.kernel.vfs.chmod(norm, mode_u32)?;
            Ok(0)
        },
    )
}

/// Owners are not kept (the guest is root), but a watch still sees `IN_ATTRIB`.
pub fn sys_fchown(ctx: &mut SyscallCtx<'_>, fd: i32, _uid: i32, _gid: i32) -> SyscallOutcome {
    if let Ok((_, OpenFileKind::VfsFile { target, .. })) = lookup_fd_kind(ctx.kernel, ctx.tid, fd) {
        match target {
            VfsFileTarget::Inode { ino, dentry } => {
                ctx.kernel.fsn_inode_event(ino, dentry, IN_ATTRIB);
            }
            VfsFileTarget::Path(path) => {
                ctx.kernel.fsn_changed(&path, FsChange::Attrib, None);
            }
        }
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

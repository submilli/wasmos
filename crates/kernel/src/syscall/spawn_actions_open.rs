//! `SPAWN_ACTION_OPEN` handler for [`super::step_spawn_action`].

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    O_ACCMODE, O_CLOEXEC, O_CREAT, O_DIRECTORY, O_EXCL, O_NOCTTY, O_NOFOLLOW, O_RDWR, O_TRUNC,
    O_WRONLY, S_IFDIR, S_IFLNK, S_IFMT,
};
use wasmos_abi::spawn::SpawnAction;

use super::{SpawnActionStep, finish_draft_open};
use crate::fd::{FdEntry, OpenFileKind};
use crate::state::{KernelState, SpawnSid};
use crate::syscall::fs::fifo::{FifoOpenPoll, begin_fifo_open, poll_fifo_open};
use crate::syscall::fs_async::{AsyncFsStep, dispatch_path_str};
use crate::syscall::seam::SyscallCtx;
use crate::syscall::spawn_async::PendingSpawnDraft;
use crate::vfs::{CharDevice, HostFsResult, OverlayOpen, ResolvedTarget, SysFs};

/// Opens character device `dev` for the child. A child in a new session (`POSIX_SPAWN_SETSID`)
/// that opens a pty slave without `O_NOCTTY` gets it as its controlling terminal once it exists.
fn open_draft_char_device(
    kernel: &mut KernelState,
    draft: &mut PendingSpawnDraft,
    dev: CharDevice,
    flags: i32,
) -> Result<OpenFileKind, Errno> {
    let Some(attrs) = draft.attrs.as_mut() else {
        return Err(Errno::Eio);
    };
    let sid = match attrs.sid {
        SpawnSid::Session(sid) => sid,
        SpawnSid::New => 0,
    };
    let kind = kernel.open_char_device(dev, sid)?;
    if let OpenFileKind::PtySlave(idx) = kind {
        let free = kernel.ptys.get(idx).is_some_and(|p| p.term.session_sid == 0);
        if free && attrs.sid == SpawnSid::New && attrs.ctty.is_none() && (flags & O_NOCTTY) == 0 {
            attrs.ctty = Some(idx);
        }
    }
    Ok(kind)
}

pub(super) fn step_spawn_open(
    ctx: &mut SyscallCtx<'_>,
    draft: &mut PendingSpawnDraft,
    act: &SpawnAction,
    raw: &str,
    fd_limit: i32,
    umask: u32,
) -> SpawnActionStep {
    if !(0..fd_limit).contains(&act.fd) {
        return SpawnActionStep::Ready(Err(Errno::Ebadf));
    }
    let Ok(mode) = i32::try_from(act.mode) else {
        return SpawnActionStep::Ready(Err(Errno::Einval));
    };
    let flags = act.oflag;
    let eff_mode = u32::try_from(mode & 0o7777).unwrap_or(0o666) & !umask;
    if let Some(poll) = poll_fifo_open(ctx) {
        return match poll {
            FifoOpenPoll::Ready(kind) => SpawnActionStep::Ready(finish_draft_open(
                ctx.kernel,
                &mut draft.fds,
                fd_limit,
                act.fd,
                kind,
                flags,
            )),
            FifoOpenPoll::Blocked => SpawnActionStep::Blocked,
            FifoOpenPoll::Interrupted(out) => SpawnActionStep::Interrupted(out),
        };
    }
    let (creat, excl, nofollow) = (
        (flags & O_CREAT) != 0,
        (flags & O_EXCL) != 0,
        (flags & O_NOFOLLOW) != 0,
    );
    let step = dispatch_path_str(
        ctx,
        &draft.cwd,
        raw,
        !nofollow && !(creat && excl),
        move |binds, norm| binds.open_resolved(norm, flags, eff_mode),
        |_c, norm, _view| Ok(HostFsResult::Resolved(norm)),
    );
    let norm = match step {
        AsyncFsStep::Blocked => return SpawnActionStep::Blocked,
        AsyncFsStep::Ready(Err(e)) => return SpawnActionStep::Ready(Err(e)),
        AsyncFsStep::Ready(Ok(HostFsResult::OpenBind { norm_path, created, ino, node, .. })) => {
            crate::syscall::fs::report_open(ctx.kernel, &norm_path, created, flags, 0);
            let kind = OpenFileKind::vfs_path(norm_path);
            let done = finish_draft_open(ctx.kernel, &mut draft.fds, fd_limit, act.fd, kind, flags);
            let opened = draft.fds.get(&act.fd).map(|e| e.ofd_id).filter(|_| done.is_ok());
            if let Some(ofd) = opened.and_then(|id| ctx.kernel.open_files.get_mut(&id)) {
                ofd.ino = ino;
                ofd.host = node;
            }
            return SpawnActionStep::Ready(done);
        }
        AsyncFsStep::Ready(Ok(HostFsResult::Resolved(n))) => n,
        AsyncFsStep::Ready(Ok(_)) => return SpawnActionStep::Ready(Err(Errno::Eio)),
    };

    if ctx.kernel.vfs.is_overlay_path(&norm) {
        return match ctx.kernel.vfs.open_overlay(&norm, flags, eff_mode) {
            Ok(OverlayOpen::Fifo { pipe_id }) => match begin_fifo_open(ctx, pipe_id, flags) {
                Ok(Some(k)) => SpawnActionStep::Ready(finish_draft_open(
                    ctx.kernel,
                    &mut draft.fds,
                    fd_limit,
                    act.fd,
                    k,
                    flags,
                )),
                Ok(None) => SpawnActionStep::Blocked,
                Err(e) => SpawnActionStep::Ready(Err(e)),
            },
            Ok(OverlayOpen::Inode { ino, dentry, created }) => {
                crate::syscall::fs::report_open(ctx.kernel, &norm, created, flags, 0);
                SpawnActionStep::Ready(finish_draft_open(
                    ctx.kernel,
                    &mut draft.fds,
                    fd_limit,
                    act.fd,
                    OpenFileKind::vfs_inode(ino, dentry),
                    flags,
                ))
            }
            Err(e) => SpawnActionStep::Ready(Err(e)),
        };
    }

    let view = ctx.kernel.build_proc_view();
    let accmode = flags & O_ACCMODE;
    let wants_write = accmode == O_WRONLY || accmode == O_RDWR;
    let (trunc, must_dir) = ((flags & O_TRUNC) != 0, (flags & O_DIRECTORY) != 0);
    if let Some(target_fd) =
        crate::syscall::fs::parse_proc_self_fd(&norm, view.current_pid, view.current_tid)
    {
        let Some(ofd_id) = draft.fds.get(&target_fd).map(|e| e.ofd_id) else {
            return SpawnActionStep::Ready(Err(Errno::Ebadf));
        };
        if let Err(e) = ctx.kernel.retain_ofd(ofd_id) {
            return SpawnActionStep::Ready(Err(e));
        }
        let prev = draft
            .fds
            .insert(act.fd, FdEntry { ofd_id, cloexec: (flags & O_CLOEXEC) != 0 });
        if let Some(old) = prev {
            ctx.kernel.release_ofd(old.ofd_id);
        }
        return SpawnActionStep::Ready(Ok(()));
    }
    if nofollow
        && !(creat && excl)
        && ctx.kernel.vfs.stat(&norm, &view).is_ok_and(|st| (st.mode & S_IFMT) == S_IFLNK)
    {
        return SpawnActionStep::Ready(Err(Errno::Eloop));
    }
    let created = creat
        && !must_dir
        && ctx.kernel.inotify.has_watches()
        && ctx.kernel.vfs.stat(&norm, &view).is_err();
    if creat && must_dir {
        if excl && ctx.kernel.vfs.stat(&norm, &view).is_ok() {
            return SpawnActionStep::Ready(Err(Errno::Eexist));
        }
    } else if creat {
        if let Err(e) = ctx.kernel.vfs.ensure_file(&norm, eff_mode, trunc && wants_write, excl) {
            return SpawnActionStep::Ready(Err(e));
        }
    }
    let lookup = match ctx.kernel.vfs.lookup(&norm, &view) {
        Ok(v) => v,
        Err(e) => return SpawnActionStep::Ready(Err(e)),
    };
    let kind = match lookup {
        ResolvedTarget::Fifo(pipe_id) => {
            if must_dir {
                return SpawnActionStep::Ready(Err(Errno::Enotdir));
            }
            return match begin_fifo_open(ctx, pipe_id, flags) {
                Ok(Some(k)) => SpawnActionStep::Ready(finish_draft_open(
                    ctx.kernel,
                    &mut draft.fds,
                    fd_limit,
                    act.fd,
                    k,
                    flags,
                )),
                Ok(None) => SpawnActionStep::Blocked,
                Err(e) => SpawnActionStep::Ready(Err(e)),
            };
        }
        ResolvedTarget::CharDev(dev) => {
            if must_dir {
                return SpawnActionStep::Ready(Err(Errno::Enotdir));
            }
            match open_draft_char_device(ctx.kernel, draft, dev, flags) {
                Ok(kind) => kind,
                Err(e) => return SpawnActionStep::Ready(Err(e)),
            }
        }
        _ => {
            let is_dir = match ctx.kernel.vfs.stat(&norm, &view) {
                Ok(st) => (st.mode & S_IFMT) == S_IFDIR,
                Err(e) => return SpawnActionStep::Ready(Err(e)),
            };
            if must_dir && !is_dir {
                return SpawnActionStep::Ready(Err(Errno::Enotdir));
            }
            if is_dir && (wants_write || trunc) {
                return SpawnActionStep::Ready(Err(Errno::Eisdir));
            }
            if (wants_write || trunc) && SysFs::is_sys_path(&norm) {
                return SpawnActionStep::Ready(Err(Errno::Erofs));
            }
            crate::syscall::fs::report_open(ctx.kernel, &norm, created, flags, 0);
            OpenFileKind::vfs_path(norm)
        }
    };
    SpawnActionStep::Ready(finish_draft_open(
        ctx.kernel,
        &mut draft.fds,
        fd_limit,
        act.fd,
        kind,
        flags,
    ))
}

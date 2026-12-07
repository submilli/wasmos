//! Async-capable `SYS_spawn` file actions (`CLOSE`, `DUP2`, `OPEN`, `CHDIR`, `FCHDIR`)
//! operating on a local draft descriptor table (`PendingSpawnDraft`) without mutating the
//! parent process's `fds` or `cwd`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    O_ACCMODE, O_CLOEXEC, O_CREAT, O_DIRECTORY, O_EXCL, O_NOCTTY, O_NOFOLLOW, O_RDWR, O_TRUNC, O_WRONLY,
    S_IFDIR, S_IFLNK, S_IFMT,
};
use wasmos_abi::spawn::{
    POSIX_SPAWN_SETPGROUP, POSIX_SPAWN_SETSID, POSIX_SPAWN_SETSIGDEF, POSIX_SPAWN_SETSIGMASK,
    SPAWN_ACTION_CHDIR, SPAWN_ACTION_CLOSE, SPAWN_ACTION_DUP2, SPAWN_ACTION_FCHDIR,
    SPAWN_ACTION_OPEN, SpawnAction,
};

use super::fs::fifo::{FifoOpenPoll, begin_fifo_open, poll_fifo_open};
use super::fs_async::{AsyncFsStep, dispatch_bind_stat, dispatch_path_str};
use super::process::spawn_exec::{read_exec_args, read_spawn_actions, read_spawn_args};
use super::seam::{SyscallCtx, SyscallOutcome};
use super::spawn_async::{CachedSpawnAttrs, PendingSpawnDraft, SnapSpawnAction};
use crate::fd::{FdEntry, OpenFileKind};
use crate::signal::{KSigAction, SIGKILL, SIGSTOP, sig_bit};
use crate::state::{KernelState, SpawnPgid, SpawnSid};
use crate::vfs::{CharDevice, HostFsResult, ResolvedTarget, SysFs};

pub(super) fn build_initial_spawn_draft(
    ctx: &mut SyscallCtx<'_>,
    path_ptr: u64,
    argv_ptr: u64,
    envp_ptr: u64,
    args_ptr: u64,
) -> Result<Box<PendingSpawnDraft>, Errno> {
    let (raw_path, argv, env_vars) = read_exec_args(ctx, path_ptr, argv_ptr, envp_ptr)?;
    let args = read_spawn_args(ctx, args_ptr)?;
    let raw_actions = read_spawn_actions(ctx, &args)?;
    let mut actions = Vec::with_capacity(raw_actions.len());
    let mut path_bytes_total = 0_usize;
    for act in raw_actions {
        let path = if act.op == SPAWN_ACTION_OPEN || act.op == SPAWN_ACTION_CHDIR {
            let s = ctx.mem.read_cstr(act.path)?;
            path_bytes_total = path_bytes_total.saturating_add(s.len());
            if path_bytes_total > (2 << 20) {
                return Err(Errno::E2big);
            }
            Some(s)
        } else {
            None
        };
        actions.push(SnapSpawnAction { act, path });
    }

    ctx.kernel.check_task_limits(ctx.pid)?;
    let (attrs, fds, cwd) = {
        let parent = ctx.kernel.active_proc()?;
        let parent_blocked = ctx.kernel.active_thread()?.sig_blocked;
        let has = |flag: u64| (args.flags & flag) != 0;
        let sid = if has(POSIX_SPAWN_SETSID) {
            SpawnSid::New
        } else {
            SpawnSid::Session(parent.sid)
        };
        let pgid = if has(POSIX_SPAWN_SETPGROUP) {
            if args.pgroup < 0 {
                return Err(Errno::Einval);
            }
            if has(POSIX_SPAWN_SETSID) {
                return Err(Errno::Eperm);
            }
            if args.pgroup == 0 {
                SpawnPgid::Own
            } else if ctx
                .kernel
                .processes
                .values()
                .any(|p| p.pgid == args.pgroup && p.sid == parent.sid)
            {
                SpawnPgid::Group(args.pgroup)
            } else {
                return Err(Errno::Eperm);
            }
        } else if has(POSIX_SPAWN_SETSID) {
            SpawnPgid::Own
        } else {
            SpawnPgid::Group(parent.pgid)
        };
        let mut sig_actions = parent.sig_actions.clone();
        sig_actions.reset_on_exec();
        if has(POSIX_SPAWN_SETSIGDEF) {
            for sig in 1..=64_u8 {
                if (args.sigdefault & sig_bit(sig)) != 0 {
                    let _ = sig_actions.set(sig, KSigAction::default());
                }
            }
        }
        let unblockable = sig_bit(SIGKILL) | sig_bit(SIGSTOP);
        let sig_blocked = if has(POSIX_SPAWN_SETSIGMASK) {
            args.sigmask & !unblockable
        } else {
            parent_blocked
        };
        (
            CachedSpawnAttrs {
                sid,
                pgid,
                sig_actions,
                sig_blocked,
                umask: parent.umask,
                rlimits: parent.rlimits,
                fd_limit: parent.fd_limit(),
                ctty: None,
            },
            parent.fds.clone(),
            parent.cwd.clone(),
        )
    };
    for entry in fds.values() {
        ctx.kernel.retain_ofd(entry.ofd_id);
    }
    Ok(Box::new(PendingSpawnDraft {
        raw_path,
        argv,
        env_vars,
        actions,
        attrs: Some(attrs),
        fds,
        cwd,
        next_action: 0,
        actions_done: false,
        shebang: None,
        dso_preload: None,
    }))
}

pub(super) enum SpawnActionStep {
    Ready(Result<(), Errno>),
    Blocked,
    Interrupted(SyscallOutcome),
}

fn draft_close(kernel: &mut KernelState, fds: &mut BTreeMap<i32, FdEntry>, fd: i32) {
    if let Some(entry) = fds.remove(&fd) {
        kernel.release_ofd(entry.ofd_id);
    }
}

fn draft_dup2(
    kernel: &mut KernelState,
    fds: &mut BTreeMap<i32, FdEntry>,
    fd_limit: i32,
    oldfd: i32,
    newfd: i32,
) -> Result<(), Errno> {
    if !(0..fd_limit).contains(&newfd) {
        return Err(Errno::Ebadf);
    }
    let ofd_id = fds.get(&oldfd).ok_or(Errno::Ebadf)?.ofd_id;
    if oldfd == newfd {
        if let Some(e) = fds.get_mut(&newfd) {
            e.cloexec = false;
        }
        return Ok(());
    }
    kernel.retain_ofd(ofd_id);
    if let Some(prev) = fds.remove(&newfd) {
        kernel.release_ofd(prev.ofd_id);
    }
    fds.insert(newfd, FdEntry { ofd_id, cloexec: false });
    Ok(())
}

fn finish_draft_open(
    kernel: &mut KernelState,
    fds: &mut BTreeMap<i32, FdEntry>,
    fd_limit: i32,
    target_fd: i32,
    kind: OpenFileKind,
    flags: i32,
) -> Result<(), Errno> {
    if !(0..fd_limit).contains(&target_fd) {
        kernel.release_unowned_kind(&kind);
        return Err(Errno::Ebadf);
    }
    let cloexec = (flags & O_CLOEXEC) != 0;
    let ofd_id = kernel.alloc_ofd(kind, flags);
    if let Some(prev) = fds.insert(target_fd, FdEntry { ofd_id, cloexec }) {
        kernel.release_ofd(prev.ofd_id);
    }
    Ok(())
}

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

pub(super) fn step_spawn_action(
    ctx: &mut SyscallCtx<'_>,
    draft: &mut PendingSpawnDraft,
    snap: &SnapSpawnAction,
    fd_limit: i32,
    umask: u32,
) -> SpawnActionStep {
    let act = &snap.act;
    let snap_path = snap.path.as_deref().unwrap_or("");
    match act.op {
        SPAWN_ACTION_CLOSE => {
            draft_close(ctx.kernel, &mut draft.fds, act.fd);
            SpawnActionStep::Ready(Ok(()))
        }
        SPAWN_ACTION_DUP2 => SpawnActionStep::Ready(draft_dup2(
            ctx.kernel,
            &mut draft.fds,
            fd_limit,
            act.fd,
            act.newfd,
        )),
        SPAWN_ACTION_CHDIR => match step_spawn_chdir(ctx, draft, snap_path) {
            AsyncFsStep::Blocked => SpawnActionStep::Blocked,
            AsyncFsStep::Ready(r) => SpawnActionStep::Ready(r),
        },
        SPAWN_ACTION_FCHDIR => match step_spawn_fchdir(ctx, draft, act.fd) {
            AsyncFsStep::Blocked => SpawnActionStep::Blocked,
            AsyncFsStep::Ready(r) => SpawnActionStep::Ready(r),
        },
        SPAWN_ACTION_OPEN => step_spawn_open(ctx, draft, act, snap_path, fd_limit, umask),
        _ => SpawnActionStep::Ready(Err(Errno::Einval)),
    }
}

fn step_spawn_chdir(
    ctx: &mut SyscallCtx<'_>,
    draft: &mut PendingSpawnDraft,
    raw: &str,
) -> AsyncFsStep<()> {
    let step = dispatch_path_str(
        ctx,
        &draft.cwd,
        raw,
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
        AsyncFsStep::Blocked => AsyncFsStep::Blocked,
        AsyncFsStep::Ready(Ok(HostFsResult::Resolved(norm))) => {
            draft.cwd = norm;
            AsyncFsStep::Ready(Ok(()))
        }
        AsyncFsStep::Ready(Ok(_)) => AsyncFsStep::Ready(Err(Errno::Eio)),
        AsyncFsStep::Ready(Err(e)) => AsyncFsStep::Ready(Err(e)),
    }
}

fn step_spawn_fchdir(
    ctx: &mut SyscallCtx<'_>,
    draft: &mut PendingSpawnDraft,
    fd: i32,
) -> AsyncFsStep<()> {
    let (ofd_id, path) = match draft
        .fds
        .get(&fd)
        .and_then(|e| ctx.kernel.open_files.get(&e.ofd_id).map(|o| (e.ofd_id, o)))
    {
        Some((id, ofd)) => match &ofd.kind {
            OpenFileKind::VfsFile { path, .. } => (id, path.clone()),
            _ => return AsyncFsStep::Ready(Err(Errno::Enotdir)),
        },
        None => return AsyncFsStep::Ready(Err(Errno::Ebadf)),
    };
    let st = if ctx.kernel.vfs.is_bind_path(&path) {
        match dispatch_bind_stat(ctx, ofd_id, path.clone()) {
            AsyncFsStep::Blocked => return AsyncFsStep::Blocked,
            AsyncFsStep::Ready(res) => {
                ctx.kernel.clear_fs_async_tid(ctx.tid);
                match res {
                    Ok(s) => s,
                    Err(e) => return AsyncFsStep::Ready(Err(e)),
                }
            }
        }
    } else {
        let view = ctx.kernel.build_proc_view();
        match ctx.kernel.vfs.stat(&path, &view) {
            Ok(s) => s,
            Err(e) => return AsyncFsStep::Ready(Err(e)),
        }
    };
    if (st.mode & S_IFMT) != S_IFDIR {
        return AsyncFsStep::Ready(Err(Errno::Enotdir));
    }
    draft.cwd = path;
    AsyncFsStep::Ready(Ok(()))
}

fn step_spawn_open(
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
        AsyncFsStep::Ready(Ok(HostFsResult::OpenBind { norm_path, created, .. })) => {
            super::fs::report_open(ctx.kernel, &norm_path, created, flags, 0);
            return SpawnActionStep::Ready(finish_draft_open(
                ctx.kernel,
                &mut draft.fds,
                fd_limit,
                act.fd,
                OpenFileKind::VfsFile { path: norm_path, offset: 0, dir_index: 0, dir_snapshot: None },
                flags,
            ));
        }
        AsyncFsStep::Ready(Ok(HostFsResult::Resolved(n))) => n,
        AsyncFsStep::Ready(Ok(_)) => return SpawnActionStep::Ready(Err(Errno::Eio)),
    };

    let view = ctx.kernel.build_proc_view();
    let accmode = flags & O_ACCMODE;
    let wants_write = accmode == O_WRONLY || accmode == O_RDWR;
    let (trunc, must_dir) = ((flags & O_TRUNC) != 0, (flags & O_DIRECTORY) != 0);
    if let Some(target_fd) = super::fs::parse_proc_self_fd(&norm, view.current_pid) {
        let Some(ofd_id) = draft.fds.get(&target_fd).map(|e| e.ofd_id) else {
            return SpawnActionStep::Ready(Err(Errno::Ebadf));
        };
        ctx.kernel.retain_ofd(ofd_id);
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
    let created = creat && !must_dir && ctx.kernel.inotify.has_watches() && ctx.kernel.vfs.stat(&norm, &view).is_err();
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
            if !creat
                && trunc
                && wants_write
                && matches!(lookup, ResolvedTarget::VfsPath(_) | ResolvedTarget::HostBind { .. })
            {
                if let Err(e) = ctx.kernel.vfs.truncate_file(&norm, 0) {
                    return SpawnActionStep::Ready(Err(e));
                }
            }
            super::fs::report_open(ctx.kernel, &norm, created, flags, 0);
            OpenFileKind::VfsFile { path: norm, offset: 0, dir_index: 0, dir_snapshot: None }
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

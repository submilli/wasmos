//! The destination side of `sendfile` / `copy_file_range`: bytes the kernel holds, given to
//! a descriptor as `write` would give them, short counts, `EAGAIN` and blocking included.

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{EPOLLRDNORM, EPOLLWRNORM, O_NONBLOCK, POLLIN, POLLOUT};

use super::super::fs_async::{AsyncFsStep, run_host_fs_op, write_bind};
use super::super::seam::{SyscallCtx, SyscallOutcome};
use super::{Plan, commit, finish};
use crate::fd::{OpenFileKind, VfsFileTarget};
use crate::signal::{SIGPIPE, user_siginfo};
use crate::tty::pty_side;
use crate::vfs::{CharDevice, HostFsResult};

/// Nothing taken and nothing will be: `EAGAIN` for a non-blocking destination, else wait on
/// `wq` and start over.
fn wait_or_eagain(ctx: &mut SyscallCtx<'_>, plan: &Plan, wq: &crate::event::WaitQueue) -> SyscallOutcome {
    if plan.dst.flags & O_NONBLOCK != 0 {
        return finish(ctx, Err(Errno::Eagain));
    }
    ctx.block_on_wq(wq, POLLOUT | EPOLLWRNORM)
}

fn broken_pipe(ctx: &mut SyscallCtx<'_>) -> SyscallOutcome {
    ctx.kernel.send_signal_to_tid_info(ctx.tid, SIGPIPE, user_siginfo(SIGPIPE, ctx.pid, false));
    finish(ctx, Err(Errno::Epipe))
}

fn write_pipe(ctx: &mut SyscallCtx<'_>, plan: &Plan, pipe_id: u32, bytes: &[u8]) -> SyscallOutcome {
    let taken = {
        let Some(pipe) = ctx.kernel.pipes.get_mut(&pipe_id) else {
            return finish(ctx, Err(Errno::Ebadf));
        };
        if pipe.readers == 0 {
            None
        } else {
            let n = pipe.buf.write(bytes);
            Some((n, pipe.read_wq.clone(), pipe.write_wq.clone()))
        }
    };
    let Some((n, read_wq, write_wq)) = taken else {
        return broken_pipe(ctx);
    };
    if n == 0 {
        return wait_or_eagain(ctx, plan, &write_wq);
    }
    let _ = ctx.kernel.notify_wq(&read_wq, POLLIN | EPOLLRDNORM);
    commit(ctx, plan, n, None)
}

fn write_socket(ctx: &mut SyscallCtx<'_>, plan: &Plan, sock_id: u64, bytes: &[u8]) -> SyscallOutcome {
    match ctx.kernel.net.try_send_socket(sock_id, bytes, None, Vec::new()) {
        Ok(Some(n)) => {
            ctx.kernel.flush_net_wakes();
            commit(ctx, plan, n, None)
        }
        Ok(None) => {
            let wq = plan.dst.wq.clone();
            wait_or_eagain(ctx, plan, &wq)
        }
        Err(Errno::Epipe) => broken_pipe(ctx),
        Err(e) => finish(ctx, Err(e)),
    }
}

fn write_pty(ctx: &mut SyscallCtx<'_>, plan: &Plan, idx: u32, master: bool, bytes: &[u8]) -> SyscallOutcome {
    match ctx.kernel.pty_write(idx, master, bytes) {
        Ok(0) => {
            let wq = ctx.kernel.ptys.get(idx).map(|p| if master { p.master_wq.clone() } else { p.slave_wq.clone() });
            match wq {
                Some(wq) => wait_or_eagain(ctx, plan, &wq),
                None => finish(ctx, Err(Errno::Ebadf)),
            }
        }
        Ok(n) => commit(ctx, plan, n, None),
        Err(e) => finish(ctx, Err(e)),
    }
}

fn write_file(ctx: &mut SyscallCtx<'_>, plan: &Plan, bytes: &[u8]) -> SyscallOutcome {
    let Some((target, off)) = plan.dst.file().map(|(t, o)| (t.clone(), o)) else {
        return finish(ctx, Err(Errno::Ebadf));
    };
    let off = plan.dst_pos.map_or(off, super::Pos::at);
    let bind_path = match &target {
        VfsFileTarget::Path(path) if ctx.kernel.vfs.is_bind_path(path) => Some(path.clone()),
        _ => None,
    };
    let Some(path) = bind_path else {
        return match ctx.kernel.write_target_at(&target, off, bytes, false) {
            Ok((n, end)) => commit(ctx, plan, n, Some(end)),
            Err(e) => finish(ctx, Err(e)),
        };
    };
    let Some(binds) = ctx.kernel.vfs.bind_snapshot() else {
        return finish(ctx, Err(Errno::Enoent));
    };
    let limit = ctx.kernel.vfs.budget_limit();
    // `RLIMIT_FSIZE`: a copy into a host file is a write to it.
    let room = match ctx.kernel.fsize_room(off, u64::try_from(bytes.len()).unwrap_or(u64::MAX)) {
        Ok(room) => usize::try_from(room).unwrap_or(usize::MAX),
        Err(e) => return finish(ctx, Err(e)),
    };
    let data = bytes.get(..room).unwrap_or(bytes).to_vec();
    let file = ctx.kernel.ofd_host_file(plan.dst.ofd_id);
    match run_host_fs_op(ctx, move || {
        let (written, new_end) = write_bind(&binds, file.as_deref(), &path, (off, false), &data, limit)?;
        Ok(HostFsResult::WriteDone { written, new_end })
    }) {
        AsyncFsStep::Blocked => SyscallOutcome::Block,
        AsyncFsStep::Ready(Ok(HostFsResult::WriteDone { written, new_end })) => commit(ctx, plan, written, Some(new_end)),
        AsyncFsStep::Ready(Ok(_)) => finish(ctx, Err(Errno::Eio)),
        AsyncFsStep::Ready(Err(e)) => finish(ctx, Err(e)),
    }
}

/// Gives `bytes`, read from the source at its position, to the destination.
pub(super) fn write_out(ctx: &mut SyscallCtx<'_>, plan: &Plan, bytes: &[u8]) -> SyscallOutcome {
    if bytes.is_empty() {
        return finish(ctx, Ok(0));
    }
    let len = bytes.len();
    if let Some((idx, master)) = pty_side(&plan.dst.kind) {
        return write_pty(ctx, plan, idx, master, bytes);
    }
    match plan.dst.kind {
        OpenFileKind::VfsFile { .. } => write_file(ctx, plan, bytes),
        OpenFileKind::PipeWrite(id) | OpenFileKind::PipeRdWr(id) => write_pipe(ctx, plan, id, bytes),
        OpenFileKind::Socket(id) => write_socket(ctx, plan, id, bytes),
        OpenFileKind::StdoutCapture | OpenFileKind::StderrCapture | OpenFileKind::Tty | OpenFileKind::CharDev(CharDevice::Tty) => {
            let is_err = matches!(plan.dst.kind, OpenFileKind::StderrCapture);
            let tty = matches!(plan.dst.kind, OpenFileKind::Tty | OpenFileKind::CharDev(CharDevice::Tty));
            match ctx.kernel.console_write(is_err, tty, bytes) {
                Ok(0) => {
                    let wq = plan.dst.wq.clone();
                    wait_or_eagain(ctx, plan, &wq)
                }
                Ok(n) => commit(ctx, plan, n, None),
                Err(e) => finish(ctx, Err(e)),
            }
        }
        OpenFileKind::CharDev(CharDevice::Null | CharDevice::Zero | CharDevice::Urandom) => commit(ctx, plan, len, None),
        OpenFileKind::CharDev(CharDevice::Full) => finish(ctx, Err(Errno::Enospc)),
        _ => finish(ctx, Err(Errno::Einval)),
    }
}

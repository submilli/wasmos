//! File descriptor table operations and stream I/O syscalls (`read`, `write`, plus
//! re-exported `ioctl` / `dup*` / `fcntl` / `close*` / `pipe2` / `lseek` / `readv` / `writev` / `pread64` / `pwrite64`).

#![forbid(unsafe_code)]

#[path = "io_dev.rs"]
mod iodev;
#[path = "ioctl.rs"]
mod ioctl;
#[path = "io_pvec.rs"]
mod iopvec;
#[path = "io_vec.rs"]
mod iovec;
#[path = "io_vfs.rs"]
mod iovfs;

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    EPOLLRDHUP, EPOLLRDNORM, EPOLLWRNORM, O_ACCMODE, O_NONBLOCK, O_RDWR, O_WRONLY, POLLIN, POLLOUT,
};

pub use self::ioctl::{
    sys_close, sys_close_range, sys_dup, sys_dup3, sys_fcntl, sys_ioctl, sys_lseek, sys_pipe2,
};
pub use self::iopvec::{sys_preadv, sys_preadv2, sys_pwritev, sys_pwritev2};
pub use self::iovec::{sys_pread64, sys_pwrite64, sys_readv, sys_writev};
use super::fs_async::{lookup_or_pinned_ofd, lookup_or_pinned_ofd_with_wq};
use super::seam::{SyscallBlockState, SyscallCtx, SyscallOutcome};
use crate::event::WaitQueue;
use crate::fd::OpenFileKind;
use crate::signal::{SIGPIPE, user_siginfo};
use crate::state::KernelState;
use crate::tty::pty_side;
use crate::vfs::CharDevice;

pub(super) fn lookup_ofd(k: &KernelState, tid: i32, fd: i32) -> Result<(u64, OpenFileKind, i32), Errno> {
    lookup_or_pinned_ofd(k, tid, fd)
}

fn broken_pipe(ctx: &mut SyscallCtx<'_>, written: usize) -> SyscallOutcome {
    if written > 0 {
        return SyscallOutcome::ok(i64::try_from(written).unwrap_or(0));
    }
    ctx.kernel
        .send_signal_to_tid_info(ctx.tid, SIGPIPE, user_siginfo(SIGPIPE, ctx.pid, false));
    SyscallOutcome::err(Errno::Epipe)
}

pub fn sys_read(ctx: &mut SyscallCtx<'_>, fd: i32, buf: u64, count: u64) -> SyscallOutcome {
    read_single(ctx, fd, buf, count, false)
}

pub(super) fn read_single(
    ctx: &mut SyscallCtx<'_>,
    fd: i32,
    buf: u64,
    count: u64,
    nonblock_stream: bool,
) -> SyscallOutcome {
    let max_len = usize::try_from(count).unwrap_or(usize::MAX).min(1 << 20);
    let (ofd_id, kind, status_flags, ofd_wq) =
        match lookup_or_pinned_ofd_with_wq(ctx.kernel, ctx.tid, fd) {
            Ok(v) => v,
            Err(e) => return SyscallOutcome::err(e),
        };
    if (status_flags & O_ACCMODE) == O_WRONLY {
        return SyscallOutcome::err(Errno::Ebadf);
    }

    let chunk_opt: Option<Vec<u8>> = match kind {
        OpenFileKind::StdinPipe => ctx.kernel.console.read_stdin(max_len),
        OpenFileKind::Tty | OpenFileKind::CharDev(CharDevice::Tty) => {
            ctx.kernel.pump_console_input();
            let chunk = ctx.kernel.tty.try_read(max_len);
            if chunk.is_some() {
                ctx.kernel.pump_console_input();
            }
            chunk
        }
        OpenFileKind::CharDev(CharDevice::Null) => Some(Vec::new()),
        OpenFileKind::CharDev(CharDevice::Zero | CharDevice::Full) => {
            return iodev::read_zeros(ctx, buf, max_len);
        }
        OpenFileKind::PtyMaster(idx) | OpenFileKind::PtySlave(idx) => {
            let master = matches!(kind, OpenFileKind::PtyMaster(_));
            match ctx.kernel.pty_read(idx, master, max_len) { Ok(v) => v, Err(e) => return SyscallOutcome::err(e) }
        }
        OpenFileKind::CharDev(CharDevice::Urandom) => {
            match ctx.kernel.generate_random_bytes(max_len.min(65_536)) {
                Ok(b) => Some(b),
                Err(e) => return SyscallOutcome::err(e),
            }
        }
        OpenFileKind::PipeRead(pipe_id) | OpenFileKind::PipeRdWr(pipe_id) => {
            let (result, w_wq) = {
                let Some(pipe) = ctx.kernel.pipes.get_mut(&pipe_id) else {
                    return SyscallOutcome::err(Errno::Ebadf);
                };
                if max_len == 0 || (pipe.buf.is_empty() && pipe.writers == 0) {
                    (Some(Vec::new()), None)
                } else if !pipe.buf.is_empty() {
                    (Some(pipe.buf.read(max_len)), Some(pipe.write_wq.clone()))
                } else {
                    (None, None)
                }
            };
            if let Some(wq) = w_wq {
                let _ = ctx.kernel.notify_wq(&wq, POLLOUT | EPOLLWRNORM);
            }
            result
        }
        OpenFileKind::Socket(sock_id) => match ctx.kernel.net.try_recv_socket(sock_id, max_len, 0) {
            Ok(Some((bytes, _, orphaned_ofds, _))) => {
                for orphan in orphaned_ofds {
                    ctx.kernel.release_ofd(orphan);
                }
                Some(bytes)
            }
            Ok(None) => None,
            Err(e) => return SyscallOutcome::err(e),
        },
        OpenFileKind::EventFd(efd_id) => {
            if max_len < 8 {
                return SyscallOutcome::err(Errno::Einval);
            }
            let (val_opt, notify_wq) = {
                let Some(efd) = ctx.kernel.net.eventfds.get_mut(&efd_id) else {
                    return SyscallOutcome::err(Errno::Ebadf);
                };
                if efd.counter > 0 {
                    let val = if efd.semaphore {
                        efd.counter = efd.counter.saturating_sub(1);
                        1_u64
                    } else {
                        std::mem::replace(&mut efd.counter, 0)
                    };
                    (Some(val.to_le_bytes().to_vec()), Some(efd.wq.clone()))
                } else {
                    (None, None)
                }
            };
            if let Some(wq) = notify_wq {
                let _ = ctx.kernel.notify_wq(&wq, POLLOUT | EPOLLWRNORM);
            }
            val_opt
        }
        OpenFileKind::VfsFile { .. } => {
            return iovfs::read_vfs_file(ctx, ofd_id, status_flags, buf, max_len);
        }
        OpenFileKind::SignalFd(sfd_id) => match super::signal_ext::try_read_signalfd(ctx, sfd_id, buf, max_len) {
            Ok(v) => v,
            Err(e) => return SyscallOutcome::err(e),
        },
        OpenFileKind::TimerFd(tfd_id) => match super::timerfd::try_read_timerfd(ctx, tfd_id, buf, max_len) {
            Ok(v) => v,
            Err(e) => return SyscallOutcome::err(e),
        },
        OpenFileKind::Inotify(id) => match super::inotify::try_read_inotify(ctx.kernel, id, max_len) { Ok(v) => v, Err(e) => return SyscallOutcome::err(e) },
        OpenFileKind::PidFd(_) => return SyscallOutcome::err(Errno::Einval),
        OpenFileKind::StdoutCapture
        | OpenFileKind::StderrCapture
        | OpenFileKind::PipeWrite(_)
        | OpenFileKind::CharDev(CharDevice::CurrentTty | CharDevice::Ptmx | CharDevice::PtySlave(_))
        | OpenFileKind::Epoll(_) => return SyscallOutcome::err(Errno::Ebadf),
    };
    if let Some(chunk) = chunk_opt {
        if let Err(e) = ctx.mem.copy_out(buf, &chunk) {
            return SyscallOutcome::err(e);
        }
        return SyscallOutcome::ok(i64::try_from(chunk.len()).unwrap_or(0));
    }
    if nonblock_stream || (status_flags & O_NONBLOCK) != 0 {
        return SyscallOutcome::err(Errno::Eagain);
    }
    // As on Linux, a pending signal ends a read only when it has to wait.
    if let Some(sig_out) = ctx.check_signals_for_wait(true) {
        let in_iov = matches!(ctx.block_state(), SyscallBlockState::IovTransfer { .. });
        if sig_out != SyscallOutcome::Block && !in_iov {
            ctx.kernel.clear_fs_async_tid(ctx.tid);
        }
        return sig_out;
    }
    ctx.block_on_wq(&ofd_wq, POLLIN | EPOLLRDNORM | EPOLLRDHUP)
}

fn write_socket(
    ctx: &mut SyscallCtx<'_>,
    sock_id: u64,
    sock_wq: &WaitQueue,
    buf: u64,
    count: u64,
    nonblock: bool,
    base_sent: usize,
) -> (SyscallOutcome, usize) {
    let payload = match ctx.mem.read_bytes(buf, count) {
        Ok(b) => b,
        Err(e) => return (SyscallOutcome::err(e), 0),
    };
    let mut sent = base_sent;
    loop {
        let rem = payload.get(sent..).unwrap_or(&[]);
        match ctx.kernel.net.try_send_socket(sock_id, rem, None, Vec::new()) {
            Ok(Some(n)) => {
                ctx.kernel.flush_net_wakes();
                sent = sent.saturating_add(n);
                if sent >= payload.len() || nonblock {
                    return (SyscallOutcome::ok(i64::try_from(sent).unwrap_or(0)), sent);
                }
            }
            Ok(None) if sent > 0 => return (SyscallOutcome::ok(i64::try_from(sent).unwrap_or(0)), sent),
            Ok(None) if nonblock => return (SyscallOutcome::err(Errno::Eagain), sent),
            Ok(None) => {
                // As on Linux, a pending signal ends a write only when it has to wait.
                if let Some(sig_out) = ctx.check_signals_for_wait(true) {
                    return (sig_out, sent);
                }
                return (ctx.block_on_wq(sock_wq, POLLOUT | EPOLLWRNORM), sent);
            }
            Err(Errno::Epipe) => return (broken_pipe(ctx, sent), sent),
            Err(e) => return (SyscallOutcome::err(e), sent),
        }
    }
}

fn write_pipe_step(
    ctx: &mut SyscallCtx<'_>,
    pipe_id: u32,
    buf: u64,
    count: u64,
    nonblock: bool,
    mut written: usize,
) -> (SyscallOutcome, usize) {
    if let Err(e) = ctx.mem.validate_range(buf, count) {
        return (SyscallOutcome::err(e), written);
    }
    let Ok(total) = usize::try_from(count) else {
        return (SyscallOutcome::err(Errno::Efbig), written);
    };
    if total == 0 {
        let has_readers = ctx.kernel.pipes.get(&pipe_id).is_some_and(|p| p.readers > 0);
        return if has_readers {
            (SyscallOutcome::ok(0), 0)
        } else {
            (broken_pipe(ctx, 0), 0)
        };
    }

    let Some(space) = ctx
        .kernel
        .pipes
        .get(&pipe_id)
        .and_then(|p| (p.readers > 0).then(|| p.buf.free_space()))
    else {
        return (broken_pipe(ctx, written), written);
    };

    if space > 0 {
        let chunk_len = space.min(total.saturating_sub(written));
        let Some(src_addr) = buf.checked_add(u64::try_from(written).unwrap_or(0)) else {
            return (SyscallOutcome::err(Errno::Efault), written);
        };
        let chunk = match ctx.mem.read_bytes(src_addr, u64::try_from(chunk_len).unwrap_or(0)) {
            Ok(b) => b,
            Err(e) => return (SyscallOutcome::err(e), written),
        };
        let (n, r_wq) = {
            let Some(pipe) = ctx.kernel.pipes.get_mut(&pipe_id) else {
                return if written > 0 {
                    (SyscallOutcome::ok(i64::try_from(written).unwrap_or(0)), written)
                } else {
                    (SyscallOutcome::err(Errno::Epipe), written)
                };
            };
            (pipe.buf.write(&chunk), pipe.read_wq.clone())
        };
        written = written.saturating_add(n);
        if n > 0 {
            let _ = ctx.kernel.notify_wq(&r_wq, POLLIN | EPOLLRDNORM);
        }
        if written >= total || nonblock {
            return (SyscallOutcome::ok(i64::try_from(written).unwrap_or(0)), written);
        }
    } else if nonblock {
        return if written > 0 {
            (SyscallOutcome::ok(i64::try_from(written).unwrap_or(0)), written)
        } else {
            (SyscallOutcome::err(Errno::Eagain), written)
        };
    }

    // As on Linux, a pending signal ends a write only when it has to wait.
    if let Some(sig_out) = ctx.check_signals_for_wait(true) {
        return if written > 0 && matches!(sig_out, SyscallOutcome::Done(_)) {
            (SyscallOutcome::ok(i64::try_from(written).unwrap_or(0)), written)
        } else {
            (sig_out, written)
        };
    }

    let Some(w_wq) = ctx.kernel.pipes.get(&pipe_id).map(|p| p.write_wq.clone()) else {
        return (broken_pipe(ctx, written), written);
    };
    (ctx.block_on_wq(&w_wq, POLLOUT | EPOLLWRNORM), written)
}

pub(super) fn write_single_step(
    ctx: &mut SyscallCtx<'_>,
    fd: i32,
    buf: u64,
    count: u64,
    already_sent: usize,
) -> (SyscallOutcome, usize) {
    let (ofd_id, kind, status_flags, ofd_wq) =
        match lookup_or_pinned_ofd_with_wq(ctx.kernel, ctx.tid, fd) {
            Ok(v) => v,
            Err(e) => return (SyscallOutcome::err(e), already_sent),
        };
    let acc = status_flags & O_ACCMODE;
    if acc != O_WRONLY && acc != O_RDWR {
        return (SyscallOutcome::err(Errno::Ebadf), already_sent);
    }
    let nonblock = (status_flags & O_NONBLOCK) != 0;
    if let OpenFileKind::Socket(sock_id) = kind {
        return write_socket(ctx, sock_id, &ofd_wq, buf, count, nonblock, already_sent);
    }
    if let OpenFileKind::PipeWrite(pipe_id) | OpenFileKind::PipeRdWr(pipe_id) = kind {
        return write_pipe_step(ctx, pipe_id, buf, count, nonblock, already_sent);
    }
    if let Some((idx, master)) = pty_side(&kind) {
        return iodev::write_pty_step(ctx, idx, master, buf, count, nonblock, already_sent);
    }

    if matches!(
        kind,
        OpenFileKind::StdoutCapture
            | OpenFileKind::StderrCapture
            | OpenFileKind::Tty
            | OpenFileKind::CharDev(CharDevice::Tty)
    ) {
        return iodev::write_console_step(ctx, &kind, &ofd_wq, (buf, count), nonblock, already_sent);
    }
    if matches!(kind, OpenFileKind::VfsFile { .. }) {
        return iovfs::write_vfs_file_step(ctx, ofd_id, status_flags, buf, count, already_sent);
    }

    let bytes = match ctx.mem.read_bytes(buf, count) {
        Ok(b) => b,
        Err(e) => return (SyscallOutcome::err(e), already_sent),
    };
    let res: Result<i64, Errno> = match kind {
        OpenFileKind::CharDev(CharDevice::Null | CharDevice::Zero | CharDevice::Urandom) => {
            Ok(i64::try_from(bytes.len()).unwrap_or(0))
        }
        OpenFileKind::CharDev(CharDevice::Full) => Err(Errno::Enospc),
        OpenFileKind::SignalFd(_) | OpenFileKind::TimerFd(_) | OpenFileKind::Inotify(_) | OpenFileKind::PidFd(_) => Err(Errno::Einval),
        OpenFileKind::EventFd(efd_id) => (|| -> Result<i64, Errno> {
            let add_val = bytes.get(..8).and_then(|s| <[u8; 8]>::try_from(s).ok()).map(u64::from_le_bytes).filter(|&v| v != u64::MAX).ok_or(Errno::Einval)?;
            let wq = {
                let efd = ctx.kernel.net.eventfds.get_mut(&efd_id).ok_or(Errno::Ebadf)?;
                efd.counter = efd.counter.checked_add(add_val).filter(|&n| n != u64::MAX).ok_or(Errno::Eagain)?;
                efd.wq.clone()
            };
            let _ = ctx.kernel.notify_wq(&wq, POLLIN | EPOLLRDNORM);
            Ok(8)
        })(),
        OpenFileKind::VfsFile { .. }
        | OpenFileKind::StdoutCapture
        | OpenFileKind::StderrCapture
        | OpenFileKind::Tty
        | OpenFileKind::CharDev(CharDevice::Tty | CharDevice::CurrentTty | CharDevice::Ptmx | CharDevice::PtySlave(_))
        | OpenFileKind::PtyMaster(_)
        | OpenFileKind::PtySlave(_)
        | OpenFileKind::StdinPipe
        | OpenFileKind::PipeRead(_)
        | OpenFileKind::PipeWrite(_)
        | OpenFileKind::PipeRdWr(_)
        | OpenFileKind::Epoll(_)
        | OpenFileKind::Socket(_) => Err(Errno::Ebadf),
    };
    (res.into(), bytes.len())
}

pub fn sys_write(ctx: &mut SyscallCtx<'_>, fd: i32, buf: u64, count: u64) -> SyscallOutcome {
    let transferred = match ctx.block_state() {
        SyscallBlockState::PartialTransfer { transferred } => transferred,
        _ => 0,
    };
    let (out, next_transferred) = write_single_step(ctx, fd, buf, count, transferred);
    if out == SyscallOutcome::Block {
        ctx.set_block_state(SyscallBlockState::PartialTransfer {
            transferred: next_transferred,
        });
    } else {
        ctx.kernel.clear_fs_async_tid(ctx.tid);
    }
    out
}

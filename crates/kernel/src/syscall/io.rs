//! File descriptor table operations and stream I/O syscalls (`read`, `write`, plus
//! re-exported `ioctl` / `dup*` / `fcntl` / `close*` / `pipe2` / `lseek` / `readv` / `writev` / `pread64` / `pwrite64`).

#![forbid(unsafe_code)]

#[path = "ioctl.rs"]
mod ioctl;
#[path = "io_pvec.rs"]
mod iopvec;
#[path = "io_vec.rs"]
mod iovec;

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    EPOLLRDHUP, EPOLLRDNORM, EPOLLWRNORM, O_ACCMODE, O_APPEND, O_NONBLOCK, O_RDWR, O_WRONLY,
    POLLIN, POLLOUT,
};

pub use self::ioctl::{
    sys_close, sys_close_range, sys_dup, sys_dup3, sys_fcntl, sys_ioctl, sys_lseek, sys_pipe2,
};
pub use self::iopvec::{sys_preadv, sys_preadv2, sys_pwritev, sys_pwritev2};
pub use self::iovec::{sys_pread64, sys_pwrite64, sys_readv, sys_writev};
use super::seam::{SyscallBlockState, SyscallCtx, SyscallOutcome};
use crate::event::WaitQueue;
use crate::fd::OpenFileKind;
use crate::signal::SIGPIPE;
use crate::state::KernelState;
use crate::vfs::CharDevice;

pub(super) fn lookup_ofd(k: &KernelState, fd: i32) -> Result<(u64, OpenFileKind, i32), Errno> {
    let entry = k.active_proc()?.fds.get(&fd).ok_or(Errno::Ebadf)?;
    let ofd = k.open_files.get(&entry.ofd_id).ok_or(Errno::Ebadf)?;
    Ok((entry.ofd_id, ofd.kind.clone(), ofd.status_flags))
}

fn lookup_ofd_with_wq(
    k: &KernelState,
    fd: i32,
) -> Result<(u64, OpenFileKind, i32, WaitQueue), Errno> {
    let entry = k.active_proc()?.fds.get(&fd).ok_or(Errno::Ebadf)?;
    let ofd = k.open_files.get(&entry.ofd_id).ok_or(Errno::Ebadf)?;
    Ok((
        entry.ofd_id,
        ofd.kind.clone(),
        ofd.status_flags,
        ofd.wq.clone(),
    ))
}

fn broken_pipe(ctx: &mut SyscallCtx<'_>, written: usize) -> SyscallOutcome {
    if written > 0 {
        return SyscallOutcome::ok(i64::try_from(written).unwrap_or(0));
    }
    let cur = ctx.kernel.current_pid;
    ctx.kernel.send_signal_to_pid(cur, SIGPIPE);
    SyscallOutcome::err(Errno::Epipe)
}

pub fn sys_read(ctx: &mut SyscallCtx<'_>, fd: i32, buf: u64, count: u64) -> SyscallOutcome {
    if let Some(sig_out) = ctx.check_signals_for_wait(true) {
        return sig_out;
    }
    let max_len = usize::try_from(count).unwrap_or(usize::MAX).min(1 << 20);
    let (ofd_id, kind, status_flags, ofd_wq) = match lookup_ofd_with_wq(ctx.kernel, fd) {
        Ok(v) => v,
        Err(e) => return SyscallOutcome::err(e),
    };
    if (status_flags & O_ACCMODE) == O_WRONLY {
        return SyscallOutcome::err(Errno::Ebadf);
    }

    let chunk_opt: Option<Vec<u8>> = match kind {
        OpenFileKind::StdinPipe => {
            let k = &mut *ctx.kernel;
            let avail = k.stdin_data.get(k.stdin_pos..).unwrap_or(&[]);
            let take = avail.len().min(max_len);
            let out = avail.get(..take).unwrap_or(&[]).to_vec();
            k.stdin_pos = k.stdin_pos.saturating_add(take);
            Some(out)
        }
        OpenFileKind::Tty | OpenFileKind::CharDev(CharDevice::Tty) => {
            ctx.kernel.tty.try_read(max_len)
        }
        OpenFileKind::CharDev(CharDevice::Null) => Some(Vec::new()),
        OpenFileKind::CharDev(CharDevice::Zero | CharDevice::Full) => {
            if let Err(e) = ctx.mem.validate_range(buf, u64::try_from(max_len).unwrap_or(0)) {
                return SyscallOutcome::err(e);
            }
            static ZERO_CHUNK: [u8; 65_536] = [0_u8; 65_536];
            let mut off = 0_usize;
            while off < max_len {
                let step = max_len.saturating_sub(off).min(ZERO_CHUNK.len());
                let Some(dst) = buf.checked_add(u64::try_from(off).unwrap_or(0)) else {
                    return SyscallOutcome::err(Errno::Efault);
                };
                if let Err(e) = ctx.mem.copy_out(dst, ZERO_CHUNK.get(..step).unwrap_or(&[])) {
                    return SyscallOutcome::err(e);
                }
                off = off.saturating_add(step);
            }
            return SyscallOutcome::ok(i64::try_from(max_len).unwrap_or(0));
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
        OpenFileKind::VfsFile { ref path, offset, .. } => {
            let view = ctx.kernel.build_proc_view();
            let avail = usize::try_from(ctx.kernel.budget.limit().saturating_sub(ctx.kernel.budget.used()))
                .unwrap_or(usize::MAX)
                .max(1);
            let out = match ctx.kernel.vfs.read_at(path, offset, max_len.min(avail), &view) {
                Ok(b) => b,
                Err(e) => return SyscallOutcome::err(e),
            };
            let n_u64 = u64::try_from(out.len()).unwrap_or(0);
            if let Some(ofd) = ctx.kernel.open_files.get_mut(&ofd_id) {
                if let OpenFileKind::VfsFile { offset: off_ref, .. } = &mut ofd.kind {
                    *off_ref = off_ref.saturating_add(n_u64);
                }
            }
            Some(out)
        }
        OpenFileKind::StdoutCapture
        | OpenFileKind::StderrCapture
        | OpenFileKind::PipeWrite(_)
        | OpenFileKind::Epoll(_) => return SyscallOutcome::err(Errno::Ebadf),
    };

    if let Some(chunk) = chunk_opt {
        if let Err(e) = ctx.mem.copy_out(buf, &chunk) {
            return SyscallOutcome::err(e);
        }
        return SyscallOutcome::ok(i64::try_from(chunk.len()).unwrap_or(0));
    }
    if (status_flags & O_NONBLOCK) != 0 {
        return SyscallOutcome::err(Errno::Eagain);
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
        if let Some(sig_out) = ctx.check_signals_for_wait(true) {
            return if sent > 0 && matches!(sig_out, SyscallOutcome::Done(_)) {
                (SyscallOutcome::ok(i64::try_from(sent).unwrap_or(0)), sent)
            } else {
                (sig_out, sent)
            };
        }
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
            Ok(None) => return (ctx.block_on_wq(sock_wq, POLLOUT | EPOLLWRNORM), sent),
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

    if let Some(sig_out) = ctx.check_signals_for_wait(true) {
        return if written > 0 && matches!(sig_out, SyscallOutcome::Done(_)) {
            (SyscallOutcome::ok(i64::try_from(written).unwrap_or(0)), written)
        } else {
            (sig_out, written)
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
    let (ofd_id, kind, status_flags, ofd_wq) = match lookup_ofd_with_wq(ctx.kernel, fd) {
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

    let bytes = match ctx.mem.read_bytes(buf, count) {
        Ok(b) => b,
        Err(e) => return (SyscallOutcome::err(e), already_sent),
    };
    let res: Result<i64, Errno> = match kind {
        OpenFileKind::StdoutCapture => ctx
            .kernel
            .emit_live_output(&bytes, false, false)
            .map(|()| i64::try_from(bytes.len()).unwrap_or(0)),
        OpenFileKind::StderrCapture => ctx
            .kernel
            .emit_live_output(&bytes, true, false)
            .map(|()| i64::try_from(bytes.len()).unwrap_or(0)),
        OpenFileKind::Tty | OpenFileKind::CharDev(CharDevice::Tty) => ctx
            .kernel
            .emit_live_output(&bytes, false, true)
            .map(|()| i64::try_from(bytes.len()).unwrap_or(0)),
        OpenFileKind::CharDev(CharDevice::Null | CharDevice::Zero | CharDevice::Urandom) => {
            Ok(i64::try_from(bytes.len()).unwrap_or(0))
        }
        OpenFileKind::CharDev(CharDevice::Full) => Err(Errno::Enospc),
        OpenFileKind::EventFd(efd_id) => (|| -> Result<i64, Errno> {
            let add_val = bytes
                .get(..8)
                .and_then(|s| <[u8; 8]>::try_from(s).ok())
                .map(u64::from_le_bytes)
                .filter(|&v| v != u64::MAX)
                .ok_or(Errno::Einval)?;
            let wq = {
                let efd = ctx.kernel.net.eventfds.get_mut(&efd_id).ok_or(Errno::Ebadf)?;
                let next = efd
                    .counter
                    .checked_add(add_val)
                    .filter(|&n| n != u64::MAX)
                    .ok_or(Errno::Eagain)?;
                efd.counter = next;
                efd.wq.clone()
            };
            let _ = ctx.kernel.notify_wq(&wq, POLLIN | EPOLLRDNORM);
            Ok(8)
        })(),
        OpenFileKind::VfsFile { path, offset, .. } => (|| -> Result<i64, Errno> {
            let (_, new_off) = ctx
                .kernel
                .vfs
                .write_at(&path, offset, &bytes, (status_flags & O_APPEND) != 0)?;
            if let Some(ofd) = ctx.kernel.open_files.get_mut(&ofd_id) {
                if let OpenFileKind::VfsFile { offset: off_ref, .. } = &mut ofd.kind {
                    *off_ref = new_off;
                }
            }
            Ok(i64::try_from(bytes.len()).unwrap_or(0))
        })(),
        OpenFileKind::StdinPipe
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
    }
    out
}

//! Positioned (`pread64`, `pwrite64`) and scatter-gather (`readv`, `writev`) I/O syscalls.

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{O_ACCMODE, O_APPEND, O_RDWR, O_WRONLY};
use wasmos_abi::wire::IoVec;

use super::{lookup_ofd, read_single, write_single_step};
use crate::fd::{OpenFileKind, VfsFileTarget};
use crate::syscall::fs_async::{
    AsyncFsStep, acquire_ofd_pos, dispatch_bind_read_at, dispatch_bind_write_chunk,
};
use crate::syscall::seam::{SyscallBlockState, SyscallCtx, SyscallOutcome};

const UIO_MAXIOV: i32 = 1024;

pub(super) fn get_or_snapshot_iovs(
    ctx: &mut SyscallCtx<'_>,
    iov_ptr: u64,
    iovcnt: i32,
) -> Result<Vec<IoVec>, Errno> {
    if let Some(cached) = ctx.kernel.threads.get(&ctx.tid).and_then(|t| t.syscall_iovs.clone()) {
        return Ok(cached);
    }
    if !(0..=UIO_MAXIOV).contains(&iovcnt) {
        return Err(Errno::Einval);
    }
    let cnt = usize::try_from(iovcnt).unwrap_or(0);
    let stride = u64::try_from(IoVec::BYTES).unwrap_or(16);
    let mut iovs = Vec::with_capacity(cnt);
    let mut total: u64 = 0;
    let max_total = u64::try_from(i64::MAX).unwrap_or(u64::MAX);
    for idx in 0..cnt {
        let off = u64::try_from(idx)
            .ok()
            .and_then(|i| i.checked_mul(stride))
            .ok_or(Errno::Efault)?;
        let addr = iov_ptr.checked_add(off).ok_or(Errno::Efault)?;
        let iov = ctx.read_struct::<IoVec>(addr)?;
        total = total.checked_add(iov.iov_len).ok_or(Errno::Einval)?;
        if total > max_total {
            return Err(Errno::Einval);
        }
        iovs.push(iov);
    }
    if let Some(t) = ctx.kernel.threads.get_mut(&ctx.tid) {
        t.syscall_iovs = Some(iovs.clone());
    }
    Ok(iovs)
}

pub fn sys_pread64(
    ctx: &mut SyscallCtx<'_>,
    fd: i32,
    buf: u64,
    count: u64,
    offset: u64,
) -> SyscallOutcome {
    if i64::from_ne_bytes(offset.to_ne_bytes()) < 0 {
        return SyscallOutcome::err(Errno::Einval);
    }
    let out = (|| -> SyscallOutcome {
        let (ofd_id, kind, status_flags) = match lookup_ofd(ctx.kernel, ctx.tid, fd) {
            Ok(v) => v,
            Err(e) => return SyscallOutcome::err(e),
        };
        if (status_flags & O_ACCMODE) == O_WRONLY {
            return SyscallOutcome::err(Errno::Ebadf);
        }
        let OpenFileKind::VfsFile { target, .. } = kind else {
            return SyscallOutcome::err(Errno::Espipe);
        };
        let max_len = usize::try_from(count).unwrap_or(usize::MAX).min(1 << 20);
        let bind_path = match &target {
            VfsFileTarget::Path(path) if ctx.kernel.vfs.is_bind_path(path) => Some(path.clone()),
            _ => None,
        };
        let chunk = if let Some(path) = bind_path {
            match dispatch_bind_read_at(ctx, ofd_id, path, offset, max_len) {
                AsyncFsStep::Blocked => return SyscallOutcome::Block,
                AsyncFsStep::Ready(Ok((b, _))) => b,
                AsyncFsStep::Ready(Err(e)) => return SyscallOutcome::err(e),
            }
        } else {
            let avail =
                usize::try_from(ctx.kernel.budget.limit().saturating_sub(ctx.kernel.budget.used()))
                    .unwrap_or(usize::MAX)
                    .max(1);
            match ctx.kernel.read_target_at(&target, offset, max_len.min(avail), status_flags) {
                Ok(b) => b,
                Err(e) => return SyscallOutcome::err(e),
            }
        };
        let slice = chunk.get(..max_len.min(chunk.len())).unwrap_or(&[]);
        match ctx.mem.copy_out(buf, slice) {
            Ok(()) => SyscallOutcome::ok(i64::try_from(slice.len()).unwrap_or(0)),
            Err(e) => SyscallOutcome::err(e),
        }
    })();
    if out != SyscallOutcome::Block {
        ctx.kernel.clear_fs_async_tid(ctx.tid);
    }
    out
}

pub fn sys_pwrite64(
    ctx: &mut SyscallCtx<'_>,
    fd: i32,
    buf: u64,
    count: u64,
    offset: u64,
) -> SyscallOutcome {
    if i64::from_ne_bytes(offset.to_ne_bytes()) < 0 {
        return SyscallOutcome::err(Errno::Einval);
    }
    let out = pwrite64_inner(ctx, fd, buf, count, offset);
    if out != SyscallOutcome::Block {
        ctx.set_block_state(SyscallBlockState::Fresh);
        ctx.kernel.clear_fs_async_tid(ctx.tid);
    }
    out
}

fn pwrite64_inner(
    ctx: &mut SyscallCtx<'_>,
    fd: i32,
    buf: u64,
    count: u64,
    offset: u64,
) -> SyscallOutcome {
    let (ofd_id, kind, status_flags) = match lookup_ofd(ctx.kernel, ctx.tid, fd) {
        Ok(v) => v,
        Err(e) => return SyscallOutcome::err(e),
    };
    let acc = status_flags & O_ACCMODE;
    if acc != O_WRONLY && acc != O_RDWR {
        return SyscallOutcome::err(Errno::Ebadf);
    }
    let OpenFileKind::VfsFile { target, .. } = kind else {
        return SyscallOutcome::err(Errno::Espipe);
    };
    let bind_path = match &target {
        VfsFileTarget::Path(path) if ctx.kernel.vfs.is_bind_path(path) => Some(path.clone()),
        _ => None,
    };
    if let Some(path) = bind_path {
        let Ok(total) = usize::try_from(count) else {
            return SyscallOutcome::err(Errno::Efbig);
        };
        let mut sent = match ctx.block_state() {
            SyscallBlockState::PartialTransfer { transferred } => transferred,
            _ => 0,
        };
        loop {
            if sent > 0 && !ctx.kernel.fs_async.has_pending(ctx.tid) {
                if let Some(sig_out) = ctx.check_signals_for_wait(true) {
                    return if matches!(sig_out, SyscallOutcome::Done(_)) {
                        SyscallOutcome::ok(i64::try_from(sent).unwrap_or(0))
                    } else {
                        sig_out
                    };
                }
            }
            let sent_u64 = u64::try_from(sent).unwrap_or(0);
            let Some(cur_off) = offset.checked_add(sent_u64) else {
                return if sent > 0 {
                    SyscallOutcome::ok(i64::try_from(sent).unwrap_or(0))
                } else {
                    SyscallOutcome::err(Errno::Eoverflow)
                };
            };
            let Some(chunk_buf) = buf.checked_add(sent_u64) else {
                return if sent > 0 {
                    SyscallOutcome::ok(i64::try_from(sent).unwrap_or(0))
                } else {
                    SyscallOutcome::err(Errno::Efault)
                };
            };
            let rem = u64::try_from(total.saturating_sub(sent)).unwrap_or(0);
            match dispatch_bind_write_chunk(ctx, ofd_id, path.clone(), cur_off, chunk_buf, rem, false) {
                AsyncFsStep::Blocked => {
                    ctx.set_block_state(SyscallBlockState::PartialTransfer { transferred: sent });
                    return SyscallOutcome::Block;
                }
                AsyncFsStep::Ready(Ok((written, _))) => {
                    sent = sent.saturating_add(written);
                    ctx.set_block_state(SyscallBlockState::PartialTransfer { transferred: sent });
                    if sent >= total || written == 0 {
                        return SyscallOutcome::ok(i64::try_from(sent).unwrap_or(0));
                    }
                }
                AsyncFsStep::Ready(Err(e)) => {
                    return if sent > 0 {
                        SyscallOutcome::ok(i64::try_from(sent).unwrap_or(0))
                    } else {
                        SyscallOutcome::err(e)
                    };
                }
            }
        }
    }
    let bytes = match ctx.mem.read_bytes(buf, count) {
        Ok(b) => b,
        Err(e) => return SyscallOutcome::err(e),
    };
    ctx.kernel
        .write_target_at(&target, offset, &bytes, false)
        .map(|(written, _)| i64::try_from(written).unwrap_or(0))
        .into()
}

fn iov_transfer(
    ctx: &mut SyscallCtx<'_>,
    fd: i32,
    iov_ptr: u64,
    iovcnt: i32,
    is_write: bool,
) -> SyscallOutcome {
    let iovs = match get_or_snapshot_iovs(ctx, iov_ptr, iovcnt) {
        Ok(v) => v,
        Err(e) => return SyscallOutcome::err(e),
    };
    let (mut idx, mut cur_off, mut total) = match ctx.block_state() {
        SyscallBlockState::IovTransfer { iov_idx, cur_off, total } => (iov_idx, cur_off, total),
        _ => (0, 0, 0),
    };
    ctx.set_block_state(SyscallBlockState::IovTransfer { iov_idx: idx, cur_off, total });
    if let Ok((ofd_id, OpenFileKind::VfsFile { .. }, _)) = lookup_ofd(ctx.kernel, ctx.tid, fd) {
        if let Err(out) = acquire_ofd_pos(ctx, ofd_id) {
            if out != SyscallOutcome::Block {
                if let Some(t) = ctx.kernel.threads.get_mut(&ctx.tid) {
                    t.syscall_iovs = None;
                }
                ctx.set_block_state(SyscallBlockState::Fresh);
                ctx.kernel.clear_fs_async_tid(ctx.tid);
            }
            return out;
        }
    }

    while let Some(&iov) = iovs.get(idx) {
        if iov.iov_len == 0 {
            idx = idx.saturating_add(1);
            cur_off = 0;
            continue;
        }
        ctx.set_block_state(SyscallBlockState::IovTransfer { iov_idx: idx, cur_off, total });
        let (step, next_cur_off) = if is_write {
            write_single_step(ctx, fd, iov.iov_base, iov.iov_len, cur_off)
        } else {
            (read_single(ctx, fd, iov.iov_base, iov.iov_len, total > 0), 0)
        };
        match step {
            SyscallOutcome::Done(n) if n >= 0 => {
                let n_usize = usize::try_from(n).unwrap_or(0);
                let delta = n_usize.saturating_sub(cur_off);
                total = total.saturating_add(delta);
                if u64::try_from(n_usize).unwrap_or(0) < iov.iov_len {
                    break;
                }
                idx = idx.saturating_add(1);
                cur_off = 0;
            }
            SyscallOutcome::Done(_) if total > 0 => break,
            SyscallOutcome::Done(err_ret) => {
                if let Some(t) = ctx.kernel.threads.get_mut(&ctx.tid) {
                    t.syscall_iovs = None;
                }
                ctx.set_block_state(SyscallBlockState::Fresh);
                ctx.kernel.clear_fs_async_tid(ctx.tid);
                return SyscallOutcome::Done(err_ret);
            }
            SyscallOutcome::Block => {
                let delta = next_cur_off.saturating_sub(cur_off);
                ctx.set_block_state(SyscallBlockState::IovTransfer {
                    iov_idx: idx,
                    cur_off: next_cur_off,
                    total: total.saturating_add(delta),
                });
                return SyscallOutcome::Block;
            }
            SyscallOutcome::Control(ctrl) => return SyscallOutcome::Control(ctrl),
        }
    }
    if let Some(t) = ctx.kernel.threads.get_mut(&ctx.tid) {
        t.syscall_iovs = None;
    }
    ctx.set_block_state(SyscallBlockState::Fresh);
    ctx.kernel.clear_fs_async_tid(ctx.tid);
    SyscallOutcome::ok(i64::try_from(total).unwrap_or(0))
}

pub fn sys_readv(ctx: &mut SyscallCtx<'_>, fd: i32, iov_ptr: u64, iovcnt: i32) -> SyscallOutcome {
    iov_transfer(ctx, fd, iov_ptr, iovcnt, false)
}

pub fn sys_writev(ctx: &mut SyscallCtx<'_>, fd: i32, iov_ptr: u64, iovcnt: i32) -> SyscallOutcome {
    if let Ok((_, OpenFileKind::VfsFile { .. }, sf)) = lookup_ofd(ctx.kernel, ctx.tid, fd) {
        if (sf & O_APPEND) != 0 {
            return super::iopvec::sys_writev_append_vfs(ctx, fd, iov_ptr, iovcnt);
        }
    }
    iov_transfer(ctx, fd, iov_ptr, iovcnt, true)
}

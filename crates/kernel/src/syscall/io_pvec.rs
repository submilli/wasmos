//! Positioned scatter-gather I/O syscalls (`preadv`, `pwritev`, `preadv2`, `pwritev2`).

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    O_ACCMODE, O_RDWR, O_WRONLY, POLLIN, POLLOUT, RWF_APPEND, RWF_DSYNC, RWF_HIPRI, RWF_NOWAIT,
    RWF_SYNC,
};

use super::iovec::get_or_snapshot_iovs;
use super::{lookup_ofd, sys_readv, sys_writev};
use crate::fd::{FdOps, OpenFileKind, VfsFileTarget};
use crate::syscall::fs_async::{
    AsyncFsStep, acquire_ofd_pos, dispatch_bind_read_at, dispatch_bind_write_chunk,
    dispatch_bind_write_iov_append,
};
use crate::syscall::seam::{SyscallBlockState, SyscallCtx, SyscallOutcome};

const CHUNK_CAP: usize = 1 << 20;
const RWF_SUPPORTED: i32 = RWF_HIPRI | RWF_DSYNC | RWF_SYNC | RWF_NOWAIT | RWF_APPEND;

fn validate_flags(flags: i32) -> Result<(), Errno> {
    ((flags & !RWF_SUPPORTED) == 0).then_some(()).ok_or(Errno::Eopnotsupp)
}

fn short_or_err(total: usize, err: Errno) -> SyscallOutcome {
    if total > 0 { SyscallOutcome::ok(i64::try_from(total).unwrap_or(0)) } else { SyscallOutcome::err(err) }
}

fn positioned_preadv(
    ctx: &mut SyscallCtx<'_>,
    fd: i32,
    iov_ptr: u64,
    iovcnt: i32,
    offset: u64,
) -> SyscallOutcome {
    let iovs = match get_or_snapshot_iovs(ctx, iov_ptr, iovcnt) {
        Ok(v) => v,
        Err(e) => return SyscallOutcome::err(e),
    };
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
    let bind_path = match &target {
        VfsFileTarget::Path(path) if ctx.kernel.vfs.is_bind_path(path) => Some(path.clone()),
        _ => None,
    };
    if iovs.is_empty() {
        if let Some(path) = bind_path {
            return match dispatch_bind_read_at(ctx, ofd_id, path, offset, 0) {
                AsyncFsStep::Blocked => SyscallOutcome::Block,
                AsyncFsStep::Ready(Ok(_)) => SyscallOutcome::ok(0),
                AsyncFsStep::Ready(Err(e)) => SyscallOutcome::err(e),
            };
        }
        return ctx.kernel.read_target_at(&target, offset, 0, status_flags).map(|_| 0).into();
    }

    let (mut idx, mut in_iov_off, mut total) = match ctx.block_state() {
        SyscallBlockState::IovTransfer { iov_idx, cur_off, total } => (iov_idx, cur_off, total),
        _ => (0, 0, 0),
    };
    let mut cur_off = match offset.checked_add(u64::try_from(total).unwrap_or(0)) {
        Some(v) => v,
        None => return short_or_err(total, Errno::Eoverflow),
    };

    while let Some(iov) = iovs.get(idx) {
        let iov_len = usize::try_from(iov.iov_len).unwrap_or(usize::MAX);
        if in_iov_off >= iov_len {
            idx = idx.saturating_add(1);
            in_iov_off = 0;
            continue;
        }
        let mut hit_eof = false;
        while in_iov_off < iov_len {
            let remaining = iov_len.saturating_sub(in_iov_off);
            let (chunk, requested) = if let Some(path) = bind_path.as_ref() {
                match dispatch_bind_read_at(ctx, ofd_id, path.clone(), cur_off, remaining) {
                    AsyncFsStep::Blocked => {
                        ctx.set_block_state(SyscallBlockState::IovTransfer {
                            iov_idx: idx,
                            cur_off: in_iov_off,
                            total,
                        });
                        return SyscallOutcome::Block;
                    }
                    AsyncFsStep::Ready(Ok(pair)) => pair,
                    AsyncFsStep::Ready(Err(e)) => return short_or_err(total, e),
                }
            } else {
                let avail = usize::try_from(
                    ctx.kernel.budget.limit().saturating_sub(ctx.kernel.budget.used()),
                )
                .unwrap_or(usize::MAX)
                .max(1);
                let want = remaining.min(CHUNK_CAP).min(avail);
                match ctx.kernel.read_target_at(&target, cur_off, want, status_flags) {
                    Ok(b) => (b, want),
                    Err(e) => return short_or_err(total, e),
                }
            };
            let slice = chunk.get(..remaining.min(chunk.len())).unwrap_or(&[]);
            if slice.is_empty() {
                hit_eof = true;
                break;
            }
            let Some(dst) = iov.iov_base.checked_add(u64::try_from(in_iov_off).unwrap_or(0)) else {
                return short_or_err(total, Errno::Efault);
            };
            if let Err(e) = ctx.mem.copy_out(dst, slice) {
                return short_or_err(total, e);
            }
            let got = slice.len();
            let got_u64 = u64::try_from(got).unwrap_or(0);
            let Some(next_off) = cur_off.checked_add(got_u64) else {
                total = total.saturating_add(got);
                return short_or_err(total, Errno::Eoverflow);
            };
            cur_off = next_off;
            in_iov_off = in_iov_off.saturating_add(got);
            total = total.saturating_add(got);
            if got < requested {
                hit_eof = true;
                break;
            }
        }
        if hit_eof {
            break;
        }
        idx = idx.saturating_add(1);
        in_iov_off = 0;
    }
    SyscallOutcome::ok(i64::try_from(total).unwrap_or(0))
}

fn positioned_pwritev(
    ctx: &mut SyscallCtx<'_>,
    fd: i32,
    iov_ptr: u64,
    iovcnt: i32,
    offset: u64,
    append: bool,
    update_ofd_offset: bool,
) -> SyscallOutcome {
    let iovs = match get_or_snapshot_iovs(ctx, iov_ptr, iovcnt) {
        Ok(v) => v,
        Err(e) => return SyscallOutcome::err(e),
    };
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
    if update_ofd_offset {
        if let Err(out) = acquire_ofd_pos(ctx, ofd_id) {
            return out;
        }
    }
    let bind_path = match &target {
        VfsFileTarget::Path(path) if ctx.kernel.vfs.is_bind_path(path) => Some(path.clone()),
        _ => None,
    };
    if iovs.is_empty() {
        let end = if let Some(path) = bind_path {
            match dispatch_bind_write_chunk(ctx, ofd_id, path, offset, 0, 0, append) {
                AsyncFsStep::Blocked => return SyscallOutcome::Block,
                AsyncFsStep::Ready(Ok((_, end))) => end,
                AsyncFsStep::Ready(Err(e)) => return SyscallOutcome::err(e),
            }
        } else {
            match ctx.kernel.write_target_at(&target, offset, &[], append) {
                Ok((_, end)) => end,
                Err(e) => return SyscallOutcome::err(e),
            }
        };
        if update_ofd_offset {
            if let Some(ofd) = ctx.kernel.open_files.get_mut(&ofd_id) {
                if let OpenFileKind::VfsFile { offset: cur, .. } = &mut ofd.kind {
                    *cur = end;
                }
            }
        }
        return SyscallOutcome::ok(0);
    }

    let (mut idx, mut in_iov_off, mut total) = match ctx.block_state() {
        SyscallBlockState::IovTransfer { iov_idx, cur_off, total } => (iov_idx, cur_off, total),
        _ => (0, 0, 0),
    };
    let mut cur_off = match offset.checked_add(u64::try_from(total).unwrap_or(0)) {
        Some(v) => v,
        None => return short_or_err(total, Errno::Eoverflow),
    };

    while let Some(iov) = iovs.get(idx) {
        let iov_len = usize::try_from(iov.iov_len).unwrap_or(usize::MAX);
        if in_iov_off >= iov_len {
            idx = idx.saturating_add(1);
            in_iov_off = 0;
            continue;
        }
        if let Some(path) = bind_path.as_ref().filter(|_| append) {
            if total > 0 && !ctx.kernel.fs_async.has_pending(ctx.tid) {
                if let Some(sig_out) = ctx.check_signals_for_wait(true) {
                    return if matches!(sig_out, SyscallOutcome::Done(_)) {
                        SyscallOutcome::ok(i64::try_from(total).unwrap_or(0))
                    } else {
                        sig_out
                    };
                }
            }
            let (written, next_end) =
                match dispatch_bind_write_iov_append(ctx, ofd_id, path.clone(), &iovs, idx, in_iov_off) {
                    AsyncFsStep::Blocked => {
                        ctx.set_block_state(SyscallBlockState::IovTransfer {
                            iov_idx: idx,
                            cur_off: in_iov_off,
                            total,
                        });
                        return SyscallOutcome::Block;
                    }
                    AsyncFsStep::Ready(Ok(v)) => v,
                    AsyncFsStep::Ready(Err(e)) => return short_or_err(total, e),
                };
            if update_ofd_offset {
                if let Some(ofd) = ctx.kernel.open_files.get_mut(&ofd_id) {
                    if let OpenFileKind::VfsFile { offset: cur, .. } = &mut ofd.kind {
                        *cur = next_end;
                    }
                }
            }
            total = total.saturating_add(written);
            if written == 0 {
                break;
            }
            let mut rem_adv = written;
            while rem_adv > 0 {
                let Some(seg) = iovs.get(idx) else { break };
                let seg_rem = usize::try_from(seg.iov_len).unwrap_or(usize::MAX).saturating_sub(in_iov_off);
                if rem_adv < seg_rem {
                    in_iov_off = in_iov_off.saturating_add(rem_adv);
                    rem_adv = 0;
                } else {
                    rem_adv = rem_adv.saturating_sub(seg_rem);
                    idx = idx.saturating_add(1);
                    in_iov_off = 0;
                }
            }
            ctx.set_block_state(SyscallBlockState::IovTransfer {
                iov_idx: idx,
                cur_off: in_iov_off,
                total,
            });
            continue;
        }
        while in_iov_off < iov_len {
            if total > 0 && !ctx.kernel.fs_async.has_pending(ctx.tid) {
                if let Some(sig_out) = ctx.check_signals_for_wait(true) {
                    return if matches!(sig_out, SyscallOutcome::Done(_)) {
                        SyscallOutcome::ok(i64::try_from(total).unwrap_or(0))
                    } else {
                        sig_out
                    };
                }
            }
            let Some(chunk_buf) = iov.iov_base.checked_add(u64::try_from(in_iov_off).unwrap_or(0))
            else {
                return short_or_err(total, Errno::Efault);
            };
            let rem_usize = iov_len.saturating_sub(in_iov_off);
            let (written, next_end) = if let Some(path) = bind_path.as_ref() {
                let rem_u64 = u64::try_from(rem_usize).unwrap_or(u64::MAX);
                match dispatch_bind_write_chunk(ctx, ofd_id, path.clone(), cur_off, chunk_buf, rem_u64, append) {
                    AsyncFsStep::Blocked => {
                        ctx.set_block_state(SyscallBlockState::IovTransfer {
                            iov_idx: idx,
                            cur_off: in_iov_off,
                            total,
                        });
                        return SyscallOutcome::Block;
                    }
                    AsyncFsStep::Ready(Ok(v)) => v,
                    AsyncFsStep::Ready(Err(e)) => return short_or_err(total, e),
                }
            } else {
                let take = u64::try_from(rem_usize.min(CHUNK_CAP)).unwrap_or(0);
                let bytes = match ctx.mem.read_bytes(chunk_buf, take) {
                    Ok(b) => b,
                    Err(e) => return short_or_err(total, e),
                };
                match ctx.kernel.write_target_at(&target, cur_off, &bytes, append) {
                    Ok(v) => v,
                    Err(e) => return short_or_err(total, e),
                }
            };
            let written_u64 = u64::try_from(written).unwrap_or(0);
            cur_off = if append {
                next_end
            } else {
                match cur_off.checked_add(written_u64) {
                    Some(v) => v,
                    None => {
                        total = total.saturating_add(written);
                        return short_or_err(total, Errno::Eoverflow);
                    }
                }
            };
            if update_ofd_offset {
                if let Some(ofd) = ctx.kernel.open_files.get_mut(&ofd_id) {
                    if let OpenFileKind::VfsFile { offset: cur, .. } = &mut ofd.kind {
                        *cur = next_end;
                    }
                }
            }
            in_iov_off = in_iov_off.saturating_add(written);
            total = total.saturating_add(written);
            ctx.set_block_state(SyscallBlockState::IovTransfer {
                iov_idx: idx,
                cur_off: in_iov_off,
                total,
            });
            if written == 0 {
                break;
            }
        }
        idx = idx.saturating_add(1);
        in_iov_off = 0;
        ctx.set_block_state(SyscallBlockState::IovTransfer {
            iov_idx: idx,
            cur_off: 0,
            total,
        });
    }
    SyscallOutcome::ok(i64::try_from(total).unwrap_or(0))
}

fn finish_pvec(ctx: &mut SyscallCtx<'_>, out: SyscallOutcome) -> SyscallOutcome {
    if out != SyscallOutcome::Block {
        if let Some(t) = ctx.kernel.threads.get_mut(&ctx.tid) { t.syscall_iovs = None; }
        ctx.set_block_state(SyscallBlockState::Fresh);
        ctx.kernel.clear_fs_async_tid(ctx.tid);
    }
    out
}

pub(super) fn sys_writev_append_vfs(ctx: &mut SyscallCtx<'_>, fd: i32, iov_ptr: u64, iovcnt: i32) -> SyscallOutcome {
    let out = positioned_pwritev(ctx, fd, iov_ptr, iovcnt, 0, true, true);
    finish_pvec(ctx, out)
}

pub fn sys_preadv(ctx: &mut SyscallCtx<'_>, fd: i32, iov_ptr: u64, iovcnt: i32, pos_l: i64) -> SyscallOutcome {
    let Ok(offset) = u64::try_from(pos_l) else { return SyscallOutcome::err(Errno::Einval) };
    let out = positioned_preadv(ctx, fd, iov_ptr, iovcnt, offset);
    finish_pvec(ctx, out)
}

pub fn sys_pwritev(ctx: &mut SyscallCtx<'_>, fd: i32, iov_ptr: u64, iovcnt: i32, pos_l: i64) -> SyscallOutcome {
    let Ok(offset) = u64::try_from(pos_l) else { return SyscallOutcome::err(Errno::Einval) };
    let out = positioned_pwritev(ctx, fd, iov_ptr, iovcnt, offset, false, false);
    finish_pvec(ctx, out)
}

pub fn sys_preadv2(
    ctx: &mut SyscallCtx<'_>,
    fd: i32,
    iov_ptr: u64,
    iovcnt: i32,
    pos_l: i64,
    flags: i32,
) -> SyscallOutcome {
    if let Err(e) = validate_flags(flags) { return SyscallOutcome::err(e); }
    if pos_l == -1 {
        if (flags & RWF_NOWAIT) != 0 {
            let (_, kind, _) = match lookup_ofd(ctx.kernel, ctx.tid, fd) {
                Ok(v) => v,
                Err(e) => return SyscallOutcome::err(e),
            };
            if !matches!(kind, OpenFileKind::VfsFile { .. }) && (kind.poll_events(ctx.kernel) & POLLIN) == 0 {
                return SyscallOutcome::err(Errno::Eagain);
            }
        }
        return sys_readv(ctx, fd, iov_ptr, iovcnt);
    }
    let Ok(offset) = u64::try_from(pos_l) else { return SyscallOutcome::err(Errno::Einval) };
    let out = positioned_preadv(ctx, fd, iov_ptr, iovcnt, offset);
    finish_pvec(ctx, out)
}

pub fn sys_pwritev2(
    ctx: &mut SyscallCtx<'_>,
    fd: i32,
    iov_ptr: u64,
    iovcnt: i32,
    pos_l: i64,
    flags: i32,
) -> SyscallOutcome {
    if let Err(e) = validate_flags(flags) { return SyscallOutcome::err(e); }
    let append = (flags & RWF_APPEND) != 0;
    if pos_l == -1 {
        let (_, kind, _) = match lookup_ofd(ctx.kernel, ctx.tid, fd) {
            Ok(v) => v,
            Err(e) => return SyscallOutcome::err(e),
        };
        if append && matches!(kind, OpenFileKind::VfsFile { .. }) {
            let out = positioned_pwritev(ctx, fd, iov_ptr, iovcnt, 0, true, true);
            return finish_pvec(ctx, out);
        }
        if (flags & RWF_NOWAIT) != 0
            && !matches!(kind, OpenFileKind::VfsFile { .. })
            && (kind.poll_events(ctx.kernel) & POLLOUT) == 0
        {
            return SyscallOutcome::err(Errno::Eagain);
        }
        return sys_writev(ctx, fd, iov_ptr, iovcnt);
    }
    let Ok(offset) = u64::try_from(pos_l) else { return SyscallOutcome::err(Errno::Einval) };
    let out = positioned_pwritev(ctx, fd, iov_ptr, iovcnt, offset, append, false);
    finish_pvec(ctx, out)
}

#[cfg(test)]
#[path = "io_vec_tests.rs"]
mod tests;

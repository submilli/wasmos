//! Stream `read` and `write` helpers for [`OpenFileKind::VfsFile`] descriptors.

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::O_APPEND;

use crate::fd::{OpenFileKind, VfsFileTarget};
use crate::syscall::fs_async::{
    AsyncFsStep, acquire_ofd_pos, dispatch_bind_read_at, dispatch_bind_write_chunk,
};
use crate::syscall::seam::{SyscallBlockState, SyscallCtx, SyscallOutcome};

pub(super) fn read_vfs_file(
    ctx: &mut SyscallCtx<'_>,
    ofd_id: u64,
    status_flags: i32,
    buf: u64,
    max_len: usize,
) -> SyscallOutcome {
    if let Err(out) = acquire_ofd_pos(ctx, ofd_id) {
        return out;
    }
    let release_if_top = |c: &mut SyscallCtx<'_>| {
        if !matches!(c.block_state(), SyscallBlockState::IovTransfer { .. }) {
            c.kernel.clear_fs_async_tid(c.tid);
        }
    };
    let Some((target, offset)) = ctx.kernel.open_files.get(&ofd_id).and_then(|o| match &o.kind {
        OpenFileKind::VfsFile { target, offset, .. } => Some((target.clone(), *offset)),
        _ => None,
    }) else {
        release_if_top(ctx);
        return SyscallOutcome::err(Errno::Ebadf);
    };
    let bind_path = match &target {
        VfsFileTarget::Path(path) if ctx.kernel.vfs.is_bind_path(path) => Some(path.clone()),
        _ => None,
    };
    let res = if let Some(path) = bind_path {
        match dispatch_bind_read_at(ctx, ofd_id, path, offset, max_len) {
            AsyncFsStep::Blocked => return SyscallOutcome::Block,
            AsyncFsStep::Ready(r) => r.map(|(b, _)| b),
        }
    } else {
        let avail = usize::try_from(
            ctx.kernel.budget.limit().saturating_sub(ctx.kernel.budget.used()),
        )
        .unwrap_or(usize::MAX)
        .max(1);
        ctx.kernel
            .read_target_at(&target, offset, max_len.min(avail), status_flags)
    };
    let out = match res {
        Ok(b) => b,
        Err(e) => {
            release_if_top(ctx);
            return SyscallOutcome::err(e);
        }
    };
    let slice = out.get(..max_len.min(out.len())).unwrap_or(&[]);
    if let Err(e) = ctx.mem.copy_out(buf, slice) {
        release_if_top(ctx);
        return SyscallOutcome::err(e);
    }
    let n_u64 = u64::try_from(slice.len()).unwrap_or(0);
    if let Some(ofd) = ctx.kernel.open_files.get_mut(&ofd_id) {
        if let OpenFileKind::VfsFile { offset: off_ref, .. } = &mut ofd.kind {
            *off_ref = off_ref.saturating_add(n_u64);
        }
    }
    release_if_top(ctx);
    SyscallOutcome::ok(i64::try_from(slice.len()).unwrap_or(0))
}

pub(super) fn write_vfs_file_step(
    ctx: &mut SyscallCtx<'_>,
    ofd_id: u64,
    status_flags: i32,
    buf: u64,
    count: u64,
    already_sent: usize,
) -> (SyscallOutcome, usize) {
    if let Err(out) = acquire_ofd_pos(ctx, ofd_id) {
        return (out, already_sent);
    }
    let Some((target, offset)) = ctx.kernel.open_files.get(&ofd_id).and_then(|o| match &o.kind {
        OpenFileKind::VfsFile { target, offset, .. } => Some((target.clone(), *offset)),
        _ => None,
    }) else {
        return (SyscallOutcome::err(Errno::Ebadf), already_sent);
    };
    let append = (status_flags & O_APPEND) != 0;
    let bind_path = match &target {
        VfsFileTarget::Path(path) if ctx.kernel.vfs.is_bind_path(path) => Some(path.clone()),
        _ => None,
    };
    if let Some(path) = bind_path {
        let Ok(total) = usize::try_from(count) else {
            return (SyscallOutcome::err(Errno::Efbig), already_sent);
        };
        let mut sent = already_sent;
        loop {
            if sent > 0 && !ctx.kernel.fs_async.has_pending(ctx.tid) {
                if let Some(sig_out) = ctx.check_signals_for_wait(true) {
                    return if matches!(sig_out, SyscallOutcome::Done(_)) {
                        (SyscallOutcome::ok(i64::try_from(sent).unwrap_or(0)), sent)
                    } else {
                        (sig_out, sent)
                    };
                }
            }
            let cur_off = ctx.kernel.open_files.get(&ofd_id).map_or(offset, |o| match &o.kind {
                OpenFileKind::VfsFile { offset: off_v, .. } => *off_v,
                _ => offset,
            });
            let Some(chunk_buf) = buf.checked_add(u64::try_from(sent).unwrap_or(0)) else {
                return if sent > 0 {
                    (SyscallOutcome::ok(i64::try_from(sent).unwrap_or(0)), sent)
                } else {
                    (SyscallOutcome::err(Errno::Efault), 0)
                };
            };
            let rem = u64::try_from(total.saturating_sub(sent)).unwrap_or(0);
            match dispatch_bind_write_chunk(ctx, ofd_id, path.clone(), cur_off, chunk_buf, rem, append)
            {
                AsyncFsStep::Blocked => return (SyscallOutcome::Block, sent),
                AsyncFsStep::Ready(Ok((written, new_off))) => {
                    if let Some(ofd) = ctx.kernel.open_files.get_mut(&ofd_id) {
                        if let OpenFileKind::VfsFile { offset: off_ref, .. } = &mut ofd.kind {
                            *off_ref = new_off;
                        }
                    }
                    sent = sent.saturating_add(written);
                    if sent >= total || written == 0 {
                        return (SyscallOutcome::ok(i64::try_from(sent).unwrap_or(0)), sent);
                    }
                }
                AsyncFsStep::Ready(Err(e)) => {
                    return if sent > 0 {
                        (SyscallOutcome::ok(i64::try_from(sent).unwrap_or(0)), sent)
                    } else {
                        (SyscallOutcome::err(e), 0)
                    };
                }
            }
        }
    }
    let bytes = match ctx.mem.read_bytes(buf, count) {
        Ok(b) => b,
        Err(e) => return (SyscallOutcome::err(e), already_sent),
    };
    // The count can be short of `bytes`: the process's `RLIMIT_FSIZE` cut the write.
    let res = ctx.kernel.write_target_at(&target, offset, &bytes, append).map(|(written, new_off)| {
        if let Some(ofd) = ctx.kernel.open_files.get_mut(&ofd_id) {
            if let OpenFileKind::VfsFile { offset: off_ref, .. } = &mut ofd.kind {
                *off_ref = new_off;
            }
        }
        i64::try_from(written).unwrap_or(0)
    });
    (res.into(), bytes.len())
}

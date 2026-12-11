//! Pinned-OFD async host bind-mount I/O and metadata helpers (`read_at`, `write_chunk`,
//! coalesced `O_APPEND` `writev`, `fstat`, and unit operations).

#![forbid(unsafe_code)]

use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_abi::wire::inotify::{IN_ACCESS, IN_MODIFY};
use wasmos_abi::wire::{IoVec, KStat};

use super::{AsyncFsStep, poll_pending_fs_op, run_host_fs_op_pinned};
use crate::budget::{BudgetGuard, MemoryBudget};
use crate::inotify::hooks::FsChange;
use crate::syscall::seam::{SyscallCtx, SyscallOutcome};
use crate::vfs::{BindTable, HostFile, HostFsResult};

pub const BIND_IO_CHUNK_CAP: u64 = 1 << 20;

fn reserve_io_chunk_budget(
    budget: &Arc<MemoryBudget>,
    want: u64,
) -> Result<(u64, BudgetGuard), Errno> {
    if want == 0 {
        return Ok((0, budget.reservation()));
    }
    loop {
        let avail = budget.limit().saturating_sub(budget.used());
        if avail == 0 {
            return Err(Errno::Enomem);
        }
        let take = want.min(BIND_IO_CHUNK_CAP).min(avail);
        if let Ok(guard) = budget.try_reserve(take) {
            return Ok((take, guard));
        }
    }
}

/// Writes through the host file a description holds, or by path for one that holds none.
pub(crate) fn write_bind(
    binds: &BindTable,
    file: Option<&dyn HostFile>,
    path: &str,
    (offset, append): (u64, bool),
    bytes: &[u8],
    limit: u64,
) -> Result<(usize, u64), Errno> {
    binds.write_held_or_path(file, path, (offset, append), bytes, limit)
}

/// Helper for budget-capped `read_at` on a bind-mounted `VfsFile` OFD, polling any already
/// completed read BEFORE computing `avail` so the `BudgetGuard` held in `PendingFsOp` never
/// self-clamps the returned byte count.
pub fn dispatch_bind_read_at(
    ctx: &mut SyscallCtx<'_>,
    ofd_id: u64,
    path: String,
    offset: u64,
    caller_max_len: usize,
) -> AsyncFsStep<(Vec<u8>, usize)> {
    let p = path.clone();
    let step = bind_read_at(ctx, ofd_id, path, offset, caller_max_len);
    bind_io_done(ctx, &p, IN_ACCESS, step, |(b, _)| !b.is_empty())
}

fn bind_read_at(
    ctx: &mut SyscallCtx<'_>,
    ofd_id: u64,
    path: String,
    offset: u64,
    caller_max_len: usize,
) -> AsyncFsStep<(Vec<u8>, usize)> {
    if let Some(step) = poll_pending_fs_op(ctx) {
        return match step {
            AsyncFsStep::Blocked => AsyncFsStep::Blocked,
            AsyncFsStep::Ready(Ok(HostFsResult::ReadBytes { bytes, requested, _guard })) => {
                drop(_guard);
                AsyncFsStep::Ready(Ok((bytes, requested)))
            }
            AsyncFsStep::Ready(Ok(_)) => AsyncFsStep::Ready(Err(Errno::Eio)),
            AsyncFsStep::Ready(Err(e)) => AsyncFsStep::Ready(Err(e)),
        };
    }
    let cap = usize::try_from(BIND_IO_CHUNK_CAP).unwrap_or(1 << 20);
    let avail = usize::try_from(ctx.kernel.budget.limit().saturating_sub(ctx.kernel.budget.used()))
        .unwrap_or(usize::MAX)
        .max(1);
    let requested = caller_max_len.min(cap).min(avail);
    match dispatch_bind_read_at_guarded(ctx, ofd_id, path, offset, requested) {
        AsyncFsStep::Blocked => AsyncFsStep::Blocked,
        AsyncFsStep::Ready(res) => AsyncFsStep::Ready(res.map(|(b, _g)| (b, requested))),
    }
}

/// Like [`dispatch_bind_read_at`], requesting `max_len` directly (for `sys_mmap`) and returning
/// the [`BudgetGuard`] alongside `Vec<u8>`.
pub fn dispatch_bind_read_at_guarded(
    ctx: &mut SyscallCtx<'_>,
    ofd_id: u64,
    path: String,
    offset: u64,
    max_len: usize,
) -> AsyncFsStep<(Vec<u8>, BudgetGuard)> {
    if let Some(step) = poll_pending_fs_op(ctx) {
        return match step {
            AsyncFsStep::Blocked => AsyncFsStep::Blocked,
            AsyncFsStep::Ready(Ok(HostFsResult::ReadBytes { bytes, _guard, .. })) => {
                AsyncFsStep::Ready(Ok((bytes, _guard)))
            }
            AsyncFsStep::Ready(Ok(_)) => AsyncFsStep::Ready(Err(Errno::Eio)),
            AsyncFsStep::Ready(Err(e)) => AsyncFsStep::Ready(Err(e)),
        };
    }
    let Some(binds) = ctx.kernel.vfs.bind_snapshot() else {
        return AsyncFsStep::Ready(Err(Errno::Enoent));
    };
    let file = ctx.kernel.ofd_host_file(ofd_id);
    match run_host_fs_op_pinned(ctx, Some(ofd_id), move || {
        match &file {
            Some(file) => binds.read_file_at_budgeted(&**file, offset, max_len),
            None => binds.read_path_at_budgeted(&path, offset, max_len),
        }
        .map(|(bytes, _guard)| HostFsResult::ReadBytes { bytes, requested: max_len, _guard })
    }) {
        AsyncFsStep::Blocked => AsyncFsStep::Blocked,
        AsyncFsStep::Ready(Ok(HostFsResult::ReadBytes { bytes, _guard, .. })) => {
            AsyncFsStep::Ready(Ok((bytes, _guard)))
        }
        AsyncFsStep::Ready(Ok(_)) => AsyncFsStep::Ready(Err(Errno::Eio)),
        AsyncFsStep::Ready(Err(e)) => AsyncFsStep::Ready(Err(e)),
    }
}

/// Writes at most [`BIND_IO_CHUNK_CAP`] (`1 MiB`) bytes from `buf` to a bind-mounted `VfsFile`,
/// charging the transient host buffer against [`MemoryBudget`].
pub fn dispatch_bind_write_chunk(
    ctx: &mut SyscallCtx<'_>,
    ofd_id: u64,
    path: String,
    offset: u64,
    buf: u64,
    rem_count: u64,
    append: bool,
) -> AsyncFsStep<(usize, u64)> {
    let p = path.clone();
    let step = bind_write_chunk(ctx, ofd_id, path, (offset, buf, rem_count), append);
    bind_io_done(ctx, &p, IN_MODIFY, step, |&(n, _)| n > 0)
}

fn bind_write_chunk(
    ctx: &mut SyscallCtx<'_>,
    ofd_id: u64,
    path: String,
    (offset, buf, rem_count): (u64, u64, u64),
    append: bool,
) -> AsyncFsStep<(usize, u64)> {
    if let Some(step) = poll_pending_fs_op(ctx) {
        return match step {
            AsyncFsStep::Blocked => AsyncFsStep::Blocked,
            AsyncFsStep::Ready(Ok(HostFsResult::WriteDone { written, new_end })) => {
                AsyncFsStep::Ready(Ok((written, new_end)))
            }
            AsyncFsStep::Ready(Ok(_)) => AsyncFsStep::Ready(Err(Errno::Eio)),
            AsyncFsStep::Ready(Err(e)) => AsyncFsStep::Ready(Err(e)),
        };
    }
    let Some(binds) = ctx.kernel.vfs.bind_snapshot() else {
        return AsyncFsStep::Ready(Err(Errno::Enoent));
    };
    if let Err(e) = ctx.mem.validate_range(buf, rem_count.min(1)) {
        return AsyncFsStep::Ready(Err(e));
    }
    // `RLIMIT_FSIZE`, at the offset the write names. An appending description names where it
    // last wrote, which is the end of the file unless something else grew it since.
    let rem_count = match ctx.kernel.fsize_room(offset, rem_count) {
        Ok(room) => room,
        Err(e) => return AsyncFsStep::Ready(Err(e)),
    };
    let (take_u64, guard) = match reserve_io_chunk_budget(&ctx.kernel.budget, rem_count) {
        Ok(pair) => pair,
        Err(e) => return AsyncFsStep::Ready(Err(e)),
    };
    let bytes = match ctx.mem.read_bytes(buf, take_u64) {
        Ok(b) => b,
        Err(e) => return AsyncFsStep::Ready(Err(e)),
    };
    let limit = ctx.kernel.vfs.budget_limit();
    let file = ctx.kernel.ofd_host_file(ofd_id);
    match run_host_fs_op_pinned(ctx, Some(ofd_id), move || {
        let _budget_guard = guard;
        let (written, new_end) = write_bind(&binds, file.as_deref(), &path, (offset, append), &bytes, limit)?;
        drop(bytes);
        Ok(HostFsResult::WriteDone { written, new_end })
    }) {
        AsyncFsStep::Blocked => AsyncFsStep::Blocked,
        AsyncFsStep::Ready(Ok(HostFsResult::WriteDone { written, new_end })) => {
            AsyncFsStep::Ready(Ok((written, new_end)))
        }
        AsyncFsStep::Ready(Ok(_)) => AsyncFsStep::Ready(Err(Errno::Eio)),
        AsyncFsStep::Ready(Err(e)) => AsyncFsStep::Ready(Err(e)),
    }
}

/// Coalesces consecutive `iovs` starting at `(start_idx, start_off)` up to [`BIND_IO_CHUNK_CAP`]
/// (`1 MiB`) into a single atomic `O_APPEND` host write.
pub fn dispatch_bind_write_iov_append(
    ctx: &mut SyscallCtx<'_>,
    ofd_id: u64,
    path: String,
    iovs: &[IoVec],
    start_idx: usize,
    start_off: usize,
) -> AsyncFsStep<(usize, u64)> {
    let p = path.clone();
    let step = bind_write_iov_append(ctx, ofd_id, path, iovs, (start_idx, start_off));
    bind_io_done(ctx, &p, IN_MODIFY, step, |&(n, _)| n > 0)
}

fn bind_write_iov_append(
    ctx: &mut SyscallCtx<'_>,
    ofd_id: u64,
    path: String,
    iovs: &[IoVec],
    (start_idx, start_off): (usize, usize),
) -> AsyncFsStep<(usize, u64)> {
    if let Some(step) = poll_pending_fs_op(ctx) {
        return match step {
            AsyncFsStep::Blocked => AsyncFsStep::Blocked,
            AsyncFsStep::Ready(Ok(HostFsResult::WriteDone { written, new_end })) => {
                AsyncFsStep::Ready(Ok((written, new_end)))
            }
            AsyncFsStep::Ready(Ok(_)) => AsyncFsStep::Ready(Err(Errno::Eio)),
            AsyncFsStep::Ready(Err(e)) => AsyncFsStep::Ready(Err(e)),
        };
    }
    let Some(binds) = ctx.kernel.vfs.bind_snapshot() else {
        return AsyncFsStep::Ready(Err(Errno::Enoent));
    };
    let mut want_total: u64 = 0;
    let mut idx = start_idx;
    let mut off = start_off;
    let mut first_err: Option<Errno> = None;
    while want_total < BIND_IO_CHUNK_CAP {
        let Some(seg) = iovs.get(idx) else { break };
        let seg_off_u64 = u64::try_from(off).unwrap_or(u64::MAX);
        if seg_off_u64 >= seg.iov_len {
            idx = idx.saturating_add(1);
            off = 0;
            continue;
        }
        let seg_rem = seg.iov_len.saturating_sub(seg_off_u64);
        let take = seg_rem.min(BIND_IO_CHUNK_CAP.saturating_sub(want_total));
        let Some(base) = seg.iov_base.checked_add(seg_off_u64) else {
            first_err = Some(Errno::Efault);
            break;
        };
        if let Err(e) = ctx.mem.validate_range(base, take) {
            first_err = Some(e);
            break;
        }
        want_total = want_total.saturating_add(take);
        if take < seg_rem {
            break;
        }
        idx = idx.saturating_add(1);
        off = 0;
    }
    if want_total == 0 {
        if let Some(e) = first_err {
            return AsyncFsStep::Ready(Err(e));
        }
    }
    // `RLIMIT_FSIZE`, from where this description last wrote, as in `bind_write_chunk`.
    let at = match ctx.kernel.open_files.get(&ofd_id).map(|o| &o.kind) {
        Some(crate::fd::OpenFileKind::VfsFile { offset, .. }) => *offset,
        _ => 0,
    };
    let want_total = match ctx.kernel.fsize_room(at, want_total) {
        Ok(room) => room,
        Err(e) => return AsyncFsStep::Ready(Err(e)),
    };
    let (take_budget, guard) = match reserve_io_chunk_budget(&ctx.kernel.budget, want_total) {
        Ok(pair) => pair,
        Err(e) => return AsyncFsStep::Ready(Err(e)),
    };
    let Ok(cap_usize) = usize::try_from(take_budget) else {
        return AsyncFsStep::Ready(Err(Errno::Enomem));
    };
    let mut bytes = Vec::new();
    if bytes.try_reserve_exact(cap_usize).is_err() {
        return AsyncFsStep::Ready(Err(Errno::Enomem));
    }
    bytes.resize(cap_usize, 0);
    let mut rem_copy = cap_usize;
    let mut written_pos = 0_usize;
    idx = start_idx;
    off = start_off;
    while rem_copy > 0 {
        let Some(seg) = iovs.get(idx) else { break };
        let seg_off_u64 = u64::try_from(off).unwrap_or(u64::MAX);
        if seg_off_u64 >= seg.iov_len {
            idx = idx.saturating_add(1);
            off = 0;
            continue;
        }
        let seg_rem_u64 = seg.iov_len.saturating_sub(seg_off_u64);
        let take = usize::try_from(seg_rem_u64).unwrap_or(usize::MAX).min(rem_copy);
        let Some(base) = seg.iov_base.checked_add(seg_off_u64) else { break };
        let Some(dst) = bytes.get_mut(written_pos..written_pos.saturating_add(take)) else { break };
        if let Err(e) = ctx.mem.read_into(base, dst) {
            return AsyncFsStep::Ready(Err(e));
        }
        written_pos = written_pos.saturating_add(take);
        rem_copy = rem_copy.saturating_sub(take);
        idx = idx.saturating_add(1);
        off = 0;
    }
    bytes.truncate(written_pos);
    let limit = ctx.kernel.vfs.budget_limit();
    let file = ctx.kernel.ofd_host_file(ofd_id);
    match run_host_fs_op_pinned(ctx, Some(ofd_id), move || {
        let _budget_guard = guard;
        let (written, new_end) = write_bind(&binds, file.as_deref(), &path, (0, true), &bytes, limit)?;
        drop(bytes);
        Ok(HostFsResult::WriteDone { written, new_end })
    }) {
        AsyncFsStep::Blocked => AsyncFsStep::Blocked,
        AsyncFsStep::Ready(Ok(HostFsResult::WriteDone { written, new_end })) => {
            AsyncFsStep::Ready(Ok((written, new_end)))
        }
        AsyncFsStep::Ready(Ok(_)) => AsyncFsStep::Ready(Err(Errno::Eio)),
        AsyncFsStep::Ready(Err(e)) => AsyncFsStep::Ready(Err(e)),
    }
}

/// Helper for `stat` on an already-resolved bind-mounted `VfsFile` OFD.
pub fn dispatch_bind_stat(
    ctx: &mut SyscallCtx<'_>,
    ofd_id: u64,
    path: String,
) -> AsyncFsStep<KStat> {
    let Some(binds) = ctx.kernel.vfs.bind_snapshot() else {
        return AsyncFsStep::Ready(Err(Errno::Enoent));
    };
    let host = ctx.kernel.ofd_host(ofd_id);
    match run_host_fs_op_pinned(ctx, Some(ofd_id), move || {
        match &host {
            Some(node) => node.metadata().map(|meta| BindTable::stat_of(&path, meta)),
            None => binds.stat_path(&path),
        }
        .map(HostFsResult::Stat)
    }) {
        AsyncFsStep::Blocked => AsyncFsStep::Blocked,
        AsyncFsStep::Ready(Ok(HostFsResult::Stat(st))) => AsyncFsStep::Ready(Ok(st)),
        AsyncFsStep::Ready(Ok(_)) => AsyncFsStep::Ready(Err(Errno::Eio)),
        AsyncFsStep::Ready(Err(e)) => AsyncFsStep::Ready(Err(e)),
    }
}

/// Helper for unit ops on an already-resolved bind-mounted `VfsFile` OFD (`ftruncate`, `fchmod`,
/// `futimens`), reporting `change` to the file at `path` to inotify once it succeeds.
pub fn dispatch_bind_unit(
    ctx: &mut SyscallCtx<'_>,
    (ofd_id, path, change): (u64, &str, FsChange),
    op: impl FnOnce(&BindTable) -> Result<(), Errno> + Send + 'static,
) -> SyscallOutcome {
    let Some(binds) = ctx.kernel.vfs.bind_snapshot() else {
        return SyscallOutcome::err(Errno::Enoent);
    };
    match run_host_fs_op_pinned(ctx, Some(ofd_id), move || {
        op(&binds)?;
        Ok(HostFsResult::Unit)
    }) {
        AsyncFsStep::Blocked => SyscallOutcome::Block,
        AsyncFsStep::Ready(Ok(_)) => {
            ctx.kernel.fsn_changed(path, change, None);
            SyscallOutcome::ok(0)
        }
        AsyncFsStep::Ready(Err(e)) => SyscallOutcome::err(e),
    }
}

/// Reports a finished bind write or read of `path` to inotify (`IN_MODIFY` / `IN_ACCESS`) when
/// it moved a byte.
fn bind_io_done<T>(ctx: &mut SyscallCtx<'_>, path: &str, event: u32, step: AsyncFsStep<T>, moved: impl Fn(&T) -> bool) -> AsyncFsStep<T> {
    if let AsyncFsStep::Ready(Ok(v)) = &step {
        if moved(v) {
            ctx.kernel.fsn_event(path, event);
        }
    }
    step
}

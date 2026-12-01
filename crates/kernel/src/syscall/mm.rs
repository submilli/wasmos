//! Engine-free virtual memory syscalls (`brk`, `mmap`, `munmap`, `msync`, `mprotect`,
//! `madvise`, `mremap`) and `MAP_SHARED` VFS writeback helpers.
//!
//! All handlers are synchronous functions over [`SyscallCtx`] returning [`SyscallOutcome`].
//! When running over a non-inline-growable [`GuestMem`] (such as `SliceGuestMem` in `wasmos-vm`),
//! memory growth yields [`SyscallControl::GrowMemory`] so the VM drops the slice, grows Wasm
//! linear memory, sets [`SyscallBlockState::MemoryGrown`] / [`SyscallBlockState::MemoryGrowFailed`],
//! and re-enters the handler.

#![forbid(unsafe_code)]

use wasmos_abi::linux::{
    MAP_ANONYMOUS, MAP_FIXED, MAP_SHARED, O_ACCMODE, O_RDWR, O_WRONLY, PROT_WRITE,
};
use wasmos_abi::{Errno, PAGE_SIZE};

use super::fs_async::{
    AsyncFsStep, dispatch_bind_read_at_guarded, lookup_or_pinned_ofd, poll_pending_fs_op,
    run_host_fs_op,
};
use super::seam::{SyscallBlockState, SyscallControl, SyscallCtx, SyscallOutcome};
use crate::fd::OpenFileKind;
pub use crate::mm::{
    BindMmapTeardownPlan, flush_shared_mmaps_range_mem, take_bind_shared_mmap_teardown,
};
use crate::mm::{
    SharedMmap, claim_unmapping_vmas, extract_munmap_bind_flushes, finish_unmapping_vmas,
    next_msync_bind_chunk, pop_munmap_bind_chunk, remove_free_vma_range, split_out_shared_mmaps,
    take_free_vma,
};
use crate::vfs::HostFsResult;

const PAGE_MASK: u64 = PAGE_SIZE.saturating_sub(1);
const SUBPAGE_MASK: u64 = 4_095;

const fn bytes_to_pages(bytes: u64) -> u64 {
    bytes.saturating_add(PAGE_MASK) / PAGE_SIZE
}

const fn align_up_page(bytes: u64) -> u64 {
    bytes.saturating_add(PAGE_MASK) & !PAGE_MASK
}

/// `SYS_brk` (`nr = 214`).
pub fn sys_brk(ctx: &mut SyscallCtx<'_>, requested: u64) -> SyscallOutcome {
    let cur_brk = match ctx.kernel.active_proc() {
        Ok(p) => p.brk_pos,
        Err(e) => return SyscallOutcome::err(e),
    };
    if requested <= cur_brk || ctx.block_state() == SyscallBlockState::MemoryGrowFailed {
        return SyscallOutcome::ok(i64::try_from(cur_brk).unwrap_or(0));
    }
    let cur_mem_bytes = ctx.mem.mem_len();
    let already_grew = matches!(ctx.block_state(), SyscallBlockState::MemoryGrown { .. });
    if !already_grew && align_up_page(cur_brk) != cur_mem_bytes {
        return SyscallOutcome::ok(i64::try_from(cur_brk).unwrap_or(0));
    }
    let needed_pages = bytes_to_pages(requested);
    let cur_pages = cur_mem_bytes / PAGE_SIZE;
    if needed_pages > cur_pages {
        let delta = needed_pages.saturating_sub(cur_pages);
        if ctx.mem.grow_pages(delta).is_err() {
            if !ctx.mem.can_grow_inline() {
                return SyscallOutcome::Control(SyscallControl::GrowMemory { delta_pages: delta });
            }
            return SyscallOutcome::ok(i64::try_from(cur_brk).unwrap_or(0));
        }
    }
    if let Ok(p) = ctx.kernel.active_proc_mut() {
        p.brk_pos = requested;
    }
    SyscallOutcome::ok(i64::try_from(requested).unwrap_or(0))
}

/// `SYS_msync` (`nr = 227`).
pub fn sys_msync(ctx: &mut SyscallCtx<'_>, addr: u64, len: u64) -> SyscallOutcome {
    if let Some(step) = poll_pending_fs_op(ctx) {
        match step {
            AsyncFsStep::Blocked => return SyscallOutcome::Block,
            AsyncFsStep::Ready(Ok(_)) => {}
            AsyncFsStep::Ready(Err(e)) => {
                ctx.set_block_state(SyscallBlockState::Fresh);
                ctx.kernel.clear_fs_async_tid(ctx.tid);
                return SyscallOutcome::err(e);
            }
        }
    }
    let pid = match ctx.kernel.active_proc() {
        Ok(p) => p.pid,
        Err(e) => {
            ctx.set_block_state(SyscallBlockState::Fresh);
            ctx.kernel.clear_fs_async_tid(ctx.tid);
            return SyscallOutcome::err(e);
        }
    };
    let mut cursor = match ctx.block_state() {
        SyscallBlockState::PartialTransfer { transferred } => {
            u64::try_from(transferred).unwrap_or(u64::MAX)
        }
        _ => 0,
    };
    loop {
        match next_msync_bind_chunk(ctx.kernel, ctx.mem, pid, addr, len, cursor) {
            Ok(Some((chunk, next_cursor))) => {
                cursor = next_cursor;
                ctx.set_block_state(SyscallBlockState::PartialTransfer {
                    transferred: usize::try_from(cursor).unwrap_or(usize::MAX),
                });
                ctx.kernel.fs_async.set_msync_pid(ctx.tid, pid);
                match run_host_fs_op(ctx, move || {
                    chunk.execute()?;
                    Ok(HostFsResult::Unit)
                }) {
                    AsyncFsStep::Blocked => return SyscallOutcome::Block,
                    AsyncFsStep::Ready(Ok(_)) => {}
                    AsyncFsStep::Ready(Err(e)) => {
                        ctx.set_block_state(SyscallBlockState::Fresh);
                        ctx.kernel.clear_fs_async_tid(ctx.tid);
                        return SyscallOutcome::err(e);
                    }
                }
            }
            Ok(None) => {
                ctx.set_block_state(SyscallBlockState::Fresh);
                ctx.kernel.clear_fs_async_tid(ctx.tid);
                return SyscallOutcome::ok(0);
            }
            Err(e) => {
                ctx.set_block_state(SyscallBlockState::Fresh);
                ctx.kernel.clear_fs_async_tid(ctx.tid);
                return SyscallOutcome::err(e);
            }
        }
    }
}

/// `SYS_munmap` (`nr = 215`).
pub fn sys_munmap(ctx: &mut SyscallCtx<'_>, addr: u64, len: u64) -> SyscallOutcome {
    if len == 0 || (addr & SUBPAGE_MASK) != 0 {
        return SyscallOutcome::err(Errno::Einval);
    }
    let Some(aligned_4k_len) = len.checked_add(SUBPAGE_MASK).map(|v| v & !SUBPAGE_MASK) else {
        return SyscallOutcome::err(Errno::Einval);
    };
    if let Some(step) = poll_pending_fs_op(ctx) {
        match step {
            AsyncFsStep::Blocked => return SyscallOutcome::Block,
            AsyncFsStep::Ready(_) => {}
        }
    }
    let mem_bytes = ctx.mem.mem_len();
    let is_initial = !matches!(ctx.block_state(), SyscallBlockState::PartialTransfer { .. });
    let (pid, claims_opt) = match ctx.kernel.active_proc_mut() {
        Ok(p) => {
            let claims = if is_initial {
                let reclaim_opt = if addr >= align_up_page(p.brk_pos) && addr < mem_bytes {
                    match p.mmap_tails.remove(&addr) {
                        Some((orig_4k_len, alloc_64k_len)) if orig_4k_len == aligned_4k_len => {
                            Some((addr, alloc_64k_len))
                        }
                        _ => {
                            let start_64k = align_up_page(addr);
                            let end_64k =
                                addr.saturating_add(aligned_4k_len).min(mem_bytes) & !PAGE_MASK;
                            (end_64k > start_64k)
                                .then(|| (start_64k, end_64k.saturating_sub(start_64k)))
                        }
                    }
                } else {
                    None
                };
                reclaim_opt.map(|(rec_start, rec_len)| {
                    let clamped_len = rec_start
                        .saturating_add(rec_len)
                        .min(mem_bytes)
                        .saturating_sub(rec_start);
                    claim_unmapping_vmas(&p.free_vmas, &mut p.unmapping_vmas, rec_start, clamped_len)
                })
            } else {
                None
            };
            (p.pid, claims)
        }
        Err(e) => {
            ctx.kernel.clear_fs_async_tid(ctx.tid);
            return SyscallOutcome::err(e);
        }
    };
    let re = addr.saturating_add(aligned_4k_len);
    if is_initial {
        let flushes = match extract_munmap_bind_flushes(ctx.kernel, ctx.mem, pid, addr, re) {
            Ok(f) => f,
            Err(e) => {
                if let Some(claims) = claims_opt {
                    if let Ok(p) = ctx.kernel.active_proc_mut() {
                        for (cs, cl) in claims {
                            remove_free_vma_range(&mut p.unmapping_vmas, cs, cl);
                        }
                    }
                }
                ctx.kernel.clear_fs_async_tid(ctx.tid);
                return SyscallOutcome::err(e);
            }
        };
        ctx.kernel
            .fs_async
            .set_munmap_state(ctx.tid, pid, claims_opt.unwrap_or_default(), flushes);
        ctx.set_block_state(SyscallBlockState::PartialTransfer { transferred: 1 });
    }
    loop {
        match pop_munmap_bind_chunk(ctx.kernel, ctx.mem, ctx.tid) {
            Ok(Some(chunk)) => {
                if let AsyncFsStep::Blocked = run_host_fs_op(ctx, move || {
                    let _ = chunk.execute();
                    Ok(HostFsResult::Unit)
                }) {
                    return SyscallOutcome::Block;
                }
            }
            Ok(None) => break,
            Err(e) => {
                ctx.set_block_state(SyscallBlockState::Fresh);
                ctx.kernel.clear_fs_async_tid(ctx.tid);
                return SyscallOutcome::err(e);
            }
        }
    }
    if let Some(claims) = ctx.kernel.fs_async.take_munmap_claims(ctx.tid) {
        if let Ok(p) = ctx.kernel.active_proc_mut() {
            finish_unmapping_vmas(&mut p.free_vmas, &mut p.unmapping_vmas, &claims);
        }
    }
    ctx.set_block_state(SyscallBlockState::Fresh);
    ctx.kernel.clear_fs_async_tid(ctx.tid);
    SyscallOutcome::ok(0)
}

/// `SYS_mmap` (`nr = 222`).
#[allow(clippy::too_many_arguments)]
pub fn sys_mmap(
    ctx: &mut SyscallCtx<'_>,
    addr: u64,
    len: u64,
    prot: i32,
    flags: i32,
    fd: i32,
    offset: u64,
) -> SyscallOutcome {
    if ctx.block_state() == SyscallBlockState::MemoryGrowFailed {
        ctx.kernel.clear_fs_async_tid(ctx.tid);
        return SyscallOutcome::err(Errno::Enomem);
    }
    if len == 0 || ((flags & MAP_FIXED) != 0 && (addr & SUBPAGE_MASK) != 0) {
        ctx.kernel.clear_fs_async_tid(ctx.tid);
        return SyscallOutcome::err(Errno::Einval);
    }
    if let Err(e) = ctx.kernel.active_proc() {
        ctx.kernel.clear_fs_async_tid(ctx.tid);
        return SyscallOutcome::err(e);
    }

    let file_backing = if (flags & MAP_ANONYMOUS) == 0 {
        let Ok(max_len) = usize::try_from(len) else {
            ctx.kernel.clear_fs_async_tid(ctx.tid);
            return SyscallOutcome::err(Errno::Enomem);
        };
        let (ofd_id, path, status_flags) = match lookup_or_pinned_ofd(ctx.kernel, ctx.tid, fd) {
            Ok((id, OpenFileKind::VfsFile { path, .. }, sf)) => (id, path, sf),
            Ok(_) => {
                ctx.kernel.clear_fs_async_tid(ctx.tid);
                return SyscallOutcome::err(Errno::Enodev);
            }
            Err(e) => {
                ctx.kernel.clear_fs_async_tid(ctx.tid);
                return SyscallOutcome::err(e);
            }
        };
        let acc = status_flags & O_ACCMODE;
        if acc == O_WRONLY
            || ((flags & MAP_SHARED) != 0 && (prot & PROT_WRITE) != 0 && acc != O_RDWR)
        {
            ctx.kernel.clear_fs_async_tid(ctx.tid);
            return SyscallOutcome::err(Errno::Eacces);
        }
        let (bytes, guard_opt) = if let Some(HostFsResult::ReadBytes { bytes, _guard, .. }) =
            ctx.kernel.fs_async.take_stashed(ctx.tid)
        {
            (bytes, Some(_guard))
        } else if ctx.kernel.vfs.is_bind_path(&path) {
            match dispatch_bind_read_at_guarded(ctx, ofd_id, path.clone(), offset, max_len) {
                AsyncFsStep::Blocked => return SyscallOutcome::Block,
                AsyncFsStep::Ready(Ok((b, g))) => (b, Some(g)),
                AsyncFsStep::Ready(Err(e)) => {
                    ctx.kernel.clear_fs_async_tid(ctx.tid);
                    return SyscallOutcome::err(if e == Errno::Eisdir { Errno::Eacces } else { e });
                }
            }
        } else {
            let view = ctx.kernel.build_proc_view();
            match ctx.kernel.vfs.read_at(&path, offset, max_len, &view) {
                Ok(b) => (b, None),
                Err(e) => {
                    ctx.kernel.clear_fs_async_tid(ctx.tid);
                    return SyscallOutcome::err(if e == Errno::Eisdir { Errno::Eacces } else { e });
                }
            }
        };
        Some((ofd_id, path, bytes, guard_opt))
    } else {
        None
    };

    let pages = bytes_to_pages(len);
    let alloc_bytes = pages.saturating_mul(PAGE_SIZE);
    let aligned_4k_len = len.saturating_add(SUBPAGE_MASK) & !SUBPAGE_MASK;

    let base_addr = if (flags & MAP_FIXED) != 0 {
        let cur_bytes = ctx.mem.mem_len();
        let Some(needed_end) = addr.checked_add(len) else {
            ctx.kernel.clear_fs_async_tid(ctx.tid);
            return SyscallOutcome::err(Errno::Enomem);
        };
        if needed_end > cur_bytes {
            let needed_pages = bytes_to_pages(needed_end);
            let cur_pages = cur_bytes / PAGE_SIZE;
            if needed_pages > cur_pages {
                let delta = needed_pages.saturating_sub(cur_pages);
                if let Err(e) = ctx.mem.grow_pages(delta) {
                    if !ctx.mem.can_grow_inline() {
                        if let Some((ofd_id, _, bytes, guard_opt)) = file_backing {
                            ctx.kernel.pin_fs_ofd(ctx.tid, ofd_id);
                            if let Some(_guard) = guard_opt {
                                let req_len = bytes.len();
                                ctx.kernel.fs_async.stash_result(
                                    ctx.tid,
                                    HostFsResult::ReadBytes { bytes, requested: req_len, _guard },
                                );
                            }
                        }
                        return SyscallOutcome::Control(SyscallControl::GrowMemory {
                            delta_pages: delta,
                        });
                    }
                    ctx.kernel.clear_fs_async_tid(ctx.tid);
                    return SyscallOutcome::err(e);
                }
            }
        }
        let start_64k = addr & !PAGE_MASK;
        let end_64k = align_up_page(needed_end);
        let len_64k = end_64k.saturating_sub(start_64k);
        let mut fixed_pid = None;
        if let Ok(p) = ctx.kernel.active_proc_mut() {
            fixed_pid = Some(p.pid);
            p.mmap_tails.retain(|&t_start, &mut (_, t_alloc)| {
                t_start >= end_64k || t_start.saturating_add(t_alloc) <= start_64k
            });
            remove_free_vma_range(&mut p.unmapping_vmas, start_64k, len_64k);
            remove_free_vma_range(&mut p.free_vmas, start_64k, len_64k);
            split_out_shared_mmaps(&mut p.shared_mmaps, addr, needed_end);
        }
        if let Some(pid) = fixed_pid {
            ctx.kernel.fs_async.trim_munmap_flushes_for_pid(
                pid,
                addr,
                needed_end,
                start_64k,
                end_64k,
            );
        }
        if let Err(e) = ctx
            .mem
            .validate_range(addr, len)
            .and_then(|_| ctx.mem.zero_range(addr, len))
        {
            ctx.kernel.clear_fs_async_tid(ctx.tid);
            return SyscallOutcome::err(e);
        }
        addr
    } else {
        let base = if let SyscallBlockState::MemoryGrown { base_addr, .. } = ctx.block_state() {
            base_addr
        } else {
            let reused = ctx
                .kernel
                .active_proc_mut()
                .ok()
                .and_then(|p| take_free_vma(&mut p.free_vmas, alloc_bytes));
            if let Some(reused_addr) = reused {
                if let Err(e) = ctx
                    .mem
                    .validate_range(reused_addr, alloc_bytes)
                    .and_then(|_| ctx.mem.zero_range(reused_addr, alloc_bytes))
                {
                    ctx.kernel.clear_fs_async_tid(ctx.tid);
                    return SyscallOutcome::err(e);
                }
                reused_addr
            } else {
                let old_pages = ctx.mem.mem_len() / PAGE_SIZE;
                if let Err(e) = ctx.mem.grow_pages(pages) {
                    if !ctx.mem.can_grow_inline() {
                        if let Some((ofd_id, _, bytes, guard_opt)) = file_backing {
                            ctx.kernel.pin_fs_ofd(ctx.tid, ofd_id);
                            if let Some(_guard) = guard_opt {
                                let req_len = bytes.len();
                                ctx.kernel.fs_async.stash_result(
                                    ctx.tid,
                                    HostFsResult::ReadBytes { bytes, requested: req_len, _guard },
                                );
                            }
                        }
                        return SyscallOutcome::Control(SyscallControl::GrowMemory {
                            delta_pages: pages,
                        });
                    }
                    ctx.kernel.clear_fs_async_tid(ctx.tid);
                    return SyscallOutcome::err(e);
                }
                old_pages.saturating_mul(PAGE_SIZE)
            }
        };
        if let Ok(p) = ctx.kernel.active_proc_mut() {
            p.mmap_tails.insert(base, (aligned_4k_len, alloc_bytes));
        }
        base
    };

    if let Some((_, path, bytes, _guard)) = file_backing {
        if let Err(e) = ctx.mem.copy_out(base_addr, &bytes) {
            ctx.kernel.clear_fs_async_tid(ctx.tid);
            return SyscallOutcome::err(e);
        }
        if (flags & MAP_SHARED) != 0 && (prot & PROT_WRITE) != 0 {
            if let Ok(p) = ctx.kernel.active_proc_mut() {
                p.shared_mmaps
                    .insert(base_addr, SharedMmap { len, path, offset });
            }
        }
    }

    ctx.kernel.clear_fs_async_tid(ctx.tid);
    SyscallOutcome::ok(i64::try_from(base_addr).unwrap_or(0))
}

/// `SYS_mprotect` (`nr = 226`) — flat-mode bring-up no-op (`docs/arch.md` §6.2).
pub fn sys_mprotect(_ctx: &SyscallCtx<'_>, _addr: u64, _len: u64, _prot: i32) -> SyscallOutcome {
    SyscallOutcome::ok(0)
}

/// `SYS_madvise` (`nr = 233`) — advisory no-op.
pub fn sys_madvise(_ctx: &SyscallCtx<'_>, _addr: u64, _len: u64, _advice: i32) -> SyscallOutcome {
    SyscallOutcome::ok(0)
}

/// `SYS_mremap` (`nr = 216`) — unsupported without moving Wasm linear addresses (`ENOSYS`).
pub fn sys_mremap(
    _ctx: &SyscallCtx<'_>,
    _old_addr: u64,
    _old_size: u64,
    _new_size: u64,
    _flags: i32,
    _new_addr: u64,
) -> SyscallOutcome {
    SyscallOutcome::err(Errno::Enosys)
}

#[cfg(test)]
#[path = "mm_tests.rs"]
mod tests;

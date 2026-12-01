//! Engine-free `mprotect`, `madvise`, `mremap` syscall handlers and flat-mode capacity helpers
//! (`docs/arch.md` §6; `docs/abi.md` §3; `docs/arch-plan.md` M3-01).

#![forbid(unsafe_code)]

use wasmos_abi::{Errno, PAGE_SHIFT};

use super::super::seam::{SyscallBlockState, SyscallControl, SyscallCtx, SyscallOutcome};
use crate::mm::{
    MremapRequest, bytes_to_pages_checked, extract_munmap_bind_flushes,
};

/// Computes the upper bound of bytes that may still hold dirty data inside `[start, end)` after
/// an optional linear-memory grow (`Wasmtime` zero-fills newly grown pages).
pub(super) fn dirty_limit_after_grow(
    block_state: SyscallBlockState,
    pre_mem_len: u64,
    end: u64,
) -> u64 {
    match block_state {
        SyscallBlockState::MemoryGrown { base_addr, .. } => end.min(base_addr),
        _ => end.min(pre_mem_len),
    }
}

/// Ensures flat linear memory extends at least to `needed_end`, yielding
/// [`SyscallControl::GrowMemory`] when the [`GuestMem`] cannot grow inline.
pub(super) fn ensure_flat_capacity(
    ctx: &mut SyscallCtx<'_>,
    needed_end: u64,
) -> Result<(), SyscallOutcome> {
    let cur_bytes = ctx.mem.mem_len();
    if needed_end <= cur_bytes {
        return Ok(());
    }
    if ctx.block_state() == SyscallBlockState::MemoryGrowFailed {
        return Err(SyscallOutcome::err(Errno::Enomem));
    }
    let Some(needed_pages) = bytes_to_pages_checked(needed_end) else {
        return Err(SyscallOutcome::err(Errno::Enomem));
    };
    let cur_pages = cur_bytes >> PAGE_SHIFT;
    if needed_pages <= cur_pages {
        return Ok(());
    }
    let delta = needed_pages.saturating_sub(cur_pages);
    if let Err(e) = ctx.mem.grow_pages(delta) {
        if !ctx.mem.can_grow_inline() {
            return Err(SyscallOutcome::Control(SyscallControl::GrowMemory {
                delta_pages: delta,
            }));
        }
        return Err(SyscallOutcome::err(e));
    }
    Ok(())
}

/// `SYS_mprotect` (`nr = 226`) — validates alignment, coverage, permissions, and `PROT_EXEC`
/// policy, updating and coalescing VMAs in [`crate::mm::AddressSpace`].
pub fn sys_mprotect(ctx: &mut SyscallCtx<'_>, addr: u64, len: u64, prot: i32) -> SyscallOutcome {
    let res = ctx
        .kernel
        .active_proc_mut()
        .and_then(|p| p.mm.mprotect(addr, len, prot));
    SyscallOutcome::from_result(res.map(|()| 0))
}

/// `SYS_madvise` (`nr = 233`) — validates advice and VMA coverage, records VMA flags
/// (`MADV_DONTFORK`, `MADV_WIPEONFORK`, access hints), and zeroes private anonymous pages on
/// `MADV_DONTNEED`.
pub fn sys_madvise(ctx: &mut SyscallCtx<'_>, addr: u64, len: u64, advice: i32) -> SyscallOutcome {
    let plan = match ctx
        .kernel
        .active_proc_mut()
        .and_then(|p| p.mm.madvise(addr, len, advice))
    {
        Ok(plan) => plan,
        Err(e) => return SyscallOutcome::err(e),
    };
    for (z_start, z_len) in plan.zero_ranges {
        if let Err(e) = ctx.mem.zero_range(z_start, z_len) {
            return SyscallOutcome::err(e);
        }
    }
    SyscallOutcome::ok(0)
}

/// `SYS_mremap` (`nr = 216`) — supports in-place shrink/grow, `MREMAP_MAYMOVE`, `MREMAP_FIXED`,
/// and `MREMAP_DONTUNMAP` over [`crate::mm::AddressSpace`].
pub fn sys_mremap(
    ctx: &mut SyscallCtx<'_>,
    old_addr: u64,
    old_size: u64,
    new_size: u64,
    flags: i32,
    new_addr: u64,
) -> SyscallOutcome {
    if ctx.block_state() == SyscallBlockState::MemoryGrowFailed {
        return SyscallOutcome::err(Errno::Enomem);
    }
    let req = MremapRequest {
        old_addr,
        old_size,
        new_size,
        flags,
        new_addr,
    };
    let (pid, plan) = match ctx.kernel.active_proc() {
        Ok(p) => match p.mm.plan_mremap(req) {
            Ok(plan) => (p.pid, plan),
            Err(e) => return SyscallOutcome::err(e),
        },
        Err(e) => return SyscallOutcome::err(e),
    };

    let needed_end = plan.new_start.saturating_add(plan.new_len);
    let pre_mem_len = ctx.mem.mem_len();
    if let Err(out) = ensure_flat_capacity(ctx, needed_end) {
        return out;
    }

    if plan.copy_len > 0 {
        if let Err(e) = ctx
            .mem
            .copy_within(plan.old_start, plan.new_start, plan.copy_len)
        {
            return SyscallOutcome::err(e);
        }
    }
    let dirty_limit = dirty_limit_after_grow(ctx.block_state(), pre_mem_len, needed_end);
    for &(zs, zl) in &plan.zero_ranges {
        if zs == plan.old_start && !plan.remove_old {
            if let Err(e) = ctx.mem.zero_range(zs, zl) {
                return SyscallOutcome::err(e);
            }
        } else {
            let z_end = zs.saturating_add(zl).min(dirty_limit);
            if z_end > zs {
                if let Err(e) = ctx.mem.zero_range(zs, z_end.saturating_sub(zs)) {
                    return SyscallOutcome::err(e);
                }
            }
        }
    }

    let replace_target = plan.replace_target;
    let target_start = plan.new_start;
    let (ret_addr, shrink_flushes) = match ctx.kernel.active_proc_mut() {
        Ok(p) => p.mm.commit_mremap(plan),
        Err(e) => return SyscallOutcome::err(e),
    };
    if replace_target {
        ctx.kernel.fs_async.trim_munmap_flushes_for_pid(
            pid,
            target_start,
            needed_end,
            target_start,
            needed_end,
        );
    }
    if !shrink_flushes.is_empty() {
        let _ = extract_munmap_bind_flushes(ctx.kernel, ctx.mem, shrink_flushes);
    }
    SyscallOutcome::ok(i64::try_from(ret_addr).unwrap_or(0))
}

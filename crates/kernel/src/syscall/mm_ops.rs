//! Engine-free `mprotect`, `madvise`, `mremap` syscall handlers, flat-mode capacity helpers, and
//! the helpers that carry a change of the address space into page protection
//! (`docs/arch.md` §6; `docs/abi.md` §3; `docs/arch-plan.md` M3-01, M3-04).

#![forbid(unsafe_code)]

use wasmos_abi::{Errno, PAGE_SHIFT};

use super::super::seam::{SyscallBlockState, SyscallControl, SyscallCtx, SyscallOutcome};
use crate::mem::{GuestMem, PagePerm};
use crate::mm::{
    MremapPlan, MremapRequest, bytes_to_pages_checked, extract_munmap_bind_flushes, page_align_up,
};

/// Brings the pages of `[start, end)` back in step with the caller's address space
/// (`docs/arch.md` §6.2): mapped pages get their mapping's protection, unmapped ones are
/// discarded.
pub(super) fn mirror(ctx: &mut SyscallCtx<'_>, start: u64, end: u64) -> Result<(), Errno> {
    let proc = ctx.kernel.active_proc()?;
    proc.mm.mirror_range(ctx.mem, start, end)
}

/// Backs a planned mapping of `[start, start + len)` with pages that hold `content` at their
/// start and zeros after it, with the access `perm`.
///
/// Whatever the range held is discarded first, so a mapping never shows what an earlier one
/// left behind. A mapping without content and without access needs no page at all.
pub(super) fn back_new_mapping(
    mem: &mut dyn GuestMem,
    start: u64,
    len: u64,
    perm: PagePerm,
    content: Option<&[u8]>,
) -> Result<(), Errno> {
    mem.discard_pages(start, len)?;
    if let Some(bytes) = content {
        mem.protect_pages(start, len, PagePerm::RW)?;
        mem.copy_out(start, bytes)?;
    }
    mem.protect_pages(start, len, perm)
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
/// policy, updates and coalesces VMAs in [`crate::mm::AddressSpace`], and gives the pages the
/// new protection. Pages set to `PROT_NONE` keep what they hold.
pub fn sys_mprotect(ctx: &mut SyscallCtx<'_>, addr: u64, len: u64, prot: i32) -> SyscallOutcome {
    let res = ctx
        .kernel
        .active_proc_mut()
        .and_then(|p| p.mm.mprotect(addr, len, prot));
    if let Err(e) = res {
        return SyscallOutcome::err(e);
    }
    let end = page_align_up(len).map_or(u64::MAX, |l| addr.saturating_add(l));
    // If the host cannot grant the access, the pages are left with less than the mapping
    // allows: a later touch faults, which is the safe way round.
    SyscallOutcome::from_result(mirror(ctx, addr, end).map(|()| 0).map_err(|_| Errno::Enomem))
}

/// `SYS_madvise` (`nr = 233`) — validates advice and VMA coverage, records VMA flags
/// (`MADV_DONTFORK`, `MADV_WIPEONFORK`, access hints), and on `MADV_DONTNEED` gives the pages of
/// private anonymous mappings back to the host, whatever their protection. They read as zeros
/// afterwards.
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
        let z_end = z_start.saturating_add(z_len).min(ctx.mem.mem_len());
        if z_end <= z_start {
            continue;
        }
        let dropped = ctx.mem.discard_pages(z_start, z_end.saturating_sub(z_start));
        if let Err(e) = dropped.and_then(|()| mirror(ctx, z_start, z_end)) {
            return SyscallOutcome::err(e);
        }
    }
    SyscallOutcome::ok(0)
}

/// Moves the content of a mapping that `mremap` relocates, before the address space changes.
///
/// The move is the kernel's, so the guest's protection does not apply to it: the source is
/// made readable and the destination writable for the copy. [`mirror`] then gives both ranges
/// the protection the address space ends up with.
fn move_mapping_content(mem: &mut dyn GuestMem, plan: &MremapPlan) -> Result<(), Errno> {
    back_new_mapping(mem, plan.new_start, plan.new_len, PagePerm::RW, None)?;
    if PagePerm::from(plan.new_vma.prot) == PagePerm::NONE {
        mem.protect_pages(plan.old_start, plan.old_len, PagePerm::RO)?;
    }
    mem.copy_within(plan.old_start, plan.new_start, plan.copy_len)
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

    let (old_start, old_end) = (plan.old_start, plan.old_start.saturating_add(plan.old_len));
    let (new_start, new_end) = (plan.new_start, plan.new_start.saturating_add(plan.new_len));
    if let Err(out) = ensure_flat_capacity(ctx, new_end) {
        return out;
    }

    let moves = new_start != old_start;
    if moves {
        if let Err(e) = move_mapping_content(ctx.mem, &plan) {
            // Nothing has changed in the address space: put both ranges back as it has them.
            let _ = mirror(ctx, new_start, new_end);
            let _ = mirror(ctx, old_start, old_end);
            return SyscallOutcome::err(e);
        }
    }

    let replace_target = plan.replace_target;
    // `MREMAP_DONTUNMAP` keeps the old range mapped but empty.
    let empties_old = moves && !plan.remove_old;
    let (ret_addr, shrink_flushes) = match ctx.kernel.active_proc_mut() {
        Ok(p) => p.mm.commit_mremap(plan),
        Err(e) => return SyscallOutcome::err(e),
    };
    if replace_target {
        ctx.kernel
            .fs_async
            .trim_munmap_flushes_for_pid(pid, new_start, new_end, new_start, new_end);
    }
    if !shrink_flushes.is_empty() {
        let _ = extract_munmap_bind_flushes(ctx.kernel, ctx.mem, shrink_flushes);
    }
    if empties_old {
        let _ = ctx.mem.discard_pages(old_start, old_end.saturating_sub(old_start));
    }
    // The old range covers an in-place shrink (its tail is discarded); the new range covers an
    // in-place growth (its tail gets pages) and the target of a move.
    let old_res = mirror(ctx, old_start, old_end);
    if let Err(e) = old_res.and(mirror(ctx, new_start, new_end)) {
        return SyscallOutcome::err(e);
    }
    SyscallOutcome::ok(i64::try_from(ret_addr).unwrap_or(0))
}

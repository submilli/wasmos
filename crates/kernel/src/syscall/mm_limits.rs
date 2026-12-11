//! `RLIMIT_AS` and `RLIMIT_DATA`: what a process lets itself map (`docs/arch.md` §6.5).
//!
//! Both are unlimited by default, and then nothing here runs. `RLIMIT_AS` bounds the bytes of
//! all mappings, reservations included; `RLIMIT_DATA` those of private writable ones, the
//! heap among them, as Linux has counted it since 4.7. A request that would pass either is
//! `ENOMEM`. Neither is the OS's memory limit: that is the budget, on what is committed.

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    MAP_FIXED, MAP_SHARED, MAP_SHARED_VALIDATE, MAP_TYPE, PROT_WRITE, RLIMIT_AS, RLIMIT_DATA,
};

use crate::mm::{AddressSpace, Vma, VmaBacking, VmaSharing, page_align_up};
use crate::rlimit::RLIM_INFINITY;
use crate::syscall::seam::SyscallCtx;

/// Whether a mapping counts toward `RLIMIT_DATA`: private, writable, and the process's own.
fn is_data(vma: &Vma) -> bool {
    vma.sharing == VmaSharing::Private
        && vma.prot.contains_write()
        && !matches!(vma.backing, VmaBacking::Kernel(_))
}

/// The bytes mapped in `[start, end)`, all of them and those that are data.
fn mapped_in(mm: &AddressSpace, start: u64, end: u64) -> (u64, u64) {
    let (mut all, mut data) = (0_u64, 0_u64);
    for vma in mm.vmas.range(..end).map(|(_, v)| v) {
        let overlap = vma.end().min(end).saturating_sub(vma.start.max(start));
        all = all.saturating_add(overlap);
        if is_data(vma) {
            data = data.saturating_add(overlap);
        }
    }
    (all, data)
}

/// `ENOMEM` if `bytes` more of mappings, `replaced` of which take the place of existing ones,
/// would pass a limit of the calling process. `data` says the new bytes are data.
fn check(
    ctx: &SyscallCtx<'_>,
    bytes: u64,
    data: bool,
    replaced: impl FnOnce(&AddressSpace) -> (u64, u64),
) -> Result<(), Errno> {
    let p = ctx.kernel.active_proc()?;
    let (as_limit, data_limit) = (p.rlimits.soft(RLIMIT_AS), p.rlimits.soft(RLIMIT_DATA));
    if as_limit == RLIM_INFINITY && data_limit == RLIM_INFINITY {
        return Ok(());
    }
    let (all, all_data) = mapped_in(&p.mm, 0, u64::MAX);
    let (gone, gone_data) = replaced(&p.mm);
    if all.saturating_sub(gone).saturating_add(bytes) > as_limit {
        return Err(Errno::Enomem);
    }
    if data && all_data.saturating_sub(gone_data).saturating_add(bytes) > data_limit {
        return Err(Errno::Enomem);
    }
    Ok(())
}

/// Whether the calling process may `mmap` `len` bytes with `prot` and `flags` at `addr`.
pub(super) fn may_map(
    ctx: &SyscallCtx<'_>,
    addr: u64,
    len: u64,
    prot: i32,
    flags: i32,
) -> Result<(), Errno> {
    let len = page_align_up(len).ok_or(Errno::Enomem)?;
    let shared = matches!(flags & MAP_TYPE, MAP_SHARED | MAP_SHARED_VALIDATE);
    let data = !shared && (prot & PROT_WRITE) != 0;
    check(ctx, len, data, |mm| {
        if (flags & MAP_FIXED) == 0 {
            return (0, 0);
        }
        mapped_in(mm, addr, addr.saturating_add(len))
    })
}

/// Whether the calling process may grow its heap by `bytes`.
pub(super) fn may_grow_heap(ctx: &SyscallCtx<'_>, bytes: u64) -> Result<(), Errno> {
    check(ctx, bytes, true, |_| (0, 0))
}

/// Whether the calling process may `mremap` the mapping at `old_addr` from `old_size` bytes
/// to `new_size`.
pub(super) fn may_remap(
    ctx: &SyscallCtx<'_>,
    old_addr: u64,
    old_size: u64,
    new_size: u64,
) -> Result<(), Errno> {
    let Some(more) = new_size.checked_sub(old_size).filter(|&more| more > 0) else {
        return Ok(());
    };
    let data = ctx.kernel.active_proc()?.mm.vma_at(old_addr).is_some_and(is_data);
    check(ctx, more, data, |_| (0, 0))
}

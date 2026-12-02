//! The memory of a forked child (`docs/arch.md` §6.2, §7.1; `docs/arch-plan.md` M3-04).
//!
//! A process memory is sparse: only pages the address space maps are backed, and only those
//! with access can be read. The child is therefore built from what the parent **holds**, page
//! run by page run, and never by reading the parent's memory end to end:
//!
//! 1. [`back_child_memory`] backs, in the child, every page the parent holds. The pages are
//!    read-write for now, so instantiating the image in the child can write its data.
//! 2. [`copy_parent_memory`] copies the parent's content over them, including pages the parent
//!    has set to `PROT_NONE`, which still hold their content.
//! 3. [`finish_child_memory`] empties `MADV_WIPEONFORK` ranges and gives every page the
//!    protection of its mapping in the child's address space. Pages of mappings the child does
//!    not inherit go back to the host.

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_hostmem::Access;
use wasmos_kernel::mem::{GuestMem, PagePerm};
use wasmos_kernel::mm::AddressSpace;
use wasmtime::{Memory, Store};

use crate::error::{GuestFault, KernelBug};
use crate::fault::VmResult;
use crate::guest_mem::{GuestView, ProcMem, committed_runs};
use crate::memory::WASM_PAGE_SIZE;
use crate::state::StoreData;

/// One run of pages the parent holds: `(address, length, the parent's access)`.
pub(super) type HeldRun = (u64, u64, Access);

fn copy_failed(_: Errno) -> GuestFault {
    GuestFault::invalid_binary(Errno::Efault, "fork page copy failed")
}

/// The parent's memory, which stays untouched except for access the copy takes and gives back.
pub(super) fn parent_view(store: &Store<StoreData>, mem: Memory) -> Result<GuestView<'_>, KernelBug> {
    GuestView::new(store, mem).ok_or(KernelBug::Invariant(
        "fork parent memory is not the hostmem reservation of its Store",
    ))
}

/// Backs in the child every page the parent holds, read-write and zero-filled, and returns the
/// runs to copy.
pub(super) fn back_child_memory(
    parent: &GuestView<'_>,
    child_store: &mut Store<StoreData>,
    child_mem: Memory,
) -> VmResult<Vec<HeldRun>> {
    let runs = committed_runs(parent.pages(), WASM_PAGE_SIZE, parent.len());
    let mut child = ProcMem::new(child_store, child_mem)?;
    for &(addr, len, _) in &runs {
        child
            .protect_pages(addr, len, PagePerm::RW)
            .map_err(|_| GuestFault::oom("the host could not back the forked child"))?;
    }
    Ok(runs)
}

/// Copies the pages of one run. A page of zeros is not written, so it costs the child no
/// memory, unless instantiating the child's image may have written to it.
fn copy_run(
    parent: &GuestView<'_>,
    child: &mut ProcMem<'_>,
    (addr, len): (u64, u64),
    may_be_touched_by_instantiation: &impl Fn(u64) -> bool,
) -> Result<(), Errno> {
    let mut page_addr = addr;
    let end = addr.saturating_add(len);
    while page_addr < end {
        let start = usize::try_from(page_addr).map_err(|_| Errno::Efault)?;
        let page_end = usize::try_from(page_addr.saturating_add(WASM_PAGE_SIZE))
            .map_err(|_| Errno::Efault)?;
        let src = parent.bytes(start, page_end).ok_or(Errno::Efault)?;
        if src.iter().any(|&b| b != 0) {
            child.write_bytes(page_addr, src)?;
        } else if may_be_touched_by_instantiation(page_addr / WASM_PAGE_SIZE)
            && !child.is_zero(page_addr, WASM_PAGE_SIZE)?
        {
            child.zero_range(page_addr, WASM_PAGE_SIZE)?;
        }
        page_addr = page_addr.saturating_add(WASM_PAGE_SIZE);
    }
    Ok(())
}

/// Copies the content of `runs` from the parent to the child, after the child's image has been
/// instantiated. `may_be_touched_by_instantiation(page)` says whether instantiation may have
/// written to that page of the child.
pub(super) fn copy_parent_memory(
    parent: &GuestView<'_>,
    runs: &[HeldRun],
    child_store: &mut Store<StoreData>,
    child_mem: Memory,
    may_be_touched_by_instantiation: impl Fn(u64) -> bool,
) -> VmResult<()> {
    let mut child = ProcMem::new(child_store, child_mem)?;
    for &(addr, len, access) in runs {
        parent
            .with_readable(addr, len, access, |parent| {
                copy_run(parent, &mut child, (addr, len), &may_be_touched_by_instantiation)
            })
            .and_then(|copied| copied)
            .map_err(copy_failed)?;
    }
    Ok(())
}

/// Empties the `MADV_WIPEONFORK` ranges and mirrors the child's address space into its pages.
pub(super) fn finish_child_memory(
    child_store: &mut Store<StoreData>,
    child_mem: Memory,
    child_mm: &AddressSpace,
    wipe_ranges: &[(u64, u64)],
) -> VmResult<()> {
    let mut child = ProcMem::new(child_store, child_mem)?;
    for &(start, len) in wipe_ranges {
        let end = start.saturating_add(len).min(child.mem_len());
        if end > start {
            child
                .discard_pages(start, end.saturating_sub(start))
                .map_err(copy_failed)?;
        }
    }
    child_mm
        .mirror_all(&mut child)
        .map_err(|_| GuestFault::oom("the host could not protect the forked child"))?;
    Ok(())
}

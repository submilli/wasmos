//! VMA-by-VMA memory cloning for a forked child (`docs/arch.md` §6.2, §7.1;
//! `docs/arch-plan.md` M3-04, M3-06).
//!
//! A process memory is a sparse `TASK_SIZE` reservation owned by the kernel. Rather than scanning
//! linear memory end to end, the child is built strictly from the VMA plan produced by
//! [`wasmos_kernel::mm::AddressSpace::clone_for_fork`]:
//!
//! 1. [`back_child_private_vmas`] backs only `copy_vmas` (committed private-page VMAs) read-write
//!    and zero-filled so module instantiation can run safely. `MADV_DONTFORK`, `MADV_WIPEONFORK`,
//!    uncommitted `PROT_NONE`, dead sibling regions, parent `unmapping` ranges, and `SharedObject`
//!    VMAs are never backed here.
//! 2. [`copy_private_vmas`] copies each VMA in `copy_vmas` from the parent, including committed
//!    `PROT_NONE` VMAs (temporarily toggling read access on the parent's pages while holding the
//!    parent's `Store`). All-zero pages stay untouched unless instantiation may have written them.
//! 3. [`finish_child_memory`] commits the null page (`AddressSpace::null_page`), narrows each copied VMA
//!    from temporary `RW` to its real `vma.prot`, and commits fresh zero-filled pages directly at
//!    `vma.prot` for each committed `MADV_WIPEONFORK` VMA (`zero_vmas`). Empty gaps are already
//!    uncommitted and require zero host calls.

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_kernel::mem::{GuestMem, PagePerm};
use wasmos_kernel::mm::{ForkCopyVma, ForkSharedObjectVma, ForkZeroVma};
#[cfg(doc)]
use wasmos_kernel::mm::AddressSpace;
use wasmtime::{Memory, Store};

use crate::error::{GuestFault, KernelBug};
use crate::fault::VmResult;
use crate::guest_mem::{GuestView, ProcMem, committed_runs};
use crate::memory::WASM_PAGE_SIZE;
use crate::state::StoreData;

fn copy_failed(err: Errno) -> GuestFault {
    if err == Errno::Enomem {
        GuestFault::oom("the host could not copy a forked mapping")
    } else {
        GuestFault::invalid_binary(err, "fork page copy failed")
    }
}

/// The parent's memory, which stays untouched except for access the copy takes and gives back.
pub(super) fn parent_view(
    store: &Store<StoreData>,
    mem: Memory,
) -> Result<GuestView<'_>, KernelBug> {
    GuestView::new(store, mem).ok_or(KernelBug::Invariant(
        "fork parent memory is not the hostmem reservation of its Store",
    ))
}

/// Backs in the child only the private VMAs in `copy_vmas`, read-write and zero-filled, before
/// instantiating the child's Wasm module(s).
pub(super) fn back_child_private_vmas(
    copy_vmas: &[ForkCopyVma],
    child_store: &mut Store<StoreData>,
    child_mem: Memory,
) -> VmResult<()> {
    let mut child = ProcMem::new(child_store, child_mem)?;
    for vma in copy_vmas {
        child
            .protect_pages(vma.start, vma.len, PagePerm::RW)
            .map_err(|_| GuestFault::oom("the host could not back the forked child"))?;
    }
    Ok(())
}

/// Copies the pages of one committed run inside a private VMA. A page of zeros is not written, so
/// it costs the child no resident memory, unless instantiating the child's image may have written
/// to it.
fn copy_run(
    parent: &GuestView<'_>,
    child: &mut ProcMem<'_>,
    (addr, len): (u64, u64),
    may_be_touched_by_instantiation: &impl Fn(u64) -> bool,
) -> Result<(), Errno> {
    let mut chunk = [0_u8; 4096];
    let step = u64::try_from(chunk.len()).unwrap_or(4096);
    let mut page_addr = addr;
    let end = addr.saturating_add(len);
    while page_addr < end {
        if !parent.is_zero(page_addr, WASM_PAGE_SIZE)? {
            let mut off = 0_u64;
            while off < WASM_PAGE_SIZE {
                let at = page_addr.saturating_add(off);
                parent.read_into(at, &mut chunk)?;
                child.write_bytes(at, &chunk)?;
                off = off.saturating_add(step);
            }
        } else if may_be_touched_by_instantiation(page_addr / WASM_PAGE_SIZE)
            && !child.is_zero(page_addr, WASM_PAGE_SIZE)?
        {
            child.zero_range(page_addr, WASM_PAGE_SIZE)?;
        }
        page_addr = page_addr.saturating_add(WASM_PAGE_SIZE);
    }
    Ok(())
}

/// Copies the committed parent pages for each private VMA in `copy_vmas`, after the child's image
/// has been instantiated. `may_be_touched_by_instantiation(page)` says whether instantiation may
/// have written to that page of the child.
pub(super) fn copy_private_vmas(
    parent: &GuestView<'_>,
    copy_vmas: &[ForkCopyVma],
    child_store: &mut Store<StoreData>,
    child_mem: Memory,
    may_be_touched_by_instantiation: impl Fn(u64) -> bool,
) -> VmResult<()> {
    let mut child = ProcMem::new(child_store, child_mem)?;
    let mem_len = parent.len();
    for vma in copy_vmas {
        let vma_end = vma.start.saturating_add(vma.len).min(mem_len);
        if vma_end <= vma.start {
            continue;
        }
        let runs = committed_runs(parent.pages(), vma.start, vma_end);
        for (addr, len, access) in runs {
            parent
                .with_readable(addr, len, access, |parent| {
                    copy_run(
                        parent,
                        &mut child,
                        (addr, len),
                        &may_be_touched_by_instantiation,
                    )
                })
                .and_then(|copied| copied)
                .map_err(copy_failed)?;
        }
    }
    Ok(())
}

/// Applies final page protections to the freshly built child reservation:
/// - commits the null page at `null_page`, the child's [`AddressSpace::null_page`], when
///   non-`NONE`,
/// - narrows non-`RW` copied VMAs to their exact `vma.prot` (preserving content for `PROT_NONE`),
/// - commits fresh zero-filled pages directly at `vma.prot` for each `MADV_WIPEONFORK` VMA in
///   `zero_vmas`,
/// - aliases each shared-object VMA in `shared_objects` at the same address and protection
///   without copying (`docs/arch.md` §7.1, §11.4; `docs/arch-plan.md` M6-03).
pub(super) fn finish_child_memory(
    child_store: &mut Store<StoreData>,
    child_mem: Memory,
    null_page: PagePerm,
    copy_vmas: &[ForkCopyVma],
    zero_vmas: &[ForkZeroVma],
    shared_objects: &[ForkSharedObjectVma],
) -> VmResult<()> {
    let mut child = ProcMem::new(child_store, child_mem)?;
    let protect_failed = |_| GuestFault::oom("the host could not protect the forked child");
    if null_page != PagePerm::NONE {
        child
            .protect_pages(0, WASM_PAGE_SIZE, null_page)
            .map_err(protect_failed)?;
    }
    for vma in copy_vmas {
        let perm = PagePerm::from(vma.prot);
        if perm != PagePerm::RW {
            child
                .protect_pages(vma.start, vma.len, perm)
                .map_err(protect_failed)?;
        }
    }
    for vma in zero_vmas {
        let perm = PagePerm::from(vma.prot);
        child
            .protect_pages(vma.start, vma.len, perm)
            .map_err(protect_failed)?;
    }
    for vma in shared_objects {
        let perm = PagePerm::from(vma.prot);
        child
            .map_shared_pages(vma.start, vma.len, &vma.object, vma.object_offset, perm)
            .map_err(|_| GuestFault::oom("the host could not alias a shared mapping in the forked child"))?;
    }
    Ok(())
}

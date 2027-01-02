//! Per-process linear memory allocation on `hostmem` reservations, kernel-block helpers, the
//! kernel-owned regions of an address space, and the locked [`Os`] + [`ProcMem`] adapter.
//!
//! Nothing here touches guest memory except through [`ProcMem`], which checks every access
//! against the page protection the address space is mirrored into (`docs/arch.md` §6.2).

#![forbid(unsafe_code)]

use wasmos_abi::{DEFAULT_FORK_FRAME_BUF_BYTES, Errno, PAGE_SHIFT, PAGE_SIZE, kernel_block};
use wasmos_kernel::budget::{ChargeError, VMA_METADATA_BYTES};
use wasmos_kernel::mem::{GuestMem, PagePerm};
use wasmos_kernel::mm::{AddressSpace, InitialRegion, KernelVmaKind, MmChargeError, VmaProt};
use wasmos_kernel::oom::OomDiagnosis;
use wasmos_kernel::state::KernelState;
use wasmos_hostmem::HostMemError;
use std::sync::Arc;

use wasmos_wasm_engine::{Error as EngineError, Memory, MemoryType};

use crate::admission::format_bytes;
use crate::error::{GuestFault, KernelBug};
use crate::fault::{VmError, VmResult, classify_resource_error};
use crate::guest_mem::ProcMem;
use crate::os::Os;
use crate::proc_store::{Cx, Store};

pub(crate) const WASM_PAGE_SIZE: u64 = PAGE_SIZE;
pub(crate) const WASM_PAGE_SHIFT: u32 = PAGE_SHIFT;
pub(crate) const FORK_FRAME_BUF_BYTES: u64 = DEFAULT_FORK_FRAME_BUF_BYTES;

#[must_use]
pub(crate) const fn align_up_pow2(val: u64, align: u64) -> u64 {
    let eff = if align == 0 { 1 } else { align };
    let mask = eff.saturating_sub(1);
    val.saturating_add(mask) & !mask
}

#[must_use]
pub(crate) const fn bytes_to_pages(bytes: u64) -> u64 {
    align_up_pow2(bytes, WASM_PAGE_SIZE) >> WASM_PAGE_SHIFT
}

/// Writes `bytes` at `addr` in the process memory `mem`, as the kernel: `EFAULT` unless every
/// page of the range is mapped writable.
pub(crate) fn write_guest(
    store: &Store,
    mem: Memory,
    addr: u64,
    bytes: &[u8],
) -> Result<(), Errno> {
    ProcMem::new(store, mem)
        .map_err(|_| Errno::Efault)?
        .write_bytes(addr, bytes)
}

/// Initializes a newly allocated thread kernel block (`docs/abi.md` §6): `state = RUNNING` and
/// `frame_buf_{start,end,top} = 0` until the thread's first `fork` (M3-07).
pub(crate) fn init_kernel_block_at(
    store: &Store,
    mem: Memory,
    kb_addr: u64,
) -> Result<(), GuestFault> {
    let init = kernel_block::KernelBlock {
        state: kernel_block::STATE_RUNNING,
        signal_pending: 0,
        frame_buf_start: 0,
        frame_buf_end: 0,
        frame_buf_top: 0,
        fork_result: 0,
        sig_depth: 0,
    }
    .encode();
    write_guest(store, mem, kb_addr, &init)
        .map_err(|_| GuestFault::invalid_binary(Errno::Efault, "kernel block address out of bounds"))
}

pub(crate) fn set_rewind_result(
    store: &Store,
    mem: Memory,
    kb_addr: u64,
    res: i64,
) -> Result<(), GuestFault> {
    let efault = |_| GuestFault::invalid_binary(Errno::Efault, "fork rewind kernel block out of bounds");
    let state_addr = kb_addr.saturating_add(kernel_block::STATE_OFFSET);
    let res_addr = kb_addr.saturating_add(kernel_block::FORK_RESULT_OFFSET);
    let state = kernel_block::STATE_REWINDING.to_le_bytes();
    write_guest(store, mem, state_addr, &state).map_err(efault)?;
    write_guest(store, mem, res_addr, &res.to_le_bytes()).map_err(efault)
}

/// Makes a memory of the process, which only the kernel may: the store's provider refuses
/// any other (`proc_store::ProcessMemories`).
pub(crate) fn kernel_memory_new(store: &Store, ty: MemoryType) -> Result<Memory, EngineError> {
    Memory::new(store, ty)
}

/// Grows `mem` by `delta` Wasm pages, which only the kernel may: a guest's `memory.grow` finds
/// the switch off. `None`: the memory has no room for them.
pub(crate) fn kernel_memory_grow(cx: &impl Cx, mem: Memory, delta: u64) -> Result<Option<u64>, EngineError> {
    let may_grow = cx.data().memory_may_grow();
    may_grow.store(true, std::sync::atomic::Ordering::Release);
    let res = mem.grow(cx.engine_store(), delta);
    may_grow.store(false, std::sync::atomic::Ordering::Release);
    res
}

/// Translates a [`ChargeError`] into either [`VmError::OomKill`] (under `OomPolicy::KillOs`) or
/// [`VmError::Guest`] (`GuestFault::oom`).
pub(crate) fn charge_to_vm_error(
    os: &Os,
    pid: i32,
    op: &str,
    err: ChargeError,
) -> VmError {
    match err {
        ChargeError::ExceedsLimit => {
            GuestFault::oom(format!("{op}: request exceeds OS memory limit")).into()
        }
        ChargeError::FailedLimit => {
            GuestFault::oom(format!("{op}: OS memory budget exhausted")).into()
        }
        ChargeError::KillOs {
            requested,
            used,
            limit,
        } => {
            let diag = match os.lock_kernel() {
                Ok(k) => k.build_oom_diagnosis(pid, op, requested, used, limit),
                Err(_) => OomDiagnosis {
                    pid,
                    process_name: String::from("<unknown>"),
                    operation: op.to_string(),
                    requested_bytes: requested,
                    used_bytes: used,
                    limit_bytes: limit,
                    largest_consumers: Vec::new(),
                },
            };
            VmError::OomKill(Box::new(diag))
        }
    }
}

/// Translates an [`MmChargeError`] into either [`VmError::OomKill`] (under `OomPolicy::KillOs`)
/// or [`VmError::Guest`] (`GuestFault::oom`).
pub(crate) fn mm_charge_to_vm_error(
    os: &Os,
    pid: i32,
    op: &str,
    err: MmChargeError,
) -> VmError {
    match err {
        MmChargeError::VmaCap => GuestFault::oom(format!("{op}: per-OS VMA limit reached")).into(),
        MmChargeError::Budget(ce) => charge_to_vm_error(os, pid, op, ce),
    }
}

/// Allocates the process's `memory64` inside its dedicated `Store` (`docs/arch.md` §3.3, §6.1,
/// §6.2).
///
/// The memory is a `hostmem` reservation of `TASK_SIZE` bytes whose linear-memory bound is
/// `TASK_SIZE` (nothing is charged for this bound; committed pages are charged by
/// [`AddressSpace`]). **None** of the pages is accessible initially: the caller maps what the
/// address space will contain. The reservation is unmapped when the owning `Store` drops on
/// process exit or `execve`.
pub(crate) fn allocate_process_memory(
    store: &Store,
    init_pages: u64,
) -> VmResult<Memory> {
    let min_pages = init_pages.max(1);
    let task_size = store.data().os().task_size();
    let Some(init_bytes) = min_pages.checked_mul(WASM_PAGE_SIZE) else {
        return Err(GuestFault::oom("process initial memory size overflows u64").into());
    };
    if init_bytes > task_size {
        return Err(GuestFault::oom(format!(
            "process initial memory ({init_bytes} bytes) exceeds task_size ({task_size} bytes)"
        ))
        .into());
    }
    let task_pages = (task_size >> WASM_PAGE_SHIFT).max(min_pages);
    let mem = kernel_memory_new(store, MemoryType::new64(task_pages, None))
        .map_err(|err| classify_process_memory_error(err, task_size))?;
    // The engine takes the memory from the store's provider, as one reservation of
    // `TASK_SIZE`: the only one the store has.
    let reservations = store.reservations();
    let [reservation] = reservations.as_slice() else {
        return Err(KernelBug::Invariant("a process's store has another memory than the process memory").into());
    };
    let reservation = Arc::clone(reservation);
    let spans_task_size = u64::try_from(reservation.size()).is_ok_and(|size| size == task_size)
        && u64::try_from(reservation.page_size()).is_ok_and(|page| page == WASM_PAGE_SIZE);
    if !spans_task_size {
        return Err(KernelBug::Invariant("process reservation does not span TASK_SIZE").into());
    }
    if reservation.committed_bytes() != 0 {
        return Err(KernelBug::Invariant("the engine committed pages of a process memory").into());
    }
    // The page below the memory is the one native code reads at its safepoints
    // (`crate::safepoint`): without it that code would read what is not the process's.
    if reservation.guard_before() < wasmos_hostmem::host_page_size() {
        return Err(KernelBug::Invariant("a process memory has no guard before it").into());
    }
    if !store.data().set_address_space(mem, reservation) {
        return Err(KernelBug::Invariant("a process's store was given a second process memory").into());
    }
    Ok(mem)
}

/// Distinguishes a failed host virtual address-space reservation from an OS memory-budget error
/// (`SUB-2945`). Both map to `ENOMEM` when a guest calls `fork` or `posix_spawn`, while an error
/// surfacing from [`Os::start`] names the host process's address space instead of the OS limit.
pub(crate) fn classify_process_memory_error(err: EngineError, task_size: u64) -> VmError {
    // What the host refused, if the provider says it was the host.
    let refused = match &err {
        EngineError::Resource(io) => io.get_ref().and_then(|inner| inner.downcast_ref::<HostMemError>()),
        _ => None,
    };
    if let Some(HostMemError::Host { op: "reserve", source }) = refused {
        return VmError::Guest(GuestFault::address_space_exhausted(format!(
            "failed to reserve {} of host virtual address space for a guest process ({source}); \
             lower `HostConfig::task_size` (`--task-size`) or run another host process",
            format_bytes(task_size),
        )));
    }
    classify_resource_error(err)
}

/// [`allocate_process_memory`] for a new image: every page of `[PAGE_SIZE, init_pages * PAGE_SIZE)`
/// is mapped read-write and zero-filled, so the loader can lay the image out. Once the address
/// space of the image exists, [`wasmos_kernel::mm::AddressSpace::mirror_all`] gives each page the
/// protection of its mapping and unmaps the rest. Page 0 is never mapped.
pub(crate) fn allocate_image_memory(
    store: &Store,
    init_pages: u64,
) -> VmResult<Memory> {
    let mem = allocate_process_memory(store, init_pages)?;
    let mut guest_mem = ProcMem::new(store, mem)?;
    let image_end = init_pages
        .max(1)
        .saturating_mul(WASM_PAGE_SIZE)
        .min(guest_mem.mem_len());
    let image_bytes = image_end.saturating_sub(WASM_PAGE_SIZE);
    if image_bytes > 0 {
        guest_mem
            .protect_pages(WASM_PAGE_SIZE, image_bytes, PagePerm::RW)
            .map_err(|_| GuestFault::oom("the host could not back the process image"))?;
    }
    Ok(mem)
}

/// Ends the loading of an image: gives every page the protection of its mapping in `mm`, the
/// address space the image starts with, and unmaps what no mapping covers.
pub(crate) fn protect_image(
    store: &Store,
    mem: Memory,
    mm: &AddressSpace,
) -> VmResult<()> {
    mm.mirror_all(&mut ProcMem::new(store, mem)?)
        .map_err(|_| GuestFault::oom("the host could not protect the process image"))?;
    Ok(())
}

/// Host-side view of one process address space (`docs/arch.md` §6.1, §6.2; `docs/arch-plan.md`
/// M3-02).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddressSpaceStats {
    /// Bytes of host address space reserved for the process: its `TASK_SIZE`.
    pub reserved_bytes: u64,
    /// Bytes of the reservation that are committed (private pages). Everything else is inaccessible
    /// or mapped to a shared object ([`Self::shared_bytes`]).
    pub committed_bytes: u64,
    /// Bytes of the reservation currently aliasing a shared memory object (`docs/arch.md` §11.1).
    pub shared_bytes: u64,
    /// Granule of commit and protection: the 64 KiB guest page.
    pub page_bytes: u64,
    /// Bytes kept inaccessible on each side of the reservation.
    pub guard_bytes: u64,
}

impl Os {
    /// Returns the `hostmem` reservation behind `pid`'s linear memory, or `None` if `pid` has no
    /// live `ProcessVm`.
    #[must_use]
    pub fn process_address_space(&self, pid: i32) -> Option<AddressSpaceStats> {
        let reservation = self.process_reservation(pid)?;
        let bytes = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
        Some(AddressSpaceStats {
            reserved_bytes: bytes(reservation.size()),
            committed_bytes: bytes(reservation.committed_bytes()),
            shared_bytes: bytes(reservation.shared_bytes()),
            page_bytes: bytes(reservation.page_size()),
            guard_bytes: bytes(reservation.guard_before().min(reservation.guard_after())),
        })
    }

    /// Whether the guest may execute every byte of `[addr, addr + len)` in `pid`'s memory, as
    /// the permission table records it (`docs/arch.md` §8.1), or `None` if `pid` has no live
    /// `ProcessVm`.
    #[must_use]
    pub fn process_executable(&self, pid: i32, addr: u64, len: u64) -> Option<bool> {
        let reservation = self.process_reservation(pid)?;
        let (Ok(addr), Ok(len)) = (usize::try_from(addr), usize::try_from(len)) else {
            return Some(false);
        };
        Some(reservation.check_exec(addr, len).is_ok())
    }
}

/// Runs a synchronous closure under `os`'s kernel lock with [`ProcMem`] over `mem`.
pub(crate) fn with_os_kernel_and_mem<R>(
    os: &Os,
    store: &Store,
    mem: Memory,
    f: impl FnOnce(&mut KernelState, &mut ProcMem<'_>) -> R,
) -> Result<R, KernelBug> {
    let mut guest_mem = ProcMem::new(store, mem)?;
    let mut kernel = os.lock_kernel()?;
    Ok(f(&mut kernel, &mut guest_mem))
}

/// Allocates a 64 KiB-aligned kernel-owned VMA (`KernelBlock` / `Dylink`) inside process `pid`'s
/// [`wasmos_kernel::mm::AddressSpace`] and backs it with zero-filled read-write pages, growing
/// flat linear memory only if the chosen placement exceeds the current extent.
pub(crate) fn alloc_kernel_vma(
    os: &Os,
    store: &Store,
    mem: Memory,
    pid: i32,
    bytes: u64,
    kind: KernelVmaKind,
) -> VmResult<(u64, u64)> {
    let (base, aligned, resv) = {
        let k = os.lock_kernel()?;
        let p = k
            .processes
            .get(&pid)
            .ok_or(KernelBug::Invariant("missing process during kernel VMA alloc"))?;
        let (base, aligned) = p
            .mm
            .plan_kernel_region(bytes)
            .map_err(|_| GuestFault::oom("address space exhausted for kernel region"))?;
        let charge = aligned.saturating_add(VMA_METADATA_BYTES);
        let resv = match p.mm.reserve_delta(1, charge, charge) {
            Ok(r) => r,
            Err(err) => {
                drop(k);
                return Err(mm_charge_to_vm_error(os, pid, "kernel_vma", err));
            }
        };
        (base, aligned, resv)
    };
    let needed_end = base
        .checked_add(aligned)
        .ok_or_else(|| GuestFault::oom("kernel VMA end overflow"))?;
    let cur_bytes = mem.size(store).map_err(KernelBug::Engine)?.saturating_mul(WASM_PAGE_SIZE);
    if needed_end > cur_bytes {
        let delta_pages = bytes_to_pages(needed_end.saturating_sub(cur_bytes));
        kernel_memory_grow(store, mem, delta_pages)
            .map_err(classify_resource_error)?
            .ok_or_else(|| GuestFault::oom("the process memory has no room for a kernel region"))?;
    }
    // Pages first, mapping second: a region the address space lists is always backed.
    let mut guest_mem = ProcMem::new(store, mem)?;
    guest_mem
        .discard_pages(base, aligned)
        .and_then(|()| guest_mem.protect_pages(base, aligned, PagePerm::RW))
        .map_err(|_| GuestFault::oom("the host could not back a kernel region"))?;
    let committed = {
        let mut k = os.lock_kernel()?;
        k.processes.get_mut(&pid).map_or(Ok(()), |p| {
            let res = p.mm.commit_kernel_region(base, aligned, kind);
            if res.is_ok() {
                p.mm.absorb_and_reconcile(resv);
            }
            res
        })
    };
    if committed.is_err() {
        let _ = guest_mem.discard_pages(base, aligned);
        return Err(GuestFault::oom("kernel VMA commit failed").into());
    }
    Ok((base, aligned))
}

/// Frees a kernel-owned VMA of process `pid` and gives its pages back to the host.
pub(crate) fn free_kernel_vma(
    os: &Os,
    store: &Store,
    mem: Memory,
    pid: i32,
    base: u64,
    len: u64,
) -> Result<(), KernelBug> {
    with_os_kernel_and_mem(os, store, mem, |kernel, guest_mem| {
        if let Some(p) = kernel.processes.get_mut(&pid) {
            p.mm.free_kernel_region(base, len);
            let _ = p.mm.mirror_range(guest_mem, base, base.saturating_add(len));
            p.mm.reconcile_release();
        }
    })
}

/// Builds the standard initial `[Image, Aux, KernelBlock]` VMA descriptors for a newly loaded
/// static or dynamic process image (`docs/abi.md` §3).
///
/// `stack_guard` is a page inside the image that stays unmapped: the guard below the main stack
/// of a dynamic image. A static image needs none, because its stack starts at 64 KiB and so
/// overflows into the null page.
#[must_use]
pub(crate) fn build_initial_image_regions(
    image_end: u64,
    stack_guard: Option<u64>,
    (aux_base, aux_bytes): (u64, u64),
    kb_start: u64,
    brk_start: u64,
) -> Vec<InitialRegion> {
    let mut regions = Vec::with_capacity(4);
    let mut image = |start: u64, end: u64| {
        if end > start {
            regions.push(InitialRegion {
                start,
                len: end.saturating_sub(start),
                prot: VmaProt::RW,
                kind: KernelVmaKind::Image,
            });
        }
    };
    match stack_guard {
        Some(guard) => {
            image(WASM_PAGE_SIZE, guard);
            image(guard.saturating_add(WASM_PAGE_SIZE), image_end);
        }
        None => image(WASM_PAGE_SIZE, image_end),
    }
    if aux_bytes > 0 {
        regions.push(InitialRegion {
            start: aux_base,
            len: aux_bytes,
            prot: VmaProt::RW,
            kind: KernelVmaKind::Aux,
        });
    }
    if brk_start > kb_start {
        regions.push(InitialRegion {
            start: kb_start,
            len: brk_start.saturating_sub(kb_start),
            prot: VmaProt::RW,
            kind: KernelVmaKind::KernelBlock,
        });
    }
    regions
}

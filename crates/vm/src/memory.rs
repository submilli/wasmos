//! Per-process linear memory allocation on `hostmem` reservations, kernel-block helpers, and
//! locked [`Os`] + [`SliceGuestMem`] adapter.

#![forbid(unsafe_code)]

use wasmos_abi::{
    DEFAULT_FORK_FRAME_BUF_BYTES, Errno, GuestAddr, PAGE_SHIFT, PAGE_SIZE, kernel_block,
};
use wasmos_kernel::mem::SliceGuestMem;
use wasmos_kernel::mm::{InitialRegion, KernelVmaKind, VmaProt};
use wasmos_kernel::state::KernelState;
use wasmtime::{AsContextMut, Memory, MemoryType, MemoryTypeBuilder, Store};

use crate::error::{GuestFault, KernelBug};
use crate::fault::{VmResult, classify_resource_error};
use crate::os::Os;
use crate::state::StoreData;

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

pub(crate) fn init_kernel_block_at(
    store: &mut Store<StoreData>,
    mem: Memory,
    kb_addr: u64,
    buf_start: u64,
    buf_end: u64,
) -> Result<(), GuestFault> {
    let init = kernel_block::KernelBlock {
        state: kernel_block::STATE_RUNNING,
        signal_pending: 0,
        frame_buf_start: buf_start,
        frame_buf_end: buf_end,
        frame_buf_top: buf_start,
        fork_result: 0,
        sig_depth: 0,
    }
    .encode();
    let efault = || GuestFault::invalid_binary(Errno::Efault, "kernel block address out of bounds");
    let off = usize::try_from(kb_addr).map_err(|_| efault())?;
    mem.write(&mut *store, off, &init).map_err(|_| efault())?;
    Ok(())
}

pub(crate) fn set_rewind_result(
    store: &mut Store<StoreData>,
    mem: Memory,
    kb_addr: u64,
    res: i64,
) -> Result<(), GuestFault> {
    let efault = || GuestFault::invalid_binary(Errno::Efault, "fork rewind kernel block out of bounds");
    let state_off = usize::try_from(kb_addr.saturating_add(kernel_block::STATE_OFFSET))
        .map_err(|_| efault())?;
    let res_off = usize::try_from(kb_addr.saturating_add(kernel_block::FORK_RESULT_OFFSET))
        .map_err(|_| efault())?;
    mem.write(
        &mut *store,
        state_off,
        &kernel_block::STATE_REWINDING.to_le_bytes(),
    )
    .map_err(|_| efault())?;
    mem.write(&mut *store, res_off, &res.to_le_bytes())
        .map_err(|_| efault())?;
    Ok(())
}

pub(crate) fn kernel_memory_new(
    store: &mut Store<StoreData>,
    ty: MemoryType,
) -> wasmtime::Result<Memory> {
    store.data_mut().limiter_mut().allow_memory_grow = true;
    let res = Memory::new(&mut *store, ty);
    store.data_mut().limiter_mut().allow_memory_grow = false;
    res
}

/// Synchronously grows `mem` by `delta` Wasm pages under the Store's synchronous `ResourceLimiter`.
pub(crate) fn kernel_memory_grow(
    mut store: impl AsContextMut<Data = StoreData>,
    mem: Memory,
    delta: u64,
) -> wasmtime::Result<u64> {
    let mut cx = store.as_context_mut();
    cx.data_mut().limiter_mut().allow_memory_grow = true;
    let res = mem.grow(&mut cx, delta);
    cx.data_mut().limiter_mut().allow_memory_grow = false;
    res
}

/// Allocates the process's `memory64` inside its dedicated `Store` (`docs/arch.md` §3.3, §6.1).
///
/// The memory is a `hostmem` reservation of `TASK_SIZE` bytes with only its first `init_pages`
/// committed (`docs/arch.md` §6.2). It is unmapped when the owning `Store` drops on process exit
/// or `execve`.
pub(crate) fn allocate_process_memory(
    store: &mut Store<StoreData>,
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
    let mut mem_ty = MemoryTypeBuilder::default();
    mem_ty.memory64(true);
    mem_ty.min(min_pages);
    let built_ty = mem_ty.build().map_err(classify_resource_error)?;
    let mem = kernel_memory_new(store, built_ty).map_err(classify_resource_error)?;
    // The engine must have taken the memory from `hostmem`, as one reservation of `TASK_SIZE`.
    let registry = store.data().os().host.address_spaces();
    let Some(reservation) = registry.lookup(mem.data_ptr(&*store)) else {
        return Err(KernelBug::Host(
            "process memory is not a hostmem reservation: the vendored Wasmtime lacks the \
             memory-creator change (delete vendor/ and run scripts/apply-wasmtime-patch.py)"
                .to_string(),
        )
        .into());
    };
    let spans_task_size = u64::try_from(reservation.size()).is_ok_and(|size| size == task_size)
        && u64::try_from(reservation.page_size()).is_ok_and(|page| page == WASM_PAGE_SIZE);
    if !spans_task_size {
        return Err(KernelBug::Invariant("process reservation does not span TASK_SIZE").into());
    }
    Ok(mem)
}

/// Host-side view of one process address space (`docs/arch.md` §6.1, §6.2; `docs/arch-plan.md`
/// M3-02).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddressSpaceStats {
    /// Bytes of host address space reserved for the process: its `TASK_SIZE`.
    pub reserved_bytes: u64,
    /// Bytes of the reservation that are committed. Everything else is inaccessible.
    pub committed_bytes: u64,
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
            page_bytes: bytes(reservation.page_size()),
            guard_bytes: bytes(reservation.guard_before().min(reservation.guard_after())),
        })
    }
}

/// Runs a synchronous closure under `os`'s kernel lock with [`SliceGuestMem`] over `mem`.
pub(crate) fn with_os_kernel_and_mem<R>(
    os: &Os,
    store: &mut Store<StoreData>,
    mem: Memory,
    f: impl FnOnce(&mut KernelState, &mut SliceGuestMem<'_>) -> R,
) -> Result<R, KernelBug> {
    let mut guest_mem = SliceGuestMem(mem.data_mut(store));
    let mut kernel = os.lock_kernel()?;
    Ok(f(&mut kernel, &mut guest_mem))
}

static ZERO_PAGE: [u8; 65_536] = [0_u8; 65_536];

/// Zeroes only non-zero 64 KiB pages within `[start, start + len)` of `mem`, avoiding touching
/// untouched demand-zero pages.
pub(crate) fn zero_dirty_pages(store: &mut Store<StoreData>, mem: Memory, start: u64, len: u64) {
    if len == 0 {
        return;
    }
    let total_bytes = u64::try_from(mem.data(&*store).len()).unwrap_or(0);
    let Ok(end) = GuestAddr::new(start).validate_range(len, total_bytes) else {
        return;
    };
    let mut pos = start;
    while pos < end {
        let page_rem = WASM_PAGE_SIZE.saturating_sub(pos & WASM_PAGE_SIZE.saturating_sub(1));
        let chunk_u64 = end.saturating_sub(pos).min(page_rem);
        let (Ok(chunk_len), Ok(off)) = (usize::try_from(chunk_u64), usize::try_from(pos)) else {
            return;
        };
        let is_dirty = mem
            .data(&*store)
            .get(off..off.saturating_add(chunk_len))
            .is_some_and(|s| s.iter().any(|&b| b != 0));
        if is_dirty {
            if let Some(zeros) = ZERO_PAGE.get(..chunk_len) {
                let _ = mem.write(&mut *store, off, zeros);
            }
        }
        pos = pos.saturating_add(chunk_u64);
    }
}

/// Allocates a 64 KiB-aligned kernel-owned VMA (`KernelBlock` / `Dylink`) inside process `pid`'s
/// [`wasmos_kernel::mm::AddressSpace`], growing flat linear memory only if the chosen placement
/// exceeds the current extent and zeroing reused pages.
pub(crate) fn alloc_kernel_vma(
    os: &Os,
    store: &mut Store<StoreData>,
    mem: Memory,
    pid: i32,
    bytes: u64,
    kind: KernelVmaKind,
) -> VmResult<(u64, u64)> {
    let (base, aligned) = {
        let k = os.lock_kernel()?;
        let p = k
            .processes
            .get(&pid)
            .ok_or(KernelBug::Invariant("missing process during kernel VMA alloc"))?;
        p.mm.plan_kernel_region(bytes)
            .map_err(|_| GuestFault::oom("address space exhausted for kernel region"))?
    };
    let needed_end = base
        .checked_add(aligned)
        .ok_or_else(|| GuestFault::oom("kernel VMA end overflow"))?;
    let cur_bytes = mem.size(&*store).saturating_mul(WASM_PAGE_SIZE);
    if needed_end > cur_bytes {
        let delta_pages = bytes_to_pages(needed_end.saturating_sub(cur_bytes));
        let _ = kernel_memory_grow(&mut *store, mem, delta_pages)
            .map_err(classify_resource_error)?;
    }
    let dirty_end = needed_end.min(cur_bytes);
    if dirty_end > base {
        zero_dirty_pages(&mut *store, mem, base, dirty_end.saturating_sub(base));
    }
    {
        let mut k = os.lock_kernel()?;
        if let Some(p) = k.processes.get_mut(&pid) {
            p.mm.commit_kernel_region(base, aligned, kind)
                .map_err(|_| GuestFault::oom("kernel VMA commit failed"))?;
        }
    }
    Ok((base, aligned))
}

/// Builds the standard initial `[Image, Aux, KernelBlock]` VMA descriptors for a newly loaded
/// static or dynamic process image (`docs/abi.md` §3).
#[must_use]
pub(crate) fn build_initial_image_regions(
    image_end: u64,
    aux_base: u64,
    aux_bytes: u64,
    kb_start: u64,
    brk_start: u64,
) -> Vec<InitialRegion> {
    let mut regions = Vec::with_capacity(3);
    if image_end > WASM_PAGE_SIZE {
        regions.push(InitialRegion {
            start: WASM_PAGE_SIZE,
            len: image_end.saturating_sub(WASM_PAGE_SIZE),
            prot: VmaProt::RW,
            kind: KernelVmaKind::Image,
        });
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

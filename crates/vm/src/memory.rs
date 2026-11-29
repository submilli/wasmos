//! Wasmtime linear memory pool, kernel-block helpers, and `SliceGuestMem` adapters.

#![forbid(unsafe_code)]

use wasmos_abi::{DEFAULT_FORK_FRAME_BUF_BYTES, Errno, PAGE_SHIFT, PAGE_SIZE, kernel_block};
use wasmos_kernel::mem::{GuestMem, SliceGuestMem};
use wasmos_kernel::state::KernelState;
use wasmtime::{Caller, Memory, MemoryType, MemoryTypeBuilder, Store};

use crate::error::{GuestFault, KernelBug};
use crate::fault::{VmResult, classify_resource_error};
use crate::state::StoreState;

pub(crate) const WASM_PAGE_SIZE: u64 = PAGE_SIZE;
pub(crate) const WASM_PAGE_SHIFT: u32 = PAGE_SHIFT;
pub(crate) const FORK_FRAME_BUF_BYTES: u64 = DEFAULT_FORK_FRAME_BUF_BYTES;
pub(crate) const SLOT_IDLE_PAGES: u64 = 1;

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
    store: &mut Store<StoreState>,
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
    store: &mut Store<StoreState>,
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

pub(crate) async fn kernel_memory_new(
    store: &mut Store<StoreState>,
    ty: MemoryType,
) -> wasmtime::Result<Memory> {
    store.data_mut().vm.limiter.allow_memory_grow = true;
    let res = Memory::new_async(&mut *store, ty).await;
    store.data_mut().vm.limiter.allow_memory_grow = false;
    res
}

pub(crate) async fn kernel_memory_grow_async(
    store: &mut Store<StoreState>,
    mem: Memory,
    delta: u64,
) -> wasmtime::Result<u64> {
    store.data_mut().vm.limiter.allow_memory_grow = true;
    let res = mem.grow_async(&mut *store, delta).await;
    store.data_mut().vm.limiter.allow_memory_grow = false;
    res
}

pub(crate) async fn kernel_memory_reset_and_decommit(
    store: &mut Store<StoreState>,
    mem: Memory,
    target_pages: u64,
) -> wasmtime::Result<()> {
    store.data_mut().vm.limiter.allow_memory_grow = true;
    let res = mem.reset_and_decommit(&mut *store, target_pages).await;
    store.data_mut().vm.limiter.allow_memory_grow = false;
    res
}

pub(crate) fn kernel_memory_grow_on_fiber(
    caller: &mut Caller<'_, StoreState>,
    mem: Memory,
    delta: u64,
) -> wasmtime::Result<u64> {
    caller.data_mut().vm.limiter.allow_memory_grow = true;
    let res = mem.grow_on_fiber(&mut *caller, delta);
    caller.data_mut().vm.limiter.allow_memory_grow = false;
    res
}

pub(crate) async fn allocate_or_reuse_memory(
    store: &mut Store<StoreState>,
    init_pages: u64,
) -> VmResult<Memory> {
    if let Some(mem) = store.data_mut().vm.free_memories.pop() {
        if let Err(e) = kernel_memory_reset_and_decommit(store, mem, init_pages).await {
            store.data_mut().vm.free_memories.push(mem);
            return Err(classify_resource_error(e));
        }
        return Ok(mem);
    }
    let mut mem_ty = MemoryTypeBuilder::default();
    mem_ty.memory64(true);
    mem_ty.min(SLOT_IDLE_PAGES);
    let built_ty = mem_ty.build().map_err(classify_resource_error)?;
    let mem = kernel_memory_new(store, built_ty)
        .await
        .map_err(classify_resource_error)?;
    if init_pages > SLOT_IDLE_PAGES {
        if let Err(e) =
            kernel_memory_grow_async(store, mem, init_pages.saturating_sub(SLOT_IDLE_PAGES)).await
        {
            store.data_mut().vm.free_memories.push(mem);
            return Err(classify_resource_error(e));
        }
    }
    Ok(mem)
}

pub(crate) async fn recycle_memory_slot(
    store: &mut Store<StoreState>,
    mem: Memory,
) -> Result<(), KernelBug> {
    let old_pages = mem.size(&*store);
    kernel_memory_reset_and_decommit(store, mem, SLOT_IDLE_PAGES)
        .await
        .map_err(KernelBug::Engine)?;
    if old_pages > SLOT_IDLE_PAGES {
        let shrunk_bytes = old_pages
            .saturating_sub(SLOT_IDLE_PAGES)
            .saturating_mul(WASM_PAGE_SIZE);
        store.data_mut().vm.limiter.release_shrunk_bytes(shrunk_bytes);
    }
    store.data_mut().vm.free_memories.push(mem);
    Ok(())
}

/// Runs a closure with simultaneous access to `KernelState` and `SliceGuestMem` on a `Store`.
pub(crate) fn with_store_kernel_and_mem<R>(
    store: &mut Store<StoreState>,
    mem: Memory,
    f: impl FnOnce(&mut KernelState, &mut SliceGuestMem<'_>) -> R,
) -> R {
    let (slice, state) = mem.data_and_store_mut(store);
    let mut guest_mem = SliceGuestMem(slice);
    f(&mut state.kernel, &mut guest_mem)
}

/// Writes `src` into the active process's linear memory on `caller` via [`SliceGuestMem`].
pub(crate) fn write_caller_bytes(
    caller: &mut Caller<'_, StoreState>,
    addr: u64,
    src: &[u8],
) -> Result<(), Errno> {
    let mem = caller.data().active_memory()?;
    let (slice, _) = mem.data_and_store_mut(caller);
    SliceGuestMem(slice).copy_out(addr, src)
}

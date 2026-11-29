//! Per-process Wasmtime linear memory allocation, kernel-block helpers, and locked
//! [`Os`] + [`SliceGuestMem`] adapter.

#![forbid(unsafe_code)]

use wasmos_abi::{DEFAULT_FORK_FRAME_BUF_BYTES, Errno, PAGE_SHIFT, PAGE_SIZE, kernel_block};
use wasmos_kernel::mem::SliceGuestMem;
use wasmos_kernel::state::KernelState;
use wasmtime::{Caller, Memory, MemoryType, MemoryTypeBuilder, Store};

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

pub(crate) async fn kernel_memory_new(
    store: &mut Store<StoreData>,
    ty: MemoryType,
) -> wasmtime::Result<Memory> {
    store.data_mut().limiter_mut().allow_memory_grow = true;
    let res = Memory::new_async(&mut *store, ty).await;
    store.data_mut().limiter_mut().allow_memory_grow = false;
    res
}

pub(crate) async fn kernel_memory_grow_async(
    store: &mut Store<StoreData>,
    mem: Memory,
    delta: u64,
) -> wasmtime::Result<u64> {
    store.data_mut().limiter_mut().allow_memory_grow = true;
    let res = mem.grow_async(&mut *store, delta).await;
    store.data_mut().limiter_mut().allow_memory_grow = false;
    res
}

pub(crate) fn kernel_memory_grow_on_fiber(
    caller: &mut Caller<'_, StoreData>,
    mem: Memory,
    delta: u64,
) -> wasmtime::Result<u64> {
    caller.data_mut().limiter_mut().allow_memory_grow = true;
    let res = mem.grow_on_fiber(&mut *caller, delta);
    caller.data_mut().limiter_mut().allow_memory_grow = false;
    res
}

/// Allocates the process's `memory64` inside its dedicated `Store` (`docs/arch.md` §3.3, §6.1).
///
/// Reclaimed automatically when the owning `Store` drops on process exit or `execve`.
pub(crate) async fn allocate_process_memory(
    store: &mut Store<StoreData>,
    init_pages: u64,
) -> VmResult<Memory> {
    let mut mem_ty = MemoryTypeBuilder::default();
    mem_ty.memory64(true);
    mem_ty.min(init_pages.max(1));
    let built_ty = mem_ty.build().map_err(classify_resource_error)?;
    kernel_memory_new(store, built_ty)
        .await
        .map_err(classify_resource_error)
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

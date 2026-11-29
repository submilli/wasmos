//! Wasmtime linear memory pool, kernel-block helpers, and [`CallerSyscallEnv`] adapter.

use wasmos_abi::{DEFAULT_FORK_FRAME_BUF_BYTES, Errno, GuestAddr, PAGE_SHIFT, PAGE_SIZE, kernel_block};
use wasmos_kernel::mem::{GuestMemory, SliceGuestMem};
use wasmos_kernel::state::KernelState;
use wasmos_kernel::syscall::{SuspendError, SyscallEnv};
use wasmtime::{Caller, Memory, MemoryType, MemoryTypeBuilder, Store};

use crate::dylink::dlfcn::{vm_dladdr, vm_dlclose, vm_dlsym};
use crate::error::KernelError;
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
) -> Result<(), KernelError> {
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
    let off = usize::try_from(kb_addr).map_err(|_| KernelError::InvalidBinary(Errno::Efault))?;
    mem.write(&mut *store, off, &init)?;
    Ok(())
}

pub(crate) fn set_rewind_result(
    store: &mut Store<StoreState>,
    mem: Memory,
    kb_addr: u64,
    res: i64,
) -> Result<(), KernelError> {
    let state_off = usize::try_from(kb_addr.saturating_add(kernel_block::STATE_OFFSET))
        .map_err(|_| KernelError::InvalidBinary(Errno::Efault))?;
    let res_off = usize::try_from(kb_addr.saturating_add(kernel_block::FORK_RESULT_OFFSET))
        .map_err(|_| KernelError::InvalidBinary(Errno::Efault))?;
    mem.write(
        &mut *store,
        state_off,
        &kernel_block::STATE_REWINDING.to_le_bytes(),
    )?;
    mem.write(&mut *store, res_off, &res.to_le_bytes())?;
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
) -> Result<Memory, KernelError> {
    if let Some(mem) = store.data_mut().vm.free_memories.pop() {
        kernel_memory_reset_and_decommit(store, mem, init_pages).await?;
        return Ok(mem);
    }
    let mut mem_ty = MemoryTypeBuilder::default();
    mem_ty.memory64(true);
    mem_ty.min(SLOT_IDLE_PAGES);
    let mem = kernel_memory_new(store, mem_ty.build()?).await?;
    if init_pages > SLOT_IDLE_PAGES {
        kernel_memory_grow_async(store, mem, init_pages.saturating_sub(SLOT_IDLE_PAGES)).await?;
    }
    Ok(mem)
}

pub(crate) async fn recycle_memory_slot(
    store: &mut Store<StoreState>,
    mem: Memory,
) -> Result<(), KernelError> {
    let old_pages = mem.size(&*store);
    kernel_memory_reset_and_decommit(store, mem, SLOT_IDLE_PAGES).await?;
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

/// Adapts a Wasmtime `Caller<'_, StoreState>` to [`wasmos_kernel::syscall::SyscallEnv`].
pub(crate) struct CallerSyscallEnv<'a, 'b> {
    pub(crate) caller: &'a mut Caller<'b, StoreState>,
}

impl<'a, 'b> CallerSyscallEnv<'a, 'b> {
    pub(crate) fn new(caller: &'a mut Caller<'b, StoreState>) -> Self {
        Self { caller }
    }
}

impl GuestMemory for CallerSyscallEnv<'_, '_> {
    fn mem_len(&self) -> u64 {
        let Ok(mem) = self.caller.data().active_memory() else {
            return 0;
        };
        u64::try_from(mem.data(&*self.caller).len()).unwrap_or(0)
    }

    fn read_into(&self, addr: u64, dst: &mut [u8]) -> Result<(), Errno> {
        let mem = self.caller.data().active_memory()?;
        let data = mem.data(&*self.caller);
        let limit = u64::try_from(data.len()).unwrap_or(0);
        let len_u64 = u64::try_from(dst.len()).map_err(|_| Errno::Efault)?;
        let end = GuestAddr::new(addr).validate_range(len_u64, limit)?;
        let s = usize::try_from(addr).map_err(|_| Errno::Efault)?;
        let e = usize::try_from(end).map_err(|_| Errno::Efault)?;
        let src = data.get(s..e).ok_or(Errno::Efault)?;
        dst.copy_from_slice(src);
        Ok(())
    }

    fn write_bytes(&mut self, addr: u64, src: &[u8]) -> Result<(), Errno> {
        let mem = self.caller.data().active_memory()?;
        let len_u64 = u64::try_from(src.len()).map_err(|_| Errno::Efault)?;
        let limit = u64::try_from(mem.data(&*self.caller).len()).unwrap_or(0);
        let _ = GuestAddr::new(addr).validate_range(len_u64, limit)?;
        let s = usize::try_from(addr).map_err(|_| Errno::Efault)?;
        mem.write(&mut *self.caller, s, src).map_err(|_| Errno::Efault)
    }

    fn grow_pages(&mut self, delta_pages: u64) -> Result<(), Errno> {
        if delta_pages == 0 {
            return Ok(());
        }
        let mem = self.caller.data().active_memory()?;
        kernel_memory_grow_on_fiber(self.caller, mem, delta_pages).map_err(|_| Errno::Enomem)?;
        Ok(())
    }
}

impl SyscallEnv for CallerSyscallEnv<'_, '_> {
    fn kernel(&self) -> &KernelState {
        &self.caller.data().kernel
    }

    fn kernel_mut(&mut self) -> &mut KernelState {
        &mut self.caller.data_mut().kernel
    }

    fn with_kernel_and_mem(&mut self, f: &mut dyn FnMut(&mut KernelState, &mut dyn GuestMemory)) {
        if let Ok(mem) = self.caller.data().active_memory() {
            let (slice, state) = mem.data_and_store_mut(&mut *self.caller);
            let mut slice_mem = SliceGuestMem(slice);
            f(&mut state.kernel, &mut slice_mem);
        }
    }

    fn suspend(&mut self) -> Result<(), SuspendError> {
        self.caller
            .suspend_fiber()
            .map_err(|_| SuspendError::Terminated("fiber_suspended_err"))
    }

    fn current_stack_pointer(&mut self) -> Result<u64, Errno> {
        let tid = self.caller.data().kernel.current_tid;
        let sp_global = self.caller.data().vm.thread(tid)?.stack_pointer;
        let sp_i64 = sp_global.get(&mut *self.caller).i64().unwrap_or(0);
        Ok(u64::from_ne_bytes(sp_i64.to_ne_bytes()))
    }

    fn validate_executable(&mut self, wasm_bytes: &[u8]) -> Result<(), Errno> {
        self.caller.data_mut().vm.compile_cached(wasm_bytes).map(|_| ())
    }

    fn is_dynamic_with_modules(&self) -> bool {
        let cur_pid = self.caller.data().kernel.current_pid;
        self.caller
            .data()
            .vm
            .processes
            .get(&cur_pid)
            .and_then(|vp| vp.dyn_state.as_ref())
            .is_some_and(|ds| !ds.modules.is_empty())
    }

    fn dl_sym(
        &mut self,
        handle: i64,
        name_ptr: u64,
        out_addr: u64,
        err_buf: u64,
        err_cap: u64,
    ) -> i64 {
        vm_dlsym(self.caller, handle, name_ptr, out_addr, err_buf, err_cap)
    }

    fn dl_close(&mut self, handle: i64) -> i64 {
        vm_dlclose(self.caller, handle)
    }

    fn dl_addr(&mut self, addr: u64, info_ptr: u64) -> i64 {
        vm_dladdr(self.caller, addr, info_ptr)
    }
}

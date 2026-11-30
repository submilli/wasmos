//! Guest operating-system object (`Os`) owning [`KernelState`] behind the kernel lock and
//! [`OsRunQueue`] for `ProcessVm` scheduling and hand-off (`docs/arch.md` §3.2, §3.4, §4.2, §4.4,
//! §12.1; `docs/arch-plan.md` M1-06, M1-07, M1-08, M2-02).
//!
//! Upholds Invariant I5: [`KernelState`] is private to [`Os`] and reachable only through
//! [`Os::lock_kernel`], ensuring handlers run under the single per-OS lock and release it
//! before any fiber suspension, Wasm execution, or async wait.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::mpsc;
use wasmos_kernel::budget::MemoryBudget;
use wasmos_kernel::clock::Clock;
use wasmos_kernel::entropy::Entropy;
use wasmos_kernel::event::NetWakeQueue;
use wasmos_kernel::sched::ProcRunState;
use wasmos_kernel::state::KernelState;
use wasmtime::{Engine, Global, Linker, Memory, Module};

use crate::error::{KernelBug, VmInputEvent};
use crate::fault::VmResult;
use crate::host::Host;
use crate::process_vm::ProcessVm;
use crate::run_queue::{OsRunQueue, VmRunState};
use crate::state::{StoreData, StoreResourceLimits};

/// Pending `dlsym` / `dlclose` / `dladdr` control operation queued from a guest fiber for the
/// scheduler's post-step handler (`docs/arch.md` §5.2).
#[derive(Clone, Debug)]
pub(crate) enum PendingDlfcn {
    Sym {
        handle: i64,
        name: String,
        out_addr: u64,
        err_buf: u64,
        err_cap: u64,
    },
    Close {
        handle: i64,
    },
    Addr {
        addr: u64,
        info_ptr: u64,
    },
}

/// Leaf VM step-handle index synchronized with `ProcessVm` lifecycles so synchronous host
/// callbacks (`Caller<'_, StoreData>`) can resolve a process's `Memory` or thread's
/// `__stack_pointer` without storing VM tables inside `StoreData` or acquiring the kernel lock.
///
/// Lock-ordering rule: `vm_handles` is strictly a leaf lock — never acquire `kernel` (or any
/// other lock) while holding `vm_handles`.
#[derive(Default)]
struct OsVmHandles {
    process_stores: BTreeMap<i32, u64>,
    store_instances: BTreeMap<u64, usize>,
    memories: BTreeMap<i32, Memory>,
    stack_pointers: BTreeMap<i32, Global>,
    pending_dlfcn: BTreeMap<i32, PendingDlfcn>,
    dlfcn_results: BTreeMap<i32, i64>,
}

/// One isolated guest operating-system instance (`docs/arch.md` §1, §3.2, §3.4, §4.2, §4.4, §12.1).
///
/// Holds [`KernelState`] behind the single per-OS kernel lock (`Mutex<KernelState>`), the
/// per-OS [`OsRunQueue`] (`Parked` / `Queued` / `Running` [`ProcessVm`]s), the per-OS
/// [`MemoryBudget`], capability providers, live-`Store` accounting, and a handle to the
/// shared [`Host`].
pub struct Os {
    kernel: Mutex<KernelState>,
    pub(crate) sched: Arc<OsRunQueue>,
    pub(crate) budget: Arc<MemoryBudget>,
    vcpus: usize,
    active_vcpus: AtomicUsize,
    pub(crate) store_limits: StoreResourceLimits,
    pub(crate) host: Arc<Host>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) entropy: Arc<dyn Entropy>,
    net_wakes: NetWakeQueue,
    input_rx: tokio::sync::Mutex<Option<mpsc::UnboundedReceiver<VmInputEvent>>>,
    has_live_input: AtomicBool,
    bins: BTreeMap<String, Module>,
    bin_bytes: BTreeMap<String, Arc<[u8]>>,
    vm_handles: Mutex<OsVmHandles>,
    live_stores: AtomicUsize,
    next_store_id: AtomicU64,
}

impl Os {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        kernel: KernelState,
        sched: Arc<OsRunQueue>,
        host: Arc<Host>,
        vcpus: usize,
        store_limits: StoreResourceLimits,
        net_wakes: NetWakeQueue,
        input_rx: Option<mpsc::UnboundedReceiver<VmInputEvent>>,
        bins: BTreeMap<String, Module>,
        bin_bytes: BTreeMap<String, Arc<[u8]>>,
    ) -> Self {
        let budget = Arc::clone(&kernel.budget);
        let clock = Arc::clone(&kernel.clock);
        let entropy = Arc::clone(&kernel.entropy);
        let live_in = input_rx.is_some();
        Self {
            kernel: Mutex::new(kernel),
            sched,
            budget,
            vcpus,
            active_vcpus: AtomicUsize::new(0),
            store_limits,
            host,
            clock,
            entropy,
            net_wakes,
            input_rx: tokio::sync::Mutex::new(input_rx),
            has_live_input: AtomicBool::new(live_in),
            bins,
            bin_bytes,
            vm_handles: Mutex::new(OsVmHandles::default()),
            live_stores: AtomicUsize::new(0),
            next_store_id: AtomicU64::new(1),
        }
    }

    /// Returns the configured vCPU count (`N`) for this [`Os`] (`docs/arch.md` §4.1, §4.2; M2-03).
    #[must_use]
    pub const fn vcpu_count(&self) -> usize {
        self.vcpus
    }

    /// Returns the number of live `vcpu_loop` tasks currently executing or parked for this [`Os`].
    #[must_use]
    pub fn active_vcpu_count(&self) -> usize {
        self.active_vcpus.load(Ordering::Acquire)
    }

    pub(crate) fn note_vcpu_started(&self) {
        self.active_vcpus.fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn note_vcpu_stopped(&self) {
        self.active_vcpus.fetch_sub(1, Ordering::AcqRel);
    }

    /// Returns this OS instance's explicit per-process `Store` resource count limits.
    #[must_use]
    pub const fn store_limits(&self) -> StoreResourceLimits {
        self.store_limits
    }

    /// Returns the configured per-process virtual address-space reservation (`TASK_SIZE`) in bytes.
    #[must_use]
    pub fn task_size(&self) -> u64 {
        self.host.task_size()
    }

    /// Acquires the single per-OS kernel lock (`docs/arch.md` §4.4).
    ///
    /// Callers must drop the returned [`MutexGuard`] before suspending a fiber, entering guest
    /// Wasm, or awaiting an async future (Invariant I5).
    pub fn lock_kernel(&self) -> Result<MutexGuard<'_, KernelState>, KernelBug> {
        self.kernel
            .lock()
            .map_err(|_| KernelBug::Invariant("OS kernel lock poisoned"))
    }

    /// Returns `true` if the per-OS kernel lock is currently held.
    #[must_use]
    pub fn is_kernel_locked(&self) -> bool {
        self.kernel.try_lock().is_err()
    }

    /// Returns this OS instance's [`MemoryBudget`].
    #[must_use]
    pub fn budget(&self) -> &Arc<MemoryBudget> {
        &self.budget
    }

    /// Returns the exact number of undropped `wasmtime::Store` instances owned by this [`Os`]
    /// (`docs/arch.md` §3.1, §3.3; `docs/arch-plan.md` M1-08).
    #[must_use]
    pub fn live_store_count(&self) -> usize {
        self.live_stores.load(Ordering::Acquire)
    }

    /// Returns the unique monotonic `Store` identifier currently backing `pid`'s `ProcessVm`,
    /// or `None` if `pid` has no live `ProcessVm` (including un-reaped zombies).
    #[must_use]
    pub fn process_store_id(&self, pid: i32) -> Option<u64> {
        let h = self
            .vm_handles
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        h.process_stores.get(&pid).copied()
    }

    /// Returns the sorted list of PIDs that currently own a live `ProcessVm` `Store`.
    #[must_use]
    pub fn process_vm_pids(&self) -> Vec<i32> {
        let h = self
            .vm_handles
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        h.process_stores.keys().copied().collect()
    }

    /// Returns the exact number of Wasm `Instance`s instantiated inside `pid`'s current `Store`,
    /// or `None` if `pid` has no live `ProcessVm` (`docs/arch.md` §3.7; `docs/arch-plan.md` M1-09).
    #[must_use]
    pub fn process_instance_count(&self, pid: i32) -> Option<usize> {
        let h = self
            .vm_handles
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let store_id = h.process_stores.get(&pid).copied()?;
        h.store_instances.get(&store_id).copied()
    }

    /// Returns the total number of Wasm `Instance`s across all live `Store`s in this [`Os`].
    #[must_use]
    pub fn total_live_instances(&self) -> usize {
        let h = self
            .vm_handles
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        h.store_instances
            .values()
            .fold(0_usize, |acc, &n| acc.saturating_add(n))
    }

    /// Returns `pid`'s current [`VmRunState`] (`Parked`, `Queued`, or `Running`), or `None` if
    /// `pid` has no live [`ProcessVm`] (`docs/arch.md` §4.2; `docs/arch-plan.md` M2-02).
    #[must_use]
    pub fn vm_run_state(&self, pid: i32) -> Option<VmRunState> {
        self.sched.vm_run_state(pid)
    }

    /// Returns the sorted PIDs of all [`ProcessVm`]s currently in [`VmRunState::Parked`].
    #[must_use]
    pub fn parked_vm_pids(&self) -> Vec<i32> {
        self.sched.parked_pids()
    }

    /// Returns the PIDs of all [`ProcessVm`]s currently in [`VmRunState::Queued`] in FIFO order.
    #[must_use]
    pub fn queued_vm_pids(&self) -> Vec<i32> {
        self.sched.queued_pids()
    }

    /// Returns the sorted PIDs of all [`ProcessVm`]s currently in [`VmRunState::Running`].
    #[must_use]
    pub fn running_vm_pids(&self) -> Vec<i32> {
        self.sched.running_pids()
    }

    /// Returns the current number of queued [`ProcessVm`]s awaiting a vCPU on this [`Os`].
    #[must_use]
    pub fn run_queue_len(&self) -> usize {
        self.sched.len()
    }

    /// Completes a vCPU step on `proc_vm` (`tid`) (`docs/arch.md` §4.2), transitioning `proc_vm`
    /// from [`VmRunState::Running`] to [`VmRunState::Queued`] or [`VmRunState::Parked`] under the
    /// kernel lock.
    pub(crate) fn after_step(&self, proc_vm: Box<ProcessVm>, tid: i32) -> Result<(), KernelBug> {
        let pid = proc_vm.pid;
        let displaced = {
            let mut k = self.lock_kernel()?;
            if self.sched.is_stopped() || !k.processes.contains_key(&pid) {
                let stray = self.sched.finish_exited_process(pid, false);
                drop(k);
                drop(stray);
                drop(proc_vm);
                return Ok(());
            }
            k.finish_process_step(pid, tid);
            let new_state = k
                .processes
                .get(&pid)
                .map_or(ProcRunState::Parked, |p| p.run_state);
            let has_timers = !k.timer_waiters.is_empty();
            self.sched.checkin_after_step(proc_vm, new_state, has_timers)
        };
        drop(displaced);
        Ok(())
    }

    #[must_use]
    pub(crate) fn net_wakes(&self) -> &NetWakeQueue {
        &self.net_wakes
    }

    #[must_use]
    pub(crate) fn input_rx(
        &self,
    ) -> &tokio::sync::Mutex<Option<mpsc::UnboundedReceiver<VmInputEvent>>> {
        &self.input_rx
    }

    #[must_use]
    pub(crate) fn has_live_input(&self) -> bool {
        self.has_live_input.load(Ordering::Acquire)
    }

    pub(crate) fn clear_live_input(&self) {
        self.has_live_input.store(false, Ordering::Release);
    }

    pub(crate) fn note_store_created(&self, store_id: u64) {
        self.live_stores.fetch_add(1, Ordering::AcqRel);
        let mut h = self
            .vm_handles
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        h.store_instances.insert(store_id, 0);
    }

    pub(crate) fn note_store_dropped(&self, store_id: u64) {
        let mut h = self
            .vm_handles
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        h.store_instances.remove(&store_id);
        drop(h);
        self.live_stores.fetch_sub(1, Ordering::AcqRel);
    }

    pub(crate) fn note_instance_created(&self, store_id: u64) {
        let mut h = self
            .vm_handles
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(cnt) = h.store_instances.get_mut(&store_id) {
            *cnt = cnt.saturating_add(1);
        }
    }

    pub(crate) fn alloc_store_id(&self) -> u64 {
        self.next_store_id.fetch_add(1, Ordering::Relaxed)
    }

    #[must_use]
    pub(crate) fn engine(&self) -> &Engine {
        self.host.engine()
    }

    #[must_use]
    pub(crate) fn linker(&self) -> &Linker<StoreData> {
        self.host.linker()
    }

    #[must_use]
    pub(crate) fn is_registered_bin(&self, exe_path: &str) -> bool {
        self.bin_bytes.contains_key(exe_path)
    }

    pub(crate) fn compile_cached_arc(&self, wasm_bytes: &Arc<[u8]>) -> VmResult<Module> {
        self.host.compile_cached_arc(wasm_bytes).map(|(m, _)| m)
    }

    pub(crate) fn resolve_compiled_module(
        &self,
        exe_path: &str,
        wasm_bytes: &Arc<[u8]>,
    ) -> VmResult<Module> {
        if self
            .bin_bytes
            .get(exe_path)
            .is_some_and(|registered| Arc::ptr_eq(registered, wasm_bytes))
        {
            if let Some(m) = self.bins.get(exe_path) {
                return Ok(m.clone());
            }
        }
        self.compile_cached_arc(wasm_bytes)
    }

    pub(crate) fn set_process_vm(&self, pid: i32, store_id: u64, mem: Memory) {
        let mut h = self
            .vm_handles
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        h.process_stores.insert(pid, store_id);
        h.memories.insert(pid, mem);
    }

    pub(crate) fn remove_process_vm(&self, pid: i32, store_id: u64) {
        let mut h = self
            .vm_handles
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if h.process_stores.get(&pid) == Some(&store_id) {
            h.process_stores.remove(&pid);
            h.memories.remove(&pid);
        }
    }

    #[must_use]
    pub(crate) fn process_memory(&self, pid: i32) -> Option<Memory> {
        let h = self
            .vm_handles
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        h.memories.get(&pid).copied()
    }

    pub(crate) fn set_thread_stack_pointer(&self, tid: i32, sp: Global) {
        let mut h = self
            .vm_handles
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        h.stack_pointers.insert(tid, sp);
    }

    pub(crate) fn forget_thread(&self, tid: i32) {
        let mut h = self
            .vm_handles
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        h.stack_pointers.remove(&tid);
        h.pending_dlfcn.remove(&tid);
        h.dlfcn_results.remove(&tid);
    }

    #[must_use]
    pub(crate) fn thread_stack_pointer(&self, tid: i32) -> Option<Global> {
        let h = self
            .vm_handles
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        h.stack_pointers.get(&tid).copied()
    }

    pub(crate) fn set_pending_dlfcn(&self, tid: i32, req: PendingDlfcn) {
        let mut h = self
            .vm_handles
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        h.pending_dlfcn.insert(tid, req);
    }

    pub(crate) fn take_pending_dlfcn(&self, tid: i32) -> Option<PendingDlfcn> {
        let mut h = self
            .vm_handles
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        h.pending_dlfcn.remove(&tid)
    }

    pub(crate) fn set_dlfcn_result(&self, tid: i32, res: i64) {
        let mut h = self
            .vm_handles
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        h.dlfcn_results.insert(tid, res);
    }

    pub(crate) fn take_dlfcn_result(&self, tid: i32) -> Option<i64> {
        let mut h = self
            .vm_handles
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        h.dlfcn_results.remove(&tid)
    }
}

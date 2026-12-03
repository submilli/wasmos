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
use std::time::Duration;

use tokio::sync::{Notify, mpsc};
use wasmos_abi::TargetHeader;
use wasmos_hostmem::Reservation;
use wasmos_kernel::budget::MemoryBudget;
use wasmos_kernel::clock::Clock;
use wasmos_kernel::crash::CrashFrame;
use wasmos_kernel::entropy::Entropy;
use wasmos_kernel::event::NetWakeQueue;
use wasmos_kernel::fork_policy::ProcessForkInfo;
use wasmos_kernel::net::SocketTaskRegistry;
use wasmos_kernel::oom::{OomDiagnosis, OomPolicy};
use wasmos_kernel::sched::ProcRunState;
use wasmos_kernel::state::KernelState;
use wasmtime::{Engine, Func, Global, Linker, Memory, Module};

use crate::backtrace::ProcessModuleEntry;
use crate::epoch::{ActiveSliceState, HostYieldHook, slice_ticks_to_duration};
use crate::error::{KernelBug, VmInputEvent};
use crate::fault::VmResult;
use crate::host::Host;
use crate::metrics::{KernelLockGuard, SchedulerMetricsInner, acquire_kernel_lock};
use crate::process_vm::ProcessVm;
use crate::run_queue::{OsRunQueue, VmRunState};
use crate::state::{StoreData, StoreResourceLimits};
pub(crate) use crate::vm_handles::PendingDlfcn;
use crate::vm_handles::{OsVmHandles, ProcessVmHandles};

/// One isolated guest operating-system instance (`docs/arch.md` §1, §3.2, §3.4, §4.2, §4.4, §12.1).
///
/// Holds [`KernelState`] behind the single per-OS kernel lock (`Mutex<KernelState>`), the
/// per-OS [`OsRunQueue`] (`Parked` / `Queued` / `Running` [`ProcessVm`]s), the per-OS
/// [`MemoryBudget`], capability providers, live-`Store` accounting, and a handle to the
/// shared [`Host`].
pub struct Os {
    kernel: Mutex<KernelState>,
    pub(crate) sched: Arc<OsRunQueue>,
    pub(crate) metrics: SchedulerMetricsInner,
    pub(crate) budget: Arc<MemoryBudget>,
    vcpus: usize,
    pids_max: u64,
    slice_ticks: u64,
    active_vcpus: AtomicUsize,
    pub(crate) store_limits: StoreResourceLimits,
    pub(crate) host: Arc<Host>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) entropy: Arc<dyn Entropy>,
    net_wakes: NetWakeQueue,
    host_socket_tasks: SocketTaskRegistry,
    timer_notify: Arc<Notify>,
    input_rx: Mutex<Option<mpsc::UnboundedReceiver<VmInputEvent>>>,
    has_live_input: AtomicBool,
    bins: BTreeMap<String, (Module, TargetHeader)>,
    bin_bytes: BTreeMap<String, Arc<[u8]>>,
    pub(crate) pid1_fork_info: Mutex<Option<ProcessForkInfo>>,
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
        slice_ticks: u64,
        store_limits: StoreResourceLimits,
        net_wakes: NetWakeQueue,
        timer_notify: Arc<Notify>,
        input_rx: Option<mpsc::UnboundedReceiver<VmInputEvent>>,
        bins: BTreeMap<String, (Module, TargetHeader)>,
        bin_bytes: BTreeMap<String, Arc<[u8]>>,
    ) -> Self {
        let budget = Arc::clone(&kernel.budget);
        let pids_max = kernel.pids_max;
        let clock = Arc::clone(&kernel.clock);
        let entropy = Arc::clone(&kernel.entropy);
        let host_socket_tasks = kernel.net.task_registry().clone();
        let live_in = input_rx.is_some();
        Self {
            kernel: Mutex::new(kernel),
            sched,
            metrics: SchedulerMetricsInner::default(),
            budget,
            vcpus,
            pids_max,
            slice_ticks,
            active_vcpus: AtomicUsize::new(0),
            store_limits,
            host,
            clock,
            entropy,
            net_wakes,
            host_socket_tasks,
            timer_notify,
            input_rx: Mutex::new(input_rx),
            has_live_input: AtomicBool::new(live_in),
            bins,
            bin_bytes,
            pid1_fork_info: Mutex::new(None),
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

    /// Returns the configured per-step time-slice length in Host epoch ticks (`docs/arch.md` §4.2,
    /// §4.5; M2-06).
    #[must_use]
    pub const fn slice_ticks(&self) -> u64 {
        self.slice_ticks
    }

    /// Returns the nominal per-step time-slice [`Duration`] for this [`Os`].
    #[must_use]
    pub fn slice_duration(&self) -> Duration {
        slice_ticks_to_duration(self.slice_ticks, self.host.epoch_tick_interval())
    }

    /// Creates a [`HostYieldHook`] aligned with this [`Os`]'s [`Host`] ticker and `slice_ticks`.
    #[must_use]
    pub fn yield_hook(&self) -> HostYieldHook {
        HostYieldHook::for_os(self)
    }

    /// Advances the shared Host epoch enough to break any spinning vCPU in this [`Os`] out of its
    /// active time slice during shutdown or abort.
    pub(crate) fn bump_epoch_for_shutdown(&self) {
        self.host.bump_epoch(self.slice_ticks);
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

    /// Returns the configured per-OS task limit (`pids.max`, `docs/arch.md` §6.5, §9.6).
    #[must_use]
    pub const fn pids_max(&self) -> u64 {
        self.pids_max
    }

    /// Returns the Host's configured per-thread fiber stack size in bytes (`docs/arch.md` §9.5).
    #[must_use]
    pub fn fiber_stack_size(&self) -> usize {
        self.host.fiber_stack_size()
    }

    #[must_use]
    pub(crate) fn fiber_stack_charge_bytes(&self) -> u64 {
        u64::try_from(crate::host_config::fiber_stack_charge(self.host.fiber_stack_size()))
            .unwrap_or(u64::MAX)
    }

    /// Acquires the single per-OS kernel lock (`docs/arch.md` §4.4), recording wait and hold
    /// durations in [`Os::scheduler_metrics`] (`docs/arch-plan.md` M2-11).
    ///
    /// Callers must drop the returned [`KernelLockGuard`] before suspending a fiber, entering guest
    /// Wasm, or awaiting an async future (Invariant I5).
    pub fn lock_kernel(&self) -> Result<KernelLockGuard<'_>, KernelBug> {
        acquire_kernel_lock(&self.kernel, &self.metrics)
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

    /// Returns this OS instance's configured [`OomPolicy`].
    #[must_use]
    pub fn oom_policy(&self) -> OomPolicy {
        self.budget.oom_policy()
    }

    /// Returns how many times a memory charge hit the OS limit (`docs/arch.md` §6.4).
    #[must_use]
    pub fn oom_count(&self) -> u64 {
        self.budget.oom_count()
    }

    /// Returns how many times `OomPolicy::KillOs` terminated this OS.
    #[must_use]
    pub fn oom_kill_count(&self) -> u64 {
        self.budget.oom_kill_count()
    }

    /// Ends the OS with [`crate::OsOutcome::OomKilled`] and interrupts every running vCPU.
    pub(crate) fn trigger_oom_kill(&self, diag: OomDiagnosis) {
        self.sched.mark_oom_killed(diag);
        self.bump_epoch_for_shutdown();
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
                let stray = self.sched.finish_exited_process(pid, None);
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
            self.sched.checkin_after_step(proc_vm, new_state)
        };
        drop(displaced);
        Ok(())
    }

    #[must_use]
    pub(crate) fn net_wakes(&self) -> &NetWakeQueue {
        &self.net_wakes
    }

    #[must_use]
    pub(crate) fn host_socket_tasks(&self) -> &SocketTaskRegistry {
        &self.host_socket_tasks
    }

    /// Returns the exact number of live host socket background tasks owned by this [`Os`].
    #[must_use]
    pub fn active_host_socket_tasks(&self) -> usize {
        self.host_socket_tasks.active_tasks()
    }

    /// Returns the total number of per-object readiness wakes pushed into this [`Os`]'s wake queue.
    #[must_use]
    pub fn net_wake_count(&self) -> u64 {
        self.net_wakes.push_count()
    }

    #[must_use]
    pub(crate) fn timer_notify(&self) -> &Arc<Notify> {
        &self.timer_notify
    }

    pub(crate) fn take_input_rx(&self) -> Option<mpsc::UnboundedReceiver<VmInputEvent>> {
        self.input_rx
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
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

    pub(crate) fn compile_cached_arc(
        &self,
        wasm_bytes: &Arc<[u8]>,
    ) -> VmResult<(Module, TargetHeader)> {
        self.host.compile_cached_arc(wasm_bytes)
    }

    pub(crate) fn resolve_compiled_module(
        &self,
        exe_path: &str,
        wasm_bytes: &Arc<[u8]>,
    ) -> VmResult<(Module, TargetHeader)> {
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

    pub(crate) fn set_process_vm(&self, pid: i32, handles: ProcessVmHandles) {
        self.lock_handles().set_process_vm(pid, handles);
    }

    /// The `hostmem` reservation backing `pid`'s linear memory (`docs/arch.md` §6.2).
    #[must_use]
    pub(crate) fn process_reservation(&self, pid: i32) -> Option<Arc<Reservation>> {
        self.lock_handles().reservations.get(&pid)?.upgrade()
    }

    #[must_use]
    pub(crate) fn process_slice_state(&self, pid: i32) -> Option<Arc<ActiveSliceState>> {
        self.lock_handles().process_slices.get(&pid).cloned()
    }

    pub(crate) fn remove_process_vm(&self, pid: i32, store_id: u64) {
        self.lock_handles().remove_process_vm(pid, store_id);
    }

    /// libc's `__submilli_signal_poll` in `pid`, if it is dynamically linked.
    #[must_use]
    pub(crate) fn process_signal_poll(&self, pid: i32) -> Option<Func> {
        self.lock_handles().signal_polls.get(&pid).copied()
    }

    fn lock_handles(&self) -> MutexGuard<'_, OsVmHandles> {
        self.vm_handles.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn set_process_modules(&self, pid: i32, modules: Vec<ProcessModuleEntry>) {
        self.lock_handles().set_process_modules(pid, modules);
    }

    #[must_use]
    pub(crate) fn process_modules(&self, pid: i32) -> Vec<ProcessModuleEntry> {
        self.lock_handles().process_modules(pid)
    }

    pub(crate) fn cache_backtrace_frames(&self, pid: i32, pairs: &[(u64, CrashFrame)]) {
        self.lock_handles().cache_backtrace_frames(pid, pairs);
    }

    #[must_use]
    pub(crate) fn lookup_backtrace_frame(&self, pid: i32, pc: u64) -> Option<CrashFrame> {
        self.lock_handles().lookup_backtrace_frame(pid, pc)
    }

    #[must_use]
    pub(crate) fn process_memory(&self, pid: i32) -> Option<Memory> {
        self.lock_handles().memories.get(&pid).copied()
    }

    pub(crate) fn set_thread_stack_pointer(&self, tid: i32, sp: Global) {
        self.lock_handles().stack_pointers.insert(tid, sp);
    }

    pub(crate) fn forget_thread(&self, tid: i32) {
        let mut h = self.lock_handles();
        h.stack_pointers.remove(&tid);
        h.pending_dlfcn.remove(&tid);
        h.dlfcn_results.remove(&tid);
    }

    #[must_use]
    pub(crate) fn thread_stack_pointer(&self, tid: i32) -> Option<Global> {
        self.lock_handles().stack_pointers.get(&tid).copied()
    }

    pub(crate) fn set_pending_dlfcn(&self, tid: i32, req: PendingDlfcn) {
        self.lock_handles().pending_dlfcn.insert(tid, req);
    }

    pub(crate) fn take_pending_dlfcn(&self, tid: i32) -> Option<PendingDlfcn> {
        self.lock_handles().pending_dlfcn.remove(&tid)
    }

    pub(crate) fn set_dlfcn_result(&self, tid: i32, res: i64) {
        self.lock_handles().dlfcn_results.insert(tid, res);
    }

    pub(crate) fn take_dlfcn_result(&self, tid: i32) -> Option<i64> {
        self.lock_handles().dlfcn_results.remove(&tid)
    }
}

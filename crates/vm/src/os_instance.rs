//! Guest operating-system object (`Os`) owning [`KernelState`] behind the kernel lock and
//! [`OsRunQueue`] for `ProcessVm` scheduling and hand-off (`docs/arch.md` §3.2, §3.4, §4.2, §4.4,
//! §12.1; `docs/arch-plan.md` M1-06, M1-07, M1-08, M2-02).
//!
//! Upholds Invariant I5: [`KernelState`] is private to [`Os`] and reachable only through
//! [`Os::lock_kernel`], ensuring handlers run under the single per-OS lock and release it
//! before any fiber suspension, Wasm execution, or async wait.

#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::Notify;
use wasmos_abi::TargetHeader;
use wasmos_kernel::budget::MemoryBudget;
use wasmos_kernel::clock::Clock;
use wasmos_kernel::entropy::Entropy;
use wasmos_kernel::event::NetWakeQueue;
use wasmos_kernel::fault::FaultLatch;
use wasmos_kernel::net::SocketTaskRegistry;
use wasmos_kernel::oom::{OomDiagnosis, OomPolicy};
use wasmos_kernel::sched::ProcRunState;
use wasmos_kernel::state::KernelState;
use wasmtime::{Engine, Linker, Module};

use crate::epoch::{HostYieldHook, slice_ticks_to_duration};
use crate::error::{KernelBug, OsOutcome};
use crate::fault::VmResult;
use crate::host::Host;
use crate::inspect::MainProcess;
use crate::metrics::{KernelLockGuard, SchedulerMetricsInner, acquire_kernel_lock};
use crate::observability::{OsEventKind, OsEventLog};
use crate::os_handle::OsState;
use crate::os_registry::{Admission, OsId, Registration};
use crate::process_vm::ProcessVm;
use crate::run_queue::{OsRunQueue, VmRunState};
use crate::session::BootSpec;
use crate::state::{StoreData, StoreResourceLimits};
pub(crate) use crate::vm_handles::PendingDlfcn;
use crate::vm_handles::OsVmHandles;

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
    pub(crate) events: OsEventLog,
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
    /// Where a panic in one of this OS's tasks is recorded; recording one ends the OS.
    fault: FaultLatch,
    timer_notify: Arc<Notify>,
    pub(crate) main: MainProcess,
    vm_handles: Mutex<OsVmHandles>,
    live_stores: AtomicUsize,
    next_store_id: AtomicU64,
    /// What [`Os::start`] boots the main process from; taken when it does.
    pub(crate) boot: Option<BootSpec>,
    /// The OS's entry in the Host's registry: its id, lifecycle state and shutdown request.
    /// Last, so the OS leaves the registry only after its kernel state is gone.
    pub(crate) life: Registration,
}

/// What an [`Os`] is made of (`crate::session::build_os`).
pub(crate) struct OsParts {
    pub(crate) kernel: KernelState,
    pub(crate) sched: Arc<OsRunQueue>,
    pub(crate) host: Arc<Host>,
    /// The OS's share of what the Host admits, which its registration takes over.
    pub(crate) admission: Admission,
    pub(crate) vcpus: usize,
    pub(crate) slice_ticks: u64,
    pub(crate) store_limits: StoreResourceLimits,
    pub(crate) net_wakes: NetWakeQueue,
    pub(crate) timer_notify: Arc<Notify>,
    pub(crate) boot: BootSpec,
}

impl Os {
    pub(crate) fn new(parts: OsParts) -> Self {
        let OsParts {
            kernel,
            sched,
            host,
            admission,
            vcpus,
            slice_ticks,
            store_limits,
            net_wakes,
            timer_notify,
            boot,
        } = parts;
        let budget = Arc::clone(&kernel.budget);
        let pids_max = kernel.pids_max;
        let clock = Arc::clone(&kernel.clock);
        let entropy = Arc::clone(&kernel.entropy);
        let host_socket_tasks = kernel.net.task_registry().clone();
        let fault = kernel.fault().clone();
        // A fault ends the OS: every vCPU and event task is woken and finds the run queue
        // stopped, and a vCPU that is in guest code leaves it at the next epoch check.
        let (alarm_sched, alarm_host) = (Arc::clone(&sched), Arc::clone(&host));
        fault.set_alarm(move || {
            alarm_sched.shutdown();
            alarm_host.bump_epoch(slice_ticks);
        });
        let life = host.os_registry().register(admission, vcpus, Arc::clone(&budget), Arc::clone(&sched));
        let events = OsEventLog::default();
        events.push(
            clock.monotonic_elapsed(),
            OsEventKind::Created {
                vcpus,
                memory_limit: budget.limit(),
            },
        );
        Self {
            main: MainProcess::new(kernel.main_pid),
            kernel: Mutex::new(kernel),
            sched,
            metrics: SchedulerMetricsInner::default(),
            events,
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
            fault,
            timer_notify,
            vm_handles: Mutex::new(OsVmHandles::default()),
            live_stores: AtomicUsize::new(0),
            next_store_id: AtomicU64::new(1),
            boot: Some(boot),
            life,
        }
    }

    /// Where this OS is in its life (`docs/arch.md` §12.2).
    #[must_use]
    pub fn state(&self) -> OsState {
        self.life.state()
    }

    /// This OS's id on its Host (`docs/arch.md` §13.1; [`Host::oses`]).
    #[must_use]
    pub fn id(&self) -> OsId {
        self.life.id()
    }

    pub(crate) fn mark_started(&self) {
        self.life.mark_started();
        self.record_event(OsEventKind::Started {
            main_pid: self.main_pid(),
        });
    }

    pub(crate) fn mark_ended(&self) {
        let was_ended = self.state() == OsState::Ended;
        self.life.mark_ended();
        if !was_ended {
            self.record_event(OsEventKind::Ended {
                outcome: self.outcome(),
            });
        }
    }

    /// The kernel state of an OS nothing else can reach yet: no lock to take.
    pub(crate) fn kernel_mut(&mut self) -> &mut KernelState {
        self.kernel.get_mut().unwrap_or_else(PoisonError::into_inner)
    }

    /// The [`Host`] this OS runs on.
    #[must_use]
    pub const fn host(&self) -> &Arc<Host> {
        &self.host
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
    ///
    /// A panic while the guard is held poisons the lock, and is the OS's fault at once
    /// (`docs/arch.md` §13.3): the OS ends as `Faulted`, on whichever thread the panic was.
    pub fn lock_kernel(&self) -> Result<KernelLockGuard<'_>, KernelBug> {
        acquire_kernel_lock(&self.kernel, &self.metrics, &self.fault)
    }

    /// The kernel state of an OS whose tasks have stopped, whether or not a panic poisoned the
    /// lock: for what a run leaves behind (its output, its crash reports), which is kept as far
    /// as it got even when the OS faulted.
    pub(crate) fn lock_kernel_at_end(&self) -> MutexGuard<'_, KernelState> {
        self.kernel.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Where a panic in one of this OS's tasks is recorded (`docs/arch.md` §13.3).
    pub(crate) const fn fault(&self) -> &FaultLatch {
        &self.fault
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

    /// Ends the OS with [`OsOutcome::OomKilled`] and interrupts every running vCPU.
    pub(crate) fn trigger_oom_kill(&self, diag: OomDiagnosis) {
        self.record_event(OsEventKind::Oom {
            used: diag.used_bytes,
            limit: diag.limit_bytes,
            count: self.budget.oom_count(),
            kill: true,
            detail: Some(diag.to_string()),
        });
        self.sched.end_with(OsOutcome::OomKilled(Box::new(diag)));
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

    pub(crate) fn note_store_created(&self, store_id: u64) {
        self.live_stores.fetch_add(1, Ordering::AcqRel);
        self.life.note_store_created();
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
        self.life.note_store_dropped();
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

    pub(crate) fn compile_cached_arc(
        &self,
        wasm_bytes: &Arc<[u8]>,
        label: Option<&str>,
    ) -> VmResult<(Module, TargetHeader)> {
        self.host.compile_cached_arc(wasm_bytes, label)
    }

    pub(crate) fn lock_handles(&self) -> MutexGuard<'_, OsVmHandles> {
        self.vm_handles.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

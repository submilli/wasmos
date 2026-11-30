//! OS-owned [`ProcessVm`] run queue (`OsRunQueue`), explicit VM states (`VmRunState`), and
//! race-free vCPU hand-off (`docs/arch.md` §3.2, §4.2, §4.3, §4.8; `docs/arch-plan.md` M2-02).
//!
//! Upholds `docs/arch.md` §4.2 & §4.3:
//! - Every live [`ProcessVm`] in an [`Os`] is in strictly one of three states ([`VmRunState`]):
//!   `Parked` (no runnable thread), `Queued` (in FIFO order on [`OsRunQueue`]), or `Running`
//!   (owned by value on at most one vCPU, preventing threads of one process from running in
//!   parallel by construction).
//! - Lock-ordering rule: `OsRunQueue::inner` is strictly a leaf lock — it may be acquired briefly
//!   under [`Os::lock_kernel`] or standalone, and it never acquires any other lock or drops a
//!   [`ProcessVm`] while held.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::Notify;
use wasmos_kernel::sched::{ProcRunState, VmSchedHook};
use wasmos_kernel::state::KernelState;

use crate::error::{KernelBug, VmInputEvent};
use crate::host::is_in_host_worker;
use crate::os::Os;
use crate::process_vm::ProcessVm;

/// Explicit scheduling state of a [`ProcessVm`] owned by an [`Os`] (`docs/arch.md` §4.2;
/// `docs/arch-plan.md` M2-02).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmRunState {
    /// No runnable threads; stored in [`OsRunQueue`] and neither queued nor held by any vCPU.
    Parked,
    /// Queued in FIFO round-robin order on [`OsRunQueue`] awaiting hand-off to a vCPU.
    Queued,
    /// Checked out by value and currently executing on one vCPU.
    Running,
}

/// Result of attempting a non-blocking run-queue check-out before parking a vCPU.
pub(crate) enum PopAttempt {
    /// Checked out a [`VmRunState::Running`] `(ProcessVm, tid)` ready to execute.
    Ready((Box<ProcessVm>, i32)),
    /// No [`ProcessVm`] is queued right now; park this vCPU until notified or woken.
    Park,
    /// The OS has finished or has no processes remaining.
    Stopped,
}

/// Outcome of parking a vCPU inside [`Os::wait_for_wakeup`], processed after dropping pinned
/// `Notified` futures so wakeups never consume permits on an already-awake vCPU.
pub(crate) enum WakeOutcome {
    /// Woken by [`OsRunQueue`] or a timer deadline expiration.
    Woke,
    /// Received a host console/TTY input event (or `None` on channel EOF).
    Input(Option<VmInputEvent>),
    /// Signalled by `NetWakeQueue` for socket readiness.
    Net,
    /// All threads are blocked with no timers, live input, socket waiters, or running VMs.
    IdleDeadlock,
}

#[derive(Default)]
struct OsRunQueueInner {
    parked: BTreeMap<i32, Box<ProcessVm>>,
    queued: BTreeMap<i32, Box<ProcessVm>>,
    queued_order: VecDeque<i32>,
    running: BTreeSet<i32>,
    stopped: bool,
}

/// Per-[`Os`] run queue and [`ProcessVm`] ownership table (`docs/arch.md` §3.2, §4.2, §4.3).
pub(crate) struct OsRunQueue {
    inner: Mutex<OsRunQueueInner>,
    notify: Notify,
}

const _: fn() = || {
    fn assert_send<T: Send>() {}
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send::<ProcessVm>();
    assert_send_sync::<OsRunQueue>();
};

impl OsRunQueue {
    #[must_use]
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(OsRunQueueInner::default()),
            notify: Notify::new(),
        })
    }

    fn lock_inner(&self) -> std::sync::MutexGuard<'_, OsRunQueueInner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns `pid`'s current [`VmRunState`], or `None` if `pid` has no live [`ProcessVm`].
    #[must_use]
    pub(crate) fn vm_run_state(&self, pid: i32) -> Option<VmRunState> {
        let g = self.lock_inner();
        if g.running.contains(&pid) {
            Some(VmRunState::Running)
        } else if g.queued.contains_key(&pid) {
            Some(VmRunState::Queued)
        } else if g.parked.contains_key(&pid) {
            Some(VmRunState::Parked)
        } else {
            None
        }
    }

    /// Returns the sorted PIDs of all [`VmRunState::Parked`] [`ProcessVm`]s.
    #[must_use]
    pub(crate) fn parked_pids(&self) -> Vec<i32> {
        self.lock_inner().parked.keys().copied().collect()
    }

    /// Returns the PIDs of all [`VmRunState::Queued`] [`ProcessVm`]s in FIFO run-queue order.
    #[must_use]
    pub(crate) fn queued_pids(&self) -> Vec<i32> {
        self.lock_inner().queued_order.iter().copied().collect()
    }

    /// Returns the sorted PIDs of all [`VmRunState::Running`] [`ProcessVm`]s held by vCPUs.
    #[must_use]
    pub(crate) fn running_pids(&self) -> Vec<i32> {
        self.lock_inner().running.iter().copied().collect()
    }

    /// Returns the number of [`ProcessVm`]s currently queued in FIFO order awaiting a vCPU.
    #[must_use]
    pub(crate) fn len(&self) -> usize {
        self.lock_inner().queued_order.len()
    }

    #[must_use]
    pub(crate) fn running_count(&self) -> usize {
        self.lock_inner().running.len()
    }

    #[must_use]
    pub(crate) fn is_stopped(&self) -> bool {
        self.lock_inner().stopped
    }

    pub(crate) fn notify_one(&self) {
        self.notify.notify_one();
    }

    pub(crate) fn notify_all(&self) {
        self.notify.notify_waiters();
    }

    /// Marks the OS run queue stopped and wakes every parked vCPU.
    pub(crate) fn shutdown(&self) {
        self.lock_inner().stopped = true;
        self.notify.notify_waiters();
    }

    /// Stops the run queue and drops every remaining `Parked` and `Queued` [`ProcessVm`] outside
    /// all locks, returning all `Store`s and budget reservations immediately.
    pub(crate) fn shutdown_all(&self) {
        let (parked, queued) = {
            let mut g = self.lock_inner();
            g.stopped = true;
            g.queued_order.clear();
            g.running.clear();
            (
                std::mem::take(&mut g.parked),
                std::mem::take(&mut g.queued),
            )
        };
        self.notify.notify_waiters();
        drop(parked);
        drop(queued);
    }

    /// Registers a newly constructed [`ProcessVm`] in [`VmRunState::Parked`] prior to calling
    /// [`KernelState::enqueue_runnable`] under the kernel lock.
    ///
    /// Returns any displaced stale [`ProcessVm`] (or `proc_vm` itself if already stopped) so
    /// callers can drop it outside [`Os::lock_kernel`].
    #[must_use]
    pub(crate) fn insert_parked(&self, proc_vm: Box<ProcessVm>) -> Option<Box<ProcessVm>> {
        let pid = proc_vm.pid;
        let mut g = self.lock_inner();
        if g.stopped {
            return Some(proc_vm);
        }
        g.running.remove(&pid);
        g.queued_order.retain(|&q| q != pid);
        let prev_q = g.queued.remove(&pid);
        let prev_p = g.parked.insert(pid, proc_vm);
        prev_q.or(prev_p)
    }

    /// Checks out the next runnable `(ProcessVm, tid)` under the kernel lock, transitioning `pid`
    /// from [`VmRunState::Queued`] to [`VmRunState::Running`].
    pub(crate) fn try_pop_next(&self, k: &mut KernelState) -> Option<(Box<ProcessVm>, i32)> {
        while let Some((pid, tid)) = k.pop_next_runnable_step() {
            let (taken, more_queued) = {
                let mut g = self.lock_inner();
                if g.queued_order.front() == Some(&pid) {
                    g.queued_order.pop_front();
                } else {
                    g.queued_order.retain(|&q| q != pid);
                }
                let vm_opt = g.queued.remove(&pid).or_else(|| g.parked.remove(&pid));
                if vm_opt.is_some() {
                    g.running.insert(pid);
                }
                (vm_opt, !g.queued_order.is_empty())
            };
            if let Some(proc_vm) = taken {
                if more_queued {
                    self.notify.notify_one();
                }
                return Some((proc_vm, tid));
            }
            k.finish_process_step(pid, tid);
        }
        None
    }

    /// Returns a checked-out [`ProcessVm`] from [`VmRunState::Running`] to either
    /// [`VmRunState::Queued`] or [`VmRunState::Parked`] after [`KernelState::finish_process_step`].
    #[must_use]
    pub(crate) fn checkin_after_step(
        &self,
        proc_vm: Box<ProcessVm>,
        new_state: ProcRunState,
        has_timers: bool,
    ) -> Option<Box<ProcessVm>> {
        let pid = proc_vm.pid;
        let (displaced, notify_one, notify_all) = {
            let mut g = self.lock_inner();
            g.running.remove(&pid);
            match new_state {
                ProcRunState::Queued => {
                    if !g.queued_order.contains(&pid) {
                        g.queued_order.push_back(pid);
                    }
                    let prev = g.queued.insert(pid, proc_vm);
                    (prev, true, false)
                }
                ProcRunState::Parked | ProcRunState::Running { .. } => {
                    g.queued_order.retain(|&q| q != pid);
                    let prev_q = g.queued.remove(&pid);
                    let prev_p = g.parked.insert(pid, proc_vm);
                    let idle = g.running.is_empty() && g.queued.is_empty();
                    (prev_q.or(prev_p), !idle && has_timers, idle)
                }
            }
        };
        if notify_one {
            self.notify.notify_one();
        } else if notify_all {
            self.notify.notify_waiters();
        }
        displaced
    }

    /// Cleans up [`VmRunState::Running`] tracking for `pid` when its process exits, stopping the
    /// run queue if `is_pid1` is `true`.
    #[must_use]
    pub(crate) fn finish_exited_process(
        &self,
        pid: i32,
        is_pid1: bool,
    ) -> Option<Box<ProcessVm>> {
        let (stray, should_wake_all) = {
            let mut g = self.lock_inner();
            g.running.remove(&pid);
            g.queued_order.retain(|&q| q != pid);
            let stray = g.queued.remove(&pid).or_else(|| g.parked.remove(&pid));
            if is_pid1 {
                g.stopped = true;
                (stray, true)
            } else {
                let idle = g.running.is_empty() && g.queued.is_empty();
                (stray, idle)
            }
        };
        if should_wake_all {
            self.notify.notify_waiters();
        }
        stray
    }

    /// Awaits and checks out the next queued `(ProcessVm, tid)` for a vCPU loop (`docs/arch.md`
    /// §4.2, §4.8), parking this vCPU until a [`ProcessVm`] is queued or the OS finishes.
    pub(crate) async fn next(&self, os: &Os) -> Result<Option<(Box<ProcessVm>, i32)>, KernelBug> {
        loop {
            if self.is_stopped() {
                return Ok(None);
            }
            match os.drain_events_and_try_pop()? {
                PopAttempt::Ready(step) => return Ok(Some(step)),
                PopAttempt::Stopped => return Ok(None),
                PopAttempt::Park => {}
            }

            let (wake_outcome, handoff_pollers) = {
                let rq_notified = self.notify.notified();
                tokio::pin!(rq_notified);
                rq_notified.as_mut().enable();

                let net_notified = os.net_wakes().notify_handle().notified();
                tokio::pin!(net_notified);
                net_notified.as_mut().enable();

                let (rechecked, earliest_deadline, has_net_waiters, has_running_vms) = {
                    let mut k = os.lock_kernel()?;
                    k.flush_net_wakes();
                    let now = os.clock.now_instant();
                    if !k.timer_waiters.is_empty() {
                        let _ = k.wake_expired_timers(now);
                    }
                    if self.is_stopped() {
                        return Ok(None);
                    }
                    if let Some(step) = self.try_pop_next(&mut k) {
                        (PopAttempt::Ready(step), None, false, false)
                    } else if k.processes.is_empty() {
                        (PopAttempt::Stopped, None, false, false)
                    } else {
                        let earliest = k.earliest_deadline();
                        let net_waiters = k.net.has_active_waiters(|tid| {
                            k.threads
                                .get(&tid)
                                .and_then(|t| k.processes.get(&t.pid))
                                .is_some_and(|p| !p.stopped)
                        });
                        let running_vms = self.running_count() > 0;
                        (PopAttempt::Park, earliest, net_waiters, running_vms)
                    }
                };

                match rechecked {
                    PopAttempt::Ready(step) => return Ok(Some(step)),
                    PopAttempt::Stopped => {
                        self.shutdown();
                        return Ok(None);
                    }
                    PopAttempt::Park => {}
                }

                os.wait_for_wakeup(
                    rq_notified,
                    net_notified,
                    earliest_deadline,
                    has_net_waiters,
                    has_running_vms,
                )
                .await
            };

            match wake_outcome {
                WakeOutcome::Woke => {}
                WakeOutcome::Input(ev) => {
                    if os.apply_recv_event(ev)? {
                        self.notify_all();
                    }
                }
                WakeOutcome::Net => {
                    os.flush_net_waiters()?;
                }
                WakeOutcome::IdleDeadlock => {
                    self.shutdown();
                    return Ok(None);
                }
            }
            if handoff_pollers && !self.is_stopped() {
                self.notify_one();
            }
        }
    }
}

impl VmSchedHook for OsRunQueue {
    fn on_queued(&self, pid: i32) {
        let moved = {
            let mut g = self.lock_inner();
            if let Some(vm) = g.parked.remove(&pid) {
                if !g.queued_order.contains(&pid) {
                    g.queued_order.push_back(pid);
                }
                let _ = g.queued.insert(pid, vm);
                true
            } else {
                false
            }
        };
        if moved {
            self.notify.notify_one();
        }
    }

    fn on_unqueued_to_parked(&self, pid: i32) {
        let mut g = self.lock_inner();
        g.queued_order.retain(|&q| q != pid);
        if let Some(vm) = g.queued.remove(&pid) {
            let _ = g.parked.insert(pid, vm);
        }
    }
}

/// Coordinates deterministic reclamation of worker-pool `vcpu_loop` tasks on OS exit or mid-flight
/// cancellation (`docs/arch-plan.md` M2-03), holding zero `Arc<Os>` references.
pub(crate) struct VcpuTracker {
    active: Mutex<usize>,
    cvar: Condvar,
}

impl VcpuTracker {
    #[must_use]
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            active: Mutex::new(0),
            cvar: Condvar::new(),
        })
    }

    pub(crate) fn enter(self: &Arc<Self>) -> VcpuTaskGuard {
        let mut g = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        *g = g.saturating_add(1);
        drop(g);
        VcpuTaskGuard {
            tracker: Arc::clone(self),
        }
    }

    pub(crate) fn wait_all_exited(&self) {
        if is_in_host_worker() {
            return;
        }
        let mut g = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        while *g > 0 {
            let (next, res) = self
                .cvar
                .wait_timeout(g, Duration::from_secs(5))
                .unwrap_or_else(PoisonError::into_inner);
            g = next;
            if res.timed_out() {
                break;
            }
        }
    }
}

pub(crate) struct VcpuTaskGuard {
    tracker: Arc<VcpuTracker>,
}

impl Drop for VcpuTaskGuard {
    fn drop(&mut self) {
        let mut g = self
            .tracker
            .active
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *g = g.saturating_sub(1);
        if *g == 0 {
            self.tracker.cvar.notify_all();
        }
    }
}

/// RAII session guard ensuring all `Parked`, `Queued`, and worker-held [`ProcessVm`]s are dropped
/// on exit, error, or async cancellation so `StoreData -> Arc<Os>` cycles cannot leak.
pub(crate) struct OsShutdownGuard<'a> {
    os: &'a Os,
    tracker: Arc<VcpuTracker>,
}

impl<'a> OsShutdownGuard<'a> {
    #[must_use]
    pub(crate) const fn new(os: &'a Os, tracker: Arc<VcpuTracker>) -> Self {
        Self { os, tracker }
    }
}

impl Drop for OsShutdownGuard<'_> {
    fn drop(&mut self) {
        self.os.sched.shutdown_all();
        self.os.engine().increment_epoch();
        self.tracker.wait_all_exited();
    }
}

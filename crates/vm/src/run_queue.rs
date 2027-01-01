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
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::Notify;
use wasmos_kernel::sched::{ProcRunState, ThreadState, VmSchedHook};
use wasmos_kernel::state::KernelState;

use crate::error::{KernelBug, OsOutcome};
use crate::metrics::ParkedVcpuGuard;
use crate::os::Os;
use crate::process_vm::ProcessVm;
pub(crate) use crate::teardown::{VcpuTaskGuard, VcpuTracker};

#[path = "run_queue_outcome.rs"]
mod outcome;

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
enum PopAttempt {
    /// Checked out a [`VmRunState::Running`] `(ProcessVm, tid)` ready to execute.
    Ready((Box<ProcessVm>, i32)),
    /// No [`ProcessVm`] is queued right now; park this vCPU until notified on [`OsRunQueue`].
    Park,
    /// The OS has finished or has no processes remaining.
    Stopped,
    /// All threads are blocked with no armed timers, live input, socket/fs waiters, or running VMs.
    IdleDeadlock,
}

#[derive(Default)]
struct OsRunQueueInner {
    parked: BTreeMap<i32, Box<ProcessVm>>,
    queued: BTreeMap<i32, Box<ProcessVm>>,
    queued_order: VecDeque<i32>,
    running: BTreeSet<i32>,
    stopped: bool,
    outcome: Option<OsOutcome>,
}

/// Per-[`Os`] run queue and [`ProcessVm`] ownership table (`docs/arch.md` §3.2, §4.2, §4.3).
pub(crate) struct OsRunQueue {
    inner: Mutex<OsRunQueueInner>,
    stopped: AtomicBool,
    max_queued_len: AtomicUsize,
    notify: Notify,
    shutdown_notify: Arc<Notify>,
    timer_notify: Arc<Notify>,
    net_notify: Arc<Notify>,
    inflight_teardowns: AtomicUsize,
    tracker: Arc<VcpuTracker>,
}

const _: fn() = || {
    fn assert_send<T: Send>() {}
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send::<ProcessVm>();
    assert_send_sync::<OsRunQueue>();
};

impl OsRunQueue {
    #[must_use]
    pub(crate) fn new(timer_notify: Arc<Notify>, net_notify: Arc<Notify>) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(OsRunQueueInner::default()),
            stopped: AtomicBool::new(false),
            max_queued_len: AtomicUsize::new(0),
            notify: Notify::new(),
            shutdown_notify: Arc::new(Notify::new()),
            timer_notify,
            net_notify,
            inflight_teardowns: AtomicUsize::new(0),
            tracker: VcpuTracker::new(),
        })
    }

    #[must_use]
    pub(crate) fn shutdown_notify(&self) -> Arc<Notify> {
        Arc::clone(&self.shutdown_notify)
    }

    fn wake_all_tasks(&self) {
        self.notify.notify_waiters();
        self.shutdown_notify.notify_waiters();
        self.timer_notify.notify_waiters();
        self.net_notify.notify_waiters();
    }

    #[must_use]
    pub(crate) fn tracker(&self) -> &Arc<VcpuTracker> {
        &self.tracker
    }

    #[must_use]
    pub(crate) fn has_inflight_teardowns(&self) -> bool {
        self.inflight_teardowns.load(Ordering::Acquire) > 0
    }

    pub(crate) fn inc_inflight_teardowns(&self) {
        self.inflight_teardowns.fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn dec_inflight_teardowns(&self) {
        self.inflight_teardowns.fetch_sub(1, Ordering::AcqRel);
    }

    pub(crate) fn remove_running_for_teardown(&self, pid: i32) {
        let mut g = self.lock_inner();
        g.running.remove(&pid);
        g.queued_order.retain(|&q| q != pid);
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

    /// Returns `(run_queue_len, run_queue_max_len, running_vms, parked_vms)` under one lock
    /// acquisition for [`crate::metrics::SchedulerMetrics`].
    #[must_use]
    pub(crate) fn queue_snapshot(&self) -> (usize, usize, usize, usize) {
        let g = self.lock_inner();
        let queued = g.queued_order.len();
        let max_q = self.max_queued_len.load(Ordering::Relaxed).max(queued);
        (queued, max_q, g.running.len(), g.parked.len())
    }

    /// Returns the run outcome once the main process has exited or the OS was ended for it.
    #[must_use]
    pub(crate) fn outcome(&self) -> Option<OsOutcome> {
        self.lock_inner().outcome.clone()
    }

    #[must_use]
    pub(crate) fn running_count(&self) -> usize {
        self.lock_inner().running.len()
    }

    fn mark_deadlocked_locked(&self) {
        let mut g = self.lock_inner();
        if !g.stopped {
            g.stopped = true;
            g.record(OsOutcome::Deadlocked);
            self.stopped.store(true, Ordering::SeqCst);
        }
    }

    #[must_use]
    pub(crate) fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    pub(crate) fn notify_all(&self) {
        self.notify.notify_waiters();
    }

    pub(crate) fn notify_if_idle(&self) {
        let idle = {
            let g = self.lock_inner();
            !g.stopped && g.running.is_empty() && g.queued.is_empty()
        };
        if idle {
            self.notify.notify_one();
        }
    }

    /// Marks the OS run queue stopped and wakes every parked vCPU and OS event task.
    pub(crate) fn shutdown(&self) {
        let mut g = self.lock_inner();
        g.stopped = true;
        self.stopped.store(true, Ordering::SeqCst);
        drop(g);
        self.wake_all_tasks();
    }

    /// Stops the run queue and drops every remaining `Parked` and `Queued` [`ProcessVm`] outside
    /// all locks, returning all `Store`s and budget reservations immediately.
    pub(crate) fn shutdown_all(&self) {
        let (parked, queued) = {
            let mut g = self.lock_inner();
            g.stopped = true;
            self.stopped.store(true, Ordering::SeqCst);
            g.queued_order.clear();
            g.running.clear();
            (
                std::mem::take(&mut g.parked),
                std::mem::take(&mut g.queued),
            )
        };
        self.wake_all_tasks();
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
        let mut remaining = k.proc_run_queue.len().saturating_add(1);
        while remaining > 0 {
            let Some((pid, tid)) = k.pop_next_runnable_step() else {
                break;
            };
            remaining = remaining.saturating_sub(1);
            let (taken, more_queued) = {
                let mut g = self.lock_inner();
                // `shutdown_all()` drains `queued`/`parked` without taking `os.lock_kernel()`;
                // re-enqueuing `pid` via `finish_process_step` once stopped would livelock under
                // the kernel lock.
                if g.stopped {
                    return None;
                }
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
    ) -> Option<Box<ProcessVm>> {
        let pid = proc_vm.pid;
        let (displaced, notify_one) = {
            let mut g = self.lock_inner();
            g.running.remove(&pid);
            // Drained by `shutdown_all` since the caller's check: hand it back (Store -> Arc<Os>).
            if g.stopped {
                return Some(proc_vm);
            }
            match new_state {
                ProcRunState::Queued => {
                    if !g.queued_order.contains(&pid) {
                        g.queued_order.push_back(pid);
                        self.max_queued_len
                            .fetch_max(g.queued_order.len(), Ordering::Relaxed);
                    }
                    let prev = g.queued.insert(pid, proc_vm);
                    (prev, true)
                }
                ProcRunState::Parked | ProcRunState::Running { .. } => {
                    g.queued_order.retain(|&q| q != pid);
                    let prev_q = g.queued.remove(&pid);
                    let prev_p = g.parked.insert(pid, proc_vm);
                    (prev_q.or(prev_p), false)
                }
            }
        };
        if notify_one {
            self.notify.notify_one();
        }
        displaced
    }

    /// Cleans up [`VmRunState::Running`] tracking for `pid` when its process exits, stopping the
    /// run queue and recording `main_outcome` when the main process exits.
    #[must_use]
    pub(crate) fn finish_exited_process(
        &self,
        pid: i32,
        main_outcome: Option<OsOutcome>,
    ) -> Option<Box<ProcessVm>> {
        let (stray, stop_all, wake_one) = {
            let mut g = self.lock_inner();
            g.running.remove(&pid);
            g.queued_order.retain(|&q| q != pid);
            let stray = g.queued.remove(&pid).or_else(|| g.parked.remove(&pid));
            if let Some(outcome) = main_outcome {
                g.stopped = true;
                g.record(outcome);
                self.stopped.store(true, Ordering::SeqCst);
                (stray, true, false)
            } else {
                let idle = g.running.is_empty() && g.queued.is_empty();
                (stray, false, idle)
            }
        };
        if stop_all {
            self.wake_all_tasks();
        } else if wake_one {
            self.notify.notify_one();
        }
        stray
    }

    /// Awaits and checks out the next queued `(ProcessVm, tid)` for a vCPU loop (`docs/arch.md`
    /// §4.2, §4.6, §4.8), parking purely on the run-queue [`Notify`] while the per-OS timer,
    /// socket-wake, and console-event tasks route external events through the kernel lock.
    pub(crate) async fn next(&self, os: &Os) -> Result<Option<(Box<ProcessVm>, i32)>, KernelBug> {
        loop {
            if self.is_stopped() {
                return Ok(None);
            }

            let rq_notified = self.notify.notified();
            tokio::pin!(rq_notified);
            rq_notified.as_mut().enable();

            let decision = {
                let mut k = os.lock_kernel()?;
                if self.is_stopped() {
                    PopAttempt::Stopped
                } else if let Some(step) = self.try_pop_next(&mut k) {
                    PopAttempt::Ready(step)
                } else if self.is_stopped()
                    || (k.processes.is_empty() && !self.has_inflight_teardowns())
                {
                    PopAttempt::Stopped
                } else {
                    let has_timers = k.earliest_deadline().is_some();
                    let has_net_or_fs = k.net.has_active_waiters(|tid| {
                        k.threads
                            .get(&tid)
                            .and_then(|t| k.processes.get(&t.pid))
                            .is_some_and(|p| !p.stopped)
                    }) || k.fs_async.has_active_waiters(|tid| {
                        k.threads
                            .get(&tid)
                            .is_some_and(|t| t.state != ThreadState::Dead)
                    });
                    let has_running = self.running_count() > 0 || self.has_inflight_teardowns();
                    // The console before the wake queue: its embedder's end queues the wake-up
                    // for a change before anyone can see the change (`console/stream.rs`).
                    let console_alive = k.console.keeps_alive();
                    let has_pending_net = os.net_wakes().has_pending();
                    if has_timers
                        || has_net_or_fs
                        || has_running
                        || has_pending_net
                        || console_alive
                    {
                        PopAttempt::Park
                    } else {
                        self.mark_deadlocked_locked();
                        PopAttempt::IdleDeadlock
                    }
                }
            };

            match decision {
                PopAttempt::Ready(step) => return Ok(Some(step)),
                PopAttempt::Stopped => {
                    self.shutdown();
                    return Ok(None);
                }
                PopAttempt::IdleDeadlock => {
                    self.wake_all_tasks();
                    os.bump_epoch_for_shutdown();
                    return Ok(None);
                }
                PopAttempt::Park => {
                    let _parked = ParkedVcpuGuard::enter(os.metrics());
                    rq_notified.await;
                }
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
                    self.max_queued_len
                        .fetch_max(g.queued_order.len(), Ordering::Relaxed);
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
        let idle = {
            let mut g = self.lock_inner();
            g.queued_order.retain(|&q| q != pid);
            if let Some(vm) = g.queued.remove(&pid) {
                let _ = g.parked.insert(pid, vm);
            }
            g.running.is_empty() && g.queued.is_empty()
        };
        if idle {
            self.notify.notify_one();
        }
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
#[path = "run_queue_tests.rs"]
mod tests;

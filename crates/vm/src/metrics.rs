//! Per-[`Os`] scheduler and kernel-lock metrics (`docs/arch.md` §4.4, §4.8;
//! `docs/arch-plan.md` M2-09, M2-11).
//!
//! Upholds Invariant I5 and zero-contention accounting:
//! - Every acquisition of [`Os::lock_kernel`] returns [`KernelLockGuard`], which wraps
//!   `MutexGuard<'_, KernelState>` (`!Send`, caught by `clippy::await_holding_lock` and Rust's
//!   `Send` bounds on worker-pool futures) and records lock wait/hold durations using lock-free
//!   atomics.
//! - Uncontended acquisitions take the fast `try_lock` path with sampled hold timing (one in
//!   [`HOLD_SAMPLE_STRIDE`] uncontended acquisitions is timed and weighted; contended acquisitions
//!   and any hold that blocks a waiter are always timed accurately).
//! - Run-queue length, peak run-queue length, context/thread/process switches, and parked vCPU
//!   counts are exposed through [`Os::scheduler_metrics`].

#![forbid(unsafe_code)]

use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant};

use wasmos_kernel::fault::FaultLatch;
use wasmos_kernel::state::KernelState;

use crate::error::{KernelBug, OsOutcome};
use crate::os::Os;

/// Point-in-time snapshot of per-[`Os`] scheduler and kernel-lock metrics
/// (`docs/arch.md` §4.4, §4.8; `docs/arch-plan.md` M2-09, M2-11).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SchedulerMetrics {
    /// Total number of [`Os::lock_kernel`] acquisitions.
    pub kernel_lock_acquisitions: u64,
    /// Number of [`Os::lock_kernel`] acquisitions that blocked waiting for another holder.
    pub kernel_lock_contentions: u64,
    /// Cumulative time spent waiting to acquire the per-OS kernel lock.
    pub kernel_lock_wait_total: Duration,
    /// Maximum single wait time observed acquiring the per-OS kernel lock.
    pub kernel_lock_wait_max: Duration,
    /// Cumulative time spent holding the per-OS kernel lock.
    pub kernel_lock_hold_total: Duration,
    /// Maximum single hold time observed for the per-OS kernel lock.
    pub kernel_lock_hold_max: Duration,
    /// Current number of queued `ProcessVm`s awaiting a vCPU (`VmRunState::Queued`).
    pub run_queue_len: usize,
    /// Peak (high-water mark) run-queue length observed over the OS lifetime.
    pub run_queue_max_len: usize,
    /// Current number of `ProcessVm`s executing on vCPUs (`VmRunState::Running`).
    pub running_vms: usize,
    /// Current number of `ProcessVm`s parked with no runnable threads (`VmRunState::Parked`).
    pub parked_vms: usize,
    /// Total number of guest thread steps dispatched by vCPUs.
    pub context_switches: u64,
    /// Number of steps where a vCPU switched to a different `tid` than its previous step.
    pub thread_switches: u64,
    /// Number of steps where a vCPU switched to a different `pid` than its previous step.
    pub process_switches: u64,
    /// Number of times a vCPU parked on an empty run queue (`docs/arch.md` §4.8).
    pub vcpu_parks: u64,
    /// Current number of vCPU loops parked awaiting run-queue work.
    pub parked_vcpus: usize,
    /// Current number of live vCPU loops for this OS.
    pub active_vcpus: usize,
}

impl SchedulerMetrics {
    /// Mean kernel-lock hold duration across all acquisitions (`Duration::ZERO` if none).
    #[must_use]
    pub fn avg_kernel_lock_hold(&self) -> Duration {
        let total_ns = duration_to_u64_ns(self.kernel_lock_hold_total);
        total_ns
            .checked_div(self.kernel_lock_acquisitions)
            .map_or(Duration::ZERO, Duration::from_nanos)
    }

    /// Mean kernel-lock wait duration across all acquisitions (`Duration::ZERO` if none).
    #[must_use]
    pub fn avg_kernel_lock_wait(&self) -> Duration {
        let total_ns = duration_to_u64_ns(self.kernel_lock_wait_total);
        total_ns
            .checked_div(self.kernel_lock_acquisitions)
            .map_or(Duration::ZERO, Duration::from_nanos)
    }

    /// Mean kernel-lock wait duration across contended acquisitions (`Duration::ZERO` if none).
    #[must_use]
    pub fn avg_contended_lock_wait(&self) -> Duration {
        let total_ns = duration_to_u64_ns(self.kernel_lock_wait_total);
        total_ns
            .checked_div(self.kernel_lock_contentions)
            .map_or(Duration::ZERO, Duration::from_nanos)
    }
}

/// Sample one in `HOLD_SAMPLE_STRIDE` uncontended kernel-lock acquisitions for hold-duration
/// timing. Power of two so the uncontended fast path is a single bitmask test with zero host
/// clock reads on 31 out of 32 acquisitions.
const HOLD_SAMPLE_STRIDE: u64 = 32;
const HOLD_SAMPLE_MASK: u64 = HOLD_SAMPLE_STRIDE - 1;

/// Lock-free atomic backing store for [`SchedulerMetrics`] owned by [`Os`].
pub(crate) struct SchedulerMetricsInner {
    epoch: Instant,
    lock_acquisitions: AtomicU64,
    lock_contentions: AtomicU64,
    lock_wait_total_ns: AtomicU64,
    lock_wait_max_ns: AtomicU64,
    lock_hold_total_ns: AtomicU64,
    lock_hold_max_ns: AtomicU64,
    /// Earliest waiter arrival time (ns >= 1 since `epoch`) while the lock is held, or `0`.
    contended_since_ns: AtomicU64,
    lock_clock_reads: AtomicU64,
    context_switches: AtomicU64,
    thread_switches: AtomicU64,
    process_switches: AtomicU64,
    vcpu_parks: AtomicU64,
    parked_vcpus: AtomicUsize,
    cpu_time_ns: AtomicU64,
}

impl Default for SchedulerMetricsInner {
    fn default() -> Self {
        Self {
            epoch: Instant::now(),
            lock_acquisitions: AtomicU64::new(0),
            lock_contentions: AtomicU64::new(0),
            lock_wait_total_ns: AtomicU64::new(0),
            lock_wait_max_ns: AtomicU64::new(0),
            lock_hold_total_ns: AtomicU64::new(0),
            lock_hold_max_ns: AtomicU64::new(0),
            contended_since_ns: AtomicU64::new(0),
            lock_clock_reads: AtomicU64::new(0),
            context_switches: AtomicU64::new(0),
            thread_switches: AtomicU64::new(0),
            process_switches: AtomicU64::new(0),
            vcpu_parks: AtomicU64::new(0),
            parked_vcpus: AtomicUsize::new(0),
            cpu_time_ns: AtomicU64::new(0),
        }
    }
}

const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<SchedulerMetrics>();
    assert_send_sync::<SchedulerMetricsInner>();
};

impl SchedulerMetricsInner {
    fn since_epoch_ns(&self, now: Instant) -> u64 {
        duration_to_u64_ns(now.saturating_duration_since(self.epoch)).max(1)
    }

    fn record_lock_acquire(&self, wait_ns: u64, contended: bool) -> u64 {
        let seq = self.lock_acquisitions.fetch_add(1, Ordering::Relaxed);
        if contended {
            self.lock_contentions.fetch_add(1, Ordering::Relaxed);
            self.lock_wait_total_ns.fetch_add(wait_ns, Ordering::Relaxed);
            self.lock_wait_max_ns.fetch_max(wait_ns, Ordering::Relaxed);
        }
        seq
    }

    fn record_lock_hold_weighted(&self, hold_ns: u64, weight: u64) {
        self.lock_hold_total_ns
            .fetch_add(hold_ns.saturating_mul(weight), Ordering::Relaxed);
        self.lock_hold_max_ns.fetch_max(hold_ns, Ordering::Relaxed);
    }

    pub(crate) fn record_context_switch(&self, prev: Option<(i32, i32)>, pid: i32, tid: i32) {
        self.context_switches.fetch_add(1, Ordering::Relaxed);
        if let Some((prev_pid, prev_tid)) = prev {
            if prev_tid != tid {
                self.thread_switches.fetch_add(1, Ordering::Relaxed);
            }
            if prev_pid != pid {
                self.process_switches.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub(crate) fn note_vcpu_parked(&self) {
        self.vcpu_parks.fetch_add(1, Ordering::Relaxed);
        self.parked_vcpus.fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn note_vcpu_unparked(&self) {
        self.parked_vcpus.fetch_sub(1, Ordering::AcqRel);
    }

    pub(crate) fn record_cpu_step(&self, elapsed_ns: u64) {
        self.cpu_time_ns.fetch_add(elapsed_ns, Ordering::Relaxed);
    }

    #[must_use]
    pub(crate) fn cpu_time(&self) -> Duration {
        Duration::from_nanos(self.cpu_time_ns.load(Ordering::Relaxed))
    }

    #[must_use]
    pub(crate) fn parked_vcpus(&self) -> usize {
        self.parked_vcpus.load(Ordering::Acquire)
    }

    #[must_use]
    pub(crate) fn snapshot(
        &self,
        run_queue_len: usize,
        run_queue_max_len: usize,
        running_vms: usize,
        parked_vms: usize,
        active_vcpus: usize,
    ) -> SchedulerMetrics {
        SchedulerMetrics {
            kernel_lock_acquisitions: self.lock_acquisitions.load(Ordering::Relaxed),
            kernel_lock_contentions: self.lock_contentions.load(Ordering::Relaxed),
            kernel_lock_wait_total: Duration::from_nanos(
                self.lock_wait_total_ns.load(Ordering::Relaxed),
            ),
            kernel_lock_wait_max: Duration::from_nanos(
                self.lock_wait_max_ns.load(Ordering::Relaxed),
            ),
            kernel_lock_hold_total: Duration::from_nanos(
                self.lock_hold_total_ns.load(Ordering::Relaxed),
            ),
            kernel_lock_hold_max: Duration::from_nanos(
                self.lock_hold_max_ns.load(Ordering::Relaxed),
            ),
            run_queue_len,
            run_queue_max_len,
            running_vms,
            parked_vms,
            context_switches: self.context_switches.load(Ordering::Relaxed),
            thread_switches: self.thread_switches.load(Ordering::Relaxed),
            process_switches: self.process_switches.load(Ordering::Relaxed),
            vcpu_parks: self.vcpu_parks.load(Ordering::Relaxed),
            parked_vcpus: self.parked_vcpus.load(Ordering::Acquire),
            active_vcpus,
        }
    }
}

enum HoldTiming {
    Unsampled,
    Sampled { acquired_at: Instant, weight: u64 },
}

/// RAII guard for [`Os::lock_kernel`] that records lock wait and hold durations into the owning
/// [`Os`]'s [`SchedulerMetrics`] (`docs/arch.md` §4.4; `docs/arch-plan.md` M2-11).
///
/// Wraps `MutexGuard<'a, KernelState>` (`!Send`), preserving Invariant I5 across async boundaries.
pub struct KernelLockGuard<'a> {
    guard: MutexGuard<'a, KernelState>,
    timing: HoldTiming,
    metrics: &'a SchedulerMetricsInner,
    fault: &'a FaultLatch,
}

impl Deref for KernelLockGuard<'_> {
    type Target = KernelState;

    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl DerefMut for KernelLockGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl Drop for KernelLockGuard<'_> {
    fn drop(&mut self) {
        match self.timing {
            HoldTiming::Sampled { acquired_at, weight } => {
                self.metrics.lock_clock_reads.fetch_add(1, Ordering::Relaxed);
                let held_ns = duration_to_u64_ns(acquired_at.elapsed());
                self.metrics.record_lock_hold_weighted(held_ns, weight);
                if self.metrics.contended_since_ns.load(Ordering::Relaxed) != 0 {
                    self.metrics.contended_since_ns.store(0, Ordering::Relaxed);
                }
            }
            HoldTiming::Unsampled => {
                if self.metrics.contended_since_ns.load(Ordering::Relaxed) != 0 {
                    let waited_from = self.metrics.contended_since_ns.swap(0, Ordering::Relaxed);
                    if waited_from != 0 {
                        self.metrics.lock_clock_reads.fetch_add(1, Ordering::Relaxed);
                        let now_ns = self.metrics.since_epoch_ns(Instant::now());
                        let held_ns = now_ns.saturating_sub(waited_from);
                        self.metrics.record_lock_hold_weighted(held_ns, 1);
                    }
                }
            }
        }
        // A panic is unwinding through the lock, which poisons it: no task of the OS can go
        // on. The OS ends now, without waiting for one of them to find the poison, and also
        // when the panic is on a thread that is none of its tasks (`docs/arch.md` §13.3).
        if std::thread::panicking() {
            self.fault.note_unwinding();
        }
    }
}

/// Acquires `mutex` while measuring blocking wait time and returning an instrumented
/// [`KernelLockGuard`].
pub(crate) fn acquire_kernel_lock<'a>(
    mutex: &'a Mutex<KernelState>,
    metrics: &'a SchedulerMetricsInner,
    fault: &'a FaultLatch,
) -> Result<KernelLockGuard<'a>, KernelBug> {
    match mutex.try_lock() {
        Ok(guard) => {
            let seq = metrics.record_lock_acquire(0, false);
            if metrics.contended_since_ns.load(Ordering::Relaxed) != 0 {
                metrics.contended_since_ns.store(0, Ordering::Relaxed);
            }
            let sample_weight = if seq & HOLD_SAMPLE_MASK == 0 {
                Some(if seq == 0 { 1 } else { HOLD_SAMPLE_STRIDE })
            } else if seq < HOLD_SAMPLE_STRIDE
                && metrics.lock_hold_total_ns.load(Ordering::Relaxed) == 0
            {
                Some(1)
            } else {
                None
            };
            let timing = match sample_weight {
                Some(weight) => {
                    metrics.lock_clock_reads.fetch_add(1, Ordering::Relaxed);
                    HoldTiming::Sampled {
                        acquired_at: Instant::now(),
                        weight,
                    }
                }
                None => HoldTiming::Unsampled,
            };
            Ok(KernelLockGuard {
                guard,
                timing,
                metrics,
                fault,
            })
        }
        Err(TryLockError::WouldBlock) => {
            metrics.lock_clock_reads.fetch_add(2, Ordering::Relaxed);
            let wait_start = Instant::now();
            let wait_mark = metrics.since_epoch_ns(wait_start);
            let _ = metrics.contended_since_ns.compare_exchange(
                0,
                wait_mark,
                Ordering::Relaxed,
                Ordering::Relaxed,
            );
            let guard = mutex
                .lock()
                .map_err(|_| KernelBug::Invariant("OS kernel lock poisoned"))?;
            let acquired_at = Instant::now();
            let wait_ns = duration_to_u64_ns(acquired_at.saturating_duration_since(wait_start));
            let _ = metrics.record_lock_acquire(wait_ns, true);
            if metrics.contended_since_ns.load(Ordering::Relaxed) != 0 {
                metrics.contended_since_ns.store(0, Ordering::Relaxed);
            }
            Ok(KernelLockGuard {
                guard,
                timing: HoldTiming::Sampled {
                    acquired_at,
                    weight: 1,
                },
                metrics,
                fault,
            })
        }
        Err(TryLockError::Poisoned(_)) => Err(KernelBug::Invariant("OS kernel lock poisoned")),
    }
}

/// RAII guard tracking an idle vCPU currently parked in [`crate::run_queue::OsRunQueue::next`].
pub(crate) struct ParkedVcpuGuard<'a> {
    metrics: &'a SchedulerMetricsInner,
}

impl<'a> ParkedVcpuGuard<'a> {
    pub(crate) fn enter(metrics: &'a SchedulerMetricsInner) -> Self {
        metrics.note_vcpu_parked();
        Self { metrics }
    }
}

impl Drop for ParkedVcpuGuard<'_> {
    fn drop(&mut self) {
        self.metrics.note_vcpu_unparked();
    }
}

/// RAII guard timing one vCPU step in [`crate::scheduler::vcpu_loop`] into [`Os::stats`].
pub(crate) struct VcpuStepGuard<'a> {
    metrics: &'a SchedulerMetricsInner,
    started_at: Instant,
}

impl<'a> VcpuStepGuard<'a> {
    pub(crate) fn enter(metrics: &'a SchedulerMetricsInner) -> Self {
        Self {
            metrics,
            started_at: Instant::now(),
        }
    }
}

impl Drop for VcpuStepGuard<'_> {
    fn drop(&mut self) {
        self.metrics
            .record_cpu_step(duration_to_u64_ns(self.started_at.elapsed()));
    }
}

fn duration_to_u64_ns(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

impl Os {
    /// Returns a point-in-time snapshot of per-OS scheduler and kernel-lock metrics
    /// (`docs/arch-plan.md` M2-11).
    #[must_use]
    pub fn scheduler_metrics(&self) -> SchedulerMetrics {
        let (run_queue_len, run_queue_max_len, running_vms, parked_vms) =
            self.sched.queue_snapshot();
        self.metrics.snapshot(
            run_queue_len,
            run_queue_max_len,
            running_vms,
            parked_vms,
            self.active_vcpu_count(),
        )
    }

    /// Returns the current number of idle vCPU loops parked on this OS's run queue
    /// (`docs/arch.md` §4.8; `docs/arch-plan.md` M2-09).
    #[must_use]
    pub fn parked_vcpu_count(&self) -> usize {
        self.metrics.parked_vcpus()
    }

    /// Returns the OS run outcome once the main process has exited or deadlock has been detected,
    /// or `None` while the OS is still running (`docs/arch.md` §4.8, §12.3; `docs/arch-plan.md`
    /// M2-09).
    #[must_use]
    pub fn outcome(&self) -> Option<OsOutcome> {
        self.sched.outcome()
    }

    #[must_use]
    pub(crate) fn metrics(&self) -> &SchedulerMetricsInner {
        &self.metrics
    }

    pub(crate) fn record_context_switch(&self, prev: Option<(i32, i32)>, pid: i32, tid: i32) {
        self.metrics.record_context_switch(prev, pid, tid);
    }
}

#[cfg(test)]
impl SchedulerMetricsInner {
    fn record_lock_hold(&self, hold_ns: u64) {
        self.record_lock_hold_weighted(hold_ns, 1);
    }

    fn lock_clock_reads(&self) -> u64 {
        self.lock_clock_reads.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
#[path = "metrics_tests.rs"]
mod tests;

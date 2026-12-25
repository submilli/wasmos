//! Host-wide epoch ticker, configurable per-OS time slices, step arming, and cooperative yield
//! hooks for long-running host code (`docs/arch.md` §4.2, §4.5, §8.6, §13.1; `docs/arch-plan.md`
//! M2-06).
//!
//! Upholds `docs/arch.md` §4.5 & §13.1:
//! - Exactly one ticker thread (`"wasmos-epoch"`) exists per [`crate::Host`], shared by every
//!   [`crate::Os`] running on that host; it parks with zero CPU when no OS is running and joins
//!   cleanly on [`crate::Host`] drop.
//! - Every engine epoch increment flows through [`EpochTicker`] so [`crate::Host::current_epoch`]
//!   stays in lockstep with Wasmtime's internal `Engine` epoch counter.
//! - Before every vCPU step, [`prepare_step`] arms the `Store`'s epoch deadline and release delta
//!   to `os.slice_ticks()` and records the matching slice deadline on [`StoreData`], so both
//!   Cranelift-compiled Wasm loops and long-running host code cooperate on the same schedule.

#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use wasmos_kernel::signal::delivery::publish_pending_mem;
use wasmtime::Engine;

use crate::error::{KernelBug, KernelError};
use crate::host::Host;
use crate::memory::with_os_kernel_and_mem;
use crate::os::Os;
use crate::process_vm::ProcessVm;
use crate::safepoint::{ActiveSafepoint, SafepointRegistry, SafepointStepGuard};

/// Default tick cadence of a [`Host`]'s single epoch ticker thread (`docs/arch.md` §4.5: 1–2 ms).
pub const DEFAULT_EPOCH_TICK_INTERVAL: Duration = Duration::from_millis(2);

/// Default time-slice length in Host epoch ticks (`1` tick = 2 ms at [`DEFAULT_EPOCH_TICK_INTERVAL`]).
pub const DEFAULT_SLICE_TICKS: u64 = 1;

/// Upper bound on configurable per-OS time-slice length in ticks (prevents deadline arithmetic
/// overflow, bit-63 signal-poll collisions, and unbounded shutdown bumps).
pub const MAX_SLICE_TICKS: u64 = 10_000;

/// High epoch deadline installed on a `Store` while it is outside a guest `step_task_fiber`
/// (e.g., during module instantiation, `__wasm_init_tls`, or `dylink.0` relocations).
pub(crate) const IDLE_EPOCH_DEADLINE: u64 = 1_000_000;

/// Converts a requested time-slice [`Duration`] into whole Host epoch ticks using
/// `tick_interval`.
///
/// Returns `0` when `slice` is zero (rejected with `EINVAL` on OS start); otherwise returns
/// `floor(slice / tick_interval).max(1)` so a non-zero slice never exceeds the requested duration
/// once `slice >= tick_interval`.
#[must_use]
pub fn duration_to_slice_ticks(slice: Duration, tick_interval: Duration) -> u64 {
    if slice.is_zero() {
        return 0;
    }
    let tick_ns = tick_interval.as_nanos();
    let ticks_u128 = slice
        .as_nanos()
        .checked_div(tick_ns)
        .unwrap_or(1)
        .max(1);
    u64::try_from(ticks_u128).unwrap_or(u64::MAX)
}

/// Converts a slice length in Host epoch ticks into its nominal [`Duration`].
#[must_use]
pub fn slice_ticks_to_duration(slice_ticks: u64, tick_interval: Duration) -> Duration {
    let total_ns = u128::from(slice_ticks).saturating_mul(tick_interval.as_nanos());
    let secs = u64::try_from(total_ns / 1_000_000_000).unwrap_or(u64::MAX);
    let subsec_ns = u32::try_from(total_ns % 1_000_000_000).unwrap_or(0);
    Duration::new(secs, subsec_ns)
}

/// Validates a configured per-OS `slice_ticks` value (`1..=MAX_SLICE_TICKS`).
pub(crate) fn validate_slice_ticks(slice_ticks: u64) -> Result<(), KernelError> {
    if slice_ticks == 0 || slice_ticks > MAX_SLICE_TICKS {
        return Err(KernelError::invalid_config(format!(
            "OS slice length ({slice_ticks} ticks) must be within 1..={MAX_SLICE_TICKS}"
        )));
    }
    Ok(())
}

struct EpochTickerState {
    active_runs: usize,
    shutdown: bool,
}

pub(crate) struct EpochTickerInner {
    tick_interval: Duration,
    epoch: AtomicU64,
    ticker_ticks: AtomicU64,
    safepoints: Arc<SafepointRegistry>,
    state: Mutex<EpochTickerState>,
    cvar: Condvar,
}

/// Single per-[`Host`] epoch ticker thread and synchronized epoch counter (`docs/arch.md` §4.5,
/// §13.1; `docs/arch-plan.md` M2-06).
pub(crate) struct EpochTicker {
    engine: Engine,
    tick_interval: Duration,
    inner: Arc<EpochTickerInner>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl EpochTicker {
    pub(crate) fn spawn(engine: Engine, tick_interval: Duration) -> Result<Self, KernelBug> {
        let inner = Arc::new(EpochTickerInner {
            tick_interval,
            epoch: AtomicU64::new(0),
            ticker_ticks: AtomicU64::new(0),
            safepoints: Arc::new(SafepointRegistry::new()),
            state: Mutex::new(EpochTickerState {
                active_runs: 0,
                shutdown: false,
            }),
            cvar: Condvar::new(),
        });
        let thread_engine = engine.clone();
        let thread_inner = Arc::clone(&inner);
        let handle = std::thread::Builder::new()
            .name("wasmos-epoch".into())
            .spawn(move || epoch_ticker_loop(thread_engine, thread_inner))
            .map_err(|e| KernelBug::Host(format!("failed to spawn Host epoch ticker: {e}")))?;

        Ok(Self {
            engine,
            tick_interval,
            inner,
            thread: Mutex::new(Some(handle)),
        })
    }

    #[must_use]
    pub(crate) const fn tick_interval(&self) -> Duration {
        self.tick_interval
    }

    #[must_use]
    pub(crate) fn current_epoch(&self) -> u64 {
        self.inner.epoch.load(Ordering::Acquire)
    }

    pub(crate) fn enter_safepoint_step(
        &self,
        slot: &Arc<ActiveSafepoint>,
        deadline: u64,
        want_poll: bool,
    ) -> SafepointStepGuard {
        self.inner
            .safepoints
            .enter_step(slot, deadline, want_poll, &self.inner.epoch)
    }

    #[must_use]
    pub(crate) fn ticker_inner(&self) -> Arc<EpochTickerInner> {
        Arc::clone(&self.inner)
    }

    #[must_use]
    pub(crate) fn ticker_ticks(&self) -> u64 {
        self.inner.ticker_ticks.load(Ordering::Acquire)
    }

    #[must_use]
    pub(crate) fn active_runs(&self) -> usize {
        self.inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .active_runs
    }

    /// Registers one active OS run with the Host ticker, waking the ticker thread if idle.
    #[must_use]
    pub(crate) fn enter_run(&self) -> EpochRunGuard {
        let mut st = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        st.active_runs = st.active_runs.saturating_add(1);
        if st.active_runs == 1 {
            self.inner.cvar.notify_one();
        }
        drop(st);
        EpochRunGuard {
            inner: Arc::clone(&self.inner),
        }
    }

    /// Advances Wasmtime's `Engine` epoch and the Host's mirrored counter by `ticks` ticks so
    /// spinning vCPUs in a shutting-down OS observe their slice deadline immediately.
    pub(crate) fn bump_epoch(&self, ticks: u64) {
        let capped = ticks.min(MAX_SLICE_TICKS);
        for _ in 0..capped {
            self.engine.increment_epoch();
            let now = self.inner.epoch.fetch_add(1, Ordering::AcqRel).saturating_add(1);
            self.inner.safepoints.arm_expired(now);
        }
    }

    /// Signals the Host ticker thread to stop and joins it synchronously so no thread leaks on
    /// [`Host`] drop.
    pub(crate) fn shutdown(&self) {
        {
            let mut st = self
                .inner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            st.shutdown = true;
            self.inner.cvar.notify_all();
        }
        let handle = self
            .thread
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(h) = handle {
            if h.thread().id() != std::thread::current().id() {
                let _ = h.join();
            }
        }
    }
}

fn epoch_ticker_loop(engine: Engine, inner: Arc<EpochTickerInner>) {
    let mut guard = inner.state.lock().unwrap_or_else(PoisonError::into_inner);
    loop {
        while !guard.shutdown && guard.active_runs == 0 {
            guard = inner
                .cvar
                .wait(guard)
                .unwrap_or_else(PoisonError::into_inner);
        }
        if guard.shutdown {
            return;
        }
        let next_tick = Instant::now().checked_add(inner.tick_interval);
        loop {
            if guard.shutdown || guard.active_runs == 0 {
                break;
            }
            let remaining = next_tick
                .map(|t| t.saturating_duration_since(Instant::now()))
                .unwrap_or(Duration::ZERO);
            if remaining.is_zero() {
                break;
            }
            let (next, _) = inner
                .cvar
                .wait_timeout(guard, remaining)
                .unwrap_or_else(PoisonError::into_inner);
            guard = next;
        }
        if guard.shutdown {
            return;
        }
        if guard.active_runs == 0 {
            continue;
        }
        drop(guard);
        engine.increment_epoch();
        let now = inner.epoch.fetch_add(1, Ordering::AcqRel).saturating_add(1);
        inner.ticker_ticks.fetch_add(1, Ordering::Release);
        inner.safepoints.arm_expired(now);
        guard = inner.state.lock().unwrap_or_else(PoisonError::into_inner);
    }
}

impl EpochTickerInner {
    pub(crate) fn epoch_counter(&self) -> &AtomicU64 {
        &self.epoch
    }
}

/// RAII guard keeping a [`Host`]'s epoch ticker active while an [`Os`] (or host-yield test) is
/// running; parks the ticker automatically when the last guard drops.
pub struct EpochRunGuard {
    inner: Arc<EpochTickerInner>,
}

impl Drop for EpochRunGuard {
    fn drop(&mut self) {
        let mut st = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        st.active_runs = st.active_runs.saturating_sub(1);
        if st.active_runs == 0 {
            self.inner.cvar.notify_all();
        }
    }
}

/// Outcome of polling the cooperative host yield hook from inside a guest thread fiber
/// (`docs/arch.md` §4.5, §8.6; `docs/arch-plan.md` M2-06).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HostYieldOutcome {
    /// Current time slice has not yet expired; host loop may continue without suspending.
    Continue,
    /// Fiber suspended (`ReleaseStore`) back to the vCPU scheduler and has resumed on a fresh
    /// slice. `signal_pending` is `true` when an unmasked handled signal is deliverable and a
    /// long-running host caller (such as the RV64 interpreter) should invoke
    /// `__submilli_signal_poll` (`docs/arch.md` §8.6).
    Yielded { signal_pending: bool },
}

/// Cooperative time-slice yield hook for long-running host code executing on behalf of a guest
/// (`docs/arch.md` §4.5, §8.6; `docs/arch-plan.md` M2-06).
///
/// Tracks an epoch deadline against the [`Host`]'s single epoch ticker without acquiring any lock.
/// Call [`Self::should_yield`], [`Self::checkpoint_with`], or [`Self::maybe_yield_async`]
/// periodically in long-running host loops so they cooperate on the exact same slice schedule as
/// Cranelift-compiled Wasm code.
#[derive(Clone)]
pub struct HostYieldHook {
    host: Arc<Host>,
    slice_ticks: u64,
    deadline_epoch: u64,
}

impl HostYieldHook {
    /// Creates a new [`HostYieldHook`] armed for `slice_ticks` ticks (clamped to `>= 1`) from
    /// `host`'s current epoch.
    #[must_use]
    pub fn new(host: Arc<Host>, slice_ticks: u64) -> Self {
        let slice_ticks = slice_ticks.clamp(1, MAX_SLICE_TICKS);
        let deadline_epoch = host.current_epoch().saturating_add(slice_ticks);
        Self {
            host,
            slice_ticks,
            deadline_epoch,
        }
    }

    /// Creates a [`HostYieldHook`] configured with `os`'s [`Host`] and `slice_ticks`.
    #[must_use]
    pub fn for_os(os: &Os) -> Self {
        Self::new(Arc::clone(&os.host), os.slice_ticks())
    }

    /// Returns the slice length in Host epoch ticks governed by this hook.
    #[must_use]
    pub const fn slice_ticks(&self) -> u64 {
        self.slice_ticks
    }

    /// Returns the absolute Host epoch at which the current slice expires.
    #[must_use]
    pub const fn deadline_epoch(&self) -> u64 {
        self.deadline_epoch
    }

    /// Returns the number of Host epoch ticks remaining before this slice expires.
    #[must_use]
    pub fn remaining_ticks(&self) -> u64 {
        self.deadline_epoch
            .saturating_sub(self.host.current_epoch())
    }

    /// Lock-free check returning `true` once the current slice's epoch deadline has been reached.
    #[must_use]
    pub fn should_yield(&self) -> bool {
        self.host.current_epoch() >= self.deadline_epoch
    }

    /// Rearms the deadline for a fresh slice starting from `host`'s current epoch.
    pub fn reset_slice(&mut self) {
        self.deadline_epoch = self.host.current_epoch().saturating_add(self.slice_ticks);
    }

    /// Checks [`Self::should_yield`]; if expired, invokes `yield_fn`, resets the slice deadline on
    /// resume, and returns `Ok(true)`. Returns `Ok(false)` with no suspension while within slice.
    pub fn checkpoint_with<F, E>(&mut self, yield_fn: F) -> Result<bool, E>
    where
        F: FnOnce() -> Result<(), E>,
    {
        if !self.should_yield() {
            return Ok(false);
        }
        yield_fn()?;
        self.reset_slice();
        Ok(true)
    }

    /// Unconditionally invokes `yield_fn` and resets the slice deadline on resume (e.g. when an
    /// interpreter exhausts its per-slice instruction budget early).
    pub fn force_yield_with<F, E>(&mut self, yield_fn: F) -> Result<(), E>
    where
        F: FnOnce() -> Result<(), E>,
    {
        yield_fn()?;
        self.reset_slice();
        Ok(())
    }

    /// Async counterpart to [`Self::checkpoint_with`]: yields the current Tokio worker task when
    /// the slice deadline has expired, resetting the deadline on resume.
    pub async fn maybe_yield_async(&mut self) -> bool {
        if !self.should_yield() {
            return false;
        }
        tokio::task::yield_now().await;
        self.reset_slice();
        true
    }
}

/// Lock-free per-process active time-slice deadline and signal-poll state shared between
/// [`ProcessVm`] and [`crate::vm_handles::OsVmHandles`] so long-running host loops on a guest
/// fiber can poll slice expiry without locking or expanding [`crate::state::StoreData`].
pub(crate) struct ActiveSliceState {
    deadline_epoch: AtomicU64,
    signal_pending: AtomicBool,
}

impl ActiveSliceState {
    #[must_use]
    pub(crate) const fn new() -> Self {
        Self {
            deadline_epoch: AtomicU64::new(u64::MAX),
            signal_pending: AtomicBool::new(false),
        }
    }

    pub(crate) fn begin(&self, deadline_epoch: u64, signal_pending: bool) {
        self.deadline_epoch.store(deadline_epoch, Ordering::Release);
        self.signal_pending.store(signal_pending, Ordering::Release);
    }

    #[must_use]
    pub(crate) fn is_expired(&self, os: &Os) -> bool {
        os.sched.is_stopped() || os.host.current_epoch() >= self.deadline_epoch.load(Ordering::Acquire)
    }

    pub(crate) fn take_signal_pending(&self) -> bool {
        self.signal_pending.swap(false, Ordering::AcqRel)
    }
}

/// Publishes `signal_pending` before stepping `tid`'s fiber, arms `proc_vm.store`'s epoch deadline
/// and release delta to `os.slice_ticks()`, updates `proc_vm.slice_state` for host yield hooks,
/// and requests an engine-safepoint signal poll when an unmasked handled signal is deliverable
/// while `STATE_RUNNING` (`M0-20`, `M1-08`, `M2-06`).
pub(crate) fn prepare_step(
    os: &Os,
    proc_vm: &mut ProcessVm,
    tid: i32,
) -> Result<Option<SafepointStepGuard>, KernelBug> {
    let mem = proc_vm.memory;
    let want_poll = with_os_kernel_and_mem(os, &mut proc_vm.store, mem, |kernel, slice_mem| {
        kernel.begin_thread_cpu_slice(tid);
        publish_pending_mem(kernel, slice_mem, tid)
    })?;

    let slice_ticks = os.slice_ticks();
    let deadline_epoch = os.host.current_epoch().saturating_add(slice_ticks);
    proc_vm.slice_state.begin(deadline_epoch, want_poll);
    proc_vm.store.epoch_deadline_release_task_fiber(slice_ticks);
    if want_poll {
        proc_vm.store.set_epoch_deadline(slice_ticks);
        proc_vm.store.request_signal_poll();
    } else {
        proc_vm.store.clear_signal_poll();
        proc_vm.store.set_epoch_deadline(slice_ticks);
    }
    let store_deadline = proc_vm.store.epoch_deadline();
    Ok(proc_vm.enter_safepoint_step(os, store_deadline, want_poll))
}

#[cfg(test)]
#[allow(clippy::panic)]
#[path = "epoch_tests.rs"]
mod tests;

//! Capability-based time provider (`Clock` trait, `HostClock`, and deterministic `FakeClock`).
//!
//! Upholds `docs/arch.md` Invariant I12 ("Time and entropy come from providers chosen by the
//! embedder, never from ambient host calls in the kernel") and SOLID Dependency Inversion.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::Notify;

const DEFAULT_EPOCH_SECS: u64 = 1_700_000_000;

/// Time source supplied to a kernel instance.
pub trait Clock: Send + Sync {
    /// Elapsed monotonic duration since OS boot.
    fn monotonic_elapsed(&self) -> Duration;

    /// Wall-clock duration since the Unix epoch (`1970-01-01T00:00:00Z`).
    fn realtime(&self) -> Duration;

    /// Wall-clock time at which the OS booted (`btime` in `/proc/stat`): the realtime clock
    /// less the time since boot.
    fn boot_time(&self) -> Duration {
        self.realtime().saturating_sub(self.monotonic_elapsed())
    }

    /// Host `Instant` corresponding to "now" for scheduler sleep deadlines.
    fn now_instant(&self) -> Instant;

    /// Computes a scheduler `Instant` deadline `delta` in the future.
    fn deadline_after(&self, delta: Duration) -> Instant {
        let now = self.now_instant();
        now.checked_add(delta).unwrap_or(now)
    }

    /// Computes a scheduler `Instant` deadline for `TIMER_ABSTIME` on `CLOCK_REALTIME` or monotonic.
    fn abs_deadline(&self, realtime: bool, target: Duration) -> Instant {
        let cur = if realtime {
            self.realtime()
        } else {
            self.monotonic_elapsed()
        };
        let delta = target.saturating_sub(cur);
        self.deadline_after(delta)
    }

    /// Optional wakeup handle for virtual/controllable clocks that only advance when notified
    /// (such as [`FakeClock`]).
    ///
    /// Returns `None` for real host clocks whose deadlines advance with host wall-clock time;
    /// when `Some`, the per-OS timer task awaits this handle instead of host wall-clock sleep.
    fn advance_notify(&self) -> Option<&Arc<Notify>> {
        None
    }
}

/// Production host clock anchored at OS boot `Instant`.
pub struct HostClock {
    boot_instant: Instant,
    /// The wall clock read with `boot_instant`, so `btime` stays put while the host clock moves.
    boot_wall: Duration,
}

impl HostClock {
    #[must_use]
    pub fn new() -> Self {
        let boot_instant = Instant::now();
        let boot_wall = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or(Duration::from_secs(DEFAULT_EPOCH_SECS));
        Self { boot_instant, boot_wall }
    }
}

impl Default for HostClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for HostClock {
    fn monotonic_elapsed(&self) -> Duration {
        self.boot_instant.elapsed()
    }

    fn realtime(&self) -> Duration {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::from_secs(DEFAULT_EPOCH_SECS))
    }

    fn boot_time(&self) -> Duration {
        self.boot_wall
    }

    fn now_instant(&self) -> Instant {
        Instant::now()
    }
}

/// Deterministic controllable clock for unit testing time/sleep/stat syscalls without wall-clock jitter.
pub struct FakeClock {
    anchor: Instant,
    mono_nanos: AtomicU64,
    real_base_secs: u64,
    notify: Arc<Notify>,
}

impl FakeClock {
    #[must_use]
    pub fn new(real_base_secs: u64) -> Self {
        Self {
            anchor: Instant::now(),
            mono_nanos: AtomicU64::new(0),
            real_base_secs,
            notify: Arc::new(Notify::new()),
        }
    }

    pub fn advance(&self, delta: Duration) {
        let add_ns = u64::try_from(delta.as_nanos()).unwrap_or(u64::MAX);
        let mut cur = self.mono_nanos.load(Ordering::Relaxed);
        loop {
            let next = cur.saturating_add(add_ns);
            match self.mono_nanos.compare_exchange_weak(
                cur,
                next,
                Ordering::SeqCst,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
        self.notify.notify_waiters();
    }
}

impl Default for FakeClock {
    fn default() -> Self {
        Self::new(DEFAULT_EPOCH_SECS)
    }
}

impl Clock for FakeClock {
    fn monotonic_elapsed(&self) -> Duration {
        Duration::from_nanos(self.mono_nanos.load(Ordering::SeqCst))
    }

    fn realtime(&self) -> Duration {
        Duration::from_secs(self.real_base_secs).saturating_add(self.monotonic_elapsed())
    }

    fn now_instant(&self) -> Instant {
        let elapsed = self.monotonic_elapsed();
        self.anchor.checked_add(elapsed).unwrap_or(self.anchor)
    }

    fn advance_notify(&self) -> Option<&Arc<Notify>> {
        Some(&self.notify)
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn fake_clock_advances_deterministically_for_monotonic_and_realtime() {
        let clk = FakeClock::new(1_800_000_000);
        assert_eq!(clk.monotonic_elapsed(), Duration::ZERO);
        assert_eq!(clk.realtime(), Duration::from_secs(1_800_000_000));

        let t0 = clk.now_instant();
        let dl = clk.deadline_after(Duration::from_millis(50));
        assert!(t0 < dl);

        clk.advance(Duration::from_millis(50));
        assert_eq!(clk.monotonic_elapsed(), Duration::from_millis(50));
        assert!(clk.now_instant() >= dl);
        assert_eq!(
            clk.realtime(),
            Duration::from_secs(1_800_000_000).saturating_add(Duration::from_millis(50))
        );
    }
}

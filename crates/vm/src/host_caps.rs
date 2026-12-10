//! The host's clock and entropy: the default [`Clock`] and [`Entropy`] of an OS
//! (`docs/arch.md` §5.4, I12; `docs/arch-plan.md` M7-03).
//!
//! The kernel only has the traits, and the deterministic providers tests use
//! ([`wasmos_kernel::clock::FakeClock`], [`wasmos_kernel::entropy::DeterministicEntropy`]): it
//! never reads the host's time or random numbers itself. These two are what
//! [`crate::OsConfig::default`] gives an OS when the embedder chooses nothing else.

#![forbid(unsafe_code)]

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use wasmos_abi::Errno;
use wasmos_kernel::clock::Clock;
use wasmos_kernel::entropy::Entropy;

/// What the wall clock reads when the host's is before 1970.
const FALLBACK_EPOCH_SECS: u64 = 1_700_000_000;

/// The host's clocks. Monotonic time counts from when the `HostClock` was made, which is the
/// boot of the OS it is given to: `OsConfig::default()` makes one, so give each OS its own.
pub struct HostClock {
    boot_instant: Instant,
    /// The wall clock read with `boot_instant`, so `btime` stays put while the host clock moves.
    boot_wall: Duration,
}

impl HostClock {
    #[must_use]
    pub fn new() -> Self {
        Self { boot_instant: Instant::now(), boot_wall: host_realtime() }
    }
}

impl Default for HostClock {
    fn default() -> Self {
        Self::new()
    }
}

fn host_realtime() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::from_secs(FALLBACK_EPOCH_SECS))
}

impl Clock for HostClock {
    fn monotonic_elapsed(&self) -> Duration {
        self.boot_instant.elapsed()
    }

    fn realtime(&self) -> Duration {
        host_realtime()
    }

    fn boot_time(&self) -> Duration {
        self.boot_wall
    }

    fn now_instant(&self) -> Instant {
        Instant::now()
    }
}

/// The host's CSPRNG.
#[derive(Debug, Default, Clone, Copy)]
pub struct HostEntropy;

impl Entropy for HostEntropy {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), Errno> {
        if dest.is_empty() {
            return Ok(());
        }
        getrandom::fill(dest).map_err(|_| Errno::Eio)
    }
}

#[cfg(test)]
mod tests {
    use super::{Clock, Duration, Entropy, HostClock, HostEntropy};

    #[test]
    fn host_entropy_returns_different_bytes_across_calls() {
        let provider = HostEntropy;
        let mut a = [0_u8; 32];
        let mut b = [0_u8; 32];
        assert_eq!(provider.fill_bytes(&mut a), Ok(()));
        assert_eq!(provider.fill_bytes(&mut b), Ok(()));
        assert_ne!(a, b);
        assert_eq!(provider.fill_bytes(&mut []), Ok(()));
    }

    #[test]
    fn host_clock_boot_time_stays_put_and_monotonic_counts_from_creation() {
        let clock = HostClock::new();
        let btime = clock.boot_time();
        assert!(clock.monotonic_elapsed() < Duration::from_secs(60));
        assert!(clock.realtime() >= btime);
        assert_eq!(clock.boot_time(), btime);
        assert!(clock.now_instant() <= clock.deadline_after(Duration::from_millis(1)));
    }
}

//! Host resource snapshots, background peak-RSS sampling, and percentile statistics.

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use serde::Serialize;
use wasmos_vm::{Host, HostCpuTime, host_cpu_time, host_memory_stats, host_rss_bytes};

/// Point-in-time snapshot of host process memory, CPU, FDs, and WasmOS runtime state.
#[derive(Clone, Debug, Serialize)]
pub struct ResourceSnapshot {
    pub rss_bytes: Option<u64>,
    pub private_bytes: Option<u64>,
    pub shared_bytes: Option<u64>,
    pub cpu_user_ms: Option<f64>,
    pub cpu_system_ms: Option<f64>,
    pub cpu_total_ms: Option<f64>,
    pub live_address_spaces: usize,
    pub committed_address_space_bytes: u64,
    pub os_count: usize,
    pub admitted_memory_bytes: u64,
    pub active_epoch_runs: usize,
    pub module_cache_entries: usize,
    pub module_cache_bytes: usize,
    pub module_cache_hits: u64,
    pub module_cache_misses: u64,
    pub disk_cache_hits: Option<usize>,
    pub disk_cache_misses: Option<usize>,
    pub open_fds: Option<usize>,
}

impl ResourceSnapshot {
    pub fn capture(host: &Host) -> Self {
        let mem = host_memory_stats();
        let cpu = host_cpu_time();
        let mstats = host.module_cache_stats();
        let disk = host.cache_stats();
        Self {
            rss_bytes: mem.map(|m| m.rss_bytes).or_else(host_rss_bytes),
            private_bytes: mem.and_then(|m| m.private_bytes),
            shared_bytes: mem.and_then(|m| m.shared_bytes),
            cpu_user_ms: cpu.map(|c| ns_to_ms(u128::from(c.user_ns))),
            cpu_system_ms: cpu.map(|c| ns_to_ms(u128::from(c.system_ns))),
            cpu_total_ms: cpu.map(|c| ns_to_ms(u128::from(c.total_ns()))),
            live_address_spaces: host.live_address_spaces(),
            committed_address_space_bytes: host.committed_address_space_bytes(),
            os_count: host.os_count(),
            admitted_memory_bytes: host.admitted_memory(),
            active_epoch_runs: host.active_epoch_runs(),
            module_cache_entries: mstats.entries,
            module_cache_bytes: mstats.used_bytes,
            module_cache_hits: mstats.hits,
            module_cache_misses: mstats.misses,
            disk_cache_hits: disk.map(|(h, _)| h),
            disk_cache_misses: disk.map(|(_, m)| m),
            open_fds: count_open_fds(),
        }
    }
}

/// Counts open file descriptors for this host process using safe filesystem APIs on Unix.
pub fn count_open_fds() -> Option<usize> {
    #[cfg(target_os = "linux")]
    let dir = "/proc/self/fd";
    #[cfg(target_os = "macos")]
    let dir = "/dev/fd";
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    return None;

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        // Subtract 1 for the directory descriptor opened by `read_dir` itself.
        let count = std::fs::read_dir(dir).ok()?.count();
        Some(count.saturating_sub(1))
    }
}

/// Converts nanoseconds to milliseconds rounded to 3 decimal places.
pub fn ns_to_ms(ns: u128) -> f64 {
    #[allow(clippy::cast_precision_loss)]
    let raw = (ns as f64) / 1_000_000.0;
    (raw * 1000.0).round() / 1000.0
}

/// Summary statistics over a set of nanosecond latency samples, reported in milliseconds.
#[derive(Clone, Debug, Default, Serialize)]
pub struct LatencySummary {
    pub count: usize,
    pub min_ms: Option<f64>,
    pub mean_ms: Option<f64>,
    pub p50_ms: Option<f64>,
    pub p95_ms: Option<f64>,
    pub p99_ms: Option<f64>,
    pub max_ms: Option<f64>,
}

impl LatencySummary {
    pub fn from_ns(samples: &[u128]) -> Self {
        if samples.is_empty() {
            return Self::default();
        }
        let mut sorted = samples.to_vec();
        sorted.sort_unstable();
        let sum: u128 = sorted.iter().fold(0_u128, |a, b| a.saturating_add(*b));
        #[allow(clippy::cast_precision_loss)]
        let mean_ms = ((sum as f64) / (sorted.len() as f64) / 1_000_000.0 * 1000.0).round() / 1000.0;
        Self {
            count: sorted.len(),
            min_ms: sorted.first().copied().map(ns_to_ms),
            mean_ms: Some(mean_ms),
            p50_ms: percentile(&sorted, 50, 100),
            p95_ms: percentile(&sorted, 95, 100),
            p99_ms: percentile(&sorted, 99, 100),
            max_ms: sorted.last().copied().map(ns_to_ms),
        }
    }
}

fn percentile(sorted: &[u128], num: usize, den: usize) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let last = sorted.len().saturating_sub(1);
    let idx = last.saturating_mul(num).checked_div(den).unwrap_or(0);
    sorted.get(idx).copied().map(ns_to_ms)
}

/// CPU consumption over a measured wall-clock interval.
#[derive(Clone, Debug, Default, Serialize)]
pub struct CpuWindow {
    pub wall_ms: f64,
    pub host_user_ms: Option<f64>,
    pub host_system_ms: Option<f64>,
    pub host_total_ms: Option<f64>,
    /// Effective host CPU cores utilized (`host_total_ms / wall_ms`).
    pub host_cores_used: Option<f64>,
    /// Cumulative guest CPU time reported by `Os::stats().cpu_time` across admitted OSes.
    pub guest_cpu_ms: f64,
}

impl CpuWindow {
    pub fn compute(
        wall_ns: u128,
        cpu_before: Option<HostCpuTime>,
        cpu_after: Option<HostCpuTime>,
        guest_cpu_ns: u128,
    ) -> Self {
        let wall_ms = ns_to_ms(wall_ns);
        let delta = match (cpu_before, cpu_after) {
            (Some(b), Some(a)) => Some(a.saturating_sub(b)),
            _ => None,
        };
        let host_cores_used = delta.and_then(|d| {
            if wall_ns == 0 {
                return None;
            }
            #[allow(clippy::cast_precision_loss)]
            let ratio = (d.total_ns() as f64) / (wall_ns as f64);
            Some((ratio * 1000.0).round() / 1000.0)
        });
        Self {
            wall_ms,
            host_user_ms: delta.map(|d| ns_to_ms(u128::from(d.user_ns))),
            host_system_ms: delta.map(|d| ns_to_ms(u128::from(d.system_ns))),
            host_total_ms: delta.map(|d| ns_to_ms(u128::from(d.total_ns()))),
            host_cores_used,
            guest_cpu_ms: ns_to_ms(guest_cpu_ns),
        }
    }
}

/// Peak memory figures sampled during a concurrency step.
#[derive(Clone, Debug, Default, Serialize)]
pub struct PeakMemorySample {
    pub peak_rss_bytes: Option<u64>,
    pub peak_private_bytes: Option<u64>,
    pub peak_shared_bytes: Option<u64>,
    pub peak_committed_address_space_bytes: u64,
    pub peak_live_address_spaces: usize,
    pub peak_live_oses: usize,
    pub peak_admitted_memory_bytes: u64,
}

#[derive(Default)]
struct PeakCounters {
    peak_rss: AtomicU64,
    peak_private: AtomicU64,
    peak_shared: AtomicU64,
    peak_committed: AtomicU64,
    peak_spaces: AtomicU64,
    peak_admitted: AtomicU64,
    current_live_oses: AtomicUsize,
    peak_live_oses: AtomicUsize,
}

impl PeakCounters {
    fn sample_fast(&self, host: &Host) {
        self.peak_committed
            .fetch_max(host.committed_address_space_bytes(), Ordering::Relaxed);
        self.peak_spaces.fetch_max(
            u64::try_from(host.live_address_spaces()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
        self.peak_admitted
            .fetch_max(host.admitted_memory(), Ordering::Relaxed);
    }

    fn sample_full(&self, host: &Host) {
        if let Some(mem) = host_memory_stats() {
            self.peak_rss.fetch_max(mem.rss_bytes, Ordering::Relaxed);
            if let Some(p) = mem.private_bytes {
                self.peak_private.fetch_max(p, Ordering::Relaxed);
            }
            if let Some(s) = mem.shared_bytes {
                self.peak_shared.fetch_max(s, Ordering::Relaxed);
            }
        } else if let Some(rss) = host_rss_bytes() {
            self.peak_rss.fetch_max(rss, Ordering::Relaxed);
        }
        self.sample_fast(host);
    }
}

/// Cloneable handle passed into per-OS tasks so peak live OSes and committed memory are recorded
/// while each OS is guaranteed alive (even if it exits faster than the periodic sampler tick).
#[derive(Clone)]
pub struct PeakHandle {
    counters: Arc<PeakCounters>,
}

impl PeakHandle {
    /// Marks an OS as booted/live until the returned guard is dropped after teardown.
    pub fn enter_live_os(&self) -> LiveOsGuard {
        let now = self
            .counters
            .current_live_oses
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        self.counters.peak_live_oses.fetch_max(now, Ordering::Relaxed);
        LiveOsGuard {
            counters: Arc::clone(&self.counters),
        }
    }

    /// Captures atomic hostmem counters with no OS syscalls.
    pub fn sample_fast(&self, host: &Host) {
        self.counters.sample_fast(host);
    }

    /// Captures RSS/private/shared memory plus atomic hostmem counters.
    pub fn sample_once(&self, host: &Host) {
        self.counters.sample_full(host);
    }
}

/// RAII guard tracking a currently live (booted) OS.
pub struct LiveOsGuard {
    counters: Arc<PeakCounters>,
}

impl Drop for LiveOsGuard {
    fn drop(&mut self) {
        self.counters.current_live_oses.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Background sampler tracking high-water RSS, private footprint, live OSes, and committed bytes.
pub struct PeakSampler {
    stop: Arc<AtomicBool>,
    counters: Arc<PeakCounters>,
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl PeakSampler {
    pub fn start(host: Arc<Host>, interval: Duration) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let counters = Arc::new(PeakCounters::default());
        counters.sample_full(&host);

        let stop_bg = Arc::clone(&stop);
        let counters_bg = Arc::clone(&counters);
        let handle = tokio::spawn(async move {
            while !stop_bg.load(Ordering::Relaxed) {
                counters_bg.sample_full(&host);
                tokio::time::sleep(interval).await;
            }
        });
        Self {
            stop,
            counters,
            handle: Some(handle),
        }
    }

    pub fn handle(&self) -> PeakHandle {
        PeakHandle {
            counters: Arc::clone(&self.counters),
        }
    }

    pub fn sample_once(&self, host: &Host) {
        self.counters.sample_full(host);
    }

    pub async fn finish(mut self, host: &Host) -> PeakMemorySample {
        self.counters.sample_full(host);
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.await;
        }
        let nz = |v: u64| (v > 0).then_some(v);
        PeakMemorySample {
            peak_rss_bytes: nz(self.counters.peak_rss.load(Ordering::Relaxed)),
            peak_private_bytes: nz(self.counters.peak_private.load(Ordering::Relaxed)),
            peak_shared_bytes: nz(self.counters.peak_shared.load(Ordering::Relaxed)),
            peak_committed_address_space_bytes: self
                .counters
                .peak_committed
                .load(Ordering::Relaxed),
            peak_live_address_spaces: usize::try_from(
                self.counters.peak_spaces.load(Ordering::Relaxed),
            )
            .unwrap_or(usize::MAX),
            peak_live_oses: self.counters.peak_live_oses.load(Ordering::Relaxed),
            peak_admitted_memory_bytes: self.counters.peak_admitted.load(Ordering::Relaxed),
        }
    }
}

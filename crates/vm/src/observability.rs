//! Per-[`Os`] observability: point-in-time [`OsStats`] and bounded lifecycle/OOM [`OsEvent`] log
//! (`docs/arch.md` §12.2, §13.5; `docs/arch-plan.md` M8-08).

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use wasmos_kernel::oom::OomPolicy;

use crate::error::OsOutcome;
use crate::metrics::SchedulerMetrics;
use crate::os_handle::OsState;
use crate::os_instance::Os;
use crate::os_registry::OsId;

/// Maximum number of recent [`OsEvent`] records retained per [`Os`].
pub const MAX_OS_EVENTS: usize = 256;

/// Point-in-time resource and scheduler statistics for one [`Os`] (`docs/arch.md` §12.2, §13.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OsStats {
    pub id: OsId,
    pub state: OsState,
    pub uptime: Duration,
    /// Configured vCPU count (`N`).
    pub vcpus: usize,
    /// Cumulative CPU time spent executing guest steps across all vCPUs.
    pub cpu_time: Duration,
    /// Current bytes charged to this OS's memory budget.
    pub memory_used: u64,
    /// Peak (high-water mark) bytes charged to this OS's memory budget.
    pub memory_peak: u64,
    /// Configured per-OS memory budget limit in bytes.
    pub memory_limit: u64,
    /// Current live VMAs charged across all processes in this OS.
    pub vma_count: u64,
    /// Configured per-OS VMA cap.
    pub max_vmas: u64,
    /// Number of times a memory charge hit the OS limit.
    pub oom_count: u64,
    /// Number of times `OomPolicy::KillOs` terminated this OS.
    pub oom_kill_count: u64,
    /// Configured OOM policy (`KillOs` or `Fail`).
    pub oom_policy: OomPolicy,
    /// Live stores of the engine (one per process) owned by this OS.
    pub live_stores: usize,
    /// Live Wasm `Instance` count across all `Store`s in this OS.
    pub live_instances: usize,
    /// Active host-socket background tasks owned by this OS.
    pub active_host_socket_tasks: usize,
    /// Detailed scheduler and kernel-lock metrics.
    pub scheduler: SchedulerMetrics,
}

/// Lifecycle, signal, or OOM event emitted by an [`Os`] (`docs/arch.md` §13.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OsEvent {
    /// Monotonic per-OS sequence number starting at `1`.
    pub seq: u64,
    /// Elapsed monotonic time since the OS was created.
    pub elapsed: Duration,
    pub kind: OsEventKind,
}

/// Classification of an [`OsEvent`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OsEventKind {
    /// OS created with `vcpus` and `memory_limit`.
    Created { vcpus: usize, memory_limit: u64 },
    /// Main process booted and vCPUs started.
    Started { main_pid: i32 },
    /// Signal delivered to the OS from the embedder or daemon.
    Signal { signal: u8, pid: Option<i32> },
    /// Memory budget hit its limit (`kill == true` when `OomPolicy::KillOs` ended the OS).
    Oom {
        used: u64,
        limit: u64,
        count: u64,
        kill: bool,
        detail: Option<String>,
    },
    /// Embedder or daemon requested shutdown (`grace == None` for immediate `kill`).
    ShutdownRequested { grace: Option<Duration> },
    /// OS reached `OsState::Ended` with `outcome`.
    Ended { outcome: Option<OsOutcome> },
}

#[derive(Default)]
struct EventLogInner {
    next_seq: u64,
    last_oom_count: u64,
    ring: VecDeque<OsEvent>,
}

/// Thread-safe bounded per-OS event ring buffer.
#[derive(Default)]
pub(crate) struct OsEventLog {
    inner: Mutex<EventLogInner>,
}

impl OsEventLog {
    pub(crate) fn push(&self, elapsed: Duration, kind: OsEventKind) {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let OsEventKind::Oom { count, .. } = &kind {
            g.last_oom_count = g.last_oom_count.max(*count);
        }
        g.next_seq = g.next_seq.saturating_add(1);
        let seq = g.next_seq;
        if g.ring.len() >= MAX_OS_EVENTS {
            g.ring.pop_front();
        }
        g.ring.push_back(OsEvent { seq, elapsed, kind });
    }

    /// Synthesizes an [`OsEventKind::Oom`] entry when `OomPolicy::Fail` incremented
    /// `MemoryBudget::oom_count` without going through `trigger_oom_kill`.
    pub(crate) fn sync_oom_count(&self, elapsed: Duration, used: u64, limit: u64, count: u64) {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if count <= g.last_oom_count {
            return;
        }
        g.last_oom_count = count;
        g.next_seq = g.next_seq.saturating_add(1);
        let seq = g.next_seq;
        if g.ring.len() >= MAX_OS_EVENTS {
            g.ring.pop_front();
        }
        g.ring.push_back(OsEvent {
            seq,
            elapsed,
            kind: OsEventKind::Oom {
                used,
                limit,
                count,
                kill: false,
                detail: None,
            },
        });
    }

    pub(crate) fn snapshot(&self, since_seq: Option<u64>) -> Vec<OsEvent> {
        let g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        match since_seq {
            Some(after) => g.ring.iter().filter(|e| e.seq > after).cloned().collect(),
            None => g.ring.iter().cloned().collect(),
        }
    }
}

impl Os {
    /// Returns a lock-free snapshot of CPU, memory, OOM, and scheduler statistics for this [`Os`]
    /// (`docs/arch.md` §12.2, §13.5; `docs/arch-plan.md` M8-08).
    #[must_use]
    pub fn stats(&self) -> OsStats {
        let oom_count = self.budget.oom_count();
        let used = self.budget.used();
        let limit = self.budget.limit();
        let uptime = self.clock.monotonic_elapsed();
        self.events.sync_oom_count(uptime, used, limit, oom_count);
        OsStats {
            id: self.id(),
            state: self.state(),
            uptime,
            vcpus: self.vcpu_count(),
            cpu_time: self.metrics.cpu_time(),
            memory_used: used,
            memory_peak: self.budget.peak_used(),
            memory_limit: limit,
            vma_count: self.budget.vma_count(),
            max_vmas: self.budget.max_vmas(),
            oom_count,
            oom_kill_count: self.budget.oom_kill_count(),
            oom_policy: self.budget.oom_policy(),
            live_stores: self.live_store_count(),
            live_instances: self.total_live_instances(),
            active_host_socket_tasks: self.active_host_socket_tasks(),
            scheduler: self.scheduler_metrics(),
        }
    }

    /// Returns all retained lifecycle, signal, and OOM events for this [`Os`] in sequence order.
    #[must_use]
    pub fn events(&self) -> Vec<OsEvent> {
        self.events.sync_oom_count(
            self.clock.monotonic_elapsed(),
            self.budget.used(),
            self.budget.limit(),
            self.budget.oom_count(),
        );
        self.events.snapshot(None)
    }

    /// Returns retained events with `seq > since_seq` in sequence order.
    #[must_use]
    pub fn events_since(&self, since_seq: u64) -> Vec<OsEvent> {
        self.events.sync_oom_count(
            self.clock.monotonic_elapsed(),
            self.budget.used(),
            self.budget.limit(),
            self.budget.oom_count(),
        );
        self.events.snapshot(Some(since_seq))
    }

    pub(crate) fn record_event(&self, kind: OsEventKind) {
        self.events.push(self.clock.monotonic_elapsed(), kind);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_log_caps_at_ring_capacity_and_filters_by_since_seq() {
        let log = OsEventLog::default();
        for i in 0..300_u64 {
            log.push(
                Duration::from_millis(i),
                OsEventKind::Signal {
                    signal: 15,
                    pid: None,
                },
            );
        }
        let all = log.snapshot(None);
        assert_eq!(all.len(), MAX_OS_EVENTS);
        assert_eq!(all.first().map(|e| e.seq), Some(45));
        assert_eq!(all.last().map(|e| e.seq), Some(300));

        let tail = log.snapshot(Some(298));
        assert_eq!(tail.len(), 2);
        assert_eq!(tail.first().map(|e| e.seq), Some(299));
        assert_eq!(tail.last().map(|e| e.seq), Some(300));

        // Syncing OOM count emits once per increase.
        log.sync_oom_count(Duration::from_millis(301), 100, 100, 1);
        log.sync_oom_count(Duration::from_millis(302), 100, 100, 1);
        let after_oom = log.snapshot(Some(300));
        assert_eq!(after_oom.len(), 1);
        assert!(matches!(
            after_oom.first().map(|e| &e.kind),
            Some(OsEventKind::Oom {
                count: 1,
                kill: false,
                ..
            })
        ));
    }
}

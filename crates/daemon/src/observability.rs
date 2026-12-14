//! Serializable per-OS observability wire types (`OsStatsInfo`, `SchedulerStatsInfo`,
//! `OsEventInfo`, `OsEventKindInfo`) (`docs/arch.md` §13.5; `docs/arch-plan.md` M8-08).

#![forbid(unsafe_code)]

use std::time::Duration;

use serde::{Deserialize, Serialize};
use wasmos_vm::{OsEvent, OsEventKind, OsStats, SchedulerMetrics};

use crate::protocol::{OomPolicySpec, OsLifecycleState, OutcomeInfo};

fn duration_to_ns(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

/// Serializable snapshot of [`SchedulerMetrics`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchedulerStatsInfo {
    pub kernel_lock_acquisitions: u64,
    pub kernel_lock_contentions: u64,
    pub kernel_lock_wait_total_ns: u64,
    pub kernel_lock_wait_max_ns: u64,
    pub kernel_lock_hold_total_ns: u64,
    pub kernel_lock_hold_max_ns: u64,
    pub run_queue_len: usize,
    pub run_queue_max_len: usize,
    pub running_vms: usize,
    pub parked_vms: usize,
    pub context_switches: u64,
    pub thread_switches: u64,
    pub process_switches: u64,
    pub vcpu_parks: u64,
    pub parked_vcpus: usize,
    pub active_vcpus: usize,
}

impl From<SchedulerMetrics> for SchedulerStatsInfo {
    fn from(m: SchedulerMetrics) -> Self {
        Self {
            kernel_lock_acquisitions: m.kernel_lock_acquisitions,
            kernel_lock_contentions: m.kernel_lock_contentions,
            kernel_lock_wait_total_ns: duration_to_ns(m.kernel_lock_wait_total),
            kernel_lock_wait_max_ns: duration_to_ns(m.kernel_lock_wait_max),
            kernel_lock_hold_total_ns: duration_to_ns(m.kernel_lock_hold_total),
            kernel_lock_hold_max_ns: duration_to_ns(m.kernel_lock_hold_max),
            run_queue_len: m.run_queue_len,
            run_queue_max_len: m.run_queue_max_len,
            running_vms: m.running_vms,
            parked_vms: m.parked_vms,
            context_switches: m.context_switches,
            thread_switches: m.thread_switches,
            process_switches: m.process_switches,
            vcpu_parks: m.vcpu_parks,
            parked_vcpus: m.parked_vcpus,
            active_vcpus: m.active_vcpus,
        }
    }
}

/// Per-OS CPU, memory, OOM, and scheduler statistics returned by `Request::Stats`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsStatsInfo {
    pub id: u64,
    pub name: Option<String>,
    pub state: OsLifecycleState,
    pub uptime_ns: u64,
    pub vcpus: usize,
    pub cpu_time_ns: u64,
    pub memory_used: u64,
    pub memory_peak: u64,
    pub memory_limit: u64,
    pub vma_count: u64,
    pub max_vmas: u64,
    pub oom_count: u64,
    pub oom_kill_count: u64,
    pub oom_policy: OomPolicySpec,
    pub live_stores: usize,
    pub live_instances: usize,
    pub active_host_socket_tasks: usize,
    pub scheduler: SchedulerStatsInfo,
}

impl OsStatsInfo {
    #[must_use]
    pub fn from_vm(stats: &OsStats, name: Option<String>) -> Self {
        Self {
            id: stats.id.get(),
            name,
            state: OsLifecycleState::from(stats.state),
            uptime_ns: duration_to_ns(stats.uptime),
            vcpus: stats.vcpus,
            cpu_time_ns: duration_to_ns(stats.cpu_time),
            memory_used: stats.memory_used,
            memory_peak: stats.memory_peak,
            memory_limit: stats.memory_limit,
            vma_count: stats.vma_count,
            max_vmas: stats.max_vmas,
            oom_count: stats.oom_count,
            oom_kill_count: stats.oom_kill_count,
            oom_policy: stats.oom_policy.into(),
            live_stores: stats.live_stores,
            live_instances: stats.live_instances,
            active_host_socket_tasks: stats.active_host_socket_tasks,
            scheduler: SchedulerStatsInfo::from(stats.scheduler),
        }
    }
}

/// Serializable lifecycle/OOM event kind returned by `Request::Events`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OsEventKindInfo {
    Created {
        vcpus: usize,
        memory_limit: u64,
    },
    Started {
        main_pid: i32,
    },
    Signal {
        signal: u8,
        pid: Option<i32>,
    },
    Oom {
        used: u64,
        limit: u64,
        count: u64,
        kill: bool,
        detail: Option<String>,
    },
    ShutdownRequested {
        grace_ms: Option<u64>,
    },
    Ended {
        outcome: Option<OutcomeInfo>,
    },
}

/// Serializable per-OS event returned by `Request::Events`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsEventInfo {
    pub seq: u64,
    pub elapsed_ns: u64,
    #[serde(flatten)]
    pub kind: OsEventKindInfo,
}

impl From<&OsEvent> for OsEventInfo {
    fn from(ev: &OsEvent) -> Self {
        let kind = match &ev.kind {
            OsEventKind::Created {
                vcpus,
                memory_limit,
            } => OsEventKindInfo::Created {
                vcpus: *vcpus,
                memory_limit: *memory_limit,
            },
            OsEventKind::Started { main_pid } => OsEventKindInfo::Started {
                main_pid: *main_pid,
            },
            OsEventKind::Signal { signal, pid } => OsEventKindInfo::Signal {
                signal: *signal,
                pid: *pid,
            },
            OsEventKind::Oom {
                used,
                limit,
                count,
                kill,
                detail,
            } => OsEventKindInfo::Oom {
                used: *used,
                limit: *limit,
                count: *count,
                kill: *kill,
                detail: detail.clone(),
            },
            OsEventKind::ShutdownRequested { grace } => OsEventKindInfo::ShutdownRequested {
                grace_ms: grace.map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
            },
            OsEventKind::Ended { outcome } => OsEventKindInfo::Ended {
                outcome: outcome.as_ref().map(OutcomeInfo::from_os_outcome),
            },
        };
        Self {
            seq: ev.seq,
            elapsed_ns: duration_to_ns(ev.elapsed),
            kind,
        }
    }
}

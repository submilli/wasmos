//! Serializable step and teardown report structures and outcome classification helpers.

#![forbid(unsafe_code)]

use serde::Serialize;
use wasmos_vm::OsOutcome;

use crate::metrics::{CpuWindow, LatencySummary, PeakMemorySample, ResourceSnapshot, ns_to_ms};
use crate::workloads::WorkloadKind;

/// Counts of admission outcomes, runtime failures, and validation results for a step.
#[derive(Clone, Debug, Default, Serialize)]
pub struct OutcomeCounts {
    pub requested: usize,
    pub admitted: usize,
    pub admission_refused: usize,
    pub create_failed: usize,
    pub started: usize,
    pub start_failed: usize,
    pub idle_live: usize,
    pub succeeded: usize,
    pub oom_killed: usize,
    pub failed_exit: usize,
    pub output_mismatch: usize,
    pub timed_out: usize,
    pub ceiling_hit: bool,
    pub ceiling_reason: Option<String>,
    pub sample_errors: Vec<String>,
}

/// Memory breakdown separating the shared host baseline from per-OS incremental memory.
#[derive(Clone, Debug, Serialize)]
pub struct MemoryBreakdown {
    pub concurrent_oses_denominator: usize,
    pub shared_baseline_rss_bytes: Option<u64>,
    pub shared_baseline_private_bytes: Option<u64>,
    pub shared_baseline_shared_bytes: Option<u64>,
    pub peak: PeakMemorySample,
    pub incremental_rss_total_bytes: Option<u64>,
    pub incremental_rss_per_os_bytes: Option<u64>,
    pub incremental_private_total_bytes: Option<u64>,
    pub incremental_private_per_os_bytes: Option<u64>,
    pub committed_per_os_bytes: Option<u64>,
    pub guest_budget_peak_sum_bytes: u64,
    pub guest_budget_peak_per_os_bytes: Option<u64>,
}

/// Complete machine-readable report for one concurrency step.
#[derive(Clone, Debug, Serialize)]
pub struct StepReport {
    pub concurrency: usize,
    pub waves: usize,
    pub outcomes: OutcomeCounts,
    pub wall_ms: f64,
    pub throughput_oses_per_sec: f64,
    pub create_ms: LatencySummary,
    pub start_ms: LatencySummary,
    pub first_output_ms: LatencySummary,
    pub exit_ms: LatencySummary,
    pub teardown_ms: LatencySummary,
    pub total_ms: LatencySummary,
    pub busy_cpu: CpuWindow,
    pub idle_cpu: Option<CpuWindow>,
    pub memory: MemoryBreakdown,
    pub post_teardown: ResourceSnapshot,
}

/// One round in the repeated-teardown retention probe.
#[derive(Clone, Debug, Serialize)]
pub struct TeardownRound {
    pub round: usize,
    pub batch_size: usize,
    pub succeeded: usize,
    pub wall_ms: f64,
    pub snapshot: ResourceSnapshot,
}

/// Summary of resources retained across repeated creation/execution/teardown rounds.
#[derive(Clone, Debug, Serialize)]
pub struct TeardownRetentionReport {
    pub batch_size: usize,
    pub rounds_completed: usize,
    pub baseline: ResourceSnapshot,
    pub rounds: Vec<TeardownRound>,
    pub retained_rss_delta_bytes: Option<i64>,
    pub retained_private_delta_bytes: Option<i64>,
    pub retained_live_address_spaces: usize,
    pub retained_committed_bytes: u64,
    pub retained_os_count: usize,
    pub retained_admitted_memory_bytes: u64,
    pub retained_open_fds_delta: Option<i64>,
}

pub struct PerOsTiming {
    pub create_ns: u128,
    pub start_ns: Option<u128>,
    pub first_output_ns: Option<u128>,
    pub exit_ns: Option<u128>,
    pub teardown_ns: Option<u128>,
    pub total_ns: Option<u128>,
    pub guest_cpu_ns: u128,
    pub guest_budget_peak: u64,
    pub outcome_status: PerOsStatus,
}

pub enum PerOsStatus {
    Ok,
    StartFailed(String),
    OomKilled(String),
    FailedExit(String),
    OutputMismatch(String),
    TimedOut,
}

pub fn push_err(errors: &mut Vec<String>, msg: String) {
    if errors.len() < 5 && !errors.contains(&msg) {
        errors.push(msg);
    }
}

pub fn classify_outcome(
    workload: WorkloadKind,
    outcome: &OsOutcome,
    stdout: &[u8],
    stderr: &[u8],
) -> PerOsStatus {
    if matches!(outcome, OsOutcome::OomKilled(_)) {
        return PerOsStatus::OomKilled(format!("{outcome:?}"));
    }
    match workload.validate(outcome, stdout, stderr) {
        Ok(()) => PerOsStatus::Ok,
        Err(msg) if *outcome == OsOutcome::Exited(0) => PerOsStatus::OutputMismatch(msg),
        Err(msg) => PerOsStatus::FailedExit(msg),
    }
}

pub fn record_status(outcomes: &mut OutcomeCounts, status: PerOsStatus) {
    match status {
        PerOsStatus::Ok => outcomes.succeeded = outcomes.succeeded.saturating_add(1),
        PerOsStatus::StartFailed(e) => {
            outcomes.start_failed = outcomes.start_failed.saturating_add(1);
            outcomes.ceiling_hit = true;
            push_err(&mut outcomes.sample_errors, format!("start: {e}"));
        }
        PerOsStatus::OomKilled(e) => {
            outcomes.oom_killed = outcomes.oom_killed.saturating_add(1);
            outcomes.ceiling_hit = true;
            push_err(&mut outcomes.sample_errors, format!("oom: {e}"));
        }
        PerOsStatus::FailedExit(e) => {
            outcomes.failed_exit = outcomes.failed_exit.saturating_add(1);
            push_err(&mut outcomes.sample_errors, e);
        }
        PerOsStatus::OutputMismatch(e) => {
            outcomes.output_mismatch = outcomes.output_mismatch.saturating_add(1);
            push_err(&mut outcomes.sample_errors, e);
        }
        PerOsStatus::TimedOut => {
            outcomes.timed_out = outcomes.timed_out.saturating_add(1);
            outcomes.ceiling_hit = true;
            push_err(&mut outcomes.sample_errors, "timed out".into());
        }
    }
}

pub fn build_memory_breakdown(
    base: &ResourceSnapshot,
    peak: PeakMemorySample,
    denom_oses: usize,
    guest_budget_peak_sum_bytes: u64,
) -> MemoryBreakdown {
    let denom = u64::try_from(denom_oses).ok().filter(|&n| n > 0);
    let inc_rss = match (peak.peak_rss_bytes, base.rss_bytes) {
        (Some(p), Some(b)) => Some(p.saturating_sub(b)),
        _ => None,
    };
    let inc_priv = match (peak.peak_private_bytes, base.private_bytes) {
        (Some(p), Some(b)) => Some(p.saturating_sub(b)),
        _ => None,
    };
    MemoryBreakdown {
        concurrent_oses_denominator: denom_oses,
        shared_baseline_rss_bytes: base.rss_bytes,
        shared_baseline_private_bytes: base.private_bytes,
        shared_baseline_shared_bytes: base.shared_bytes,
        incremental_rss_total_bytes: inc_rss,
        incremental_rss_per_os_bytes: inc_rss.and_then(|v| denom.and_then(|d| v.checked_div(d))),
        incremental_private_total_bytes: inc_priv,
        incremental_private_per_os_bytes: inc_priv
            .and_then(|v| denom.and_then(|d| v.checked_div(d))),
        committed_per_os_bytes: denom
            .and_then(|d| peak.peak_committed_address_space_bytes.checked_div(d)),
        guest_budget_peak_sum_bytes,
        guest_budget_peak_per_os_bytes: denom
            .and_then(|d| guest_budget_peak_sum_bytes.checked_div(d)),
        peak,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn build_step_report(
    concurrency: usize,
    waves: usize,
    outcomes: OutcomeCounts,
    wall_ns: u128,
    create_ns: &[u128],
    start_ns: &[u128],
    first_output_ns: &[u128],
    exit_ns: &[u128],
    teardown_ns: &[u128],
    total_ns: &[u128],
    busy_cpu: CpuWindow,
    idle_cpu: Option<CpuWindow>,
    memory: MemoryBreakdown,
    post_teardown: ResourceSnapshot,
) -> StepReport {
    #[allow(clippy::cast_precision_loss)]
    let throughput = if wall_ns == 0 {
        0.0
    } else {
        let secs = (wall_ns as f64) / 1_000_000_000.0;
        ((outcomes.succeeded as f64 / secs) * 100.0).round() / 100.0
    };
    StepReport {
        concurrency,
        waves,
        outcomes,
        wall_ms: ns_to_ms(wall_ns),
        throughput_oses_per_sec: throughput,
        create_ms: LatencySummary::from_ns(create_ns),
        start_ms: LatencySummary::from_ns(start_ns),
        first_output_ms: LatencySummary::from_ns(first_output_ns),
        exit_ms: LatencySummary::from_ns(exit_ns),
        teardown_ms: LatencySummary::from_ns(teardown_ns),
        total_ms: LatencySummary::from_ns(total_ns),
        busy_cpu,
        idle_cpu,
        memory,
        post_teardown,
    }
}

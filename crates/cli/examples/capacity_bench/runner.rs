//! Concurrent busy-batch and repeated-teardown benchmark drivers.

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::task::JoinSet;
use wasmos_kernel::vfs::BaseImage;
use wasmos_vm::{ConsoleReader, Host, KernelError, Os, console_output, host_cpu_time};

use crate::idle::run_idle_step;
use crate::metrics::{CpuWindow, PeakHandle, PeakSampler, ResourceSnapshot};
use crate::report::{
    OutcomeCounts, PerOsStatus, PerOsTiming, StepReport, TeardownRetentionReport, TeardownRound,
    build_memory_breakdown, build_step_report, classify_outcome, push_err, record_status,
};
use crate::workloads::{WorkloadKind, build_os_config};

/// Shared configuration passed into every concurrency step.
#[derive(Clone, Copy)]
pub struct RunParams {
    pub workload: WorkloadKind,
    pub vcpus: usize,
    pub memory_max: u64,
    pub idle_hold: Duration,
    pub timeout: Duration,
}

/// Executes a concurrency step (either interactive idle-shell or concurrent busy batch).
pub async fn run_step(
    host: &Arc<Host>,
    base_image: &Arc<BaseImage>,
    params: RunParams,
    concurrency: usize,
    waves: usize,
    shared_baseline: &ResourceSnapshot,
) -> StepReport {
    if params.workload.is_idle() {
        run_idle_step(host, base_image, params, concurrency, shared_baseline).await
    } else {
        run_busy_step(host, base_image, params, concurrency, waves, shared_baseline).await
    }
}

async fn run_busy_step(
    host: &Arc<Host>,
    base_image: &Arc<BaseImage>,
    params: RunParams,
    concurrency: usize,
    waves: usize,
    shared_baseline: &ResourceSnapshot,
) -> StepReport {
    let mut outcomes = OutcomeCounts {
        requested: concurrency.saturating_mul(waves),
        ..OutcomeCounts::default()
    };
    let mut create_ns = Vec::with_capacity(outcomes.requested);
    let mut start_ns = Vec::with_capacity(outcomes.requested);
    let mut first_output_ns = Vec::with_capacity(outcomes.requested);
    let mut exit_ns = Vec::with_capacity(outcomes.requested);
    let mut teardown_ns = Vec::with_capacity(outcomes.requested);
    let mut total_ns = Vec::with_capacity(outcomes.requested);
    let mut guest_cpu_ns: u128 = 0;
    let mut guest_budget_peak_sum: u64 = 0;
    let mut max_admitted_in_wave: usize = 0;

    let sampler = PeakSampler::start(Arc::clone(host), Duration::from_millis(1));
    let peak_handle = sampler.handle();
    let sample_rss_inline = concurrency <= 10;
    let cpu_before = host_cpu_time();
    let step_start = Instant::now();

    for _ in 0..waves {
        let created = create_busy_wave(host, base_image, params, concurrency, &mut outcomes).await;
        max_admitted_in_wave = max_admitted_in_wave.max(created.len());
        sampler.sample_once(host);

        let mut set = JoinSet::new();
        for (os, out_rx, t0, c_ns) in created {
            set.spawn(run_one_busy_os(
                Arc::clone(host),
                peak_handle.clone(),
                sample_rss_inline,
                os,
                out_rx,
                t0,
                c_ns,
                params,
            ));
        }
        let mut wave_budget_peak: u64 = 0;
        while let Some(joined) = set.join_next().await {
            match joined {
                Ok(res) => {
                    if res.start_ns.is_some() {
                        outcomes.started = outcomes.started.saturating_add(1);
                    }
                    // Record latency percentiles strictly over succeeded OSes so failed/timed-out
                    // runs never skew p50/p95/p99.
                    if matches!(res.outcome_status, PerOsStatus::Ok) {
                        create_ns.push(res.create_ns);
                        if let Some(v) = res.start_ns {
                            start_ns.push(v);
                        }
                        if let Some(v) = res.first_output_ns {
                            first_output_ns.push(v);
                        }
                        if let Some(v) = res.exit_ns {
                            exit_ns.push(v);
                        }
                        if let Some(v) = res.teardown_ns {
                            teardown_ns.push(v);
                        }
                        if let Some(v) = res.total_ns {
                            total_ns.push(v);
                        }
                    }
                    guest_cpu_ns = guest_cpu_ns.saturating_add(res.guest_cpu_ns);
                    wave_budget_peak = wave_budget_peak.saturating_add(res.guest_budget_peak);
                    record_status(&mut outcomes, res.outcome_status);
                }
                Err(e) => {
                    outcomes.start_failed = outcomes.start_failed.saturating_add(1);
                    push_err(&mut outcomes.sample_errors, format!("task join error: {e}"));
                }
            }
        }
        guest_budget_peak_sum = guest_budget_peak_sum.max(wave_budget_peak);
    }

    let wall_ns = step_start.elapsed().as_nanos();
    let cpu_after = host_cpu_time();
    let peak = sampler.finish(host).await;
    let post_teardown = ResourceSnapshot::capture(host);

    build_step_report(
        concurrency,
        waves,
        outcomes,
        wall_ns,
        &create_ns,
        &start_ns,
        &first_output_ns,
        &exit_ns,
        &teardown_ns,
        &total_ns,
        CpuWindow::compute(wall_ns, cpu_before, cpu_after, guest_cpu_ns),
        None,
        build_memory_breakdown(shared_baseline, peak, max_admitted_in_wave, guest_budget_peak_sum),
        post_teardown,
    )
}

fn record_create_result<T>(
    outcomes: &mut OutcomeCounts,
    created: &mut Vec<T>,
    res: Result<T, KernelError>,
) {
    match res {
        Ok(item) => {
            outcomes.admitted = outcomes.admitted.saturating_add(1);
            created.push(item);
        }
        Err(KernelError::Oversubscribed(refusal)) => {
            outcomes.admission_refused = outcomes.admission_refused.saturating_add(1);
            outcomes.ceiling_hit = true;
            if outcomes.ceiling_reason.is_none() {
                outcomes.ceiling_reason = Some(refusal.to_string());
            }
            push_err(&mut outcomes.sample_errors, format!("Oversubscribed: {refusal}"));
        }
        Err(err) => {
            outcomes.create_failed = outcomes.create_failed.saturating_add(1);
            outcomes.ceiling_hit = true;
            push_err(&mut outcomes.sample_errors, format!("create_os: {err}"));
        }
    }
}

/// Admits `concurrency` OSes before any exits, using the caller runtime's tasks in parallel
/// when `concurrency > 1` so `create_os` scales across caller threads instead of serializing
/// large rootfs copies on one core.
async fn create_busy_wave(
    host: &Arc<Host>,
    base_image: &Arc<BaseImage>,
    params: RunParams,
    concurrency: usize,
    outcomes: &mut OutcomeCounts,
) -> Vec<(Os, ConsoleReader, Instant, u128)> {
    let mut created = Vec::with_capacity(concurrency);
    if concurrency <= 1 {
        let t0 = Instant::now();
        let (out_tx, out_rx) = console_output();
        let cfg = build_os_config(
            params.workload,
            base_image,
            params.vcpus,
            params.memory_max,
            None,
            out_tx,
        );
        let res = host.create_os(cfg).map(|os| (os, out_rx, t0, t0.elapsed().as_nanos()));
        record_create_result(outcomes, &mut created, res);
        return created;
    }
    let mut create_set = JoinSet::new();
    for _ in 0..concurrency {
        let host = Arc::clone(host);
        let base_image = Arc::clone(base_image);
        create_set.spawn(async move {
            let t0 = Instant::now();
            let (out_tx, out_rx) = console_output();
            let cfg = build_os_config(
                params.workload,
                &base_image,
                params.vcpus,
                params.memory_max,
                None,
                out_tx,
            );
            host.create_os(cfg).map(|os| (os, out_rx, t0, t0.elapsed().as_nanos()))
        });
    }
    while let Some(joined) = create_set.join_next().await {
        match joined {
            Ok(res) => record_create_result(outcomes, &mut created, res),
            Err(e) => {
                outcomes.create_failed = outcomes.create_failed.saturating_add(1);
                outcomes.ceiling_hit = true;
                push_err(&mut outcomes.sample_errors, format!("create task join error: {e}"));
            }
        }
    }
    created
}

#[allow(clippy::too_many_arguments)]
async fn run_one_busy_os(
    host: Arc<Host>,
    peak: PeakHandle,
    sample_rss_inline: bool,
    os: Os,
    mut out_rx: ConsoleReader,
    t0: Instant,
    create_ns: u128,
    params: RunParams,
) -> PerOsTiming {
    let t_start = Instant::now();
    let handle = match tokio::time::timeout(params.timeout, os.start()).await {
        Ok(Ok(h)) => h,
        Ok(Err(e)) => {
            return PerOsTiming {
                create_ns,
                start_ns: None,
                first_output_ns: None,
                exit_ns: None,
                teardown_ns: None,
                total_ns: None,
                guest_cpu_ns: 0,
                guest_budget_peak: 0,
                outcome_status: PerOsStatus::StartFailed(e.to_string()),
            };
        }
        Err(_) => {
            return PerOsTiming {
                create_ns,
                start_ns: None,
                first_output_ns: None,
                exit_ns: None,
                teardown_ns: None,
                total_ns: None,
                guest_cpu_ns: 0,
                guest_budget_peak: 0,
                outcome_status: PerOsStatus::TimedOut,
            };
        }
    };
    let s_ns = t_start.elapsed().as_nanos();
    let _live_guard = peak.enter_live_os();
    if sample_rss_inline {
        peak.sample_once(&host);
    } else {
        peak.sample_fast(&host);
    }

    let drain = async {
        let mut stdout = Vec::new();
        let mut first_ns: Option<u128> = None;
        while let Some(chunk) = out_rx.recv().await {
            if first_ns.is_none() && !chunk.is_empty() {
                first_ns = Some(t0.elapsed().as_nanos());
                if sample_rss_inline {
                    peak.sample_once(&host);
                } else {
                    peak.sample_fast(&host);
                }
            }
            stdout.extend_from_slice(&chunk);
        }
        if sample_rss_inline {
            peak.sample_once(&host);
        } else {
            peak.sample_fast(&host);
        }
        let exit_at = Instant::now();
        let exit_ns = exit_at.duration_since(t0).as_nanos();
        let stats_before_drop = handle.stats();
        let out = handle.wait().await;
        let teardown_ns = exit_at.elapsed().as_nanos();
        let total_ns = t0.elapsed().as_nanos();
        (stdout, first_ns, exit_ns, teardown_ns, total_ns, stats_before_drop, out)
    };

    match tokio::time::timeout(params.timeout, drain).await {
        Ok((stdout, first_ns, exit_ns, teardown_ns, total_ns, stats, out)) => {
            let status = classify_outcome(params.workload, &out.outcome, &stdout, &out.stderr);
            PerOsTiming {
                create_ns,
                start_ns: Some(s_ns),
                first_output_ns: first_ns,
                exit_ns: Some(exit_ns),
                teardown_ns: Some(teardown_ns),
                total_ns: Some(total_ns),
                guest_cpu_ns: stats.cpu_time.as_nanos(),
                guest_budget_peak: stats.memory_peak,
                outcome_status: status,
            }
        }
        Err(_) => PerOsTiming {
            create_ns,
            start_ns: Some(s_ns),
            first_output_ns: None,
            exit_ns: None,
            teardown_ns: None,
            total_ns: None,
            guest_cpu_ns: 0,
            guest_budget_peak: 0,
            outcome_status: PerOsStatus::TimedOut,
        },
    }
}

/// Runs repeated create -> execute -> teardown rounds to quantify retained host resources.
/// Performs one warmup batch of `batch_size` OSes before capturing the retention baseline so
/// one-time allocator slabs for that batch size are settled before measuring retention.
pub async fn run_teardown_retention(
    host: &Arc<Host>,
    base_image: &Arc<BaseImage>,
    params: RunParams,
    rounds: usize,
    batch_size: usize,
) -> TeardownRetentionReport {
    let pre_warmup = ResourceSnapshot::capture(host);
    if batch_size > 0 {
        let _ = run_step(host, base_image, params, batch_size, 1, &pre_warmup).await;
    }
    let baseline = ResourceSnapshot::capture(host);
    let mut history = Vec::with_capacity(rounds);
    for r in 1..=rounds {
        let rep = run_step(host, base_image, params, batch_size, 1, &baseline).await;
        history.push(TeardownRound {
            round: r,
            batch_size,
            succeeded: rep.outcomes.succeeded,
            wall_ms: rep.wall_ms,
            snapshot: rep.post_teardown,
        });
    }
    let final_snap = history
        .last()
        .map_or_else(|| ResourceSnapshot::capture(host), |r| r.snapshot.clone());
    let delta_u64 = |a: Option<u64>, b: Option<u64>| match (a, b) {
        (Some(after), Some(before)) => Some(
            i64::try_from(after)
                .unwrap_or(i64::MAX)
                .saturating_sub(i64::try_from(before).unwrap_or(i64::MAX)),
        ),
        _ => None,
    };
    let delta_usize = |a: Option<usize>, b: Option<usize>| match (a, b) {
        (Some(after), Some(before)) => Some(
            i64::try_from(after)
                .unwrap_or(i64::MAX)
                .saturating_sub(i64::try_from(before).unwrap_or(i64::MAX)),
        ),
        _ => None,
    };
    TeardownRetentionReport {
        batch_size,
        rounds_completed: history.len(),
        retained_rss_delta_bytes: delta_u64(final_snap.rss_bytes, baseline.rss_bytes),
        retained_private_delta_bytes: delta_u64(final_snap.private_bytes, baseline.private_bytes),
        retained_live_address_spaces: final_snap.live_address_spaces,
        retained_committed_bytes: final_snap.committed_address_space_bytes,
        retained_os_count: final_snap.os_count,
        retained_admitted_memory_bytes: final_snap.admitted_memory_bytes,
        retained_open_fds_delta: delta_usize(final_snap.open_fds, baseline.open_fds),
        baseline,
        rounds: history,
    }
}

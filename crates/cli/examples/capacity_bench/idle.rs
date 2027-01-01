//! Interactive idle-shell concurrency step: admit all OSes, wait for READY, hold idle, wake, exit.

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::task::JoinSet;
use wasmos_kernel::vfs::BaseImage;
use wasmos_vm::{
    ConsoleReader, ConsoleWriter, Host, KernelError, Os, OsHandle, console_input, console_output,
    host_cpu_time,
};

use crate::metrics::{CpuWindow, LiveOsGuard, PeakHandle, PeakSampler, ResourceSnapshot};
use crate::report::{
    OutcomeCounts, PerOsStatus, PerOsTiming, StepReport, build_memory_breakdown, build_step_report,
    classify_outcome, push_err, record_status,
};
use crate::runner::RunParams;
use crate::workloads::build_os_config;

struct LiveIdleOs {
    handle: OsHandle,
    _live_guard: LiveOsGuard,
    writer: ConsoleWriter,
    reader: ConsoleReader,
    buf: Vec<u8>,
    t0: Instant,
    create_ns: u128,
    start_ns: u128,
    first_output_ns: u128,
}

/// Runs `concurrency` interactive shells simultaneously, measuring admission, boot-to-ready,
/// steady-state idle CPU and memory, concurrent wake/exit, and teardown.
pub async fn run_idle_step(
    host: &Arc<Host>,
    base_image: &Arc<BaseImage>,
    params: RunParams,
    concurrency: usize,
    shared_baseline: &ResourceSnapshot,
) -> StepReport {
    let mut outcomes = OutcomeCounts {
        requested: concurrency,
        ..OutcomeCounts::default()
    };
    let mut create_ns = Vec::with_capacity(concurrency);
    let mut start_ns = Vec::with_capacity(concurrency);
    let mut first_output_ns = Vec::with_capacity(concurrency);
    let mut exit_ns = Vec::with_capacity(concurrency);
    let mut teardown_ns = Vec::with_capacity(concurrency);
    let mut total_ns = Vec::with_capacity(concurrency);

    let sampler = PeakSampler::start(Arc::clone(host), Duration::from_millis(1));
    let peak_handle = sampler.handle();
    let boot_cpu_before = host_cpu_time();
    let step_start = Instant::now();

    let created = create_idle_wave(host, base_image, params, concurrency, &mut outcomes).await;

    let mut boot_set = JoinSet::new();
    for (os, writer, reader, t0, c_ns) in created {
        boot_set.spawn(boot_idle_os(
            Arc::clone(host),
            peak_handle.clone(),
            os,
            writer,
            reader,
            t0,
            c_ns,
            params,
        ));
    }

    let mut live: Vec<LiveIdleOs> = Vec::with_capacity(outcomes.admitted);
    while let Some(joined) = boot_set.join_next().await {
        match joined {
            Ok(Ok(item)) => {
                outcomes.started = outcomes.started.saturating_add(1);
                outcomes.idle_live = outcomes.idle_live.saturating_add(1);
                live.push(item);
            }
            Ok(Err((s_ns, status))) => {
                if s_ns.is_some() {
                    outcomes.started = outcomes.started.saturating_add(1);
                }
                record_status(&mut outcomes, status);
            }
            Err(e) => {
                outcomes.start_failed = outcomes.start_failed.saturating_add(1);
                push_err(&mut outcomes.sample_errors, format!("idle boot join error: {e}"));
            }
        }
    }

    let boot_wall_ns = step_start.elapsed().as_nanos();
    let boot_cpu_after = host_cpu_time();

    // Hold all live idle OSes simultaneously and measure steady-state idle CPU & memory.
    sampler.sample_once(host);
    let guest_cpu_before_idle: u128 = live
        .iter()
        .fold(0_u128, |acc, item| acc.saturating_add(item.handle.stats().cpu_time.as_nanos()));
    let idle_cpu_before = host_cpu_time();
    let idle_start = Instant::now();
    tokio::time::sleep(params.idle_hold).await;
    let idle_wall_ns = idle_start.elapsed().as_nanos();
    let idle_cpu_after = host_cpu_time();
    sampler.sample_once(host);

    let mut guest_cpu_after_idle: u128 = 0;
    let mut guest_budget_peak_sum: u64 = 0;
    for item in &live {
        let st = item.handle.stats();
        guest_cpu_after_idle = guest_cpu_after_idle.saturating_add(st.cpu_time.as_nanos());
        guest_budget_peak_sum = guest_budget_peak_sum.saturating_add(st.memory_peak);
    }
    let idle_cpu = CpuWindow::compute(
        idle_wall_ns,
        idle_cpu_before,
        idle_cpu_after,
        guest_cpu_after_idle.saturating_sub(guest_cpu_before_idle),
    );

    let mut wake_set = JoinSet::new();
    for item in live {
        wake_set.spawn(wake_and_teardown_idle_os(item, params));
    }
    let mut guest_cpu_total: u128 = 0;
    while let Some(joined) = wake_set.join_next().await {
        match joined {
            Ok(res) => {
                // Record latency percentiles strictly over succeeded OSes.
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
                guest_cpu_total = guest_cpu_total.saturating_add(res.guest_cpu_ns);
                record_status(&mut outcomes, res.outcome_status);
            }
            Err(e) => {
                outcomes.failed_exit = outcomes.failed_exit.saturating_add(1);
                push_err(&mut outcomes.sample_errors, format!("idle wake join error: {e}"));
            }
        }
    }

    let idle_live_count = outcomes.idle_live;
    let peak = sampler.finish(host).await;
    let post_teardown = ResourceSnapshot::capture(host);

    build_step_report(
        concurrency,
        1,
        outcomes,
        boot_wall_ns,
        &create_ns,
        &start_ns,
        &first_output_ns,
        &exit_ns,
        &teardown_ns,
        &total_ns,
        CpuWindow::compute(boot_wall_ns, boot_cpu_before, boot_cpu_after, guest_cpu_total),
        Some(idle_cpu),
        build_memory_breakdown(shared_baseline, peak, idle_live_count, guest_budget_peak_sum),
        post_teardown,
    )
}

fn record_idle_create<T>(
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

async fn create_idle_wave(
    host: &Arc<Host>,
    base_image: &Arc<BaseImage>,
    params: RunParams,
    concurrency: usize,
    outcomes: &mut OutcomeCounts,
) -> Vec<(Os, ConsoleWriter, ConsoleReader, Instant, u128)> {
    let mut created = Vec::with_capacity(concurrency);
    if concurrency <= 1 {
        let t0 = Instant::now();
        let (in_tx, in_rx) = console_input();
        let (out_tx, out_rx) = console_output();
        let cfg = build_os_config(
            params.workload,
            base_image,
            params.vcpus,
            params.memory_max,
            Some(in_rx),
            out_tx,
        );
        let res = host
            .create_os(cfg)
            .map(|os| (os, in_tx, out_rx, t0, t0.elapsed().as_nanos()));
        record_idle_create(outcomes, &mut created, res);
        return created;
    }
    let mut create_set = JoinSet::new();
    for _ in 0..concurrency {
        let host = Arc::clone(host);
        let base_image = Arc::clone(base_image);
        create_set.spawn(async move {
            let t0 = Instant::now();
            let (in_tx, in_rx) = console_input();
            let (out_tx, out_rx) = console_output();
            let cfg = build_os_config(
                params.workload,
                &base_image,
                params.vcpus,
                params.memory_max,
                Some(in_rx),
                out_tx,
            );
            host.create_os(cfg)
                .map(|os| (os, in_tx, out_rx, t0, t0.elapsed().as_nanos()))
        });
    }
    while let Some(joined) = create_set.join_next().await {
        match joined {
            Ok(res) => record_idle_create(outcomes, &mut created, res),
            Err(e) => {
                outcomes.create_failed = outcomes.create_failed.saturating_add(1);
                outcomes.ceiling_hit = true;
                push_err(&mut outcomes.sample_errors, format!("idle create join error: {e}"));
            }
        }
    }
    created
}

#[allow(clippy::too_many_arguments)]
async fn boot_idle_os(
    host: Arc<Host>,
    peak: PeakHandle,
    os: Os,
    writer: ConsoleWriter,
    mut reader: ConsoleReader,
    t0: Instant,
    create_ns: u128,
    params: RunParams,
) -> Result<LiveIdleOs, (Option<u128>, PerOsStatus)> {
    let t_start = Instant::now();
    let handle = match tokio::time::timeout(params.timeout, os.start()).await {
        Ok(Ok(h)) => h,
        Ok(Err(e)) => return Err((None, PerOsStatus::StartFailed(e.to_string()))),
        Err(_) => return Err((None, PerOsStatus::TimedOut)),
    };
    let start_ns = t_start.elapsed().as_nanos();
    let live_guard = peak.enter_live_os();
    peak.sample_fast(&host);
    let marker = params.workload.idle_ready_marker();
    let mut buf = Vec::new();
    let mut first_ns: Option<u128> = None;

    let wait_ready = async {
        while !buf.ends_with(marker) && !buf.windows(marker.len()).any(|w| w == marker) {
            let Some(chunk) = reader.recv().await else {
                return false;
            };
            if first_ns.is_none() && !chunk.is_empty() {
                first_ns = Some(t0.elapsed().as_nanos());
            }
            buf.extend_from_slice(&chunk);
        }
        true
    };
    match tokio::time::timeout(params.timeout, wait_ready).await {
        Ok(true) => Ok(LiveIdleOs {
            handle,
            _live_guard: live_guard,
            writer,
            reader,
            buf,
            t0,
            create_ns,
            start_ns,
            first_output_ns: first_ns.unwrap_or_else(|| t0.elapsed().as_nanos()),
        }),
        Ok(false) => {
            let out = handle.wait().await;
            drop(live_guard);
            Err((
                Some(start_ns),
                classify_outcome(params.workload, &out.outcome, &buf, &out.stderr),
            ))
        }
        Err(_) => {
            handle.kill();
            let _ = handle.wait().await;
            drop(live_guard);
            Err((Some(start_ns), PerOsStatus::TimedOut))
        }
    }
}

async fn wake_and_teardown_idle_os(mut item: LiveIdleOs, params: RunParams) -> PerOsTiming {
    let wake_t0 = Instant::now();
    let _ = item.writer.write_all(params.workload.idle_wake_input()).await;
    item.writer.close();

    let finish = async {
        while let Some(chunk) = item.reader.recv().await {
            item.buf.extend_from_slice(&chunk);
        }
        let exit_at = Instant::now();
        let exit_ns = exit_at.duration_since(wake_t0).as_nanos();
        let st = item.handle.stats();
        let out = item.handle.wait().await;
        let teardown_ns = exit_at.elapsed().as_nanos();
        let total_ns = item.t0.elapsed().as_nanos();
        (exit_ns, teardown_ns, total_ns, st, out)
    };

    match tokio::time::timeout(params.timeout, finish).await {
        Ok((exit_ns, teardown_ns, total_ns, st, out)) => {
            let status = classify_outcome(params.workload, &out.outcome, &item.buf, &out.stderr);
            PerOsTiming {
                create_ns: item.create_ns,
                start_ns: Some(item.start_ns),
                first_output_ns: Some(item.first_output_ns),
                exit_ns: Some(exit_ns),
                teardown_ns: Some(teardown_ns),
                total_ns: Some(total_ns),
                guest_cpu_ns: st.cpu_time.as_nanos(),
                guest_budget_peak: st.memory_peak,
                outcome_status: status,
            }
        }
        Err(_) => PerOsTiming {
            create_ns: item.create_ns,
            start_ns: Some(item.start_ns),
            first_output_ns: Some(item.first_output_ns),
            exit_ns: None,
            teardown_ns: None,
            total_ns: None,
            guest_cpu_ns: 0,
            guest_budget_peak: 0,
            outcome_status: PerOsStatus::TimedOut,
        },
    }
}

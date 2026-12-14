//! Multi-vCPU short-process & combined fixed-duration stress suite (`docs/arch-plan.md` M2-10).
//!
//! Runs four concurrent workload families simultaneously across 4 vCPUs (`1 ms` tick, `1`-tick
//! slices) inside one `Os` while a host observer sends periodic TTY resize events and samples
//! `SchedulerMetrics`, live `Store` counts, `MemoryBudget`, and host RSS:
//! - Worker 0: `SYS_spawn` short-process churn (concurrent static `mmap`-faulting + `dylink.0` children).
//! - Worker 1: `SYS_fork` + `SYS_execve` + `SYS_wait4` short-process churn.
//! - Worker 2: `kill(SIGSTOP/SIGCONT/SIGKILL)` vs `exit_group` + `wait4` racer.
//! - Worker 3: 2-stage `pipe2` producer/consumer short-process churn.
//!
//! Smoke test runs in every `cargo test` (and under ThreadSanitizer); the fixed-duration CI job
//! runs `--ignored` with `WASMOS_CONCURRENCY_STRESS_SECS` (default `20` seconds).

#![allow(clippy::panic)]

mod support;
#[path = "support/stress_progs.rs"]
mod stress_progs;

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use support::{
    Console, LeakCheck, OsConfig, OsState, VmInputEvent, WinSize, decode_i64s, decode_tty_i64s,
    start_os, strs, test_runtime,
};
use wasmos_hostmem::host_rss_bytes;
use wasmos_vm::{Host, HostConfig, OsOutcome};

const TASK_SIZE_1GIB: u64 = 1_u64 << 30;
const MAX_POST_WARMUP_RSS_DRIFT_BYTES: u64 = 48 << 20;

fn run_concurrency_stress(duration: Duration) {
    let host = Arc::new(
        Host::new(HostConfig {
            task_size: TASK_SIZE_1GIB,
            workers: 4,
            epoch_tick_interval: Duration::from_millis(1),
            ..HostConfig::default()
        })
        .unwrap_or_else(|e| panic!("Host: {e}")),
    );
    let (in_tx, in_rx) = wasmos_vm::console_input();
    let cfg = OsConfig {
        rootfs: stress_progs::build_stress_base_image(),
        argv: strs(&["/bin/sup"]),
        memory_max: 256 << 20,
        vcpus: 4,
        slice_ticks: 1,
        console: Console { tty: true, raw: true, input: Some(in_rx), ..Console::default() },
        ..OsConfig::default()
    };

    let warmup = duration.checked_div(3).unwrap_or(Duration::from_millis(500));
    let t0 = Instant::now();

    let (out, warmup_rss, peak_post_rss, last_metrics, leak) = test_runtime().block_on(async {
        let handle = start_os(&host, cfg).await;
        let leak = LeakCheck::of(&handle);
        let os = Arc::clone(handle.os());
        let controller = tokio::spawn(async move {
            let mut base_rss: Option<u64> = None;
            let mut max_rss: u64 = 0;
            let mut latest = None;
            let mut cols: u16 = 80;
            while t0.elapsed() < duration {
                if os.state() != OsState::Ended {
                    latest = Some(os.scheduler_metrics());
                    if t0.elapsed() >= warmup {
                        if let Some(rss) = host_rss_bytes() {
                            let b = *base_rss.get_or_insert(rss);
                            max_rss = max_rss.max(rss.max(b));
                        }
                    }
                }
                cols = if cols == 80 { 100 } else { 80 };
                let _ = os.send_event(VmInputEvent::Resize(WinSize {
                    rows: 24,
                    cols,
                    xpixel: 0,
                    ypixel: 0,
                }));
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            in_tx.close();
            (base_rss, max_rss, latest)
        });
        let res = handle.wait().await.unless_faulted().unwrap_or_else(|e| panic!("concurrency stress wait: {e}"));
        let (base_rss, max_rss, latest) = controller.await.unwrap_or((None, 0, None));
        (res, base_rss, max_rss, latest, leak)
    });

    assert_eq!(out.outcome, OsOutcome::Exited(0));
    assert_eq!(out.exit_code, 0, "stderr={}", String::from_utf8_lossy(&out.stderr));
    assert!(out.crashes.is_empty(), "unexpected crashes: {:?}", out.crashes);

    // The console is a raw terminal, and a count can have a newline byte in it.
    let vals = decode_tty_i64s(&out.stdout);
    assert_eq!(vals.len(), 8, "expected 4 worker summary pairs, got {vals:?}");
    let mut summary: Vec<(i64, i64)> = vals
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&[tag, count]| (tag, count))
        .collect();
    summary.sort_by_key(|s| s.0);
    for (idx, &(tag, count)) in summary.iter().enumerate() {
        assert_eq!(tag, i64::try_from(idx).unwrap_or(-1));
        assert!(count > 0, "worker {tag} made zero progress");
    }

    if let (Some(base_r), true) = (warmup_rss, duration >= Duration::from_secs(5)) {
        let drift = peak_post_rss.saturating_sub(base_r);
        assert!(
            drift <= MAX_POST_WARMUP_RSS_DRIFT_BYTES,
            "post-warmup RSS drifted by {drift} bytes (base={base_r}, peak={peak_post_rss})"
        );
    }
    eprintln!(
        "[concurrency-stress] elapsed={:.2?} summary={summary:?} metrics={last_metrics:?} warmup_rss={warmup_rss:?} peak_rss={peak_post_rss}",
        t0.elapsed()
    );

    leak.assert_released();
    assert_eq!(host.live_address_spaces(), 0);
}

#[test]
fn multi_vcpu_short_processes_and_combined_stress_smoke() {
    run_concurrency_stress(Duration::from_millis(1500));
}

#[test]
#[ignore = "fixed-duration multi-vCPU stress gate; run in CI via `concurrency-stress` job"]
fn multi_vcpu_concurrency_stress_fixed_duration() {
    let secs = std::env::var("WASMOS_CONCURRENCY_STRESS_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(20);
    run_concurrency_stress(Duration::from_secs(secs));
}

/// A worker's count is whatever it got to. One count in about 250 has a byte `0x0a` in it,
/// which the terminal writes as two bytes, and every record after it then read as another.
#[test]
fn a_count_with_a_newline_byte_is_read_back_from_the_terminal() {
    let records = [0_i64, 0x0a0d_000a, 3, 0x0a, 1, 7, 2, 0x0a00];
    let mut terminal = Vec::new();
    for byte in records.iter().flat_map(|value| value.to_le_bytes()) {
        if byte == b'\n' {
            terminal.push(b'\r');
        }
        terminal.push(byte);
    }
    assert_eq!(decode_tty_i64s(&terminal), records);
    assert_ne!(decode_i64s(&terminal), records);
}

#[test]
fn ci_workflow_runs_concurrency_stress_and_tsan_jobs() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let ci = fs::read_to_string(root.join(".github/workflows/ci.yml"))
        .unwrap_or_else(|e| panic!("read ci.yml: {e}"));
    assert!(ci.contains("concurrency-stress:"), "ci.yml must define `concurrency-stress` job");
    assert!(
        ci.contains("multi_vcpu_concurrency_stress_fixed_duration"),
        "ci.yml must execute `multi_vcpu_concurrency_stress_fixed_duration`"
    );
    assert!(ci.contains("tsan:"), "ci.yml must define `tsan` job");
    assert!(ci.contains("-Zsanitizer=thread"), "ci.yml `tsan` job must enable ThreadSanitizer");

    let supp = fs::read_to_string(root.join("scripts/tsan.supp"))
        .unwrap_or_else(|e| panic!("read scripts/tsan.supp: {e}"));
    for line in supp.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        assert!(
            !trimmed.contains("wasmos"),
            "scripts/tsan.supp must never suppress races in workspace crates: `{trimmed}`"
        );
    }
}

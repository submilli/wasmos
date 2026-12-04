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

use support::{NetworkConfig, VmInputEvent, VmRunConfig, WasmOs, WinSize, decode_i64s};
use tokio::sync::mpsc;
use wasmos_hostmem::host_rss_bytes;
use wasmos_vm::{DEFAULT_MODULE_CACHE_BYTES, Host, OsOutcome};

const TASK_SIZE_1GIB: u64 = 1_u64 << 30;
const MAX_POST_WARMUP_RSS_DRIFT_BYTES: u64 = 48 << 20;

fn run_concurrency_stress(duration: Duration) {
    let host = Arc::new(
        Host::with_epoch_tick_interval(
            None,
            DEFAULT_MODULE_CACHE_BYTES,
            TASK_SIZE_1GIB,
            4,
            Duration::from_millis(1),
        )
        .unwrap_or_else(|e| panic!("Host: {e}")),
    );
    let wasm_os = Arc::new(
        WasmOs::with_host(Arc::clone(&host), 256 << 20)
            .with_vcpus(4)
            .with_slice_ticks(1),
    );

    let (in_tx, in_rx) = mpsc::unbounded_channel::<VmInputEvent>();
    let cfg = VmRunConfig {
        base_image: stress_progs::build_stress_base_image(),
        binds: Vec::new(),
        argv: vec!["/bin/sup".to_string()],
        env: Vec::new(),
        workdir: "/".to_string(),
        interactive_tty: true,
        raw_host_tty: true,
        initial_winsize: WinSize::default(),
        initial_stdin: Vec::new(),
        network: NetworkConfig::default(),
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("tokio runtime: {e}"));
    let obs_os = Arc::clone(&wasm_os);
    let warmup = duration.checked_div(3).unwrap_or(Duration::from_millis(500));
    let t0 = Instant::now();

    let (out, warmup_rss, peak_post_rss, last_metrics) = rt.block_on(async {
        let controller = tokio::spawn(async move {
            let mut base_rss: Option<u64> = None;
            let mut max_rss: u64 = 0;
            let mut latest = None;
            let mut cols: u16 = 80;
            while t0.elapsed() < duration {
                if let Some(os) = obs_os.active_os() {
                    latest = Some(os.scheduler_metrics());
                    if t0.elapsed() >= warmup {
                        if let Some(rss) = host_rss_bytes() {
                            let b = *base_rss.get_or_insert(rss);
                            max_rss = max_rss.max(rss.max(b));
                        }
                    }
                }
                cols = if cols == 80 { 100 } else { 80 };
                let _ = in_tx.send(VmInputEvent::Resize(WinSize {
                    rows: 24,
                    cols,
                    xpixel: 0,
                    ypixel: 0,
                }));
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let _ = in_tx.send(VmInputEvent::Eof);
            (base_rss, max_rss, latest)
        });
        let res = wasm_os
            .run_vm(cfg, Some(in_rx), None)
            .await
            .unwrap_or_else(|e| panic!("concurrency stress run_vm: {e:?}"));
        let (base_rss, max_rss, latest) = controller.await.unwrap_or((None, 0, None));
        (res, base_rss, max_rss, latest)
    });

    assert_eq!(out.outcome, OsOutcome::Exited(0));
    assert_eq!(out.exit_code, 0, "stderr={}", String::from_utf8_lossy(&out.stderr));
    assert!(out.crashes.is_empty(), "unexpected crashes: {:?}", out.crashes);

    let vals = decode_i64s(&out.stdout);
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

    assert!(wasm_os.active_os().is_none());
    assert_eq!(wasm_os.budget().used(), 0);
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

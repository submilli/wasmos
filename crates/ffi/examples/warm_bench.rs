//! Native Rust baseline benchmark for `SUB-2760`: loads a local `.tar.gz` image once on one
//! [`wasmos_vm::Host`] and measures warm per-OS `create_os` + `run` + teardown latency.

#![forbid(unsafe_code)]

use std::env;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use wasmos_oci::ImageStore;
use wasmos_vm::{Host, HostConfig, OsConfig, OsOutcome};

fn parse_arg(args: &[String], flag: &str) -> Option<String> {
    let pos = args.iter().position(|a| a == flag)?;
    args.get(pos.saturating_add(1)).cloned()
}

fn percentile_us(sorted_us: &[u128], num: usize, den: usize) -> f64 {
    if sorted_us.is_empty() {
        return 0.0;
    }
    let last = sorted_us.len().saturating_sub(1);
    let idx = last.saturating_mul(num).checked_div(den).unwrap_or(0);
    let val = sorted_us.get(idx).copied().unwrap_or(0);
    #[allow(clippy::cast_precision_loss)]
    let ms = (val as f64) / 1000.0;
    ms
}

fn run_bench() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    let image_path =
        parse_arg(&args, "--image").ok_or_else(|| "missing required `--image <path>`".to_string())?;
    let warmup: usize = parse_arg(&args, "--warmup")
        .and_then(|s| s.parse().ok())
        .unwrap_or(5);
    let iters: usize = parse_arg(&args, "--iters")
        .and_then(|s| s.parse().ok())
        .unwrap_or(40);
    let store_dir = parse_arg(&args, "--store-dir")
        .map_or_else(|| PathBuf::from("/tmp/wasmos-rust-bench-store"), PathBuf::from);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("build caller runtime: {e}"))?;

    let host = Arc::new(
        Host::new(HostConfig {
            cache_dir: None,
            workers: 4,
            ..HostConfig::default()
        })
        .map_err(|e| e.to_string())?,
    );
    let store = ImageStore::new(&store_dir);
    let (base_image, _, _) = store.load(&image_path)?;

    let total_runs = warmup.saturating_add(iters);
    let mut samples_us: Vec<u128> = Vec::with_capacity(iters);

    rt.block_on(async {
        for i in 0..total_runs {
            let t0 = Instant::now();
            let mut rootfs = base_image.clone();
            rootfs.insert_file("/in.txt", 0o644, &b"warm benchmark payload\n"[..]);
            let os = host
                .create_os(OsConfig {
                    rootfs,
                    argv: vec![
                        "/bin/sh".into(),
                        "-c".into(),
                        "tr a-z A-Z < /in.txt".into(),
                    ],
                    env: vec!["PATH=/usr/bin:/bin".into()],
                    memory_max: 64 << 20,
                    ..OsConfig::default()
                })
                .map_err(|e| e.to_string())?;
            let out = os.run().await.map_err(|e| e.to_string())?;
            let elapsed_us = t0.elapsed().as_micros();
            if out.outcome != OsOutcome::Exited(0) || out.stdout != b"WARM BENCHMARK PAYLOAD\n" {
                return Err(format!(
                    "unexpected output: {:?} {:?}",
                    out.outcome,
                    String::from_utf8_lossy(&out.stdout)
                ));
            }
            if i >= warmup {
                samples_us.push(elapsed_us);
            }
        }
        Ok::<(), String>(())
    })?;

    samples_us.sort_unstable();
    let sum_us: u128 = samples_us.iter().fold(0_u128, |a, b| a.saturating_add(*b));
    #[allow(clippy::cast_precision_loss)]
    let mean_ms = if samples_us.is_empty() {
        0.0
    } else {
        (sum_us as f64) / (samples_us.len() as f64) / 1000.0
    };
    let min_ms = percentile_us(&samples_us, 0, 100);
    let p50_ms = percentile_us(&samples_us, 50, 100);
    let p95_ms = percentile_us(&samples_us, 95, 100);

    let _ = writeln!(
        io::stdout(),
        "{{\"runtime\":\"rust\",\"iters\":{},\"min_ms\":{min_ms:.3},\"p50_ms\":{p50_ms:.3},\"mean_ms\":{mean_ms:.3},\"p95_ms\":{p95_ms:.3}}}",
        samples_us.len()
    );
    Ok(())
}

fn main() {
    if let Err(err) = run_bench() {
        let _ = writeln!(io::stderr(), "warm_bench error: {err}");
        std::process::exit(1);
    }
}

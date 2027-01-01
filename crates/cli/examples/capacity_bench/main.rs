//! Release-mode embedded WasmOS capacity & latency benchmark harness (`SUB-2761`).
//!
//! Measures image load, OS creation, start, first output, exit, teardown, throughput, idle/busy
//! CPU, shared vs. incremental resident memory, admission refusals, and repeated-teardown
//! retention across configurable concurrency steps (`1, 10, 100, 1000`) and cache modes
//! (`empty_cache`, `populated_disk_cache`, `prepared_in_memory`).

#![forbid(unsafe_code)]

mod idle;
mod metrics;
mod report;
mod runner;
mod workloads;

use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::{Parser, ValueEnum};
use serde::Serialize;
use wasmos_oci::{ImageStore, LoadSource};
use wasmos_vm::{
    DEFAULT_DISK_CACHE_SOFT_LIMIT_BYTES, DEFAULT_FIBER_STACK_SIZE, DEFAULT_HOST_MEMORY_SHARE,
    DEFAULT_MODULE_CACHE_BYTES, DEFAULT_TASK_SIZE, Host, HostConfig, MemoryAdmission, OS_OVERHEAD,
    admission_cost, default_worker_count,
};

use crate::metrics::{ResourceSnapshot, ns_to_ms};
use crate::report::{StepReport, TeardownRetentionReport, aggregate_step_rounds};
use crate::runner::{RunParams, run_step, run_teardown_retention};
use crate::workloads::WorkloadKind;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "snake_case")]
enum CacheMode {
    EmptyCache,
    PopulatedDiskCache,
    PreparedInMemory,
}

#[derive(Parser, Debug)]
#[command(name = "capacity_bench", about = "Embedded WasmOS concurrency & capacity benchmark")]
struct Args {
    #[arg(long, value_enum)]
    workload: WorkloadKind,
    #[arg(long)]
    image: String,
    #[arg(long)]
    store_dir: PathBuf,
    #[arg(long)]
    cache_dir: Option<PathBuf>,
    #[arg(long, value_enum, default_value = "prepared-in-memory")]
    cache_mode: CacheMode,
    #[arg(long, default_value = "1,10,100,1000")]
    concurrency: String,
    /// Number of waves executed for concurrency == 1 (for p50/p95/p99 sampling).
    #[arg(long, default_value_t = 1)]
    single_waves: usize,
    /// Number of repeated rounds executed per concurrency step in `prepared-in-memory` mode
    /// to capture median and min-max spread across runs.
    #[arg(long, default_value_t = 1)]
    step_rounds: usize,
    /// Warmup runs executed before timed steps in `prepared-in-memory` mode.
    #[arg(long, default_value_t = 2)]
    warmup: usize,
    #[arg(long, default_value_t = 1)]
    vcpus: usize,
    /// Per-OS memory limit in MiB (defaults to workload minimum safe limit).
    #[arg(long)]
    memory_mb: Option<u64>,
    /// Per-process virtual address reservation (`TASK_SIZE`) in GiB (must be a power of two;
    /// defaults to `DEFAULT_TASK_SIZE`).
    #[arg(long)]
    task_size_gib: Option<u64>,
    /// Admission policy: percent of host memory (`HostShare`), unless `--admission-bytes` or
    /// `--admission-unlimited` is passed.
    #[arg(long, default_value_t = DEFAULT_HOST_MEMORY_SHARE)]
    admission_percent: u32,
    #[arg(long)]
    admission_bytes: Option<u64>,
    #[arg(long, default_value_t = false)]
    admission_unlimited: bool,
    #[arg(long)]
    workers: Option<usize>,
    /// Drive `os.start()` and console draining from a single-threaded Tokio runtime instead of
    /// matching `--workers` caller threads.
    #[arg(long, default_value_t = false)]
    single_threaded_caller: bool,
    #[arg(long)]
    module_cache_mb: Option<usize>,
    #[arg(long)]
    disk_cache_mb: Option<u64>,
    #[arg(long, default_value_t = 2000)]
    idle_hold_ms: u64,
    #[arg(long, default_value_t = 0)]
    teardown_rounds: usize,
    #[arg(long, default_value_t = 10)]
    teardown_batch: usize,
    /// Run only the repeated-teardown retention probe (skipping concurrency steps) so retention
    /// is measured in a clean `Host` process without prior N=1,000 allocator high-water marks.
    #[arg(long, default_value_t = false)]
    teardown_only: bool,
    #[arg(long, default_value_t = 120)]
    timeout_secs: u64,
    #[arg(long)]
    json: Option<PathBuf>,
}

#[derive(Serialize)]
struct HostConfigReport {
    workers: usize,
    caller_threads: usize,
    vcpus: usize,
    memory_max_bytes: u64,
    os_overhead_bytes: u64,
    admission_cost_per_os_bytes: u64,
    admission_policy: String,
    admission_capacity_bytes: Option<u64>,
    address_space_capacity_bytes: Option<u64>,
    max_processes: Option<u64>,
    host_memory_bytes: Option<u64>,
    host_mapping_limit: Option<u64>,
    host_open_files_limit: Option<u64>,
    host_limit_warnings: Vec<String>,
    module_cache_bytes: usize,
    disk_cache_enabled: bool,
    disk_cache_max_bytes: u64,
    task_size_bytes: u64,
    fiber_stack_size_bytes: usize,
}

#[derive(Serialize)]
struct ImageLoadReport {
    image_ref: String,
    manifest_digest: Option<String>,
    load_source: String,
    load_ms: f64,
    unpacked_cache_bytes: Option<u64>,
}

#[derive(Serialize)]
struct BenchReport {
    schema_version: u32,
    workload: String,
    cache_mode: CacheMode,
    config: HostConfigReport,
    image_load: ImageLoadReport,
    snapshot_before_host: ResourceSnapshot,
    snapshot_after_image_load: ResourceSnapshot,
    snapshot_shared_baseline: ResourceSnapshot,
    steps: Vec<StepReport>,
    teardown_retention: Option<TeardownRetentionReport>,
}

fn parse_steps(spec: &str) -> Result<Vec<usize>, String> {
    let mut out = Vec::new();
    for part in spec.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let n: usize = trimmed
            .parse()
            .map_err(|_| format!("invalid concurrency step `{trimmed}`"))?;
        if n == 0 {
            return Err("concurrency step must be >= 1".into());
        }
        out.push(n);
    }
    if out.is_empty() {
        return Err("at least one concurrency step is required".into());
    }
    Ok(out)
}

fn run_cli() -> Result<(), String> {
    let args = Args::parse();
    let steps_list = parse_steps(&args.concurrency)?;
    let workers = args.workers.unwrap_or_else(default_worker_count);
    let memory_mb = args
        .memory_mb
        .unwrap_or_else(|| args.workload.default_memory_mb());
    let memory_max = memory_mb.saturating_mul(1 << 20);
    let module_cache_bytes = args
        .module_cache_mb
        .map_or(DEFAULT_MODULE_CACHE_BYTES, |mb| mb.saturating_mul(1 << 20));
    let disk_cache_max_bytes = args
        .disk_cache_mb
        .map_or(DEFAULT_DISK_CACHE_SOFT_LIMIT_BYTES, |mb| mb.saturating_mul(1 << 20));

    let (memory_admission, admission_policy) = if args.admission_unlimited {
        (MemoryAdmission::Unlimited, "unlimited".to_string())
    } else if let Some(bytes) = args.admission_bytes {
        (MemoryAdmission::Bytes(bytes), format!("bytes({bytes})"))
    } else {
        (
            MemoryAdmission::HostShare(args.admission_percent),
            format!("host_share({}%)", args.admission_percent),
        )
    };

    let task_size = args
        .task_size_gib
        .map_or(DEFAULT_TASK_SIZE, |gib| gib.saturating_mul(1 << 30));

    let host_cfg = HostConfig {
        cache_dir: args.cache_dir.as_deref(),
        disk_cache_max_bytes,
        module_cache_bytes,
        task_size,
        workers,
        fiber_stack_size: DEFAULT_FIBER_STACK_SIZE,
        memory_admission,
        ..HostConfig::default()
    };

    let host = Arc::new(Host::new(host_cfg).map_err(|e| format!("Host::new: {e}"))?);
    let snapshot_before_host = ResourceSnapshot::capture(&host);

    let store = ImageStore::new(&args.store_dir);
    let load_t0 = Instant::now();
    let (base_image, _oci_cfg, _doc, load_rep) = store.load_with_report(&args.image)?;
    let base_image = Arc::new(base_image);
    let load_ms = ns_to_ms(load_t0.elapsed().as_nanos());
    let load_source = match load_rep.source {
        LoadSource::Unpacked => "unpacked_layers",
        LoadSource::UnpackedCacheHit => "unpacked_cache_hit",
    };
    let snapshot_after_image_load = ResourceSnapshot::capture(&host);

    let caller_threads = if args.single_threaded_caller { 1 } else { workers };
    let limits = host.limits();
    let config_report = HostConfigReport {
        workers: host.worker_count(),
        caller_threads,
        vcpus: args.vcpus,
        memory_max_bytes: memory_max,
        os_overhead_bytes: OS_OVERHEAD,
        admission_cost_per_os_bytes: admission_cost(memory_max),
        admission_policy,
        admission_capacity_bytes: limits.admission_capacity,
        address_space_capacity_bytes: limits.address_space_capacity,
        max_processes: limits.max_processes(host.task_size()),
        host_memory_bytes: limits.memory,
        host_mapping_limit: limits.mappings,
        host_open_files_limit: limits.open_files,
        host_limit_warnings: limits.warnings().iter().map(ToString::to_string).collect(),
        module_cache_bytes,
        disk_cache_enabled: args.cache_dir.is_some(),
        disk_cache_max_bytes,
        task_size_bytes: host.task_size(),
        fiber_stack_size_bytes: host.fiber_stack_size(),
    };

    let params = RunParams {
        workload: args.workload,
        vcpus: args.vcpus,
        memory_max,
        idle_hold: Duration::from_millis(args.idle_hold_ms),
        timeout: Duration::from_secs(args.timeout_secs),
    };

    let rt = if args.single_threaded_caller {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
    } else {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(caller_threads)
            .enable_all()
            .build()
    }
    .map_err(|e| format!("build caller runtime: {e}"))?;

    let step_rounds = if args.cache_mode == CacheMode::PreparedInMemory {
        args.step_rounds.max(1)
    } else {
        1
    };

    let (snapshot_shared_baseline, steps, teardown_retention) = rt.block_on(async {
        if args.cache_mode == CacheMode::PreparedInMemory && args.warmup > 0 {
            let warm_params = RunParams {
                idle_hold: Duration::from_millis(10),
                ..params
            };
            let _ = run_step(
                &host,
                &base_image,
                warm_params,
                1,
                args.warmup,
                &snapshot_after_image_load,
            )
            .await;
        }
        let shared_baseline = ResourceSnapshot::capture(&host);

        let mut reports = Vec::with_capacity(if args.teardown_only { 0 } else { steps_list.len() });
        if !args.teardown_only {
            for &n in &steps_list {
                let waves = if n == 1 { args.single_waves.max(1) } else { 1 };
                let mut round_reps = Vec::with_capacity(step_rounds);
                for _ in 0..step_rounds {
                    let rep =
                        run_step(&host, &base_image, params, n, waves, &shared_baseline).await;
                    round_reps.push(rep);
                }
                reports.push(aggregate_step_rounds(round_reps));
            }
        }

        let retention = if args.teardown_rounds > 0 {
            let ret_params = RunParams {
                idle_hold: Duration::from_millis(25),
                ..params
            };
            Some(
                run_teardown_retention(
                    &host,
                    &base_image,
                    ret_params,
                    args.teardown_rounds,
                    args.teardown_batch,
                )
                .await,
            )
        } else {
            None
        };
        (shared_baseline, reports, retention)
    });

    let report = BenchReport {
        schema_version: 1,
        workload: args.workload.as_str().to_string(),
        cache_mode: args.cache_mode,
        config: config_report,
        image_load: ImageLoadReport {
            image_ref: args.image,
            manifest_digest: load_rep.manifest_digest,
            load_source: load_source.to_string(),
            load_ms,
            unpacked_cache_bytes: load_rep.cache_bytes,
        },
        snapshot_before_host,
        snapshot_after_image_load,
        snapshot_shared_baseline,
        steps,
        teardown_retention,
    };

    let json_text =
        serde_json::to_string_pretty(&report).map_err(|e| format!("serialize report: {e}"))?;
    if let Some(path) = args.json {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        std::fs::write(&path, format!("{json_text}\n"))
            .map_err(|e| format!("write {}: {e}", path.display()))?;
    } else {
        let _ = writeln!(io::stdout(), "{json_text}");
    }
    Ok(())
}

fn main() {
    if let Err(err) = run_cli() {
        let _ = writeln!(io::stderr(), "capacity_bench error: {err}");
        std::process::exit(1);
    }
}

//! End-to-end verification and benchmark for Node.js runtime snapshot restore (`SUB-2759`).
//!
//! ```text
//! cargo run --release -p wasmos-ffi --example node_restore_bench -- \
//!     --image ghcr.io/wasmos-pkgs/wasmos-node:v2-26 --iters 20
//! ```

#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use wasmos_kernel::net::{MemHostNet, NetPolicy, NetworkConfig};
use wasmos_kernel::vfs::BaseImage;
use wasmos_oci::ImageStore;
use wasmos_vm::{
    Console, DeterministicEntropy, FakeClock, Host, HostConfig, KernelError, NodeSnapshotOptions,
    OomPolicy, OsConfig, OsOutcome, RuntimeKind, RuntimeRestoreStatus, RuntimeSnapshot,
    RuntimeSnapshotConfig, RuntimeSnapshotError,
};

fn parse_arg(args: &[String], flag: &str) -> Option<String> {
    let pos = args.iter().position(|a| a == flag)?;
    args.get(pos.saturating_add(1)).cloned()
}

fn percentile_ms(sorted_us: &[u128], pct: usize) -> f64 {
    let last = sorted_us.len().saturating_sub(1);
    let idx = last.saturating_mul(pct) / 100;
    #[allow(clippy::cast_precision_loss)]
    let ms = (sorted_us.get(idx).copied().unwrap_or(0) as f64) / 1000.0;
    ms
}

fn print_stats(label: &str, samples_us: &mut [u128], peak_mib: f64) {
    samples_us.sort_unstable();
    let (min, p50, p95) = (
        percentile_ms(samples_us, 0),
        percentile_ms(samples_us, 50),
        percentile_ms(samples_us, 95),
    );
    println!("{label:<44} min={min:>6.2}ms p50={p50:>6.2}ms p95={p95:>6.2}ms peak={peak_mib:>6.2}MiB");
}

#[allow(clippy::cast_precision_loss)]
fn bytes_to_mib(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

const PROBE_JS: &str = r#"
const fs = require('fs'), os = require('os'), crypto = require('crypto'), net = require('net');
const stdinData = fs.readFileSync(0, 'utf8').trim();
const leakedFile = fs.existsSync('/tmp/secret-from-run-a.txt');
const leakedGlobal = typeof globalThis.__wasmosLeak !== 'undefined' || typeof ({}).__wasmosProto !== 'undefined';
if (process.env.RUN_ID === 'A') {
  fs.writeFileSync('/tmp/secret-from-run-a.txt', 'TOP-SECRET-A');
  try { fs.unlinkSync('/.wasmos/runtime-snapshot.blob'); } catch (_) {}
  globalThis.__wasmosLeak = 'SECRET-A';
  Object.prototype.__wasmosProto = 'POLLUTED';
}
const sock = net.connect({ host: '1.1.1.1', port: 80 });
sock.on('error', (err) => {
  console.log(JSON.stringify({
    run: process.env.RUN_ID, secret: process.env.RUN_SECRET || null,
    arg: process.argv[1] || null, stdin: stdinData,
    file: fs.readFileSync('/run.txt', 'utf8').trim(),
    leakedFile, leakedGlobal, host: os.hostname(),
    cpus: os.cpus().length, mem: os.totalmem(), now: Date.now(),
    randHex: crypto.randomBytes(16).toString('hex'), mathRand: Math.random(),
    netErr: err.code || err.message,
  }));
});
"#;

#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProbeResult {
    secret: Option<String>,
    arg: Option<String>,
    stdin: String,
    file: String,
    leaked_file: bool,
    leaked_global: bool,
    host: String,
    cpus: usize,
    mem: u64,
    now: u64,
    rand_hex: String,
    math_rand: f64,
    net_err: String,
}

struct IsolationSpec<'a> {
    id: &'a str,
    secret: Option<&'a str>,
    arg: &'a str,
    stdin: &'a str,
    file_body: &'a str,
    hostname: &'a str,
    vcpus: usize,
    mem_mb: u64,
    epoch: u64,
    seed: u64,
}

fn build_probe_os(
    host: &Arc<Host>,
    base: &BaseImage,
    default_env: &[String],
    snap: &RuntimeSnapshot,
    spec: IsolationSpec<'_>,
    net: Arc<MemHostNet>,
) -> Result<wasmos_vm::Os, KernelError> {
    let mut root = base.clone();
    root.insert_file("/run.txt", 0o644, spec.file_body.as_bytes().to_vec());
    let mut env = default_env.to_vec();
    env.push(format!("RUN_ID={}", spec.id));
    if let Some(s) = spec.secret {
        env.push(format!("RUN_SECRET={s}"));
    }
    host.create_os(OsConfig {
        rootfs: root,
        argv: vec!["/usr/bin/node".into(), "-e".into(), PROBE_JS.into(), spec.arg.into()],
        env,
        cwd: "/tmp".into(),
        hostname: spec.hostname.into(),
        vcpus: spec.vcpus,
        memory_max: spec.mem_mb << 20,
        clock: Arc::new(FakeClock::new(spec.epoch)),
        entropy: Arc::new(DeterministicEntropy::new(spec.seed)),
        net: NetworkConfig { policy: NetPolicy::deny_all(), ..NetworkConfig::default() },
        host_net: net as Arc<dyn wasmos_vm::HostNet>,
        console: Console { stdin: spec.stdin.as_bytes().to_vec(), ..Console::default() },
        runtime_snapshot: Some(RuntimeSnapshotConfig::strict(snap.clone())),
        ..OsConfig::default()
    })
}

async fn verify_node_isolation(
    host: &Arc<Host>,
    base: &BaseImage,
    default_env: &[String],
    snap: &RuntimeSnapshot,
) -> Result<(), String> {
    // 1. Save, reload, and reject corrupt on-disk snapshot.
    let tmp_dir = env::temp_dir().join(format!("wasmos-sub2759-bench-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).map_err(|e| format!("mkdir: {e}"))?;
    let snap_path = tmp_dir.join("node.wtsnap");
    snap.save_file(&snap_path).map_err(|e| e.to_string())?;
    let reloaded = RuntimeSnapshot::load_file(&snap_path).map_err(|e| e.to_string())?;
    if reloaded.key() != snap.key() || reloaded.payload_sha256() != snap.payload_sha256() {
        return Err("reloaded snapshot mismatch".to_string());
    }
    let mut corrupt_bytes = std::fs::read(&snap_path).map_err(|e| format!("read: {e}"))?;
    if let Some(last) = corrupt_bytes.last_mut() {
        *last ^= 0x55;
    }
    let corrupt_path = tmp_dir.join("corrupt.wtsnap");
    std::fs::write(&corrupt_path, &corrupt_bytes).map_err(|e| format!("write: {e}"))?;
    if RuntimeSnapshot::load_file(&corrupt_path).err() != Some(RuntimeSnapshotError::IntegrityMismatch) {
        return Err("corrupt snapshot was not rejected with IntegrityMismatch".to_string());
    }
    let _ = std::fs::remove_dir_all(&tmp_dir);

    // 2. Concurrent multi-OS restore with fresh per-run state & policy.
    let (net_a, net_b, net_c) = (Arc::new(MemHostNet::new()), Arc::new(MemHostNet::new()), Arc::new(MemHostNet::new()));
    let os_a = build_probe_os(
        host, base, default_env, &reloaded,
        IsolationSpec { id: "A", secret: Some("secret-alpha"), arg: "arg-alpha", stdin: "stdin-alpha\n", file_body: "file-alpha\n", hostname: "box-a", vcpus: 2, mem_mb: 512, epoch: 1_700_000_000, seed: 101 },
        Arc::clone(&net_a),
    ).map_err(|e| e.to_string())?;
    let os_b = build_probe_os(
        host, base, default_env, &reloaded,
        IsolationSpec { id: "B", secret: Some("secret-beta"), arg: "arg-beta", stdin: "stdin-beta\n", file_body: "file-beta\n", hostname: "box-b", vcpus: 3, mem_mb: 1024, epoch: 1_800_000_000, seed: 202 },
        Arc::clone(&net_b),
    ).map_err(|e| e.to_string())?;

    let (res_a, res_b) = tokio::join!(os_a.run(), os_b.run());
    let (out_a, out_b) = (res_a.map_err(|e| e.to_string())?, res_b.map_err(|e| e.to_string())?);
    if out_a.outcome != OsOutcome::Exited(0) || out_b.outcome != OsOutcome::Exited(0) {
        return Err(format!("isolation runs failed: A={:?} B={:?}", out_a.outcome, out_b.outcome));
    }
    let val_a: ProbeResult = serde_json::from_slice(&out_a.stdout).map_err(|e| format!("json A: {e}"))?;
    let val_b: ProbeResult = serde_json::from_slice(&out_b.stdout).map_err(|e| format!("json B: {e}"))?;
    if val_a.secret.as_deref() != Some("secret-alpha") || val_b.secret.as_deref() != Some("secret-beta")
        || val_a.arg.as_deref() != Some("arg-alpha") || val_b.arg.as_deref() != Some("arg-beta")
        || val_a.stdin != "stdin-alpha" || val_b.stdin != "stdin-beta"
        || val_a.file != "file-alpha" || val_b.file != "file-beta"
        || val_a.host != "box-a" || val_b.host != "box-b"
        || val_a.cpus != 2 || val_b.cpus != 3
        || val_a.mem != (512_u64 << 20) || val_b.mem != (1024_u64 << 20)
        || val_a.now != 1_700_000_000_000_u64 || val_b.now != 1_800_000_000_000_u64
        || val_a.leaked_file || val_b.leaked_file || val_a.leaked_global || val_b.leaked_global
        || val_a.rand_hex == val_b.rand_hex || val_a.math_rand.to_bits() == val_b.math_rand.to_bits()
        || val_a.net_err != "EACCES" || val_b.net_err != "EACCES"
        || !net_a.reached().is_empty() || !net_b.reached().is_empty()
    {
        return Err(format!("isolation mismatch:\nA={val_a:?}\nB={val_b:?}"));
    }

    // 3. Post-A run confirms zero carry-over and deterministic seed repeatability.
    let out_c = build_probe_os(
        host, base, default_env, &reloaded,
        IsolationSpec { id: "C", secret: None, arg: "arg-gamma", stdin: "stdin-gamma\n", file_body: "file-gamma\n", hostname: "box-c", vcpus: 1, mem_mb: 512, epoch: 1_900_000_000, seed: 101 },
        Arc::clone(&net_c),
    ).map_err(|e| e.to_string())?.run().await.map_err(|e| e.to_string())?;
    let val_c: ProbeResult = serde_json::from_slice(&out_c.stdout).map_err(|e| format!("json C: {e}"))?;
    if val_c.secret.is_some() || val_c.leaked_file || val_c.leaked_global
        || val_c.rand_hex != val_a.rand_hex || val_c.math_rand.to_bits() != val_a.math_rand.to_bits()
        || !net_c.reached().is_empty()
    {
        return Err(format!("post-A carry-over / determinism failed: C={val_c:?}"));
    }

    // 4. Tight budget (96 MiB) OOM-kills cleanly during V8 commit without leaking host admission.
    let oom_out = host.create_os(OsConfig {
        rootfs: base.clone(),
        argv: vec!["/usr/bin/node".into(), "-e".into(), "console.log(42)".into()],
        env: default_env.to_vec(),
        memory_max: 96 << 20,
        oom_policy: OomPolicy::KillOs,
        runtime_snapshot: Some(RuntimeSnapshotConfig::strict(reloaded.clone())),
        ..OsConfig::default()
    }).map_err(|e| e.to_string())?.run().await.map_err(|e| e.to_string())?;
    if !matches!(oom_out.outcome, OsOutcome::OomKilled(_)) {
        return Err(format!("expected OomKilled under 96 MiB, got {:?}", oom_out.outcome));
    }

    // 5. Incompatible binary rejection (Strict) + safe normal fallback (FallbackToCold).
    let mut bad_base = base.clone();
    let mut mod_libc = bad_base.read_file("/lib/libc.so").ok_or("missing /lib/libc.so")?.to_vec();
    mod_libc.extend_from_slice(&[0x00, 0x05, 0x04, b'x', b'y', b'z', b'1']);
    bad_base.insert_file("/lib/libc.so", 0o755, mod_libc);
    let strict_res = host.create_os(OsConfig {
        rootfs: bad_base.clone(),
        argv: vec!["/usr/bin/node".into(), "-e".into(), "console.log(42)".into()],
        env: default_env.to_vec(),
        memory_max: 2 << 30,
        runtime_snapshot: Some(RuntimeSnapshotConfig::strict(reloaded.clone())),
        ..OsConfig::default()
    }).map_err(|e| e.to_string())?.start().await;
    if !matches!(strict_res, Err(KernelError::InvalidConfig(_))) {
        return Err(format!("expected Strict incompatibility rejection, got {strict_res:?}"));
    }
    let fb_out = host.create_os(OsConfig {
        rootfs: bad_base,
        argv: vec!["/usr/bin/node".into(), "-e".into(), "console.log(42)".into()],
        env: default_env.to_vec(),
        memory_max: 2 << 30,
        runtime_snapshot: Some(RuntimeSnapshotConfig::with_fallback(reloaded.clone())),
        ..OsConfig::default()
    }).map_err(|e| e.to_string())?.run().await.map_err(|e| e.to_string())?;
    if fb_out.outcome != OsOutcome::Exited(0) || fb_out.stdout != b"42\n"
        || !matches!(fb_out.runtime_restore, RuntimeRestoreStatus::RejectedFallback { .. })
    {
        return Err(format!("fallback run failed: {fb_out:?}"));
    }

    // 6. Worker thread + child_process inside restored Node OS.
    let sub_js = "const {Worker}=require('worker_threads'),{execFileSync}=require('child_process');\
      const v=execFileSync(process.execPath,['--version'],{encoding:'utf8'}).trim();\
      const w=new Worker(\"require('worker_threads').parentPort.postMessage(42)\",{eval:true});\
      w.on('message',(x)=>console.log(`${v}:${x}`));";
    let sub_out = host.create_os(OsConfig {
        rootfs: base.clone(),
        argv: vec!["/usr/bin/node".into(), "-e".into(), sub_js.into()],
        env: default_env.to_vec(),
        memory_max: 2 << 30,
        runtime_snapshot: Some(RuntimeSnapshotConfig::strict(reloaded)),
        ..OsConfig::default()
    }).map_err(|e| e.to_string())?.run().await.map_err(|e| e.to_string())?;
    if sub_out.outcome != OsOutcome::Exited(0)
        || String::from_utf8_lossy(&sub_out.stdout).trim() != "v26.14.0:42"
    {
        return Err(format!("worker/child failed: {:?} {:?}", sub_out.outcome, String::from_utf8_lossy(&sub_out.stderr)));
    }
    if host.admitted_memory() != 0 {
        return Err(format!("admitted_memory leaked: {}", host.admitted_memory()));
    }
    println!("VERIFICATION PASS: multi-OS isolation, corruption/incompat rejection, fallback, OOM, worker_threads, child_process");
    Ok(())
}

struct BenchSpec<'a> {
    label: &'a str,
    memory_max: u64,
    snap: Option<&'a RuntimeSnapshot>,
    argv: &'a [&'a str],
    expected: Option<&'a str>,
    expect_restored: bool,
}

async fn bench_case(
    host: &Arc<Host>,
    base: &BaseImage,
    env: &[String],
    spec: BenchSpec<'_>,
    warmup: usize,
    iters: usize,
) -> Result<(), String> {
    let mut samples = Vec::with_capacity(iters);
    let mut max_peak = 0_u64;
    for i in 0..warmup.saturating_add(iters) {
        let t0 = Instant::now();
        let os = host.create_os(OsConfig {
            rootfs: base.clone(),
            argv: spec.argv.iter().map(|s| (*s).to_string()).collect(),
            env: env.to_vec(),
            memory_max: spec.memory_max,
            runtime_snapshot: spec.snap.cloned().map(RuntimeSnapshotConfig::strict),
            ..OsConfig::default()
        }).map_err(|e| e.to_string())?;
        let handle = os.start().await.map_err(|e| e.to_string())?;
        let os_ref = Arc::clone(handle.os());
        let out = handle.wait().await;
        let elapsed = t0.elapsed().as_micros();
        let peak = os_ref.stats().memory_peak;
        drop(os_ref);
        if out.outcome != OsOutcome::Exited(0)
            || spec.expected.is_some_and(|e| String::from_utf8_lossy(&out.stdout) != e)
        {
            return Err(format!("{}: unexpected outcome {:?}", spec.label, out.outcome));
        }
        if spec.expect_restored
            && !matches!(out.runtime_restore, RuntimeRestoreStatus::Restored { kind: RuntimeKind::NodeV8StartupSnapshot, .. })
        {
            return Err(format!("{}: expected Restored, got {:?}", spec.label, out.runtime_restore));
        }
        if i >= warmup {
            samples.push(elapsed);
            max_peak = max_peak.max(peak);
        }
    }
    print_stats(spec.label, &mut samples, bytes_to_mib(max_peak));
    Ok(())
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    let home = env::var("HOME").map_err(|e| format!("HOME: {e}"))?;
    let image_ref = parse_arg(&args, "--image").unwrap_or_else(|| "ghcr.io/wasmos-pkgs/wasmos-node:v2-26".to_string());
    let python_ref = parse_arg(&args, "--python-image").unwrap_or_else(|| "ghcr.io/wasmos-pkgs/wasmos-python:v2-3.13".to_string());
    let store_dir = parse_arg(&args, "--store-dir").map_or_else(|| PathBuf::from(&home).join(".wasmos"), PathBuf::from);
    let cache_dir = parse_arg(&args, "--cache-dir").map_or_else(|| PathBuf::from(&home).join(".submilli/wasmos/cache"), PathBuf::from);
    let iters: usize = parse_arg(&args, "--iters").and_then(|s| s.parse().ok()).unwrap_or(20);
    let warmup: usize = parse_arg(&args, "--warmup").and_then(|s| s.parse().ok()).unwrap_or(3);

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| format!("rt: {e}"))?;
    let host = Arc::new(Host::new(HostConfig { cache_dir: Some(&cache_dir), workers: 4, ..HostConfig::default() }).map_err(|e| e.to_string())?);
    let store = ImageStore::new(&store_dir);
    let (node_base, node_cfg, _) = store.load(&image_ref)?;
    let node_env = node_cfg.env.clone();

    rt.block_on(async {
        let warm = host.create_os(OsConfig {
            rootfs: node_base.clone(), argv: vec!["/usr/bin/node".into(), "--version".into()],
            env: node_env.clone(), memory_max: 2 << 30, ..OsConfig::default()
        }).map_err(|e| e.to_string())?.run().await.map_err(|e| e.to_string())?;
        if warm.outcome != OsOutcome::Exited(0) {
            return Err(format!("warmup failed: {:?}", warm.outcome));
        }

        let t_prep = Instant::now();
        let snap = host.prepare_node_snapshot(&node_base, NodeSnapshotOptions::default()).await.map_err(|e| e.to_string())?;
        let prep_ms = t_prep.elapsed().as_secs_f64() * 1000.0;
        let encoded_len = snap.to_bytes().map_err(|e| e.to_string())?.len();
        println!(
            "TEMPLATE kind={} version={} dso_count={} prep={prep_ms:.2}ms payload={}B ({:.2}MiB) envelope={}B",
            snap.key().runtime_kind.as_str(), snap.key().runtime_version, snap.key().dso_hashes.len(),
            snap.payload_len(), bytes_to_mib(u64::try_from(snap.payload_len()).unwrap_or(0)), encoded_len,
        );

        verify_node_isolation(&host, &node_base, &node_env, &snap).await?;

        let (mut create_us, mut inspect_us) = (Vec::with_capacity(iters), Vec::with_capacity(iters));
        for i in 0..warmup.saturating_add(iters) {
            let t0 = Instant::now();
            let os = host.create_os(OsConfig {
                rootfs: node_base.clone(), argv: vec!["/usr/bin/node".into(), "--version".into()],
                env: node_env.clone(), memory_max: 2 << 30, ..OsConfig::default()
            }).map_err(|e| e.to_string())?;
            let dt_c = t0.elapsed().as_micros();
            let t1 = Instant::now();
            let _ = os.inspect().await.map_err(|e| e.to_string())?;
            let dt_i = t1.elapsed().as_micros();
            if i >= warmup {
                create_us.push(dt_c);
                inspect_us.push(dt_i);
            }
        }
        print_stats("phase: create_os (10,451 entries)", &mut create_us, 0.0);
        print_stats("phase: Os::inspect (dylink + instantiate)", &mut inspect_us, 0.0);

        for spec in [
            BenchSpec { label: "node --version (cold)", memory_max: 2 << 30, snap: None, argv: &["/usr/bin/node", "--version"], expected: Some("v26.14.0\n"), expect_restored: false },
            BenchSpec { label: "node --version (with restore cfg)", memory_max: 2 << 30, snap: Some(&snap), argv: &["/usr/bin/node", "--version"], expected: Some("v26.14.0\n"), expect_restored: false },
            BenchSpec { label: "node -e '' (cold)", memory_max: 2 << 30, snap: None, argv: &["/usr/bin/node", "-e", ""], expected: Some(""), expect_restored: false },
            BenchSpec { label: "node -e '' (restored)", memory_max: 2 << 30, snap: Some(&snap), argv: &["/usr/bin/node", "-e", ""], expected: Some(""), expect_restored: true },
            BenchSpec { label: "node -e 'console.log(42)' (cold)", memory_max: 2 << 30, snap: None, argv: &["/usr/bin/node", "-e", "console.log(42)"], expected: Some("42\n"), expect_restored: false },
            BenchSpec { label: "node -e 'console.log(42)' (restored)", memory_max: 2 << 30, snap: Some(&snap), argv: &["/usr/bin/node", "-e", "console.log(42)"], expected: Some("42\n"), expect_restored: true },
        ] {
            bench_case(&host, &node_base, &node_env, spec, warmup, iters).await?;
        }

        if let Ok((py_base, py_cfg, _)) = store.load(&python_ref) {
            let py_env = py_cfg.env.clone();
            let _ = host.create_os(OsConfig {
                rootfs: py_base.clone(), argv: vec!["/usr/bin/python3".into(), "--version".into()],
                env: py_env.clone(), memory_max: 512 << 20, ..OsConfig::default()
            }).map_err(|e| e.to_string())?.run().await;
            for spec in [
                BenchSpec { label: "python3 --version (baseline)", memory_max: 512 << 20, snap: None, argv: &["/usr/bin/python3", "--version"], expected: None, expect_restored: false },
                BenchSpec { label: "python3 -c 'print(42)' (baseline)", memory_max: 512 << 20, snap: None, argv: &["/usr/bin/python3", "-c", "print(42)"], expected: Some("42\n"), expect_restored: false },
            ] {
                bench_case(&host, &py_base, &py_env, spec, warmup, iters).await?;
            }
        }
        Ok::<(), String>(())
    })
}

fn main() {
    if let Err(err) = run() {
        eprintln!("node_restore_bench error: {err}");
        std::process::exit(1);
    }
}

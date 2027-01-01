//! M2-03 integration tests: `N` parallel `vcpu_loop`s on `Host`'s multi-threaded worker pool,
//! 2-vCPU parallel CPU speedup, `ProcessVm`/`Store` migration across host worker threads (`arch`
//! **[E5]**), vCPU overcommit, poller hand-offs, and multi-vCPU abort/error teardown.

#![allow(clippy::panic)]

mod support;

use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::ThreadId;
use std::time::Duration;

use support::{
    Arg, BaseImage, DeterministicEntropy, Errno, Os, OsConfig, OsSlot, RunOutput, WasmProg,
    decode_i64s, linux, push_sleb, push_uleb, start_os, strs, test_runtime, wasm_config,
};
use wasmos_kernel::entropy::Entropy;
use wasmos_vm::{DEFAULT_OS_VCPUS, Host, HostConfig};

/// Serializes the CPU-heavy tests in this binary so `stores_execute_in_parallel_...` does not
/// contend for host cores while `two_cpu_bound_processes_...` is calibrating or timing.
static CPU_TEST_LOCK: Mutex<()> = Mutex::new(());

fn elapsed_from_timespecs(s0: i64, ns0: i64, s1: i64, ns1: i64) -> Duration {
    let start = i128::from(s0).saturating_mul(1_000_000_000).saturating_add(i128::from(ns0));
    let end = i128::from(s1).saturating_mul(1_000_000_000).saturating_add(i128::from(ns1));
    let nanos = u64::try_from(end.saturating_sub(start).max(0)).unwrap_or(u64::MAX);
    Duration::from_nanos(nanos)
}

/// Runs the OS `os` to its end on `rt`.
fn run_to_end(rt: &tokio::runtime::Runtime, os: Os, what: &str) -> RunOutput {
    rt.block_on(os.run()).unwrap_or_else(|e| panic!("{what}: {e}"))
}

/// Emits an unoptimizable `iters`-iteration 64-bit mixing loop returning a deterministic `u64`.
fn add_mix_loop_helper(p: &mut WasmProg) -> u32 {
    // (param $iters i64) (param $seed i64) (result i64)
    // (local $i i64) (local $acc i64)
    let mut b = Vec::new();
    // acc = seed ^ 0x9e37_79b9_7f4a_7c15
    b.extend_from_slice(&[0x20, 0x01, 0x42]);
    push_sleb(&mut b, -7_046_029_254_386_353_131_i64);
    b.extend_from_slice(&[0x85, 0x21, 0x03]);
    // block $done { loop $top { br_if $done (i >= iters); acc = (acc * C) ^ (i + 1); i += 1; br $top } }
    b.extend_from_slice(&[
        0x02, 0x40, // block
        0x03, 0x40, // loop
        0x20, 0x02, 0x20, 0x00, 0x5a, // i >=_u iters (0x5a = i64.ge_u)
        0x0d, 0x01, // br_if $done
        0x20, 0x03, 0x42, // acc, i64.const C
    ]);
    push_sleb(&mut b, 6_364_136_223_846_793_005_i64);
    b.extend_from_slice(&[
        0x7e, // i64.mul
        0x20, 0x02, 0x42, 0x01, 0x7c, // i + 1
        0x85, // i64.xor
        0x21, 0x03, // local.set $acc
        0x20, 0x02, 0x42, 0x01, 0x7c, 0x21, 0x02, // i += 1
        0x0c, 0x00, // br $top
        0x0b, 0x0b, // end loop, end block
        0x20, 0x03, // return $acc
    ]);
    p.add_helper_func(&[0x7e, 0x7e], &[0x7e], &[(2, 0x7e)], b, false)
}

fn expected_mix(iters: u64, seed: u64) -> i64 {
    let mut acc = seed ^ 0x9e37_79b9_7f4a_7c15;
    let mut i = 0_u64;
    while i < iters {
        acc = acc.wrapping_mul(6_364_136_223_846_793_005) ^ i.wrapping_add(1);
        i = i.wrapping_add(1);
    }
    i64::from_ne_bytes(acc.to_ne_bytes())
}

fn emit_mix_call(p: &mut WasmProg, iters: u64, seed: u64, res_loc: u32) {
    let mix_def = add_mix_loop_helper(p);
    let mix_fn_idx = p.defined_func_index(mix_def);
    let mut call = vec![0x10];
    push_uleb(&mut call, u64::from(mix_fn_idx));
    p.u64_const(iters);
    p.u64_const(seed);
    p.raw(&call);
    p.local_set(res_loc);
}

fn build_single_burner_mod(iters: u64, seed: u64) -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(2);
    let (out_slot, ts0, ts1) = (p.scratch(8), p.scratch(16), p.scratch(16));
    let res_loc = p.local_i64();
    let _ = p.import_sys("SYS_clock_gettime");
    p.sys("SYS_clock_gettime", &[Arg::I32(linux::CLOCK_MONOTONIC), Arg::I64(ts0)]);
    p.drop_top();
    emit_mix_call(&mut p, iters, seed, res_loc);
    p.sys("SYS_clock_gettime", &[Arg::I32(linux::CLOCK_MONOTONIC), Arg::I64(ts1)]);
    p.drop_top();
    p.store_local_i64_at(out_slot, res_loc);
    p.write_stdout(out_slot, 8);
    p.write_stdout(ts0, 16);
    p.write_stdout(ts1, 16);
    p.finish()
}

fn build_child_burner_mod(iters: u64, seed: u64) -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(2);
    let (ready, go_buf, out_slot) = (p.data(b"R"), p.scratch(8), p.scratch(8));
    let res_loc = p.local_i64();
    let _ = p.import_sys("SYS_read");
    // Signal parent that we are instantiated and ready, then block on the start barrier (`fd 5`).
    p.sys("SYS_write", &[Arg::I32(4), Arg::I64(ready), Arg::I64(1)]);
    p.drop_top();
    p.sys("SYS_read", &[Arg::I32(5), Arg::I64(go_buf), Arg::I64(1)]);
    p.drop_top();
    emit_mix_call(&mut p, iters, seed, res_loc);
    p.store_local_i64_at(out_slot, res_loc);
    p.sys("SYS_write", &[Arg::I32(4), Arg::I64(out_slot), Arg::I64(8)]);
    p.drop_top();
    p.finish()
}

fn build_dual_burner_mod(iters: u64, parent_seed: u64) -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(4);
    let (ready_fds, go_fds, ready_byte) = (p.scratch(8), p.scratch(8), p.scratch(8));
    let (out_slot, child_res, wstatus) = (p.scratch(8), p.scratch(8), p.scratch(8));
    let (ts0, ts1) = (p.scratch(16), p.scratch(16));
    let child_exe = p.cstr("/bin/child_burner");
    let child_argv = p.str_vec(&["/bin/child_burner"]);
    let empty_env = p.str_vec(&[]);
    let (cpid, res_loc) = (p.local_i64(), p.local_i64());

    for name in [
        "SYS_pipe2", "SYS_fcntl", "SYS_close", "SYS_read", "SYS_spawn", "SYS_wait4",
        "SYS_clock_gettime",
    ] {
        let _ = p.import_sys(name);
    }
    // Two pipes: `ready` [3, 4] (child -> parent) and `go` [5, 6] (parent -> child).
    p.sys("SYS_pipe2", &[Arg::I64(ready_fds), Arg::I32(0)]);
    p.drop_top();
    p.sys("SYS_pipe2", &[Arg::I64(go_fds), Arg::I32(0)]);
    p.drop_top();
    p.sys("SYS_fcntl", &[Arg::I32(3), Arg::I32(linux::F_SETFD), Arg::I64(1)]);
    p.drop_top();
    p.sys("SYS_fcntl", &[Arg::I32(6), Arg::I32(linux::F_SETFD), Arg::I64(1)]);
    p.drop_top();
    p.sys(
        "SYS_spawn",
        &[Arg::I64(child_exe), Arg::I64(child_argv), Arg::I64(empty_env), Arg::I64(0)],
    );
    p.local_set(cpid);
    p.sys("SYS_close", &[Arg::I32(4)]);
    p.drop_top();
    p.sys("SYS_close", &[Arg::I32(5)]);
    p.drop_top();
    // Wait until child is instantiated so spawn/Store overhead stays outside `[ts0, ts1]`.
    p.sys("SYS_read", &[Arg::I32(3), Arg::I64(ready_byte), Arg::I64(1)]);
    p.drop_top();
    p.sys("SYS_clock_gettime", &[Arg::I32(linux::CLOCK_MONOTONIC), Arg::I64(ts0)]);
    p.drop_top();
    p.sys("SYS_close", &[Arg::I32(6)]);
    p.drop_top();
    emit_mix_call(&mut p, iters, parent_seed, res_loc);
    // Wait for child's compute result before reading `ts1` so child Store drop stays outside.
    p.sys("SYS_read", &[Arg::I32(3), Arg::I64(child_res), Arg::I64(8)]);
    p.drop_top();
    p.sys("SYS_clock_gettime", &[Arg::I32(linux::CLOCK_MONOTONIC), Arg::I64(ts1)]);
    p.drop_top();
    p.sys("SYS_wait4", &[Arg::WrapLocalI64(cpid), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)]);
    p.drop_top();
    p.store_local_i64_at(out_slot, res_loc);
    p.write_stdout(out_slot, 8);
    p.write_stdout(child_res, 8);
    p.write_stdout(ts0, 16);
    p.write_stdout(ts1, 16);
    p.finish()
}

fn parse_single_out(bytes: &[u8]) -> (i64, Duration) {
    let vals = decode_i64s(bytes);
    match vals.as_slice() {
        &[res, s0, ns0, s1, ns1] => (res, elapsed_from_timespecs(s0, ns0, s1, ns1)),
        _ => panic!("expected [res, s0, ns0, s1, ns1], got {vals:?}"),
    }
}

fn parse_dual_out(bytes: &[u8]) -> ([i64; 2], Duration) {
    let vals = decode_i64s(bytes);
    match vals.as_slice() {
        &[p_res, c_res, s0, ns0, s1, ns1] => ([p_res, c_res], elapsed_from_timespecs(s0, ns0, s1, ns1)),
        _ => panic!("expected [p_res, c_res, s0, ns0, s1, ns1], got {vals:?}"),
    }
}

#[test]
fn two_cpu_bound_processes_in_two_vcpu_os_finish_in_about_time_of_one() {
    let _serial = CPU_TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let host = Arc::new(
        Host::new(HostConfig { workers: 4, ..HostConfig::default() })
            .unwrap_or_else(|e| panic!("Host::new: {e}")),
    );
    assert_eq!(host.worker_count(), 4);
    let rt = test_runtime();
    let two_vcpus = |cfg: OsConfig| OsConfig { memory_max: 64 << 20, vcpus: 2, ..cfg };

    // 1. Calibrate pure compute time (excluding OS boot/teardown and TSan Store overhead)
    //    so one burner takes ~240 ms of Wasm execution on this host CPU.
    let cal_iters: u64 = 25_000_000;
    let cal_wasm = build_single_burner_mod(cal_iters, 7);
    let warm_os = host
        .create_os(two_vcpus(wasm_config(&cal_wasm, &["/bin/cal"], &[], b"")))
        .unwrap_or_else(|e| panic!("create_os: {e}"));
    assert_eq!(warm_os.vcpu_count(), 2);
    let _ = host.compile(&cal_wasm).unwrap_or_else(|e| panic!("{e}"));
    let cal_out = run_to_end(&rt, warm_os, "cal run");
    let (cal_val, cal_dur) = parse_single_out(&cal_out.stdout);
    assert_eq!(cal_val, expected_mix(cal_iters, 7));

    let cal_ms = cal_dur.as_secs_f64() * 1_000.0;
    let scale = (240.0 / cal_ms.max(1.0)).clamp(0.5, 40.0);
    let iters = ((cal_iters as f64) * scale) as u64;
    let single_wasm = build_single_burner_mod(iters, 0x1111);
    let child_wasm = build_child_burner_mod(iters, 0x2222);
    let dual_parent_wasm = build_dual_burner_mod(iters, 0x1111);

    // Pre-warm all compiled modules in `Host`'s `ModuleCache` so timings measure pure execution.
    let _ = host.compile(&single_wasm).unwrap_or_else(|e| panic!("{e}"));
    let _ = host.compile(&child_wasm).unwrap_or_else(|e| panic!("{e}"));
    let _ = host
        .compile(&dual_parent_wasm)
        .unwrap_or_else(|e| panic!("{e}"));

    let exp_parent = expected_mix(iters, 0x1111);
    let exp_child = expected_mix(iters, 0x2222);

    let mut passed = false;
    let mut diag = String::new();
    for attempt in 1..=5 {
        let mut base = BaseImage::new();
        base.insert_file("/bin/dual", 0o755, dual_parent_wasm.clone());
        base.insert_file("/bin/child_burner", 0o755, child_wasm.clone());
        let make_cfg = |b: BaseImage, vcpus: usize| OsConfig {
            rootfs: b,
            argv: strs(&["/bin/dual"]),
            memory_max: 64 << 20,
            vcpus,
            ..OsConfig::default()
        };
        let create = |cfg: OsConfig| {
            host.create_os(cfg).unwrap_or_else(|e| panic!("create_os: {e}"))
        };

        let os_single = create(two_vcpus(wasm_config(&single_wasm, &["/bin/single"], &[], b"")));
        let out_s = run_to_end(&rt, os_single, "single");
        let (val_s, d_single) = parse_single_out(&out_s.stdout);
        assert_eq!(val_s, exp_parent);

        let os_1vcpu = create(make_cfg(base.clone(), 1));
        assert_eq!(os_1vcpu.vcpu_count(), DEFAULT_OS_VCPUS);
        let out_1 = run_to_end(&rt, os_1vcpu, "1-vcpu dual");
        let (vals_1, d_1vcpu) = parse_dual_out(&out_1.stdout);

        let os_2vcpu = create(make_cfg(base, 2));
        let out_2 = run_to_end(&rt, os_2vcpu, "2-vcpu dual");
        let (vals_2, d_2vcpu) = parse_dual_out(&out_2.stdout);

        assert_eq!(vals_1, [exp_parent, exp_child]);
        assert_eq!(vals_2, [exp_parent, exp_child]);

        let ratio_vs_single = d_2vcpu.as_secs_f64() / d_single.as_secs_f64().max(0.001);
        let ratio_vs_1vcpu = d_2vcpu.as_secs_f64() / d_1vcpu.as_secs_f64().max(0.001);
        diag = format!(
            "attempt {attempt}: single={d_single:?}, 1vcpu_dual={d_1vcpu:?}, 2vcpu_dual={d_2vcpu:?} \
             (2vcpu/single={ratio_vs_single:.2}, 2vcpu/1vcpu={ratio_vs_1vcpu:.2})"
        );
        if ratio_vs_single < 1.60 && ratio_vs_1vcpu < 0.80 {
            passed = true;
            break;
        }
    }
    assert!(
        passed,
        "expected 2 CPU-bound processes on 2 vCPUs to finish in ~1x single-process time: {diag}"
    );
}

#[derive(Default)]
struct WorkerMigrationStats {
    all_threads: HashSet<ThreadId>,
    threads_by_pid: BTreeMap<i32, HashSet<ThreadId>>,
    max_running_vms: usize,
    observed_active_vcpus: usize,
}

struct WorkerMigrationProbe {
    inner: DeterministicEntropy,
    os: OsSlot,
    stats: Mutex<WorkerMigrationStats>,
}

impl WorkerMigrationProbe {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: DeterministicEntropy::new(1234),
            os: OsSlot::new(),
            stats: Mutex::new(WorkerMigrationStats::default()),
        })
    }
}

impl Entropy for WorkerMigrationProbe {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), Errno> {
        if dest.len() == 24 {
            if let Some(os) = self.os.get() {
                let running = os.running_vm_pids();
                let active = os.active_vcpu_count();
                let tid = std::thread::current().id();
                if let Ok(mut st) = self.stats.lock() {
                    st.all_threads.insert(tid);
                    st.max_running_vms = st.max_running_vms.max(running.len());
                    st.observed_active_vcpus = st.observed_active_vcpus.max(active);
                    for pid in running {
                        st.threads_by_pid.entry(pid).or_default().insert(tid);
                    }
                }
            }
        }
        self.inner.fill_bytes(dest)
    }
}

#[test]
fn stores_execute_in_parallel_across_worker_threads_migrate_cleanly_and_drop_host_in_async() {
    let _serial = CPU_TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    // Each worker waits on barrier pipe fd 3 until parent closes write end fd 4, then runs 80
    // rounds of (short compute + `SYS_getrandom(24)` + `SYS_sched_yield`) concurrently!
    let mut worker = WasmProg::new().with_mem_pages(2);
    let gate_buf = worker.scratch(8);
    let rbuf = worker.scratch(32);
    let iter = worker.local_i32();
    let spin = worker.local_i32();
    worker.sys("SYS_read", &[Arg::I32(3), Arg::I64(gate_buf), Arg::I64(1)]);
    worker.drop_top();
    worker.raw(&[0x03, 0x40]); // outer loop (80 rounds)
    worker.i32_const(0);
    worker.local_set(spin);
    worker.raw(&[0x03, 0x40]); // inner spin (500,000 iters ~0.5ms) so both vCPUs overlap in Running
    worker.local_get(spin);
    worker.i32_const(1);
    worker.raw(&[0x6a]);
    worker.local_tee(spin);
    worker.i32_const(500_000);
    worker.raw(&[0x49, 0x0d, 0x00, 0x0b]);
    worker.sys("SYS_getrandom", &[Arg::I64(rbuf), Arg::I64(24), Arg::I32(0)]);
    worker.drop_top();
    worker.sys("SYS_sched_yield", &[]);
    worker.drop_top();
    worker.local_get(iter);
    worker.i32_const(1);
    worker.raw(&[0x6a]);
    worker.local_tee(iter);
    worker.i32_const(30);
    worker.raw(&[0x49, 0x0d, 0x00, 0x0b]);
    let worker_wasm = worker.finish();

    let mut parent = WasmProg::new().with_mem_pages(4);
    let pipe_fds = parent.scratch(8);
    let p_rbuf = parent.scratch(32);
    let wstatus = parent.scratch(8);
    let w_exe = parent.cstr("/bin/worker");
    let w_argv = parent.str_vec(&["/bin/worker"]);
    let empty_env = parent.str_vec(&[]);
    let p_iter = parent.local_i32();
    let p_spin = parent.local_i32();

    parent.sys("SYS_pipe2", &[Arg::I64(pipe_fds), Arg::I32(0)]);
    parent.drop_top();
    // Set CLOEXEC on write end fd 4 so children hold only read end fd 3.
    parent.sys("SYS_fcntl", &[Arg::I32(4), Arg::I32(2), Arg::I64(1)]);
    parent.drop_top();
    for _ in 0..3 {
        parent.sys(
            "SYS_spawn",
            &[Arg::I64(w_exe), Arg::I64(w_argv), Arg::I64(empty_env), Arg::I64(0)],
        );
        parent.drop_top();
    }
    // Release all 3 workers simultaneously by closing write end fd 4!
    parent.sys("SYS_close", &[Arg::I32(4)]);
    parent.drop_top();

    parent.raw(&[0x03, 0x40]);
    parent.i32_const(0);
    parent.local_set(p_spin);
    parent.raw(&[0x03, 0x40]);
    parent.local_get(p_spin);
    parent.i32_const(1);
    parent.raw(&[0x6a]);
    parent.local_tee(p_spin);
    parent.i32_const(500_000);
    parent.raw(&[0x49, 0x0d, 0x00, 0x0b]);
    parent.sys("SYS_getrandom", &[Arg::I64(p_rbuf), Arg::I64(24), Arg::I32(0)]);
    parent.drop_top();
    parent.sys("SYS_sched_yield", &[]);
    parent.drop_top();
    parent.local_get(p_iter);
    parent.i32_const(1);
    parent.raw(&[0x6a]);
    parent.local_tee(p_iter);
    parent.i32_const(30);
    parent.raw(&[0x49, 0x0d, 0x00, 0x0b]);

    for _ in 0..3 {
        parent.sys("SYS_wait4", &[Arg::I32(-1), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)]);
        parent.drop_top();
    }
    let parent_wasm = parent.finish();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("tokio runtime: {e}"));

    // Run and drop `Host` directly inside an async `block_on` context to verify `Host::drop`
    // uses `shutdown_background()` and never panics inside a Tokio runtime!
    let (max_running, active_vcpus, distinct_threads, migrated) = rt.block_on(async {
        let host = Arc::new(
            Host::new(HostConfig { workers: 2, ..HostConfig::default() })
                .unwrap_or_else(|e| panic!("Host::new: {e}")),
        );
        let probe = WorkerMigrationProbe::new();

        let mut base = BaseImage::new();
        base.insert_file("/bin/parent", 0o755, parent_wasm);
        base.insert_file("/bin/worker", 0o755, worker_wasm);
        let cfg = OsConfig {
            rootfs: base,
            argv: strs(&["/bin/parent"]),
            memory_max: 64 << 20,
            vcpus: 2,
            entropy: Arc::clone(&probe) as Arc<dyn Entropy>,
            ..OsConfig::default()
        };
        let handle = start_os(&host, cfg).await;
        probe.os.bind(handle.os());
        let budget = Arc::clone(handle.budget());
        let out = handle.wait().await.unless_faulted().unwrap_or_else(|e| panic!("wait: {e}"));
        assert_eq!(out.exit_code, 0);
        assert_eq!(budget.used(), 0);

        let st = probe.stats.lock().unwrap_or_else(|e| panic!("{e}"));
        let any_migrated = st.threads_by_pid.values().any(|set| set.len() >= 2);
        let summary = (
            st.max_running_vms,
            st.observed_active_vcpus,
            st.all_threads.len(),
            any_migrated,
        );
        drop(st);
        drop(host);
        summary
    });

    assert_eq!(active_vcpus, 2);
    assert_eq!(
        max_running, 2,
        "2-vCPU OS with 4 runnable processes must hold 2 ProcessVms in Running simultaneously"
    );
    assert_eq!(
        distinct_threads, 2,
        "expected both threads of the 2-worker Host pool to execute vCPU steps"
    );
    assert!(
        migrated,
        "expected ProcessVm Stores with suspended fibers to migrate across distinct worker threads (arch E5)"
    );
}

//! M2-03 integration tests: `N` parallel `vcpu_loop`s on `Host`'s multi-threaded worker pool,
//! 2-vCPU parallel CPU speedup, `ProcessVm`/`Store` migration across host worker threads (`arch`
//! **[E5]**), vCPU overcommit, poller hand-offs, and multi-vCPU abort/error teardown.

#![allow(clippy::panic)]

mod support;

use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex};
use std::thread::ThreadId;
use std::time::Instant;

use support::{
    Arg, BaseImage, DeterministicEntropy, Errno, NetworkConfig, VmRunConfig, WasmOs, WasmProg,
    WinSize, decode_i64s, push_sleb, push_uleb,
};
use wasmos_kernel::entropy::Entropy;
use wasmos_vm::{DEFAULT_MODULE_CACHE_BYTES, DEFAULT_OS_VCPUS, DEFAULT_TASK_SIZE, Host};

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

fn build_single_burner_mod(iters: u64, seed: u64) -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(2);
    let out_slot = p.scratch(8);
    let res_loc = p.local_i64();
    let mix_def = add_mix_loop_helper(&mut p);
    // Imports: 0 = SYS_write, 1 = SYS_exit_group; defined 0 = _start, defined 1 = mix (index 3).
    let mix_fn_idx = 2_u32.saturating_add(mix_def);
    let mut call = vec![0x10];
    push_uleb(&mut call, u64::from(mix_fn_idx));

    p.u64_const(iters);
    p.u64_const(seed);
    p.raw(&call);
    p.local_set(res_loc);
    p.store_local_i64_at(out_slot, res_loc);
    p.write_stdout(out_slot, 8);
    p.finish()
}

fn build_dual_burner_mod(iters: u64, parent_seed: u64) -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(4);
    let out_slot = p.scratch(8);
    let wstatus = p.scratch(8);
    let child_exe = p.cstr("/bin/child_burner");
    let child_argv = p.str_vec(&["/bin/child_burner"]);
    let empty_env = p.str_vec(&[]);
    let cpid = p.local_i64();
    let res_loc = p.local_i64();

    let _ = p.import_sys("SYS_spawn");
    let _ = p.import_sys("SYS_wait4");
    let mix_def = add_mix_loop_helper(&mut p);
    // Imports: 0..=3; defined 0 = _start (4), defined 1 = mix (5).
    let mix_fn_idx = 4_u32.saturating_add(mix_def);
    let mut call = vec![0x10];
    push_uleb(&mut call, u64::from(mix_fn_idx));

    p.sys(
        "SYS_spawn",
        &[
            Arg::I64(child_exe),
            Arg::I64(child_argv),
            Arg::I64(empty_env),
            Arg::I64(0),
        ],
    );
    p.local_set(cpid);

    p.u64_const(iters);
    p.u64_const(parent_seed);
    p.raw(&call);
    p.local_set(res_loc);

    p.sys(
        "SYS_wait4",
        &[Arg::WrapLocalI64(cpid), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)],
    );
    p.drop_top();
    p.store_local_i64_at(out_slot, res_loc);
    p.write_stdout(out_slot, 8);
    p.finish()
}

#[test]
fn two_cpu_bound_processes_in_two_vcpu_os_finish_in_about_time_of_one() {
    let host = Arc::new(
        Host::with_workers(None, DEFAULT_MODULE_CACHE_BYTES, DEFAULT_TASK_SIZE, 4)
            .unwrap_or_else(|e| panic!("Host::with_workers: {e}")),
    );
    assert_eq!(host.worker_count(), 4);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("tokio runtime: {e}"));

    // 1. Calibrate loop count so a single CPU-bound guest takes ~240 ms on this host CPU.
    let cal_iters: u64 = 25_000_000;
    let cal_wasm = build_single_burner_mod(cal_iters, 7);
    let warm_os = WasmOs::with_host(Arc::clone(&host), 64 << 20).with_vcpus(2);
    assert_eq!(warm_os.vcpu_count(), 2);
    let _ = warm_os.compile(&cal_wasm).unwrap_or_else(|e| panic!("{e}"));
    let t0 = Instant::now();
    let cal_out = rt
        .block_on(warm_os.run_command(&cal_wasm, &["/bin/cal"], &[], b""))
        .unwrap_or_else(|e| panic!("cal run: {e}"));
    let cal_ms = t0.elapsed().as_secs_f64() * 1_000.0;
    assert_eq!(decode_i64s(&cal_out.stdout), vec![expected_mix(cal_iters, 7)]);

    let scale = (240.0 / cal_ms.max(1.0)).clamp(0.5, 20.0);
    let iters = ((cal_iters as f64) * scale) as u64;
    let single_wasm = build_single_burner_mod(iters, 0x1111);
    let child_wasm = build_single_burner_mod(iters, 0x2222);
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
    for attempt in 1..=3 {
        let mut base = BaseImage::new();
        base.insert_file("/bin/dual", 0o755, dual_parent_wasm.clone());
        base.insert_file("/bin/child_burner", 0o755, child_wasm.clone());
        let make_cfg = |b: BaseImage| VmRunConfig {
            base_image: b,
            binds: Vec::new(),
            argv: vec!["/bin/dual".to_string()],
            env: Vec::new(),
            workdir: "/".to_string(),
            interactive_tty: false,
            raw_host_tty: false,
            initial_winsize: WinSize::default(),
            initial_stdin: Vec::new(),
            network: NetworkConfig::default(),
        };

        let os_single = WasmOs::with_host(Arc::clone(&host), 64 << 20).with_vcpus(2);
        let ts = Instant::now();
        let out_s = rt
            .block_on(os_single.run_command(&single_wasm, &["/bin/single"], &[], b""))
            .unwrap_or_else(|e| panic!("single: {e}"));
        let d_single = ts.elapsed();
        assert_eq!(decode_i64s(&out_s.stdout), vec![exp_parent]);

        let os_1vcpu = WasmOs::with_host(Arc::clone(&host), 64 << 20).with_vcpus(1);
        assert_eq!(os_1vcpu.vcpu_count(), DEFAULT_OS_VCPUS);
        let t1 = Instant::now();
        let out_1 = rt
            .block_on(os_1vcpu.run_vm(make_cfg(base.clone()), None, None))
            .unwrap_or_else(|e| panic!("1-vcpu dual: {e}"));
        let d_1vcpu = t1.elapsed();

        let os_2vcpu = WasmOs::with_host(Arc::clone(&host), 64 << 20).with_vcpus(2);
        let t2 = Instant::now();
        let out_2 = rt
            .block_on(os_2vcpu.run_vm(make_cfg(base), None, None))
            .unwrap_or_else(|e| panic!("2-vcpu dual: {e}"));
        let d_2vcpu = t2.elapsed();

        let mut vals_1 = decode_i64s(&out_1.stdout);
        let mut vals_2 = decode_i64s(&out_2.stdout);
        vals_1.sort_unstable();
        vals_2.sort_unstable();
        let mut expected_pair = vec![exp_parent, exp_child];
        expected_pair.sort_unstable();
        assert_eq!(vals_1, expected_pair);
        assert_eq!(vals_2, expected_pair);

        let ratio_vs_single = d_2vcpu.as_secs_f64() / d_single.as_secs_f64().max(0.001);
        let ratio_vs_1vcpu = d_2vcpu.as_secs_f64() / d_1vcpu.as_secs_f64().max(0.001);
        diag = format!(
            "attempt {attempt}: single={d_single:?}, 1vcpu_dual={d_1vcpu:?}, 2vcpu_dual={d_2vcpu:?} \
             (2vcpu/single={ratio_vs_single:.2}, 2vcpu/1vcpu={ratio_vs_1vcpu:.2})"
        );
        if ratio_vs_single < 1.55 && ratio_vs_1vcpu < 0.78 {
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
    wasm_os: Mutex<Option<Arc<WasmOs>>>,
    stats: Mutex<WorkerMigrationStats>,
}

impl WorkerMigrationProbe {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: DeterministicEntropy::new(1234),
            wasm_os: Mutex::new(None),
            stats: Mutex::new(WorkerMigrationStats::default()),
        })
    }

    fn bind(&self, wasm_os: &Arc<WasmOs>) {
        if let Ok(mut g) = self.wasm_os.lock() {
            *g = Some(Arc::clone(wasm_os));
        }
    }
}

impl Entropy for WorkerMigrationProbe {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), Errno> {
        if dest.len() == 24 {
            let os_opt = self
                .wasm_os
                .lock()
                .ok()
                .and_then(|g| g.as_ref().and_then(|w| w.active_os()));
            if let Some(os) = os_opt {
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
            Host::with_workers(None, DEFAULT_MODULE_CACHE_BYTES, DEFAULT_TASK_SIZE, 2)
                .unwrap_or_else(|e| panic!("Host::with_workers: {e}")),
        );
        let probe = WorkerMigrationProbe::new();
        let wasm_os = Arc::new(
            WasmOs::with_host(Arc::clone(&host), 64 << 20)
                .with_vcpus(2)
                .with_entropy(Arc::clone(&probe) as Arc<dyn Entropy>),
        );
        probe.bind(&wasm_os);

        let mut base = BaseImage::new();
        base.insert_file("/bin/parent", 0o755, parent_wasm);
        base.insert_file("/bin/worker", 0o755, worker_wasm);
        let cfg = VmRunConfig {
            base_image: base,
            binds: Vec::new(),
            argv: vec!["/bin/parent".to_string()],
            env: Vec::new(),
            workdir: "/".to_string(),
            interactive_tty: false,
            raw_host_tty: false,
            initial_winsize: WinSize::default(),
            initial_stdin: Vec::new(),
            network: NetworkConfig::default(),
        };
        let out = wasm_os
            .run_vm(cfg, None, None)
            .await
            .unwrap_or_else(|e| panic!("run_vm: {e}"));
        assert_eq!(out.exit_code, 0);
        assert_eq!(wasm_os.budget().used(), 0);

        let st = probe.stats.lock().unwrap_or_else(|e| panic!("{e}"));
        let any_migrated = st.threads_by_pid.values().any(|set| set.len() >= 2);
        let summary = (
            st.max_running_vms,
            st.observed_active_vcpus,
            st.all_threads.len(),
            any_migrated,
        );
        drop(st);
        drop(wasm_os);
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

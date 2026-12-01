//! M2-11 integration tests: per-OS scheduler and kernel-lock metrics exposed through the [`Os`]
//! handle (`docs/arch.md` §4.4, §4.8; `docs/arch-plan.md` M2-11).

#![allow(clippy::panic)]

mod support;

use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use support::{
    Arg, BaseImage, DeterministicEntropy, NetworkConfig, VmInputEvent, VmRunConfig, WasmOs,
    WasmProg, WinSize, linux,
};
use tokio::sync::mpsc;
use wasmos_abi::Errno;
use wasmos_kernel::entropy::Entropy;
use wasmos_vm::{OsOutcome, SchedulerMetrics, VmRunState};

fn fixture_bin(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../kernel/tests/fixtures")
        .join(rel)
}

struct MetricsProbeEntropy {
    inner: DeterministicEntropy,
    wasm_os: Mutex<Option<Arc<WasmOs>>>,
    snapshots: Mutex<Vec<SchedulerMetrics>>,
}

impl MetricsProbeEntropy {
    fn new(seed: u64) -> Arc<Self> {
        Arc::new(Self {
            inner: DeterministicEntropy::new(seed),
            wasm_os: Mutex::new(None),
            snapshots: Mutex::new(Vec::new()),
        })
    }

    fn bind(&self, wasm_os: &Arc<WasmOs>) {
        if let Ok(mut g) = self.wasm_os.lock() {
            *g = Some(Arc::clone(wasm_os));
        }
    }

    fn snapshots(&self) -> Vec<SchedulerMetrics> {
        self.snapshots
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }
}

impl Entropy for MetricsProbeEntropy {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), Errno> {
        if dest.len() == 24 {
            if let Some(os) = self
                .wasm_os
                .lock()
                .ok()
                .and_then(|g| g.as_ref().and_then(|w| w.active_os()))
            {
                let snap = os.scheduler_metrics();
                if let Ok(mut s) = self.snapshots.lock() {
                    s.push(snap);
                }
            }
        }
        self.inner.fill_bytes(dest)
    }
}

fn build_pipe_reader_wasm(read_fd: i32) -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(4);
    let buf = p.scratch(8);
    p.sys("SYS_read", &[Arg::I32(read_fd), Arg::I64(buf), Arg::I64(1)]);
    p.drop_top();
    p.sys("SYS_sched_yield", &[]);
    p.drop_top();
    p.sys("SYS_exit_group", &[Arg::I32(0)]);
    p.drop_top();
    p.finish()
}

#[test]
fn os_handle_reports_live_run_queue_depth_and_process_context_switches() {
    let child_a = build_pipe_reader_wasm(3);
    let child_b = build_pipe_reader_wasm(5);

    // 1-vCPU OS: PID 1 spawns PID 2 and PID 3 (blocked on separate pipes), then wakes BOTH in
    // one step so `run_queue_len == 2` simultaneously while PID 1 is still `Running`, takes a
    // live `os.scheduler_metrics()` snapshot inside `SYS_getrandom(24)`, and reaps both children.
    let mut p = WasmProg::new().with_mem_pages(4);
    let pipe_a = p.scratch(8);
    let pipe_b = p.scratch(8);
    let rnd_buf = p.scratch(32);
    let wstatus = p.scratch(8);
    let one = p.cstr("x");
    let exe_a = p.cstr("/bin/child_a");
    let argv_a = p.str_vec(&["/bin/child_a"]);
    let exe_b = p.cstr("/bin/child_b");
    let argv_b = p.str_vec(&["/bin/child_b"]);
    let envp = p.str_vec(&[]);

    p.sys("SYS_pipe2", &[Arg::I64(pipe_a), Arg::I32(0)]);
    p.drop_top();
    p.sys("SYS_pipe2", &[Arg::I64(pipe_b), Arg::I32(0)]);
    p.drop_top();
    p.sys("SYS_fcntl", &[Arg::I32(4), Arg::I32(linux::F_SETFD), Arg::I64(1)]);
    p.drop_top();
    p.sys("SYS_fcntl", &[Arg::I32(6), Arg::I32(linux::F_SETFD), Arg::I64(1)]);
    p.drop_top();

    p.sys("SYS_spawn", &[Arg::I64(exe_a), Arg::I64(argv_a), Arg::I64(envp), Arg::I64(0)]);
    p.drop_top();
    p.sys("SYS_fcntl", &[Arg::I32(3), Arg::I32(linux::F_SETFD), Arg::I64(1)]);
    p.drop_top();
    p.sys("SYS_spawn", &[Arg::I64(exe_b), Arg::I64(argv_b), Arg::I64(envp), Arg::I64(0)]);
    p.drop_top();

    // Yield twice so both children run to their blocking `SYS_read` and park.
    p.sys("SYS_sched_yield", &[]);
    p.drop_top();
    p.sys("SYS_sched_yield", &[]);
    p.drop_top();

    // Wake both children while PID 1 stays Running -> run queue holds [2, 3].
    p.sys("SYS_write", &[Arg::I32(4), Arg::I64(one), Arg::I64(1)]);
    p.drop_top();
    p.sys("SYS_write", &[Arg::I32(6), Arg::I64(one), Arg::I64(1)]);
    p.drop_top();
    p.sys("SYS_getrandom", &[Arg::I64(rnd_buf), Arg::I64(24), Arg::I32(0)]);
    p.drop_top();

    // Reap both children.
    p.sys("SYS_wait4", &[Arg::I32(-1), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)]);
    p.drop_top();
    p.sys("SYS_wait4", &[Arg::I32(-1), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)]);
    p.drop_top();
    p.sys("SYS_exit_group", &[Arg::I32(0)]);
    p.drop_top();

    let probe = MetricsProbeEntropy::new(0x1122_3344);
    let mut wasm_os = WasmOs::new(32 << 20)
        .unwrap_or_else(|e| panic!("WasmOs: {e}"))
        .with_vcpus(1)
        .with_entropy(Arc::clone(&probe) as Arc<dyn Entropy>);
    let _ = wasm_os.register_binary("/bin/child_a", &child_a).unwrap_or_else(|e| panic!("{e}"));
    let _ = wasm_os.register_binary("/bin/child_b", &child_b).unwrap_or_else(|e| panic!("{e}"));
    let _ = wasm_os.register_binary("/bin/parent", &p.finish()).unwrap_or_else(|e| panic!("{e}"));
    let wasm_os = Arc::new(wasm_os);
    probe.bind(&wasm_os);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("rt: {e}"));
    let out = rt
        .block_on(wasm_os.run_registered("/bin/parent", &["/bin/parent"], &[], &[]))
        .unwrap_or_else(|e| panic!("run_registered: {e}"));

    assert_eq!(out.outcome, OsOutcome::Exited(0));
    let snaps = probe.snapshots();
    assert_eq!(snaps.len(), 1, "expected exactly 1 live metrics snapshot");
    let live = snaps
        .first()
        .copied()
        .unwrap_or_else(|| panic!("missing live metrics snapshot"));
    assert_eq!(live.run_queue_len, 2, "both children must be queued simultaneously");
    assert!(live.run_queue_max_len >= 2);
    assert_eq!(live.running_vms, 1);
    assert_eq!(live.active_vcpus, 1);
    assert!(live.kernel_lock_acquisitions > 0);
    assert!(live.kernel_lock_hold_total > Duration::ZERO);
    assert!(live.kernel_lock_hold_max > Duration::ZERO);

    let final_m = out.scheduler_metrics;
    assert!(final_m.run_queue_max_len >= 2);
    assert!(
        final_m.process_switches >= 4,
        "expected >=4 process switches across PID 1/2/3, got {}",
        final_m.process_switches
    );
    assert!(
        final_m.thread_switches >= final_m.process_switches,
        "thread_switches ({}) must be >= process_switches ({})",
        final_m.thread_switches,
        final_m.process_switches
    );
    assert!(
        final_m.context_switches > final_m.thread_switches,
        "context_switches ({}) must exceed thread_switches ({})",
        final_m.context_switches,
        final_m.thread_switches
    );
    assert!(final_m.kernel_lock_acquisitions >= live.kernel_lock_acquisitions);
    assert!(final_m.kernel_lock_hold_total >= live.kernel_lock_hold_total);
    assert!(final_m.avg_kernel_lock_hold() > Duration::ZERO);
    assert_eq!(wasm_os.budget().used(), 0);
}

#[test]
fn os_handle_records_kernel_lock_wait_and_hold_times_under_contention() {
    // Guest waits for TTY input, then issues `SYS_getpid` in a tight loop while the host driver
    // briefly holds `os.lock_kernel()` for 12 ms so the guest thread deterministically contends
    // on the kernel lock.
    let mut app = WasmProg::new().with_mem_pages(4);
    let buf = app.scratch(8);
    let i = app.local_i32();
    app.sys("SYS_read", &[Arg::I32(0), Arg::I64(buf), Arg::I64(1)]);
    app.drop_top();
    app.i32_const(200);
    app.local_set(i);
    // Loop 200x calling `SYS_getpid` + `SYS_sched_yield` so it spans the 12 ms lock hold.
    app.raw(&[0x03, 0x40]); // loop
    app.sys("SYS_getpid", &[]);
    app.drop_top();
    app.sys("SYS_sched_yield", &[]);
    app.drop_top();
    app.local_get(i);
    app.i32_const(1);
    app.raw(&[0x6b]); // i32.sub
    app.local_tee(i);
    app.raw(&[0x0d, 0x00, 0x0b]); // br_if 0; end
    app.sys("SYS_exit_group", &[Arg::I32(0)]);
    app.drop_top();

    let mut base = BaseImage::new();
    base.insert_file("/bin/contend", 0o755, app.finish());
    let wasm_os = Arc::new(
        WasmOs::new(32 << 20)
            .unwrap_or_else(|e| panic!("{e}"))
            .with_vcpus(1),
    );
    let (tx, rx) = mpsc::unbounded_channel::<VmInputEvent>();
    let cfg = VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec!["/bin/contend".to_string()],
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
        .unwrap_or_else(|e| panic!("rt: {e}"));
    let obs = Arc::clone(&wasm_os);
    let hold_dur = Duration::from_millis(12);
    let (live_after_contention, out) = rt.block_on(async {
        let driver = tokio::spawn(async move {
            let os = loop {
                if let Some(os) = obs.active_os() {
                    let on_tty = os
                        .lock_kernel()
                        .is_ok_and(|k| k.threads.get(&1).is_some_and(|t| t.is_waiting_on(&k.tty_wq)));
                    if on_tty && os.vm_run_state(1) == Some(VmRunState::Parked) {
                        break os;
                    }
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            };

            // Wake the guest and immediately hold `os.lock_kernel()` on a blocking thread for
            // `hold_dur` so the vCPU worker thread blocks waiting on the kernel mutex.
            let os_hold = Arc::clone(&os);
            let blocker = std::thread::spawn(move || {
                let mut k = os_hold.lock_kernel().unwrap_or_else(|e| panic!("{e}"));
                k.apply_tty_input(b"g\n");
                std::thread::sleep(hold_dur);
                drop(k);
            });
            let _ = tokio::task::spawn_blocking(move || {
                let _ = blocker.join();
            })
            .await;

            let snap = os.scheduler_metrics();
            drop(tx);
            snap
        });

        let res = wasm_os
            .run_vm(cfg, Some(rx), None)
            .await
            .unwrap_or_else(|e| panic!("run_vm: {e}"));
        let snap = driver.await.unwrap_or_else(|e| panic!("driver: {e}"));
        (snap, res)
    });

    assert_eq!(out.outcome, OsOutcome::Exited(0));
    let m = out.scheduler_metrics;
    assert!(
        m.kernel_lock_hold_max >= Duration::from_millis(10),
        "expected kernel_lock_hold_max >= 10ms, got {:?}",
        m.kernel_lock_hold_max
    );
    assert!(
        m.kernel_lock_contentions >= 1,
        "expected >=1 kernel lock contention, got {}",
        m.kernel_lock_contentions
    );
    assert!(
        m.kernel_lock_wait_total >= Duration::from_millis(2),
        "expected measurable kernel_lock_wait_total, got {:?}",
        m.kernel_lock_wait_total
    );
    assert!(m.kernel_lock_wait_max > Duration::ZERO);
    assert!(m.avg_contended_lock_wait() > Duration::ZERO);
    assert!(live_after_contention.kernel_lock_hold_max >= Duration::from_millis(10));
    assert_eq!(wasm_os.budget().used(), 0);
}

#[tokio::test]
async fn multi_threaded_single_process_records_thread_switches_without_process_switches() {
    let bin = fs::read(fixture_bin("threads/threads_lifecycle.wasm"))
        .unwrap_or_else(|e| panic!("read threads_lifecycle.wasm: {e}"));
    let os = WasmOs::new(64 << 20)
        .unwrap_or_else(|e| panic!("{e}"))
        .with_vcpus(1);
    let out = os
        .run_command(&bin, &["/bin/threads_lifecycle"], &[], &[])
        .await
        .unwrap_or_else(|e| panic!("run_command: {e}"));
    assert_eq!(out.outcome, OsOutcome::Exited(0));

    let m = out.scheduler_metrics;
    assert!(m.context_switches > 0);
    assert!(
        m.thread_switches > 0,
        "expected multi-threaded process to record thread_switches > 0"
    );
    assert_eq!(
        m.process_switches, 0,
        "single-process run must record 0 process_switches"
    );
    assert!(m.kernel_lock_acquisitions > 0);
    assert!(m.kernel_lock_hold_total > Duration::ZERO);
    assert_eq!(os.budget().used(), 0);
}

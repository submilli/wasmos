//! M2-04 timer-heap and per-OS `timer_task` integration tests: deterministic `FakeClock`
//! re-arming across `nanosleep`/`ppoll`/`epoll_pwait`/`futex`, `HostClock` wakeups under
//! saturated vCPUs, and `SIGSTOP`/`SIGCONT` timer resume (`docs/arch.md` §4.6).

#![allow(clippy::panic)]

mod support;

use std::sync::Arc;
use std::time::{Duration, Instant};

use support::{Arg, BaseImage, NetworkConfig, VmInputEvent, VmRunConfig, WasmOs, WasmProg, WinSize};
use tokio::sync::mpsc;
use wasmos_kernel::clock::{Clock, FakeClock};
use wasmos_kernel::signal::{SIGCONT, SIGKILL, SIGSTOP};
use wasmos_vm::VmRunState;

fn timespec_bytes(secs: i64, nsecs: i64) -> [u8; 16] {
    let mut b = [0_u8; 16];
    b[0..8].copy_from_slice(&secs.to_le_bytes());
    b[8..16].copy_from_slice(&nsecs.to_le_bytes());
    b
}

fn build_nanosleep_writer(secs: i64, nsecs: i64, tag: &[u8]) -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(4);
    let ts = p.data(&timespec_bytes(secs, nsecs));
    let out = p.data(tag);
    p.sys("SYS_nanosleep", &[Arg::I64(ts), Arg::I64(0)]);
    p.drop_top();
    p.write_stdout(out, i64::try_from(tag.len()).unwrap_or(1));
    p.finish()
}

fn build_ppoll_timeout_writer(secs: i64, tag: &[u8]) -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(4);
    let ts = p.data(&timespec_bytes(secs, 0));
    let out = p.data(tag);
    p.sys(
        "SYS_ppoll",
        &[Arg::I64(0), Arg::I64(0), Arg::I64(ts), Arg::I64(0), Arg::I64(8)],
    );
    p.drop_top();
    p.write_stdout(out, i64::try_from(tag.len()).unwrap_or(1));
    p.finish()
}

fn build_epoll_timeout_writer(timeout_ms: i32, tag: &[u8]) -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(4);
    let ev = p.scratch(16);
    let out = p.data(tag);
    p.sys("SYS_epoll_create1", &[Arg::I32(0)]);
    let epfd = p.local_i64();
    p.local_set(epfd);
    p.sys(
        "SYS_epoll_pwait",
        &[
            Arg::WrapLocalI64(epfd),
            Arg::I64(ev),
            Arg::I32(1),
            Arg::I32(timeout_ms),
            Arg::I64(0),
            Arg::I64(8),
        ],
    );
    p.drop_top();
    p.write_stdout(out, i64::try_from(tag.len()).unwrap_or(1));
    p.finish()
}

fn build_futex_timeout_writer(secs: i64, tag: &[u8]) -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(4);
    let uaddr = p.data(&42_u32.to_le_bytes());
    let ts = p.data(&timespec_bytes(secs, 0));
    let out = p.data(tag);
    p.sys(
        "SYS_futex",
        &[
            Arg::I64(uaddr),
            Arg::I32(0),
            Arg::I32(42),
            Arg::I64(ts),
            Arg::I64(0),
            Arg::I32(0),
        ],
    );
    p.drop_top();
    p.write_stdout(out, i64::try_from(tag.len()).unwrap_or(1));
    p.finish()
}

fn build_spawner_parent(children: &[&str]) -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(4);
    let wstatus = p.scratch(8);
    let empty_env = p.str_vec(&[]);
    for &path in children {
        let exe = p.cstr(path);
        let argv = p.str_vec(&[path]);
        p.sys(
            "SYS_spawn",
            &[Arg::I64(exe), Arg::I64(argv), Arg::I64(empty_env), Arg::I64(0)],
        );
        p.drop_top();
    }
    for _ in children {
        p.sys("SYS_wait4", &[Arg::I32(-1), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)]);
        p.drop_top();
    }
    p.finish()
}

#[test]
fn timer_task_rearms_earlier_deadlines_and_wakes_all_timeout_syscalls_in_order_with_fake_clock() {
    let mut base = BaseImage::new();
    // Spawn in unsorted deadline order (60s, 10s, 30s, 20s) to exercise `TimerHeap` re-arming.
    base.insert_file(
        "/bin/parent",
        0o755,
        build_spawner_parent(&["/bin/a", "/bin/b", "/bin/c", "/bin/d"]),
    );
    base.insert_file("/bin/a", 0o755, build_nanosleep_writer(60, 0, b"A"));
    base.insert_file("/bin/b", 0o755, build_ppoll_timeout_writer(10, b"B"));
    base.insert_file("/bin/c", 0o755, build_epoll_timeout_writer(30_000, b"C"));
    base.insert_file("/bin/d", 0o755, build_futex_timeout_writer(20, b"D"));

    let fake_clock = Arc::new(FakeClock::new(1_800_000_000));
    let wasm_os = Arc::new(
        WasmOs::new(64 << 20)
            .unwrap_or_else(|e| panic!("WasmOs::new: {e}"))
            .with_vcpus(2)
            .with_clock(Arc::clone(&fake_clock) as Arc<dyn Clock>),
    );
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

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("rt: {e}"));
    let obs_os = Arc::clone(&wasm_os);
    let obs_clk = Arc::clone(&fake_clock);
    let t_start = Instant::now();
    let out = rt.block_on(async {
        let driver = tokio::spawn(async move {
            let os = loop {
                if let Some(os) = obs_os.active_os() {
                    let armed = os
                        .lock_kernel()
                        .map(|k| k.timers.len() == 4)
                        .unwrap_or(false);
                    if armed && os.parked_vm_pids().len() == 5 {
                        break os;
                    }
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            };

            for (step_secs, expected_remaining) in [(10, 3_usize), (10, 2), (10, 1), (30, 0)] {
                obs_clk.advance(Duration::from_secs(step_secs));
                loop {
                    let rem = os
                        .lock_kernel()
                        .map(|k| k.timers.len())
                        .unwrap_or(usize::MAX);
                    if rem == expected_remaining {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            }
        });
        let res = wasm_os
            .run_vm(cfg, None, None)
            .await
            .unwrap_or_else(|e| panic!("run_vm: {e}"));
        driver.await.unwrap_or_else(|e| panic!("driver: {e}"));
        res
    });

    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout, b"BDCA");
    assert!(
        t_start.elapsed() < Duration::from_secs(5),
        "60s of virtual timers under FakeClock must complete in milliseconds, took {:?}",
        t_start.elapsed()
    );
    assert!(wasm_os.active_os().is_none());
    assert_eq!(wasm_os.budget().used(), 0);
}

#[test]
fn host_clock_timer_task_wakes_sleeper_while_vcpu_is_saturated_with_cpu_bound_spinner() {
    let mut spinner = WasmProg::new().with_mem_pages(2);
    spinner.raw(&[0x03, 0x40, 0x0c, 0x00, 0x0b]);
    let spinner_wasm = spinner.finish_raw();

    let sleeper_wasm = build_nanosleep_writer(0, 25_000_000, b"WAKE");

    let mut parent = WasmProg::new().with_mem_pages(4);
    let wstatus = parent.scratch(8);
    let spin_exe = parent.cstr("/bin/spin");
    let spin_argv = parent.str_vec(&["/bin/spin"]);
    let sleep_exe = parent.cstr("/bin/sleep");
    let sleep_argv = parent.str_vec(&["/bin/sleep"]);
    let empty_env = parent.str_vec(&[]);
    let spin_pid = parent.local_i64();
    let sleep_pid = parent.local_i64();

    parent.sys(
        "SYS_spawn",
        &[Arg::I64(spin_exe), Arg::I64(spin_argv), Arg::I64(empty_env), Arg::I64(0)],
    );
    parent.local_set(spin_pid);
    parent.sys(
        "SYS_spawn",
        &[Arg::I64(sleep_exe), Arg::I64(sleep_argv), Arg::I64(empty_env), Arg::I64(0)],
    );
    parent.local_set(sleep_pid);
    parent.sys(
        "SYS_wait4",
        &[Arg::WrapLocalI64(sleep_pid), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)],
    );
    parent.drop_top();
    parent.sys("SYS_kill", &[Arg::WrapLocalI64(spin_pid), Arg::I32(i32::from(SIGKILL))]);
    parent.drop_top();
    parent.sys(
        "SYS_wait4",
        &[Arg::WrapLocalI64(spin_pid), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)],
    );
    parent.drop_top();

    let mut base = BaseImage::new();
    base.insert_file("/bin/parent", 0o755, parent.finish());
    base.insert_file("/bin/spin", 0o755, spinner_wasm);
    base.insert_file("/bin/sleep", 0o755, sleeper_wasm);

    let wasm_os = WasmOs::new(64 << 20)
        .unwrap_or_else(|e| panic!("WasmOs::new: {e}"))
        .with_vcpus(1);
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

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("rt: {e}"));
    let out = rt
        .block_on(wasm_os.run_vm(cfg, None, None))
        .unwrap_or_else(|e| panic!("run_vm: {e}"));
    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout, b"WAKE");
    assert_eq!(wasm_os.budget().used(), 0);
}

#[test]
fn stopped_process_timer_wakes_immediately_when_sigcont_resumes_through_timer_task() {
    let mut base = BaseImage::new();
    base.insert_file("/bin/parent", 0o755, build_spawner_parent(&["/bin/sleeper"]));
    base.insert_file("/bin/sleeper", 0o755, build_nanosleep_writer(30, 0, b"OK"));

    let fake_clock = Arc::new(FakeClock::new(1_800_000_000));
    let wasm_os = Arc::new(
        WasmOs::new(64 << 20)
            .unwrap_or_else(|e| panic!("WasmOs::new: {e}"))
            .with_clock(Arc::clone(&fake_clock) as Arc<dyn Clock>),
    );
    let (_in_tx, in_rx) = mpsc::unbounded_channel::<VmInputEvent>();
    let cfg = VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec!["/bin/parent".to_string()],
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
    let obs_os = Arc::clone(&wasm_os);
    let obs_clk = Arc::clone(&fake_clock);
    let out = rt.block_on(async {
        let driver = tokio::spawn(async move {
            let t0 = Instant::now();
            let os = loop {
                if let Some(os) = obs_os.active_os() {
                    let (tlen, procs) = os
                        .lock_kernel()
                        .map(|k| (k.timers.len(), k.processes.keys().copied().collect::<Vec<_>>()))
                        .unwrap_or((999, Vec::new()));
                    if tlen == 1 && os.parked_vm_pids() == vec![1, 2] {
                        break os;
                    }
                    assert!(
                        t0.elapsed() < Duration::from_secs(2),
                        "timed out waiting for sleeper: tlen={tlen}, procs={procs:?}, parked={:?}, queued={:?}, running={:?}",
                        os.parked_vm_pids(),
                        os.queued_vm_pids(),
                        os.running_vm_pids()
                    );
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            };
            assert!(os.send_signal_to_pid(2, SIGSTOP).unwrap_or(false));
            obs_clk.advance(Duration::from_secs(35));
            tokio::time::sleep(Duration::from_millis(10)).await;
            assert_eq!(os.vm_run_state(2), Some(VmRunState::Parked));
            assert!(os.send_signal_to_pid(2, SIGCONT).unwrap_or(false));
        });
        let res = tokio::time::timeout(Duration::from_secs(3), wasm_os.run_vm(cfg, Some(in_rx), None))
            .await
            .unwrap_or_else(|_| panic!("run_vm timed out"))
            .unwrap_or_else(|e| panic!("run_vm: {e}"));
        tokio::time::timeout(Duration::from_secs(1), driver)
            .await
            .unwrap_or_else(|_| panic!("driver timed out after run_vm returned: {res:?}"))
            .unwrap_or_else(|e| panic!("driver: {e}"));
        res
    });

    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout, b"OK");
    assert!(wasm_os.active_os().is_none());
    assert_eq!(wasm_os.budget().used(), 0);
}

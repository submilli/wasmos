//! M2-09 integration tests: idle vCPU parking and OS deadlock detection (`OsOutcome::Deadlocked`,
//! exit code 125) (`docs/arch.md` §4.8, §12.3; `docs/arch-plan.md` M2-09).

#![allow(clippy::panic)]

mod support;

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use support::{
    Arg, BaseImage, NetworkConfig, VmInputEvent, VmRunConfig, WasmOs, WasmProg, WinSize, linux,
};
use tokio::sync::mpsc;
use wasmos_kernel::clock::{Clock, FakeClock};
use wasmos_kernel::signal::{SIGCONT, SIGSTOP};
use wasmos_vm::{DEADLOCK_EXIT_CODE, OsOutcome, VmRunState};

fn fixture_bin(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../kernel/tests/fixtures")
        .join(rel)
}

fn timespec_bytes(secs: i64, nsecs: i64) -> [u8; 16] {
    let mut b = [0_u8; 16];
    b[0..8].copy_from_slice(&secs.to_le_bytes());
    b[8..16].copy_from_slice(&nsecs.to_le_bytes());
    b
}

fn build_self_stop_wasm() -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(4);
    let pid = p.local_i64();
    p.sys("SYS_getpid", &[]);
    p.local_set(pid);
    p.sys(
        "SYS_kill",
        &[Arg::WrapLocalI64(pid), Arg::I32(i32::from(SIGSTOP))],
    );
    p.drop_top();
    // Run another syscall so the kernel delivers the pending `SIGSTOP` before exit.
    p.sys("SYS_sched_yield", &[]);
    p.drop_top();
    p.sys("SYS_exit_group", &[Arg::I32(0)]);
    p.drop_top();
    p.finish()
}

fn build_parent_wait_stopped_child_wasm(wait_options: i32, continue_on_stop: bool) -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(4);
    let exe = p.cstr("/bin/child");
    let argv = p.str_vec(&["/bin/child"]);
    let envp = p.str_vec(&[]);
    let wstatus = p.scratch(8);
    let cpid = p.local_i64();

    p.sys(
        "SYS_spawn",
        &[Arg::I64(exe), Arg::I64(argv), Arg::I64(envp), Arg::I64(0)],
    );
    p.local_set(cpid);
    p.sys(
        "SYS_wait4",
        &[
            Arg::WrapLocalI64(cpid),
            Arg::I64(wstatus),
            Arg::I32(wait_options),
            Arg::I64(0),
        ],
    );
    p.drop_top();
    if continue_on_stop {
        p.sys(
            "SYS_kill",
            &[Arg::WrapLocalI64(cpid), Arg::I32(i32::from(SIGCONT))],
        );
        p.drop_top();
        p.sys(
            "SYS_wait4",
            &[
                Arg::WrapLocalI64(cpid),
                Arg::I64(wstatus),
                Arg::I32(0),
                Arg::I64(0),
            ],
        );
        p.drop_top();
    }
    p.sys("SYS_exit_group", &[Arg::I32(0)]);
    p.drop_top();
    p.finish()
}

#[tokio::test]
async fn stopped_child_without_wuntraced_deadlocks_and_wuntraced_recovers() {
    let child = build_self_stop_wasm();
    let parent_deadlock = build_parent_wait_stopped_child_wasm(0, false);

    // 1. Stopped-child case: child stops itself with `SIGSTOP`, parent blocks in `wait4(0)`
    //    without `WUNTRACED`, no timers or host event sources -> must end as `Deadlocked` (125),
    //    NOT `Exited(0)`!
    for vcpus in [1, 3] {
        let mut os = WasmOs::new(32 << 20)
            .unwrap_or_else(|e| panic!("WasmOs: {e}"))
            .with_vcpus(vcpus);
        let _ = os
            .register_binary("/bin/child", &child)
            .unwrap_or_else(|e| panic!("{e}"));
        let _ = os
            .register_binary("/bin/parent", &parent_deadlock)
            .unwrap_or_else(|e| panic!("{e}"));

        let out = os
            .run_registered("/bin/parent", &["/bin/parent"], &[], &[])
            .await
            .unwrap_or_else(|e| panic!("run_registered: {e}"));
        assert_eq!(out.outcome, OsOutcome::Deadlocked);
        assert_eq!(out.exit_code, DEADLOCK_EXIT_CODE);
        assert_ne!(out.exit_code, 0);
        assert!(os.active_os().is_none());
        assert_eq!(os.budget().used(), 0);
    }

    // 2. Positive control: parent calls `wait4(WUNTRACED)`, wakes on child stop, sends `SIGCONT`,
    //    reaps child exit, and ends cleanly with `OsOutcome::Exited(0)`.
    let parent_ok = build_parent_wait_stopped_child_wasm(linux::WUNTRACED, true);
    let mut os_ok = WasmOs::new(32 << 20)
        .unwrap_or_else(|e| panic!("WasmOs: {e}"))
        .with_vcpus(2);
    let _ = os_ok
        .register_binary("/bin/child", &child)
        .unwrap_or_else(|e| panic!("{e}"));
    let _ = os_ok
        .register_binary("/bin/parent", &parent_ok)
        .unwrap_or_else(|e| panic!("{e}"));
    let out_ok = os_ok
        .run_registered("/bin/parent", &["/bin/parent"], &[], &[])
        .await
        .unwrap_or_else(|e| panic!("run_registered: {e}"));
    assert_eq!(out_ok.outcome, OsOutcome::Exited(0));
    assert_eq!(out_ok.exit_code, 0);
    assert_eq!(os_ok.budget().used(), 0);
}

#[tokio::test]
async fn busybox_stopped_background_child_ends_as_deadlocked() {
    let busybox = fs::read(fixture_bin("dyncall/busybox-v2.wasm"))
        .unwrap_or_else(|e| panic!("read busybox-v2.wasm: {e}"));
    let mut base = BaseImage::new();
    base.insert_file("/bin/busybox", 0o755, busybox);
    base.insert_symlink("/bin/sh", "/bin/busybox");
    base.insert_symlink("/bin/kill", "/bin/busybox");

    let os = WasmOs::new(64 << 20)
        .unwrap_or_else(|e| panic!("WasmOs: {e}"))
        .with_vcpus(2);
    let cfg = VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "(kill -STOP $$) & wait".to_string(),
        ],
        env: vec!["PATH=/bin".to_string()],
        workdir: "/".to_string(),
        interactive_tty: false,
        raw_host_tty: false,
        initial_winsize: WinSize::default(),
        initial_stdin: Vec::new(),
        network: NetworkConfig::default(),
    };
    let out = os
        .run_vm(cfg, None, None)
        .await
        .unwrap_or_else(|e| panic!("run_vm: {e}"));
    assert_eq!(out.outcome, OsOutcome::Deadlocked);
    assert_eq!(out.exit_code, DEADLOCK_EXIT_CODE);
    assert_eq!(os.budget().used(), 0);
}

#[tokio::test]
async fn self_stop_futex_pipe_and_unix_socketpair_deadlocks_are_detected() {
    // 1. PID 1 stops itself with `SIGSTOP`.
    let self_stop = build_self_stop_wasm();
    let os = WasmOs::new(32 << 20).unwrap_or_else(|e| panic!("{e}"));
    let out = os
        .run_command(&self_stop, &["/bin/self_stop"], &[], &[])
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(out.outcome, OsOutcome::Deadlocked);
    assert_eq!(out.exit_code, DEADLOCK_EXIT_CODE);
    assert_eq!(os.budget().used(), 0);

    // 2. Single-thread `FUTEX_WAIT` with no timeout and no waker.
    let mut futex_p = WasmProg::new().with_mem_pages(4);
    let word = futex_p.scratch(8);
    futex_p.sys(
        "SYS_futex",
        &[
            Arg::I64(word),
            Arg::I32(0), // FUTEX_WAIT
            Arg::I32(0),
            Arg::I64(0),
            Arg::I64(0),
            Arg::I32(0),
        ],
    );
    futex_p.drop_top();
    let out_f = os
        .run_command(&futex_p.finish(), &["/bin/futex_dl"], &[], &[])
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(out_f.outcome, OsOutcome::Deadlocked);
    assert_eq!(out_f.exit_code, DEADLOCK_EXIT_CODE);
    assert_eq!(os.budget().used(), 0);

    // 3. Single-thread `AF_UNIX` `socketpair` read with no writer (must NOT be mistaken for a
    //    host network event source!).
    let mut sock_p = WasmProg::new().with_mem_pages(4);
    let sv = sock_p.scratch(8);
    let buf = sock_p.scratch(8);
    let fd0 = sock_p.local_i32();
    sock_p.sys(
        "SYS_socketpair",
        &[
            Arg::I32(i32::from(linux::AF_UNIX)),
            Arg::I32(linux::SOCK_STREAM),
            Arg::I32(0),
            Arg::I64(sv),
        ],
    );
    sock_p.drop_top();
    sock_p.i64_const(sv);
    sock_p.raw(&[0x28, 0x02, 0x00]); // i32.load fd0
    sock_p.local_set(fd0);
    sock_p.sys("SYS_read", &[Arg::LocalI32(fd0), Arg::I64(buf), Arg::I64(1)]);
    sock_p.drop_top();
    let out_s = os
        .run_command(&sock_p.finish(), &["/bin/unix_dl"], &[], &[])
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(out_s.outcome, OsOutcome::Deadlocked);
    assert_eq!(out_s.exit_code, DEADLOCK_EXIT_CODE);
    assert_eq!(os.budget().used(), 0);
}

#[tokio::test]
async fn multi_vcpu_circular_pipe_deadlock_and_stopped_timer_child_deadlock() {
    // Circular pipe deadlock: parent reads pipe_b (held open for write by child), child reads
    // pipe_a (held open for write by parent).
    let mut child_p = WasmProg::new().with_mem_pages(4);
    let cbuf = child_p.scratch(8);
    // Child inherits pipe_a=[3, 4] and pipe_b=[5, 6]; close unused ends? Keeping both ends open
    // in parent/child guarantees neither pipe gets EOF. Child blocks reading fd 3.
    child_p.sys("SYS_read", &[Arg::I32(3), Arg::I64(cbuf), Arg::I64(1)]);
    child_p.drop_top();
    let child_wasm = child_p.finish();

    let mut parent_p = WasmProg::new().with_mem_pages(4);
    let pa = parent_p.scratch(8);
    let pb = parent_p.scratch(8);
    let pbuf = parent_p.scratch(8);
    let exe = parent_p.cstr("/bin/c");
    let argv = parent_p.str_vec(&["/bin/c"]);
    let envp = parent_p.str_vec(&[]);
    parent_p.sys("SYS_pipe2", &[Arg::I64(pa), Arg::I32(0)]);
    parent_p.drop_top();
    parent_p.sys("SYS_pipe2", &[Arg::I64(pb), Arg::I32(0)]);
    parent_p.drop_top();
    parent_p.sys(
        "SYS_spawn",
        &[Arg::I64(exe), Arg::I64(argv), Arg::I64(envp), Arg::I64(0)],
    );
    parent_p.drop_top();
    parent_p.sys("SYS_read", &[Arg::I32(5), Arg::I64(pbuf), Arg::I64(1)]);
    parent_p.drop_top();

    let mut os = WasmOs::new(32 << 20)
        .unwrap_or_else(|e| panic!("{e}"))
        .with_vcpus(4);
    let _ = os
        .register_binary("/bin/c", &child_wasm)
        .unwrap_or_else(|e| panic!("{e}"));
    let _ = os
        .register_binary("/bin/p", &parent_p.finish())
        .unwrap_or_else(|e| panic!("{e}"));
    let out = os
        .run_registered("/bin/p", &["/bin/p"], &[], &[])
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(out.outcome, OsOutcome::Deadlocked);
    assert_eq!(out.exit_code, DEADLOCK_EXIT_CODE);
    assert_eq!(os.budget().used(), 0);

    // Stopped child holding a 1-hour timer: `earliest_deadline()` ignores stopped processes, so
    // the OS must detect `Deadlocked` immediately without waiting 1 hour!
    let mut sleeper = WasmProg::new().with_mem_pages(4);
    let ts_hr = sleeper.data(&timespec_bytes(3600, 0));
    sleeper.sys("SYS_nanosleep", &[Arg::I64(ts_hr), Arg::I64(0)]);
    sleeper.drop_top();

    let mut waiter = WasmProg::new().with_mem_pages(4);
    let s_exe = waiter.cstr("/bin/sleeper");
    let s_argv = waiter.str_vec(&["/bin/sleeper"]);
    let s_env = waiter.str_vec(&[]);
    let cpid = waiter.local_i64();
    waiter.sys(
        "SYS_spawn",
        &[Arg::I64(s_exe), Arg::I64(s_argv), Arg::I64(s_env), Arg::I64(0)],
    );
    waiter.local_set(cpid);
    // Let child arm its timer, then `SIGSTOP` it and `wait4(0)`.
    waiter.sys("SYS_sched_yield", &[]);
    waiter.drop_top();
    waiter.sys(
        "SYS_kill",
        &[Arg::WrapLocalI64(cpid), Arg::I32(i32::from(SIGSTOP))],
    );
    waiter.drop_top();
    waiter.sys(
        "SYS_wait4",
        &[Arg::WrapLocalI64(cpid), Arg::I64(0), Arg::I32(0), Arg::I64(0)],
    );
    waiter.drop_top();

    let mut os_t = WasmOs::new(32 << 20)
        .unwrap_or_else(|e| panic!("{e}"))
        .with_vcpus(2);
    let _ = os_t
        .register_binary("/bin/sleeper", &sleeper.finish())
        .unwrap_or_else(|e| panic!("{e}"));
    let _ = os_t
        .register_binary("/bin/waiter", &waiter.finish())
        .unwrap_or_else(|e| panic!("{e}"));
    let out_t = tokio::time::timeout(
        Duration::from_secs(5),
        os_t.run_registered("/bin/waiter", &["/bin/waiter"], &[], &[]),
    )
    .await
    .unwrap_or_else(|_| panic!("stopped timer child hung instead of deadlocking"))
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(out_t.outcome, OsOutcome::Deadlocked);
    assert_eq!(out_t.exit_code, DEADLOCK_EXIT_CODE);
    assert_eq!(os_t.budget().used(), 0);
}

#[test]
fn idle_vcpus_park_without_spinning_and_deadlock_when_host_input_closes() {
    // 1. 4-vCPU OS with PID 1 sleeping on `FakeClock` timer: all 4 vCPUs park cleanly and
    //    `vcpu_parks` stays completely flat over 40 ms (zero busy-spinning).
    let mut sleeper = WasmProg::new().with_mem_pages(4);
    let ts_10s = sleeper.data(&timespec_bytes(10, 0));
    sleeper.sys("SYS_nanosleep", &[Arg::I64(ts_10s), Arg::I64(0)]);
    sleeper.drop_top();
    sleeper.sys("SYS_exit_group", &[Arg::I32(9)]);
    sleeper.drop_top();

    let fake_clock = Arc::new(FakeClock::new(1_800_000_000));
    let wasm_os = Arc::new(
        WasmOs::new(32 << 20)
            .unwrap_or_else(|e| panic!("{e}"))
            .with_vcpus(4)
            .with_clock(Arc::clone(&fake_clock) as Arc<dyn Clock>),
    );
    let mut base = BaseImage::new();
    base.insert_file("/bin/sleeper", 0o755, sleeper.finish());
    let cfg = VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec!["/bin/sleeper".to_string()],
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
    let obs = Arc::clone(&wasm_os);
    let clk = Arc::clone(&fake_clock);
    let out = rt.block_on(async {
        let driver = tokio::spawn(async move {
            let os = loop {
                if let Some(os) = obs.active_os() {
                    if os.vm_run_state(1) == Some(VmRunState::Parked)
                        && os.parked_vcpu_count() == 4
                    {
                        break os;
                    }
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            };
            let before = os.scheduler_metrics();
            assert_eq!(before.active_vcpus, 4);
            assert_eq!(before.parked_vcpus, 4);
            assert_eq!(os.outcome(), None);
            tokio::time::sleep(Duration::from_millis(40)).await;
            let after = os.scheduler_metrics();
            assert_eq!(after.parked_vcpus, 4);
            assert_eq!(
                after.vcpu_parks, before.vcpu_parks,
                "idle parked vCPUs must not spin or wake spuriously"
            );
            assert_eq!(
                after.kernel_lock_acquisitions, before.kernel_lock_acquisitions,
                "idle OS must not poll the kernel lock while parked"
            );
            clk.advance(Duration::from_secs(10));
        });
        let res = wasm_os
            .run_vm(cfg, None, None)
            .await
            .unwrap_or_else(|e| panic!("run_vm: {e}"));
        driver.await.unwrap_or_else(|e| panic!("driver: {e}"));
        res
    });
    assert_eq!(out.outcome, OsOutcome::Exited(9));
    assert_eq!(out.exit_code, 9);
    assert_eq!(wasm_os.budget().used(), 0);

    // 2. Live host input channel keeps a futex-blocked OS parked while open; dropping the sender
    //    removes the last host event source and triggers `OsOutcome::Deadlocked` (125).
    let mut futex_p = WasmProg::new().with_mem_pages(4);
    let word = futex_p.scratch(8);
    futex_p.sys(
        "SYS_futex",
        &[Arg::I64(word), Arg::I32(0), Arg::I32(0), Arg::I64(0), Arg::I64(0), Arg::I32(0)],
    );
    futex_p.drop_top();

    let mut base2 = BaseImage::new();
    base2.insert_file("/bin/futex_block", 0o755, futex_p.finish());
    let wasm_os2 = Arc::new(
        WasmOs::new(32 << 20)
            .unwrap_or_else(|e| panic!("{e}"))
            .with_vcpus(2),
    );
    let (tx, rx) = mpsc::unbounded_channel::<VmInputEvent>();
    let cfg2 = VmRunConfig {
        base_image: base2,
        binds: Vec::new(),
        argv: vec!["/bin/futex_block".to_string()],
        env: Vec::new(),
        workdir: "/".to_string(),
        interactive_tty: false,
        raw_host_tty: false,
        initial_winsize: WinSize::default(),
        initial_stdin: Vec::new(),
        network: NetworkConfig::default(),
    };

    let obs2 = Arc::clone(&wasm_os2);
    let out2 = rt.block_on(async {
        let driver = tokio::spawn(async move {
            let os = loop {
                if let Some(os) = obs2.active_os() {
                    if os.vm_run_state(1) == Some(VmRunState::Parked)
                        && os.parked_vcpu_count() == 2
                    {
                        break os;
                    }
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            };
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert_eq!(os.outcome(), None, "live input channel must prevent premature deadlock");
            drop(tx);
        });
        let res = wasm_os2
            .run_vm(cfg2, Some(rx), None)
            .await
            .unwrap_or_else(|e| panic!("run_vm: {e}"));
        driver.await.unwrap_or_else(|e| panic!("driver: {e}"));
        res
    });
    assert_eq!(out2.outcome, OsOutcome::Deadlocked);
    assert_eq!(out2.exit_code, DEADLOCK_EXIT_CODE);
    assert_eq!(wasm_os2.budget().used(), 0);
}

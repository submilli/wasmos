//! M2-09 integration tests: idle vCPU parking and OS deadlock detection (`OsOutcome::Deadlocked`,
//! exit code 125) (`docs/arch.md` §4.8, §12.3; `docs/arch-plan.md` M2-09).

#![allow(clippy::panic)]

mod support;

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use support::{
    Arg, BaseImage, Console, OsConfig, VmInputEvent, WasmProg, linux, new_host, precompile, run_os, start_os,
    strs, test_runtime, wasm_config,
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

/// An OS of `vcpus` vCPUs and 32 MiB whose root holds `bins`, running `argv0`.
fn bins_config(bins: &[(&str, &[u8])], argv0: &str, vcpus: usize) -> OsConfig {
    let mut rootfs = BaseImage::new();
    for (path, bytes) in bins {
        rootfs.insert_file(path, 0o755, bytes.to_vec());
    }
    OsConfig { rootfs, argv: strs(&[argv0]), vcpus, memory_max: 32 << 20, ..OsConfig::default() }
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
        let bins: [(&str, &[u8]); 2] = [("/bin/child", &child), ("/bin/parent", &parent_deadlock)];
        // `run_os` asserts that the OS is gone and its budget is back to 0.
        let out = run_os(&new_host(), bins_config(&bins, "/bin/parent", vcpus))
            .await
            .unwrap_or_else(|e| panic!("run: {e}"));
        assert_eq!(out.outcome, OsOutcome::Deadlocked);
        assert_eq!(out.exit_code, DEADLOCK_EXIT_CODE);
        assert_ne!(out.exit_code, 0);
    }

    // 2. Positive control: parent calls `wait4(WUNTRACED)`, wakes on child stop, sends `SIGCONT`,
    //    reaps child exit, and ends cleanly with `OsOutcome::Exited(0)`.
    let parent_ok = build_parent_wait_stopped_child_wasm(linux::WUNTRACED, true);
    let bins: [(&str, &[u8]); 2] = [("/bin/child", &child), ("/bin/parent", &parent_ok)];
    let out_ok = run_os(&new_host(), bins_config(&bins, "/bin/parent", 2))
        .await
        .unwrap_or_else(|e| panic!("run: {e}"));
    assert_eq!(out_ok.outcome, OsOutcome::Exited(0));
    assert_eq!(out_ok.exit_code, 0);
}

#[tokio::test]
async fn busybox_stopped_background_child_ends_as_deadlocked() {
    let busybox = fs::read(fixture_bin("dyncall/busybox-v2.wasm"))
        .unwrap_or_else(|e| panic!("read busybox-v2.wasm: {e}"));
    let mut base = BaseImage::new();
    base.insert_file("/bin/busybox", 0o755, busybox);
    base.insert_symlink("/bin/sh", "/bin/busybox");
    base.insert_symlink("/bin/kill", "/bin/busybox");

    let cfg = OsConfig {
        rootfs: base,
        argv: strs(&["/bin/sh", "-c", "(kill -STOP $$) & wait"]),
        env: strs(&["PATH=/bin"]),
        vcpus: 2,
        memory_max: 64 << 20,
        ..OsConfig::default()
    };
    let out = run_os(&new_host(), cfg).await.unwrap_or_else(|e| panic!("run: {e}"));
    assert_eq!(out.outcome, OsOutcome::Deadlocked);
    assert_eq!(out.exit_code, DEADLOCK_EXIT_CODE);
}

#[tokio::test]
async fn self_stop_futex_pipe_and_unix_socketpair_deadlocks_are_detected() {
    // 1. PID 1 stops itself with `SIGSTOP`.
    // Each run has a budget of its own, which `run_os` checks is back to 0.
    let host = new_host();
    let config = |wasm: &[u8], exe: &str| OsConfig {
        memory_max: 32 << 20,
        ..wasm_config(wasm, &[exe], &[], &[])
    };
    let self_stop = build_self_stop_wasm();
    let out = run_os(&host, config(&self_stop, "/bin/self_stop"))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(out.outcome, OsOutcome::Deadlocked);
    assert_eq!(out.exit_code, DEADLOCK_EXIT_CODE);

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
    let out_f = run_os(&host, config(&futex_p.finish(), "/bin/futex_dl"))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(out_f.outcome, OsOutcome::Deadlocked);
    assert_eq!(out_f.exit_code, DEADLOCK_EXIT_CODE);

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
    let out_s = run_os(&host, config(&sock_p.finish(), "/bin/unix_dl"))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(out_s.outcome, OsOutcome::Deadlocked);
    assert_eq!(out_s.exit_code, DEADLOCK_EXIT_CODE);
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

    // `run_os` asserts that each OS's budget is back to 0.
    let parent_wasm = parent_p.finish();
    let bins: [(&str, &[u8]); 2] = [("/bin/c", &child_wasm), ("/bin/p", &parent_wasm)];
    let out = run_os(&new_host(), bins_config(&bins, "/bin/p", 4))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(out.outcome, OsOutcome::Deadlocked);
    assert_eq!(out.exit_code, DEADLOCK_EXIT_CODE);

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

    let (sleeper_wasm, waiter_wasm) = (sleeper.finish(), waiter.finish());
    let bins: [(&str, &[u8]); 2] = [("/bin/sleeper", &sleeper_wasm), ("/bin/waiter", &waiter_wasm)];
    // Compiled before the clock starts: the limit is on the OS, not on the compiler.
    let host = new_host();
    precompile(&host, &[&sleeper_wasm, &waiter_wasm]);
    let out_t = tokio::time::timeout(
        Duration::from_secs(5),
        run_os(&host, bins_config(&bins, "/bin/waiter", 2)),
    )
    .await
    .unwrap_or_else(|_| panic!("stopped timer child hung instead of deadlocking"))
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(out_t.outcome, OsOutcome::Deadlocked);
    assert_eq!(out_t.exit_code, DEADLOCK_EXIT_CODE);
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
    let sleeper_wasm = sleeper.finish();
    let cfg = OsConfig {
        clock: Arc::clone(&fake_clock) as Arc<dyn Clock>,
        ..bins_config(&[("/bin/sleeper", &sleeper_wasm)], "/bin/sleeper", 4)
    };

    let host = new_host();
    let rt = test_runtime();
    let clk = Arc::clone(&fake_clock);
    let (out, budget) = rt.block_on(async {
        let handle = start_os(&host, cfg).await;
        let budget = Arc::clone(handle.budget());
        let os = Arc::clone(handle.os());
        let driver = tokio::spawn(async move {
            while !(os.vm_run_state(1) == Some(VmRunState::Parked) && os.parked_vcpu_count() == 4) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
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
        let res = handle.wait().await.unless_faulted().unwrap_or_else(|e| panic!("wait: {e}"));
        driver.await.unwrap_or_else(|e| panic!("driver: {e}"));
        (res, budget)
    });
    assert_eq!(out.outcome, OsOutcome::Exited(9));
    assert_eq!(out.exit_code, 9);
    assert_eq!(budget.used(), 0);

    // 2. Live host input channel keeps a futex-blocked OS parked while open; dropping the sender
    //    removes the last host event source and triggers `OsOutcome::Deadlocked` (125).
    let mut futex_p = WasmProg::new().with_mem_pages(4);
    let word = futex_p.scratch(8);
    futex_p.sys(
        "SYS_futex",
        &[Arg::I64(word), Arg::I32(0), Arg::I32(0), Arg::I64(0), Arg::I64(0), Arg::I32(0)],
    );
    futex_p.drop_top();

    let futex_wasm = futex_p.finish();
    let (tx, rx) = mpsc::unbounded_channel::<VmInputEvent>();
    let cfg2 = OsConfig {
        console: Console { input: Some(rx), ..Console::default() },
        ..bins_config(&[("/bin/futex_block", &futex_wasm)], "/bin/futex_block", 2)
    };

    let (out2, budget2) = rt.block_on(async {
        let handle = start_os(&host, cfg2).await;
        let budget = Arc::clone(handle.budget());
        let os = Arc::clone(handle.os());
        let driver = tokio::spawn(async move {
            while !(os.vm_run_state(1) == Some(VmRunState::Parked) && os.parked_vcpu_count() == 2) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert_eq!(os.outcome(), None, "live input channel must prevent premature deadlock");
            drop(tx);
        });
        let res = handle.wait().await.unless_faulted().unwrap_or_else(|e| panic!("wait: {e}"));
        driver.await.unwrap_or_else(|e| panic!("driver: {e}"));
        (res, budget)
    });
    assert_eq!(out2.outcome, OsOutcome::Deadlocked);
    assert_eq!(out2.exit_code, DEADLOCK_EXIT_CODE);
    assert_eq!(budget2.used(), 0);
}

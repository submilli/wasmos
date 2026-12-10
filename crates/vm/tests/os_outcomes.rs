//! Every way an OS ends, end to end: each [`OsOutcome`] with its exit code, and the
//! output and leak checks that come with it (`docs/arch.md` §12.3; `docs/arch-plan.md` M7-02).

#![allow(clippy::panic)]

mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use support::{
    Arg, BaseImage, Errno, LeakCheck, OsConfig, OsState, PAGE_SIZE, RunOutput, WasmProg, linux,
    new_host, run_os, start_os, strs, wasm_config,
};
use wasmos_kernel::entropy::Entropy;
use wasmos_kernel::signal::SIGTERM;
use wasmos_vm::{
    DEADLOCK_EXIT_CODE, FAULTED_EXIT_CODE, OOM_KILLED_EXIT_CODE, OsHandle, OsOutcome,
    SHUTDOWN_EXIT_CODE,
};

/// An OS of 32 MiB whose command is `wasm`, installed as `/bin/app`.
fn config(wasm: &[u8]) -> OsConfig {
    OsConfig { memory_max: 32 << 20, ..wasm_config(wasm, &["/bin/app"], &[], b"") }
}

/// Waits for `handle`'s OS to end, within `secs` seconds, and checks that it let go of
/// everything.
async fn wait_released(handle: OsHandle, secs: u64) -> RunOutput {
    let leak = LeakCheck::of(&handle);
    let out = tokio::time::timeout(Duration::from_secs(secs), handle.wait())
        .await
        .unwrap_or_else(|_| panic!("the OS did not end within {secs} s"));
    leak.assert_released();
    out
}

/// A main process that runs until something stops it: `(loop (br 0))`.
fn spin_forever() -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(4);
    p.raw(&[0x03, 0x40, 0x0c, 0x00, 0x0b]);
    p.finish_raw()
}

#[tokio::test]
async fn exited_is_the_main_process_status() {
    let mut p = WasmProg::new().with_mem_pages(4);
    let msg = p.data(b"bye\n");
    p.sys("SYS_write", &[Arg::I32(1), Arg::I64(msg), Arg::I64(4)]);
    p.drop_top();
    p.sys("SYS_exit_group", &[Arg::I32(7)]);
    p.drop_top();
    let out =
        run_os(&new_host(), config(&p.finish_raw())).await.unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(out.outcome, OsOutcome::Exited(7));
    assert_eq!(out.exit_code, 7);
    assert_eq!(out.stdout, b"bye\n");
}

#[tokio::test]
async fn signaled_is_128_plus_the_signal() {
    let mut p = WasmProg::new().with_mem_pages(4);
    let pid = p.local_i64();
    p.sys("SYS_getpid", &[]);
    p.local_set(pid);
    p.sys("SYS_kill", &[Arg::WrapLocalI64(pid), Arg::I32(i32::from(SIGTERM))]);
    p.drop_top();
    // Another syscall, so the kernel delivers the pending `SIGTERM` before the exit.
    p.sys("SYS_sched_yield", &[]);
    p.drop_top();
    let out = run_os(&new_host(), config(&p.finish())).await.unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(out.outcome, OsOutcome::Signaled(SIGTERM));
    assert_eq!(out.exit_code, 143);
}

#[tokio::test]
async fn deadlocked_is_125() {
    // `FUTEX_WAIT` with no timeout and nothing to wake it.
    let mut p = WasmProg::new().with_mem_pages(4);
    let word = p.scratch(8);
    let wait = [Arg::I64(word), Arg::I32(0), Arg::I32(0), Arg::I64(0), Arg::I64(0), Arg::I32(0)];
    p.sys("SYS_futex", &wait);
    p.drop_top();
    let out = run_os(&new_host(), config(&p.finish())).await.unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(out.outcome, OsOutcome::Deadlocked);
    assert_eq!(out.exit_code, DEADLOCK_EXIT_CODE);
}

#[tokio::test]
async fn oom_killed_is_137_with_the_diagnosis() {
    // Maps 256 KiB at a time, without end, in an OS of 8 MiB under the default `KillOs`.
    let mut p = WasmProg::new().with_mem_pages(4);
    p.raw(&[0x03, 0x40]); // loop
    let rw = Arg::I32(linux::PROT_READ | linux::PROT_WRITE);
    let anon = Arg::I32(linux::MAP_PRIVATE | linux::MAP_ANONYMOUS);
    let len = Arg::U64(PAGE_SIZE.saturating_mul(4));
    p.sys("SYS_mmap", &[Arg::I64(0), len, rw, anon, Arg::I32(-1), Arg::I64(0)]);
    p.drop_top();
    p.raw(&[0x0c, 0x00, 0x0b]); // br 0 end
    let cfg = OsConfig { memory_max: 8 << 20, ..config(&p.finish()) };
    let out = run_os(&new_host(), cfg).await.unwrap_or_else(|e| panic!("{e}"));
    let OsOutcome::OomKilled(diag) = &out.outcome else {
        panic!("expected OomKilled, got {}", out.outcome);
    };
    assert_eq!(diag.operation, "mmap");
    assert_eq!(diag.limit_bytes, 8 << 20);
    assert_eq!(out.exit_code, OOM_KILLED_EXIT_CODE);
}

/// Entropy that serves the main process's `AT_RANDOM` and fails every draw after it, so the
/// kernel fails to start the first child: a host failure inside a running OS.
struct FailsAfterFirstDraw(AtomicUsize);

impl Entropy for FailsAfterFirstDraw {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), Errno> {
        if self.0.fetch_add(1, Ordering::AcqRel) >= 1 {
            return Err(Errno::Eio);
        }
        dest.fill(0x5a);
        Ok(())
    }
}

#[tokio::test]
async fn faulted_is_125_and_keeps_the_output_before_the_fault() {
    let mut p = WasmProg::new().with_mem_pages(4);
    let msg = p.data(b"before\n");
    let exe = p.cstr("/bin/app");
    let argv = p.str_vec(&["/bin/app"]);
    let env = p.str_vec(&[]);
    p.sys("SYS_write", &[Arg::I32(1), Arg::I64(msg), Arg::I64(7)]);
    p.drop_top();
    p.sys("SYS_spawn", &[Arg::I64(exe), Arg::I64(argv), Arg::I64(env), Arg::I64(0)]);
    p.drop_top();
    let cfg = OsConfig {
        entropy: Arc::new(FailsAfterFirstDraw(AtomicUsize::new(0))),
        ..config(&p.finish())
    };
    let out = wait_released(start_os(&new_host(), cfg).await, 30).await;
    let OsOutcome::Faulted(reason) = &out.outcome else {
        panic!("expected Faulted, got {}", out.outcome);
    };
    assert!(reason.starts_with("host failure"), "{reason}");
    assert_eq!(out.exit_code, FAULTED_EXIT_CODE);
    assert_eq!(out.stdout, b"before\n");
    assert!(out.unless_faulted().is_err());
}

#[tokio::test]
async fn shutdown_is_143_for_a_spinning_main_process() {
    let handle = start_os(&new_host(), config(&spin_forever())).await;
    handle.kill();
    let os = Arc::downgrade(handle.os());
    let out = wait_released(handle, 30).await;
    assert_eq!(out.outcome, OsOutcome::Shutdown);
    assert_eq!(out.exit_code, SHUTDOWN_EXIT_CODE);
    assert!(os.upgrade().is_none());
}

#[tokio::test]
async fn shutdown_ends_a_blocked_main_process_and_other_processes() {
    // The main process starts a spinning child, then sleeps for an hour.
    let mut p = WasmProg::new().with_mem_pages(4);
    let exe = p.cstr("/bin/spin");
    let argv = p.str_vec(&["/bin/spin"]);
    let env = p.str_vec(&[]);
    let mut ts = [0_u8; 16];
    ts[..8].copy_from_slice(&3600_i64.to_le_bytes());
    let ts = p.data(&ts);
    p.sys("SYS_spawn", &[Arg::I64(exe), Arg::I64(argv), Arg::I64(env), Arg::I64(0)]);
    p.drop_top();
    p.sys("SYS_nanosleep", &[Arg::I64(ts), Arg::I64(0)]);
    p.drop_top();
    let mut rootfs = BaseImage::new();
    rootfs.insert_file("/bin/app", 0o755, p.finish());
    rootfs.insert_file("/bin/spin", 0o755, spin_forever());
    let cfg = OsConfig {
        rootfs,
        argv: strs(&["/bin/app"]),
        vcpus: 2,
        memory_max: 64 << 20,
        ..OsConfig::default()
    };
    let handle = start_os(&new_host(), cfg).await;
    while handle.process_vm_pids().len() < 2 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(handle.state(), OsState::Running);
    handle.kill();
    let out = wait_released(handle, 30).await;
    assert_eq!(out.outcome, OsOutcome::Shutdown);
    assert_eq!(out.exit_code, SHUTDOWN_EXIT_CODE);
}

#[tokio::test]
async fn kill_after_the_main_process_exited_keeps_its_outcome() {
    let mut p = WasmProg::new().with_mem_pages(4);
    p.sys("SYS_exit_group", &[Arg::I32(3)]);
    p.drop_top();
    let handle = start_os(&new_host(), config(&p.finish_raw())).await;
    while handle.state() == OsState::Running {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    handle.kill();
    let out = wait_released(handle, 30).await;
    assert_eq!(out.outcome, OsOutcome::Exited(3));
    assert_eq!(out.exit_code, 3);
}

#[tokio::test]
async fn an_os_killed_before_it_starts_ends_as_shutdown() {
    let os = new_host()
        .create_os(config(&spin_forever()))
        .unwrap_or_else(|e| panic!("create_os: {e}"));
    assert_eq!(os.state(), OsState::Created);
    os.kill();
    let handle = os.start().await.unwrap_or_else(|e| panic!("start: {e}"));
    let out = wait_released(handle, 30).await;
    assert_eq!(out.outcome, OsOutcome::Shutdown);
    assert_eq!(out.exit_code, SHUTDOWN_EXIT_CODE);
}

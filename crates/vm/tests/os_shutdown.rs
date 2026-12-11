//! The shutdown sequence, end to end: `SIGTERM` to the main process, a grace period, then a
//! kill (`docs/arch.md` §12.2; `docs/arch-plan.md` M7-08).

#![allow(clippy::panic)]

mod support;

use std::time::{Duration, Instant};

use support::{
    Arg, BaseImage, LeakCheck, OsConfig, OsState, RunOutput, WasmProg, new_host, start_os, strs,
};
use wasmos_abi::signal::{SIG_IGN, SIGTERM};
use wasmos_abi::wire::KSigAction;
use wasmos_vm::{OsHandle, OsOutcome, SHUTDOWN_EXIT_CODE};

/// How long a test waits for an OS that should end well before it.
const PATIENCE: Duration = Duration::from_secs(30);

/// Waits for `handle`'s OS to end, within [`PATIENCE`], and checks that it let go of everything.
async fn wait_released(handle: OsHandle) -> RunOutput {
    let leak = LeakCheck::of(&handle);
    let out = tokio::time::timeout(PATIENCE, handle.wait())
        .await
        .unwrap_or_else(|_| panic!("the OS did not end within {PATIENCE:?}"));
    leak.assert_released();
    out
}

/// A process that runs until something stops it: `(loop (br 0))`.
fn spin_forever() -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(4);
    p.raw(&[0x03, 0x40, 0x0c, 0x00, 0x0b]);
    p.finish_raw()
}

/// A main process that ignores `SIGTERM` when `ignore`, then starts `/bin/spin` and sleeps for
/// an hour. Once there are two processes, the disposition is in place.
fn sleeper(ignore: bool) -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(4);
    if ignore {
        let act = KSigAction { handler: SIG_IGN, flags: 0, restorer: 0, mask: 0 };
        let act = p.data(&act.encode());
        let sig = Arg::I32(i32::from(SIGTERM));
        p.sys("SYS_rt_sigaction", &[sig, Arg::I64(act), Arg::I64(0), Arg::I64(8)]);
        p.drop_top();
    }
    let exe = p.cstr("/bin/spin");
    let argv = p.str_vec(&["/bin/spin"]);
    let env = p.str_vec(&[]);
    p.sys("SYS_spawn", &[Arg::I64(exe), Arg::I64(argv), Arg::I64(env), Arg::I64(0)]);
    p.drop_top();
    let mut ts = [0_u8; 16];
    ts[..8].copy_from_slice(&3600_i64.to_le_bytes());
    let ts = p.data(&ts);
    p.sys("SYS_nanosleep", &[Arg::I64(ts), Arg::I64(0)]);
    p.drop_top();
    p.finish()
}

/// An OS of two vCPUs whose command is [`sleeper`], with a spinning child.
fn config(ignore: bool, init: bool) -> OsConfig {
    let mut rootfs = BaseImage::new();
    rootfs.insert_file("/bin/app", 0o755, sleeper(ignore));
    rootfs.insert_file("/bin/spin", 0o755, spin_forever());
    OsConfig {
        rootfs,
        argv: strs(&["/bin/app"]),
        init,
        vcpus: 2,
        memory_max: 64 << 20,
        ..OsConfig::default()
    }
}

/// Starts `cfg` and returns once its main process has started its child.
async fn start_with_child(cfg: OsConfig) -> OsHandle {
    let handle = start_os(&new_host(), cfg).await;
    tokio::time::timeout(PATIENCE, async {
        while handle.process_vm_pids().len() < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the main process did not start its child"));
    assert_eq!(handle.state(), OsState::Running);
    handle
}

#[tokio::test]
async fn a_main_process_that_ignores_sigterm_is_killed_after_the_grace_period() {
    let grace = Duration::from_millis(400);
    let handle = start_with_child(config(true, false)).await;
    let began = Instant::now();
    handle.shutdown(grace);
    assert_eq!(handle.state(), OsState::ShuttingDown);
    // Still there halfway through: the signal was ignored and nothing was killed yet.
    tokio::time::sleep(grace / 2).await;
    assert_eq!(handle.process_vm_pids().len(), 2);
    assert_eq!(handle.state(), OsState::ShuttingDown);
    let out = wait_released(handle).await;
    assert!(began.elapsed() >= grace, "ended after {:?}, before the grace period", began.elapsed());
    assert_eq!(out.outcome, OsOutcome::Shutdown);
    assert_eq!(out.exit_code, SHUTDOWN_EXIT_CODE);
}

#[tokio::test]
async fn a_main_process_that_takes_sigterm_ends_with_it_before_the_grace_period() {
    let handle = start_with_child(config(false, false)).await;
    let out = tokio::time::timeout(PATIENCE, handle.stop(Duration::from_secs(3600)))
        .await
        .unwrap_or_else(|_| panic!("the OS waited for its grace period"));
    assert_eq!(out.outcome, OsOutcome::Signaled(SIGTERM));
    assert_eq!(out.exit_code, 143);
}

#[tokio::test]
async fn under_the_builtin_init_sigterm_reaches_the_command() {
    let handle = start_with_child(config(false, true)).await;
    let out = tokio::time::timeout(PATIENCE, handle.stop(Duration::from_secs(3600)))
        .await
        .unwrap_or_else(|_| panic!("the OS waited for its grace period"));
    assert_eq!(out.main_pid, 2);
    assert_eq!(out.outcome, OsOutcome::Signaled(SIGTERM));
}

#[tokio::test]
async fn kill_ends_the_grace_period_early_and_a_second_shutdown_changes_nothing() {
    let handle = start_with_child(config(true, false)).await;
    handle.shutdown(Duration::from_secs(3600));
    handle.shutdown(Duration::ZERO);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(handle.state(), OsState::ShuttingDown);
    assert_eq!(handle.process_vm_pids().len(), 2);
    handle.kill();
    let out = wait_released(handle).await;
    assert_eq!(out.outcome, OsOutcome::Shutdown);
}

#[tokio::test]
async fn an_os_shut_down_before_it_starts_ends_as_shutdown() {
    let os = new_host()
        .create_os(config(true, false))
        .unwrap_or_else(|e| panic!("create_os: {e}"));
    os.shutdown(Duration::from_secs(3600));
    let handle = os.start().await.unwrap_or_else(|e| panic!("start: {e}"));
    let out = wait_released(handle).await;
    assert_eq!(out.outcome, OsOutcome::Shutdown);
}

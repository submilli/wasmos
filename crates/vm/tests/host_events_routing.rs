//! M2-04 host-event routing integration tests and architecture guards: console input through
//! its stream and the console input task, resizes and signals as `Os` events
//! (`VmInputEvent::Resize`, `VmInputEvent::Signal`), out-of-lock `NetWakeQueue` readiness via
//! `net_wake_task`, and vCPU decoupling guards (`docs/arch.md` §4.6, §12.4; M7-06).

#![allow(clippy::panic)]

mod support;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use support::{
    Arg, BaseImage, Console, LeakCheck, OsConfig, VmInputEvent, WasmProg, WinSize, decode_i64s,
    linux, new_host, start_os, strs, test_runtime,
};
use wasmos_kernel::clock::{Clock, FakeClock};
use wasmos_kernel::signal::{SIGINT, SIGTERM};
use wasmos_vm::VmRunState;

fn timespec_bytes(secs: i64, nsecs: i64) -> [u8; 16] {
    let mut b = [0_u8; 16];
    b[0..8].copy_from_slice(&secs.to_le_bytes());
    b[8..16].copy_from_slice(&nsecs.to_le_bytes());
    b
}

#[test]
fn console_resize_direct_embedder_signals_and_channel_signals_route_through_kernel_lock() {
    let mut tty_app = WasmProg::new().with_mem_pages(4);
    let buf = tty_app.scratch(16);
    let ws_buf = tty_app.scratch(8);
    let ts_long = tty_app.data(&timespec_bytes(3600, 0));

    // Block on TTY read (woken by input through the console's stream), query `TIOCGWINSZ`, write
    // `buf[0..3]` + `ws_buf[0..4]`, then sleep 1 hour until `os.send_signal(SIGTERM)`.
    tty_app.sys("SYS_read", &[Arg::I32(0), Arg::I64(buf), Arg::I64(3)]);
    tty_app.drop_top();
    tty_app.sys(
        "SYS_ioctl",
        &[Arg::I32(0), Arg::U64(linux::TIOCGWINSZ), Arg::I64(ws_buf)],
    );
    tty_app.drop_top();
    tty_app.write_stdout(buf, 3);
    tty_app.write_stdout(ws_buf, 4);
    tty_app.sys("SYS_nanosleep", &[Arg::I64(ts_long), Arg::I64(0)]);
    tty_app.drop_top();

    let mut base = BaseImage::new();
    base.insert_file("/bin/tty_app", 0o755, tty_app.finish());

    let fake_clock = Arc::new(FakeClock::new(1_800_000_000));
    let host = new_host();
    let (in_tx, in_rx) = wasmos_vm::console_input();
    let cfg = OsConfig {
        rootfs: base,
        argv: strs(&["/bin/tty_app"]),
        memory_max: 64 << 20,
        clock: Arc::clone(&fake_clock) as Arc<dyn Clock>,
        console: Console { tty: true, raw: true, input: Some(in_rx), ..Console::default() },
        ..OsConfig::default()
    };

    let rt = test_runtime();
    let (out, leak) = rt.block_on(async {
        let handle = start_os(&host, cfg).await;
        let leak = LeakCheck::of(&handle);
        let os = Arc::clone(handle.os());
        let driver = tokio::spawn(async move {
            loop {
                let on_tty = os
                    .lock_kernel()
                    .map(|k| k.threads.get(&1).is_some_and(|t| t.is_waiting_on(&k.tty_wq)))
                    .unwrap_or(false);
                if on_tty && os.vm_run_state(1) == Some(VmRunState::Parked) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            // A resize is an event of the OS; console bytes go through the input stream.
            os.send_event(VmInputEvent::Resize(WinSize {
                rows: 40,
                cols: 120,
                xpixel: 0,
                ypixel: 0,
            }))
            .unwrap_or_else(|e| panic!("resize: {e}"));
            loop {
                let resized = os
                    .lock_kernel()
                    .map(|k| k.tty.winsize.rows == 40 && k.tty.winsize.cols == 120)
                    .unwrap_or(false);
                if resized {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            assert_eq!(in_tx.try_write(b"hi\n"), Ok(3));

            loop {
                let sleeping = os
                    .lock_kernel()
                    .map(|k| k.timers.len() == 1)
                    .unwrap_or(false);
                if sleeping && os.vm_run_state(1) == Some(VmRunState::Parked) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            assert!(os.send_signal(SIGTERM).unwrap_or(false));
            drop(in_tx);
        });
        let res = handle.wait().await.unless_faulted().unwrap_or_else(|e| panic!("wait: {e}"));
        driver.await.unwrap_or_else(|e| panic!("driver: {e}"));
        (res, leak)
    });

    assert_eq!(out.exit_code, 128 + i32::from(SIGTERM));
    let mut expected_tail = Vec::from(&b"hi\r\n"[..]);
    expected_tail.extend_from_slice(&40_u16.to_le_bytes());
    expected_tail.extend_from_slice(&120_u16.to_le_bytes());
    assert!(
        out.stdout.ends_with(&expected_tail),
        "expected stdout ending with {expected_tail:?}, got {:?}",
        out.stdout
    );
    leak.assert_released();

    // `VmInputEvent::Signal(SIGINT)` sent as an event ends a blocked guest, whose input writer
    // keeps it from being deadlocked meanwhile.
    let mut sig_prog = WasmProg::new().with_mem_pages(4);
    let ts_hr = sig_prog.data(&timespec_bytes(3600, 0));
    sig_prog.sys("SYS_nanosleep", &[Arg::I64(ts_hr), Arg::I64(0)]);
    sig_prog.drop_top();
    let mut base2 = BaseImage::new();
    base2.insert_file("/bin/sig_sleep", 0o755, sig_prog.finish());
    let (sig_tx, sig_rx) = wasmos_vm::console_input();
    let cfg2 = OsConfig {
        rootfs: base2,
        argv: strs(&["/bin/sig_sleep"]),
        memory_max: 64 << 20,
        clock: Arc::clone(&fake_clock) as Arc<dyn Clock>,
        console: Console { input: Some(sig_rx), ..Console::default() },
        ..OsConfig::default()
    };
    let (out2, leak2) = rt.block_on(async {
        let handle = start_os(&host, cfg2).await;
        let leak = LeakCheck::of(&handle);
        let os = Arc::clone(handle.os());
        let driver = tokio::spawn(async move {
            loop {
                let sleeping = os.lock_kernel().map(|k| k.timers.len() == 1).unwrap_or(false);
                if sleeping && os.vm_run_state(1) == Some(VmRunState::Parked) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            os.send_event(VmInputEvent::Signal(SIGINT)).unwrap_or_else(|e| panic!("signal: {e}"));
            drop(sig_tx);
        });
        let res = handle.wait().await.unless_faulted().unwrap_or_else(|e| panic!("wait: {e}"));
        driver.await.unwrap_or_else(|e| panic!("driver: {e}"));
        (res, leak)
    });
    assert_eq!(out2.exit_code, 128 + i32::from(SIGINT));
    leak2.assert_released();
}

#[test]
fn out_of_lock_net_wake_queue_event_wakes_epoll_waiter_through_net_wake_task() {
    let mut efd_app = WasmProg::new().with_mem_pages(4);
    let ep_ev = efd_app.scratch(16);
    let ep_out = efd_app.scratch(16);
    efd_app.sys("SYS_eventfd2", &[Arg::I32(0), Arg::I32(0)]);
    let efd = efd_app.local_i64();
    efd_app.local_set(efd);
    efd_app.sys("SYS_epoll_create1", &[Arg::I32(0)]);
    let epfd = efd_app.local_i64();
    efd_app.local_set(epfd);
    // `EpollEvent(16) { 0 => events: u32, 8 => data: u64 }`
    efd_app.store_i32_at(ep_ev, i32::try_from(linux::POLLIN).unwrap_or(1));
    efd_app.store_i64_at(ep_ev + 8, 0x1234);
    efd_app.sys(
        "SYS_epoll_ctl",
        &[
            Arg::WrapLocalI64(epfd),
            Arg::I32(linux::EPOLL_CTL_ADD),
            Arg::WrapLocalI64(efd),
            Arg::I64(ep_ev),
        ],
    );
    efd_app.drop_top();
    let _ = efd_app.record_sys(
        "SYS_epoll_pwait",
        &[
            Arg::WrapLocalI64(epfd),
            Arg::I64(ep_out),
            Arg::I32(1),
            Arg::I32(-1),
            Arg::I64(0),
            Arg::I64(8),
        ],
    );
    efd_app.write_stdout(ep_out + 8, 8);

    let mut base = BaseImage::new();
    base.insert_file("/bin/efd_wait", 0o755, efd_app.finish());
    let (_keep_tx, keep_rx) = wasmos_vm::console_input();
    let cfg = OsConfig {
        rootfs: base,
        argv: strs(&["/bin/efd_wait"]),
        memory_max: 64 << 20,
        console: Console { input: Some(keep_rx), ..Console::default() },
        ..OsConfig::default()
    };

    let (out, leak) = test_runtime().block_on(async {
        let handle = start_os(&new_host(), cfg).await;
        let leak = LeakCheck::of(&handle);
        let os = Arc::clone(handle.os());
        let driver = tokio::spawn(async move {
            loop {
                let waiting = os
                    .lock_kernel()
                    .map(|k| k.net.epolls.values().any(|ep| ep.wq.waiter_count() == 1))
                    .unwrap_or(false);
                if waiting && os.vm_run_state(1) == Some(VmRunState::Parked) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            // Mark eventfd readable under lock WITHOUT waking waiters, unlock, then push
            // readiness out-of-lock via `WaitQueue::notify` -> `NetWakeQueue` -> `net_wake_task`.
            let efd_wq = {
                let mut k = os.lock_kernel().unwrap_or_else(|e| panic!("{e}"));
                let efd_state = k
                    .net
                    .eventfds
                    .get_mut(&1)
                    .unwrap_or_else(|| panic!("missing eventfd 1"));
                efd_state.counter = 1;
                efd_state.wq.clone()
            };
            assert_eq!(os.vm_run_state(1), Some(VmRunState::Parked));
            efd_wq.notify(linux::POLLIN);
        });
        let res = handle.wait().await.unless_faulted().unwrap_or_else(|e| panic!("wait: {e}"));
        driver.await.unwrap_or_else(|e| panic!("driver: {e}"));
        (res, leak)
    });

    assert_eq!(out.exit_code, 0);
    assert_eq!(decode_i64s(&out.stdout), vec![1, 0x1234]);
    leak.assert_released();
}

#[test]
fn m2_04_timer_heap_and_host_event_tasks_are_decoupled_from_vcpu_loop() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap_or_else(|| panic!("workspace root"))
        .to_path_buf();

    let state_rs = fs::read_to_string(root.join("crates/kernel/src/state.rs"))
        .unwrap_or_else(|e| panic!("read state.rs: {e}"));
    assert!(
        state_rs.contains("pub timers: TimerHeap,") && !state_rs.contains("timer_waiters"),
        "KernelState must own `timers: TimerHeap` (M2-04)"
    );

    for rel in ["crates/vm/src/run_queue.rs", "crates/vm/src/scheduler.rs"] {
        let src = fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        for forbidden in [
            "tokio::time::sleep",
            "input_rx",
            "wait_for_wakeup",
            "drain_events_and_try_pop",
            "handoff_pollers",
        ] {
            assert!(
                !src.contains(forbidden),
                "{rel} must not contain `{forbidden}`; timers and host events belong in `crates/vm/src/events.rs` (M2-04)"
            );
        }
    }

    let events_rs = fs::read_to_string(root.join("crates/vm/src/events.rs"))
        .unwrap_or_else(|e| panic!("read events.rs: {e}"));
    for required in [
        "pub(crate) async fn timer_task(",
        "pub(crate) async fn net_wake_task(",
        "pub(crate) async fn console_input_task(",
        "pub(crate) fn spawn_os_event_tasks(",
        "pub fn send_event(",
        "pub fn resize_console(",
        "pub fn send_signal(",
    ] {
        assert!(
            events_rs.contains(required),
            "crates/vm/src/events.rs must define `{required}` (M2-04)"
        );
    }
}

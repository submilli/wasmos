//! M2-04 host-event routing integration tests and architecture guards: console input/resize/EOF,
//! direct `Os` embedder signals, `VmInputEvent::Signal`, out-of-lock `NetWakeQueue` readiness via
//! `net_wake_task`, and vCPU decoupling guards (`docs/arch.md` §4.6, §12.4).

#![allow(clippy::panic)]

mod support;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use support::{
    Arg, BaseImage, NetworkConfig, VmInputEvent, VmRunConfig, WasmOs, WasmProg, WinSize,
    decode_i64s, linux,
};
use tokio::sync::mpsc;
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

    // Block on TTY read (woken by `os.send_console_input`), query `TIOCGWINSZ`, write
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
    let wasm_os = Arc::new(
        WasmOs::new(64 << 20)
            .unwrap_or_else(|e| panic!("WasmOs::new: {e}"))
            .with_clock(Arc::clone(&fake_clock) as Arc<dyn Clock>),
    );
    let (in_tx, in_rx) = mpsc::unbounded_channel::<VmInputEvent>();
    let cfg = VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec!["/bin/tty_app".to_string()],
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
    let out = rt.block_on(async {
        let driver = tokio::spawn(async move {
            let os = loop {
                if let Some(os) = obs_os.active_os() {
                    let on_tty = os
                        .lock_kernel()
                        .map(|k| k.threads.get(&1).is_some_and(|t| t.is_waiting_on(&k.tty_wq)))
                        .unwrap_or(false);
                    if on_tty && os.vm_run_state(1) == Some(VmRunState::Parked) {
                        break os;
                    }
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            };
            // Route resize via `console_event_task` and console bytes via `Os::send_console_input`.
            let _ = in_tx.send(VmInputEvent::Resize(WinSize {
                rows: 40,
                cols: 120,
                xpixel: 0,
                ypixel: 0,
            }));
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
            os.send_console_input(b"hi\n")
                .unwrap_or_else(|e| panic!("send_console_input: {e}"));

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
        let res = wasm_os
            .run_vm(cfg, Some(in_rx), None)
            .await
            .unwrap_or_else(|e| panic!("run_vm: {e}"));
        driver.await.unwrap_or_else(|e| panic!("driver: {e}"));
        res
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
    assert!(wasm_os.active_os().is_none());
    assert_eq!(wasm_os.budget().used(), 0);

    // `VmInputEvent::Signal(SIGINT)` delivered through `console_event_task` ends a blocked guest.
    let mut sig_prog = WasmProg::new().with_mem_pages(4);
    let ts_hr = sig_prog.data(&timespec_bytes(3600, 0));
    sig_prog.sys("SYS_nanosleep", &[Arg::I64(ts_hr), Arg::I64(0)]);
    sig_prog.drop_top();
    let mut base2 = BaseImage::new();
    base2.insert_file("/bin/sig_sleep", 0o755, sig_prog.finish());
    let wasm_os2 = Arc::new(
        WasmOs::new(64 << 20)
            .unwrap_or_else(|e| panic!("WasmOs::new: {e}"))
            .with_clock(Arc::clone(&fake_clock) as Arc<dyn Clock>),
    );
    let (sig_tx, sig_rx) = mpsc::unbounded_channel::<VmInputEvent>();
    let cfg2 = VmRunConfig {
        base_image: base2,
        binds: Vec::new(),
        argv: vec!["/bin/sig_sleep".to_string()],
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
            loop {
                if let Some(os) = obs2.active_os() {
                    let sleeping = os.lock_kernel().map(|k| k.timers.len() == 1).unwrap_or(false);
                    if sleeping && os.vm_run_state(1) == Some(VmRunState::Parked) {
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            let _ = sig_tx.send(VmInputEvent::Signal(SIGINT));
        });
        let res = wasm_os2
            .run_vm(cfg2, Some(sig_rx), None)
            .await
            .unwrap_or_else(|e| panic!("run_vm: {e}"));
        driver.await.unwrap_or_else(|e| panic!("driver: {e}"));
        res
    });
    assert_eq!(out2.exit_code, 128 + i32::from(SIGINT));
    assert!(wasm_os2.active_os().is_none());
    assert_eq!(wasm_os2.budget().used(), 0);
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
    let wasm_os = Arc::new(WasmOs::new(64 << 20).unwrap_or_else(|e| panic!("WasmOs::new: {e}")));
    let (_keep_tx, keep_rx) = mpsc::unbounded_channel::<VmInputEvent>();
    let cfg = VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec!["/bin/efd_wait".to_string()],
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
    let out = rt.block_on(async {
        let driver = tokio::spawn(async move {
            let os = loop {
                if let Some(os) = obs.active_os() {
                    let waiting = os
                        .lock_kernel()
                        .map(|k| k.net.epolls.values().any(|ep| ep.wq.waiter_count() == 1))
                        .unwrap_or(false);
                    if waiting && os.vm_run_state(1) == Some(VmRunState::Parked) {
                        break os;
                    }
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            };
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
        let res = wasm_os
            .run_vm(cfg, Some(keep_rx), None)
            .await
            .unwrap_or_else(|e| panic!("run_vm: {e}"));
        driver.await.unwrap_or_else(|e| panic!("driver: {e}"));
        res
    });

    assert_eq!(out.exit_code, 0);
    assert_eq!(decode_i64s(&out.stdout), vec![1, 0x1234]);
    assert!(wasm_os.active_os().is_none());
    assert_eq!(wasm_os.budget().used(), 0);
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
        "pub(crate) async fn console_event_task(",
        "pub(crate) fn spawn_os_event_tasks(",
        "pub fn send_console_input(",
        "pub fn resize_console(",
        "pub fn send_signal(",
    ] {
        assert!(
            events_rs.contains(required),
            "crates/vm/src/events.rs must define `{required}` (M2-04)"
        );
    }
}

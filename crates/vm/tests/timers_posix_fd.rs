//! End-to-end VM integration tests for M5-04 POSIX timers (`SIGEV_SIGNAL`, `SIGEV_THREAD_ID`,
//! overrun coalescing) and `timerfd` (`epoll_pwait`, blocking `read`, periodic ticks, `dup`)
//! (`docs/arch-plan.md` M5-04).

#![allow(clippy::panic)]

mod support;

use std::sync::Arc;
use std::time::Duration;

use support::{
    Arg, BaseImage, NetworkConfig, VmRunConfig, WasmOs, WasmProg, WinSize, decode_i64s, linux,
    push_sleb, push_uleb,
};
use wasmos_abi::signal::{SI_TIMER, SIG_BLOCK, SIGRTMIN};
use wasmos_abi::wire::{EpollEvent, ITimerSpec, SigEvent, Timespec};
use wasmos_kernel::clock::{Clock, FakeClock};

const THREAD_FLAGS: u64 = linux::CLONE_VM
    | linux::CLONE_FS
    | linux::CLONE_FILES
    | linux::CLONE_SIGHAND
    | linux::CLONE_THREAD
    | linux::CLONE_CHILD_SETTID
    | linux::CLONE_CHILD_CLEARTID;

fn emit_i32(b: &mut Vec<u8>, v: i32) {
    b.push(0x41);
    push_sleb(b, i64::from(v));
}

fn emit_i64(b: &mut Vec<u8>, v: i64) {
    b.push(0x42);
    push_sleb(b, v);
}

fn emit_call(b: &mut Vec<u8>, idx: u32) {
    b.push(0x10);
    push_uleb(b, u64::from(idx));
}

fn sig_bit(sig: u8) -> u64 {
    1_u64.checked_shl(u32::from(sig.saturating_sub(1))).unwrap_or(0)
}

fn run_with_fake_clock(
    base: BaseImage,
    argv0: &str,
    vcpus: usize,
    driver_fn: impl FnOnce(Arc<WasmOs>, Arc<FakeClock>) + Send + 'static,
) -> support::RunOutput {
    let clk = Arc::new(FakeClock::default());
    let wasm_os = Arc::new(
        WasmOs::new(64 << 20)
            .unwrap_or_else(|e| panic!("WasmOs::new: {e:?}"))
            .with_vcpus(vcpus)
            .with_clock(Arc::clone(&clk) as Arc<dyn Clock>),
    );
    let cfg = VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec![argv0.to_string()],
        env: Vec::new(),
        workdir: "/".to_string(),
        interactive_tty: false,
        raw_host_tty: false,
        initial_winsize: WinSize::default(),
        initial_stdin: Vec::new(),
        network: NetworkConfig::default(),
    };
    let os_drv = Arc::clone(&wasm_os);
    let clk_drv = Arc::clone(&clk);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("tokio rt: {e}"));
    let out = rt.block_on(async {
        let driver = tokio::task::spawn_blocking(move || driver_fn(os_drv, clk_drv));
        let res = wasm_os
            .run_vm(cfg, None, None)
            .await
            .unwrap_or_else(|e| panic!("run_vm: {e:?}"));
        driver.await.unwrap_or_else(|e| panic!("driver: {e}"));
        res
    });
    assert_eq!(wasm_os.budget().used(), 0, "OS memory budget leaked");
    out
}

#[test]
fn posix_timers_overrun_and_sigev_thread_id_with_fake_clock() {
    let mut p = WasmProg::new().with_kernel_block();
    let rt_sig = SIGRTMIN;
    let th_sig = SIGRTMIN.saturating_add(1);
    let mask_all = sig_bit(rt_sig) | sig_bit(th_sig);
    let mask_all_ptr = p.data(&mask_all.to_le_bytes());
    let mask_th_ptr = p.data(&sig_bit(th_sig).to_le_bytes());
    let mask_rt_ptr = p.data(&sig_bit(rt_sig).to_le_bytes());
    let th_info = p.scratch(128);
    let main_info = p.scratch(128);
    let boot = p.scratch(32);
    let ctid = p.scratch(16);
    let th_stack = p.scratch(16_384);
    let pipe_fds = p.scratch(16);
    let ready_b = p.data(b"R");
    let done_b = p.data(b"D");
    let rbuf = p.scratch(8);
    let tid0_slot = p.scratch(8);
    let tid1_slot = p.scratch(8);
    let sev0_ptr = p.data(&SigEvent {
        sigev_value: 0x1234_5678,
        sigev_signo: i32::from(rt_sig),
        sigev_notify: linux::SIGEV_SIGNAL,
        sigev_notify_thread_id: 0,
    }.encode());
    let sev1_ptr = p.scratch(SigEvent::BYTES);
    let periodic = p.data(&ITimerSpec {
        it_interval: Timespec { secs: 0, nsecs: 100_000_000 },
        it_value: Timespec { secs: 0, nsecs: 100_000_000 },
    }.encode());
    let oneshot_th = p.data(&ITimerSpec {
        it_interval: Timespec::default(),
        it_value: Timespec { secs: 0, nsecs: 50_000_000 },
    }.encode());
    let sleep350 = p.data(&Timespec { secs: 0, nsecs: 350_000_000 }.encode());

    let f_write = p.import_sys("SYS_write");
    let f_sigwait = p.import_sys("SYS_rt_sigtimedwait");
    let f_exit = p.import_sys("SYS_exit");
    let _ = p.import_sys("SYS_thread_clone");

    // Worker thread: signals ready on pipe fd 4, waits for `SIGEV_THREAD_ID` signal `th_sig`,
    // writes `si_value` to stdout, notifies main on pipe fd 4, exits.
    let mut th = Vec::new();
    emit_i32(&mut th, 4);
    emit_i64(&mut th, ready_b);
    emit_i64(&mut th, 1);
    emit_call(&mut th, f_write);
    th.push(0x1a);
    emit_i64(&mut th, mask_th_ptr);
    emit_i64(&mut th, th_info);
    emit_i64(&mut th, 0);
    emit_i64(&mut th, 8);
    emit_call(&mut th, f_sigwait);
    th.push(0x1a);
    emit_i32(&mut th, 1);
    emit_i64(&mut th, th_info.saturating_add(24));
    emit_i64(&mut th, 8);
    emit_call(&mut th, f_write);
    th.push(0x1a);
    emit_i32(&mut th, 4);
    emit_i64(&mut th, done_b);
    emit_i64(&mut th, 1);
    emit_call(&mut th, f_write);
    th.push(0x1a);
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_exit);
    th.push(0x1a);
    let _ = p.add_exported_func("__submilli_thread_start", &[0x7e], &[], &[], th);

    p.sys("SYS_rt_sigprocmask", &[Arg::I32(SIG_BLOCK), Arg::I64(mask_all_ptr), Arg::I64(0), Arg::I64(8)]);
    p.drop_top();
    p.sys("SYS_pipe2", &[Arg::I64(pipe_fds), Arg::I32(0)]);
    p.drop_top();
    let worker_tid = p.local_i64();
    p.sys(
        "SYS_thread_clone",
        &[
            Arg::U64(THREAD_FLAGS),
            Arg::I64(th_stack.saturating_add(16_384)),
            Arg::I64(ctid),
            Arg::I64(boot),
            Arg::I64(ctid),
        ],
    );
    p.local_set(worker_tid);
    p.sys("SYS_read", &[Arg::I32(3), Arg::I64(rbuf), Arg::I64(1)]);
    p.drop_top();

    // Build `sev1` (`SIGEV_THREAD_ID` -> `worker_tid`).
    p.store_i64_at(sev1_ptr, 0xabcd_0001);
    p.store_i32_at(sev1_ptr.saturating_add(8), i32::from(th_sig));
    p.store_i32_at(sev1_ptr.saturating_add(12), linux::SIGEV_THREAD_ID);
    p.i64_const(sev1_ptr.saturating_add(16));
    p.local_get(worker_tid);
    p.raw(&[0xa7, 0x36, 0x02, 0x00]); // i32.wrap_i64; i32.store

    p.sys("SYS_timer_create", &[Arg::I32(linux::CLOCK_MONOTONIC), Arg::I64(sev0_ptr), Arg::I64(tid0_slot)]);
    p.drop_top();
    p.sys("SYS_timer_create", &[Arg::I32(linux::CLOCK_MONOTONIC), Arg::I64(sev1_ptr), Arg::I64(tid1_slot)]);
    p.drop_top();
    p.sys("SYS_timer_settime", &[Arg::I64(0), Arg::I32(0), Arg::I64(periodic), Arg::I64(0)]);
    p.drop_top();
    p.sys("SYS_timer_settime", &[Arg::I64(1), Arg::I32(0), Arg::I64(oneshot_th), Arg::I64(0)]);
    p.drop_top();

    p.sys("SYS_read", &[Arg::I32(3), Arg::I64(rbuf), Arg::I64(1)]);
    p.drop_top();
    p.sys("SYS_nanosleep", &[Arg::I64(sleep350), Arg::I64(0)]);
    p.drop_top();
    let _ = p.record_sys(
        "SYS_rt_sigtimedwait",
        &[Arg::I64(mask_rt_ptr), Arg::I64(main_info), Arg::I64(0), Arg::I64(8)],
    );
    let _ = p.record_sys("SYS_timer_getoverrun", &[Arg::I64(0)]);
    let tmp = p.scratch(8);
    for off in [8_i64, 20] {
        p.i64_const(tmp);
        p.load_i32_sext_at(main_info.saturating_add(off));
        p.raw(&[0x37, 0x03, 0x00]);
        p.write_stdout(tmp, 8);
    }
    p.write_stdout(main_info.saturating_add(24), 8);
    p.sys("SYS_timer_delete", &[Arg::I64(0)]);
    p.drop_top();
    p.sys("SYS_timer_delete", &[Arg::I64(1)]);
    p.drop_top();

    let mut base = BaseImage::new();
    base.insert_file("/bin/posix", 0o755, p.finish());

    let out = run_with_fake_clock(base, "/bin/posix", 2, |wasm_os, clk| {
        for _ in 0..4_000 {
            if let Some(os) = wasm_os.active_os() {
                if os.lock_kernel().is_ok_and(|k| k.timers.len() >= 2) {
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        clk.advance(Duration::from_millis(50));
        for _ in 0..4_000 {
            if let Some(os) = wasm_os.active_os() {
                if os.lock_kernel().is_ok_and(|k| {
                    k.threads.get(&1).is_some_and(|t| t.wait_deadline().is_some())
                }) {
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        clk.advance(Duration::from_millis(350));
    });

    assert_eq!(out.exit_code, 0);
    assert_eq!(
        decode_i64s(&out.stdout),
        vec![
            0xabcd_0001,
            i64::from(rt_sig),
            3,
            i64::from(SI_TIMER),
            3,
            0x1234_5678,
        ]
    );
}

#[test]
fn timerfd_blocking_read_epoll_periodic_and_dup_with_fake_clock() {
    let mut p = WasmProg::new().with_kernel_block();
    let ev_in = p.data(&EpollEvent { events: linux::POLLIN, data: 0x9999 }.encode());
    let ev_out = p.scratch(16);
    let spec = p.data(&ITimerSpec {
        it_interval: Timespec { secs: 0, nsecs: 200_000_000 },
        it_value: Timespec { secs: 0, nsecs: 500_000_000 },
    }.encode());
    let cur_spec = p.scratch(32);
    let zero_spec = p.data(&ITimerSpec::default().encode());
    let rbuf = p.scratch(8);

    let tfd = p.local_i64();
    p.sys("SYS_timerfd_create", &[Arg::I32(linux::CLOCK_MONOTONIC), Arg::I32(linux::TFD_CLOEXEC)]);
    p.local_set(tfd);
    let epfd = p.local_i64();
    p.sys("SYS_epoll_create1", &[Arg::I32(linux::O_CLOEXEC)]);
    p.local_set(epfd);
    p.sys(
        "SYS_epoll_ctl",
        &[Arg::WrapLocalI64(epfd), Arg::I32(linux::EPOLL_CTL_ADD), Arg::WrapLocalI64(tfd), Arg::I64(ev_in)],
    );
    p.drop_top();
    p.sys("SYS_timerfd_settime", &[Arg::WrapLocalI64(tfd), Arg::I32(0), Arg::I64(spec), Arg::I64(0)]);
    p.drop_top();

    let _ = p.record_sys(
        "SYS_epoll_pwait",
        &[Arg::WrapLocalI64(epfd), Arg::I64(ev_out), Arg::I32(1), Arg::I32(-1), Arg::I64(0), Arg::I64(8)],
    );
    p.write_stdout(ev_out.saturating_add(8), 8);
    let _ = p.record_sys("SYS_read", &[Arg::WrapLocalI64(tfd), Arg::I64(rbuf), Arg::I64(8)]);
    p.write_stdout(rbuf, 8);

    let _ = p.record_sys("SYS_read", &[Arg::WrapLocalI64(tfd), Arg::I64(rbuf), Arg::I64(8)]);
    p.write_stdout(rbuf, 8);
    p.sys("SYS_timerfd_gettime", &[Arg::WrapLocalI64(tfd), Arg::I64(cur_spec)]);
    p.drop_top();
    p.write_stdout(cur_spec.saturating_add(24), 8);

    let dup_fd = p.local_i64();
    p.sys("SYS_dup", &[Arg::WrapLocalI64(tfd)]);
    p.local_set(dup_fd);
    p.sys("SYS_timerfd_settime", &[Arg::WrapLocalI64(dup_fd), Arg::I32(0), Arg::I64(zero_spec), Arg::I64(0)]);
    p.drop_top();
    p.sys("SYS_timerfd_gettime", &[Arg::WrapLocalI64(tfd), Arg::I64(cur_spec)]);
    p.drop_top();
    p.write_stdout(cur_spec.saturating_add(24), 8);

    let mut base = BaseImage::new();
    base.insert_file("/bin/tfd", 0o755, p.finish());

    let out = run_with_fake_clock(base, "/bin/tfd", 1, |wasm_os, clk| {
        for _ in 0..4_000 {
            if let Some(os) = wasm_os.active_os() {
                if os.lock_kernel().is_ok_and(|k| {
                    k.timers.len() == 1
                        && k.threads
                            .get(&1)
                            .is_some_and(|t| t.state == wasmos_kernel::sched::ThreadState::Blocked)
                }) {
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        clk.advance(Duration::from_millis(500));
        for _ in 0..4_000 {
            if let Some(os) = wasm_os.active_os() {
                if os.lock_kernel().is_ok_and(|k| {
                    k.stdout_buf.len() >= 32
                        && k.timers.len() == 1
                        && k.threads
                            .get(&1)
                            .is_some_and(|t| t.state == wasmos_kernel::sched::ThreadState::Blocked)
                }) {
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        clk.advance(Duration::from_millis(650));
    });

    assert_eq!(out.exit_code, 0);
    assert_eq!(
        decode_i64s(&out.stdout),
        vec![1, 0x9999, 8, 1, 8, 3, 150_000_000, 0]
    );
}

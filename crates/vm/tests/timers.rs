//! End-to-end VM integration tests for M5-04: `alarm(1)` delivering `SIGALRM` (default and caught),
//! periodic `setitimer` (`ITIMER_REAL`, `ITIMER_VIRTUAL`, `ITIMER_PROF`), `execve` preservation vs.
//! POSIX timer deletion, and `fork` non-inheritance (`docs/arch-plan.md` M5-04).

#![allow(clippy::panic)]

mod support;

use std::sync::Arc;
use std::time::{Duration, Instant};

use support::{
    Arg, BaseImage, Errno, NetworkConfig, TargetHeader, VmRunConfig, WasmOs, WasmProg, WinSize,
    decode_i64s, linux, push_sleb, push_uleb,
};
use wasmos_abi::signal::{
    SA_SIGINFO, SI_KERNEL, SIG_BLOCK, SIGALRM, SIGPROF, SIGVTALRM, SigFrame,
};
use wasmos_abi::wire::{ITimerSpec, ITimerVal, KSigAction, Timespec, Timeval};
use wasmos_kernel::clock::{Clock, FakeClock};
use wasmos_vm::OsOutcome;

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

fn run_cfg(base: BaseImage, argv0: &str) -> VmRunConfig {
    VmRunConfig {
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
    }
}

/// Adds `__submilli_signal_poll` that calls `SYS_sigdeliver`, logs `(count, signo, si_code)` at
/// `log_base`, and returns via `SYS_rt_sigreturn`.
fn add_recording_signal_poll(p: &mut WasmProg, log_base: i64) {
    let f_deliver = p.import_sys("SYS_sigdeliver");
    let f_sigret = p.import_sys("SYS_rt_sigreturn");
    let mut b = Vec::new();
    b.extend_from_slice(&[0x03, 0x40, 0x23, 0x00]); // loop { global.get __sp
    emit_call(&mut b, f_deliver);
    b.extend_from_slice(&[0x22, 0x00, 0x50, 0x04, 0x40, 0x0f, 0x0b]); // tee 0; if eqz return
    emit_i64(&mut b, log_base);
    emit_i64(&mut b, log_base);
    b.extend_from_slice(&[0x29, 0x03, 0x00, 0x42, 0x01, 0x7c, 0x37, 0x03, 0x00]);
    emit_i64(&mut b, log_base.saturating_add(8));
    b.extend_from_slice(&[0x20, 0x00]);
    emit_i64(&mut b, i64::try_from(SigFrame::SIGNO_OFFSET).unwrap_or(12));
    b.extend_from_slice(&[0x7c, 0x28, 0x02, 0x00, 0xac, 0x37, 0x03, 0x00]);
    emit_i64(&mut b, log_base.saturating_add(16));
    b.extend_from_slice(&[0x20, 0x00]);
    emit_i64(&mut b, i64::try_from(SigFrame::INFO_OFFSET.saturating_add(8)).unwrap_or(40));
    b.extend_from_slice(&[0x7c, 0x28, 0x02, 0x00, 0xac, 0x37, 0x03, 0x00]);
    b.extend_from_slice(&[0x20, 0x00]);
    emit_call(&mut b, f_sigret);
    b.extend_from_slice(&[0x1a, 0x0c, 0x00, 0x0b]);
    let _ = p.add_exported_func("__submilli_signal_poll", &[], &[], &[(1, 0x7e)], b);
}

fn run_host_clock(base: BaseImage, argv0: &str) -> support::RunOutput {
    let os = WasmOs::new(64 << 20).unwrap_or_else(|e| panic!("WasmOs::new: {e:?}"));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("tokio rt: {e}"));
    let out = rt
        .block_on(os.run_vm(run_cfg(base, argv0), None, None))
        .unwrap_or_else(|e| panic!("run_vm: {e:?}"));
    assert_eq!(os.budget().used(), 0, "OS memory budget leaked");
    out
}

fn run_with_fake_clock(
    base: BaseImage,
    argv0: &str,
    driver_fn: impl FnOnce(Arc<WasmOs>, Arc<FakeClock>) + Send + 'static,
) -> support::RunOutput {
    let clk = Arc::new(FakeClock::default());
    let wasm_os = Arc::new(
        WasmOs::new(64 << 20)
            .unwrap_or_else(|e| panic!("WasmOs::new: {e:?}"))
            .with_clock(Arc::clone(&clk) as Arc<dyn Clock>),
    );
    let os_drv = Arc::clone(&wasm_os);
    let clk_drv = Arc::clone(&clk);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("tokio rt: {e}"));
    let out = rt.block_on(async {
        let driver = tokio::task::spawn_blocking(move || driver_fn(os_drv, clk_drv));
        let res = wasm_os
            .run_vm(run_cfg(base, argv0), None, None)
            .await
            .unwrap_or_else(|e| panic!("run_vm: {e:?}"));
        driver.await.unwrap_or_else(|e| panic!("driver: {e}"));
        res
    });
    assert_eq!(wasm_os.budget().used(), 0, "OS memory budget leaked");
    out
}

#[test]
fn alarm_1_delivers_sigalrm_default_and_caught_on_host_clock() {
    // Part A: `alarm(1)` (`SYS_setitimer(ITIMER_REAL, {0, {1, 0}}, 0)`) with `SIG_DFL` terminates
    // a sleeping process with `SIGALRM` (~1s, not 10s).
    let mut p_dfl = WasmProg::new().with_kernel_block();
    let alarm1 = p_dfl.data(&ITimerVal {
        it_interval: Timeval::default(),
        it_value: Timeval { secs: 1, usecs: 0 },
    }.encode());
    let sleep10 = p_dfl.data(&Timespec { secs: 10, nsecs: 0 }.encode());
    p_dfl.sys("SYS_setitimer", &[Arg::I32(linux::ITIMER_REAL), Arg::I64(alarm1), Arg::I64(0)]);
    p_dfl.drop_top();
    p_dfl.sys("SYS_nanosleep", &[Arg::I64(sleep10), Arg::I64(0)]);
    p_dfl.drop_top();
    let mut base_dfl = BaseImage::new();
    base_dfl.insert_file("/bin/alarm_dfl", 0o755, p_dfl.finish());

    let t0 = Instant::now();
    let out_dfl = run_host_clock(base_dfl, "/bin/alarm_dfl");
    let elapsed_dfl = t0.elapsed();
    assert_eq!(out_dfl.exit_code, 128 + i32::from(SIGALRM));
    assert_eq!(out_dfl.outcome, OsOutcome::Signaled(SIGALRM));
    assert!(elapsed_dfl < Duration::from_secs(5), "alarm(1) took too long: {elapsed_dfl:?}");

    // Part B: `alarm(1)` with a caught `SIGALRM` handler interrupts a pure Wasm spin loop via
    // engine safepoint, records `(SIGALRM, SI_KERNEL)`, and exits 0.
    let mut p_catch = WasmProg::new().with_kernel_block();
    let log_base = p_catch.scratch(32);
    add_recording_signal_poll(&mut p_catch, log_base);
    let act = p_catch.data(&KSigAction {
        handler: 2,
        flags: SA_SIGINFO,
        restorer: 0,
        mask: 0,
    }.encode());
    let alarm1 = p_catch.data(&ITimerVal {
        it_interval: Timeval::default(),
        it_value: Timeval { secs: 1, usecs: 0 },
    }.encode());
    p_catch.sys(
        "SYS_rt_sigaction",
        &[Arg::I32(i32::from(SIGALRM)), Arg::I64(act), Arg::I64(0), Arg::I64(8)],
    );
    p_catch.drop_top();
    p_catch.sys("SYS_setitimer", &[Arg::I32(linux::ITIMER_REAL), Arg::I64(alarm1), Arg::I64(0)]);
    p_catch.drop_top();
    let mut spin = vec![0x03, 0x40];
    emit_i64(&mut spin, log_base);
    spin.extend_from_slice(&[0x29, 0x03, 0x00, 0x50, 0x0d, 0x00, 0x0b]);
    p_catch.raw(&spin);
    p_catch.write_stdout(log_base, 24);
    let mut base_catch = BaseImage::new();
    base_catch.insert_file("/bin/alarm_catch", 0o755, p_catch.finish());

    let t1 = Instant::now();
    let out_catch = run_host_clock(base_catch, "/bin/alarm_catch");
    let elapsed_catch = t1.elapsed();
    assert_eq!(out_catch.exit_code, 0);
    assert_eq!(decode_i64s(&out_catch.stdout), vec![1, i64::from(SIGALRM), i64::from(SI_KERNEL)]);
    assert!(elapsed_catch < Duration::from_secs(5), "caught alarm(1) took too long: {elapsed_catch:?}");
}

#[test]
fn setitimer_periodic_virtual_prof_and_exec_vs_posix_lifecycle_with_fake_clock() {
    let mut after = WasmProg::new().with_kernel_block();
    let cur_it = after.scratch(32);
    let cur_pt = after.scratch(32);
    let wait_set = after.data(&sig_bit(SIGALRM).to_le_bytes());
    let wait_info = after.scratch(128);
    after.sys("SYS_getitimer", &[Arg::I32(linux::ITIMER_REAL), Arg::I64(cur_it)]);
    after.drop_top();
    after.write_stdout(cur_it.saturating_add(16), 8);
    let _ = after.record_sys("SYS_timer_gettime", &[Arg::I64(0), Arg::I64(cur_pt)]);
    let _ = after.record_sys(
        "SYS_rt_sigtimedwait",
        &[Arg::I64(wait_set), Arg::I64(wait_info), Arg::I64(0), Arg::I64(8)],
    );

    let mut main = WasmProg::new().with_kernel_block();
    let block_mask = sig_bit(SIGALRM) | sig_bit(SIGVTALRM) | sig_bit(SIGPROF);
    let mask_ptr = main.data(&block_mask.to_le_bytes());
    let info_ptr = main.scratch(128);
    let pt_id = main.scratch(8);
    let it_real = main.data(&ITimerVal {
        it_interval: Timeval { secs: 0, usecs: 100_000 },
        it_value: Timeval { secs: 0, usecs: 200_000 },
    }.encode());
    let it_virt = main.data(&ITimerVal {
        it_interval: Timeval::default(),
        it_value: Timeval { secs: 0, usecs: 50_000 },
    }.encode());
    let it_prof = main.data(&ITimerVal {
        it_interval: Timeval::default(),
        it_value: Timeval { secs: 0, usecs: 80_000 },
    }.encode());
    let it_exec = main.data(&ITimerVal {
        it_interval: Timeval::default(),
        it_value: Timeval { secs: 2, usecs: 0 },
    }.encode());
    let pt_exec = main.data(&ITimerSpec {
        it_interval: Timespec::default(),
        it_value: Timespec { secs: 5, nsecs: 0 },
    }.encode());
    let exe_path = main.cstr("/bin/after_exec");
    let exe_argv = main.str_vec(&["/bin/after_exec"]);
    let empty_env = main.str_vec(&[]);

    main.sys("SYS_rt_sigprocmask", &[Arg::I32(SIG_BLOCK), Arg::I64(mask_ptr), Arg::I64(0), Arg::I64(8)]);
    main.drop_top();
    main.sys("SYS_setitimer", &[Arg::I32(linux::ITIMER_REAL), Arg::I64(it_real), Arg::I64(0)]);
    main.drop_top();
    main.sys("SYS_setitimer", &[Arg::I32(linux::ITIMER_VIRTUAL), Arg::I64(it_virt), Arg::I64(0)]);
    main.drop_top();
    main.sys("SYS_setitimer", &[Arg::I32(linux::ITIMER_PROF), Arg::I64(it_prof), Arg::I64(0)]);
    main.drop_top();
    for _ in 0..4 {
        let _ = main.record_sys(
            "SYS_rt_sigtimedwait",
            &[Arg::I64(mask_ptr), Arg::I64(info_ptr), Arg::I64(0), Arg::I64(8)],
        );
    }
    main.sys("SYS_setitimer", &[Arg::I32(linux::ITIMER_REAL), Arg::I64(it_exec), Arg::I64(0)]);
    main.drop_top();
    main.sys("SYS_timer_create", &[Arg::I32(linux::CLOCK_MONOTONIC), Arg::I64(0), Arg::I64(pt_id)]);
    main.drop_top();
    main.sys("SYS_timer_settime", &[Arg::I64(0), Arg::I32(0), Arg::I64(pt_exec), Arg::I64(0)]);
    main.drop_top();
    main.sys("SYS_execve", &[Arg::I64(exe_path), Arg::I64(exe_argv), Arg::I64(empty_env)]);
    main.drop_top();

    let mut base = BaseImage::new();
    base.insert_file("/bin/main", 0o755, main.finish());
    base.insert_file("/bin/after_exec", 0o755, after.finish());

    let out = run_with_fake_clock(base, "/bin/main", |wasm_os, clk| {
        for _ in 0..4_000 {
            if let Some(os) = wasm_os.active_os() {
                if os.lock_kernel().is_ok_and(|k| k.timers.len() >= 3) {
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        for step_ms in [50_u64, 30, 120, 100] {
            clk.advance(Duration::from_millis(step_ms));
            std::thread::sleep(Duration::from_millis(10));
        }
        for _ in 0..4_000 {
            if let Some(os) = wasm_os.active_os() {
                if os.lock_kernel().is_ok_and(|k| {
                    k.processes.get(&1).is_some_and(|p| p.exe_path == "/bin/after_exec")
                        && k.threads
                            .get(&1)
                            .is_some_and(|t| t.state == wasmos_kernel::sched::ThreadState::Blocked)
                }) {
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        clk.advance(Duration::from_secs(2));
    });

    assert_eq!(out.exit_code, 0);
    assert_eq!(
        decode_i64s(&out.stdout),
        vec![
            i64::from(SIGVTALRM),
            i64::from(SIGPROF),
            i64::from(SIGALRM),
            i64::from(SIGALRM),
            2,
            -i64::from(Errno::Einval as i32),
            i64::from(SIGALRM),
        ]
    );
}

#[test]
fn fork_does_not_inherit_itimer_or_posix_timers_but_shares_timerfd() {
    let mut p = WasmProg::new()
        .with_kernel_block()
        .with_flags(TargetHeader::FLAG_FORK_INSTRUMENTED);
    let it_arm = p.data(&ITimerVal {
        it_interval: Timeval::default(),
        it_value: Timeval { secs: 10, usecs: 0 },
    }.encode());
    let pt_id = p.scratch(8);
    let pt_arm = p.data(&ITimerSpec {
        it_interval: Timespec::default(),
        it_value: Timespec { secs: 10, nsecs: 0 },
    }.encode());
    let tfd_slot = p.scratch(8);
    let cur_it = p.scratch(32);
    let cur_pt = p.scratch(32);
    let cur_tfd = p.scratch(32);
    let wstatus = p.scratch(8);

    let fork_res = p.fork_after(|p| {
        p.sys("SYS_setitimer", &[Arg::I32(linux::ITIMER_REAL), Arg::I64(it_arm), Arg::I64(0)]);
        p.drop_top();
        p.sys("SYS_timer_create", &[Arg::I32(linux::CLOCK_MONOTONIC), Arg::I64(0), Arg::I64(pt_id)]);
        p.drop_top();
        p.sys("SYS_timer_settime", &[Arg::I64(0), Arg::I32(0), Arg::I64(pt_arm), Arg::I64(0)]);
        p.drop_top();
        p.sys("SYS_timerfd_create", &[Arg::I32(linux::CLOCK_MONOTONIC), Arg::I32(0)]);
        let fd = p.local_i64();
        p.local_set(fd);
        p.i64_const(tfd_slot);
        p.local_get(fd);
        p.raw(&[0x37, 0x03, 0x00]); // store fd to memory across fork rewind
        p.sys("SYS_timerfd_settime", &[Arg::WrapLocalI64(fd), Arg::I32(0), Arg::I64(pt_arm), Arg::I64(0)]);
        p.drop_top();
    });

    p.in_child(fork_res, |p| {
        // Child: `ITIMER_REAL` is disarmed (0s), POSIX timer 0 is `-EINVAL`, `timerfd` is shared (>0s).
        p.sys("SYS_getitimer", &[Arg::I32(linux::ITIMER_REAL), Arg::I64(cur_it)]);
        p.drop_top();
        p.write_stdout(cur_it.saturating_add(16), 8);
        let _ = p.record_sys("SYS_timer_gettime", &[Arg::I64(0), Arg::I64(cur_pt)]);
        let fd = p.local_i64();
        p.i64_const(tfd_slot);
        p.raw(&[0x29, 0x03, 0x00]);
        p.local_set(fd);
        p.sys("SYS_timerfd_gettime", &[Arg::WrapLocalI64(fd), Arg::I64(cur_tfd)]);
        p.drop_top();
        p.write_stdout(cur_tfd.saturating_add(16), 8);
    });

    // Parent waits for child and confirms its own `ITIMER_REAL` and POSIX timer are still intact.
    p.sys("SYS_wait4", &[Arg::WrapLocalI64(fork_res), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)]);
    p.drop_top();
    p.sys("SYS_getitimer", &[Arg::I32(linux::ITIMER_REAL), Arg::I64(cur_it)]);
    p.drop_top();
    p.write_stdout(cur_it.saturating_add(16), 8);
    let _ = p.record_sys("SYS_timer_gettime", &[Arg::I64(0), Arg::I64(cur_pt)]);

    let mut base = BaseImage::new();
    base.insert_file("/bin/fork_timers", 0o755, p.finish());
    let out = run_with_fake_clock(base, "/bin/fork_timers", |_os, _clk| {});
    assert_eq!(out.exit_code, 0);
    assert_eq!(
        decode_i64s(&out.stdout),
        vec![
            0,                                // child ITIMER_REAL secs == 0
            -i64::from(Errno::Einval as i32), // child POSIX timer 0 == -EINVAL
            10,                               // child shared timerfd secs == 10
            10,                               // parent ITIMER_REAL secs == 10
            0,                                // parent POSIX timer 0 still valid (0)
        ]
    );
}

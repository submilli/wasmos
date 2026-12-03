//! End-to-end multi-vCPU VM tests for M5-03 (`Signals, complete`):
//! multi-vCPU job-control stop/continue across spinning and blocked threads, `SIGKILL` priority,
//! `waitid`, `rt_sigqueueinfo` FIFO real-time signals, thread-directed `rt_tgsigqueueinfo`,
//! `rt_sigtimedwait`, `signalfd4`, and `SA_NOCLDWAIT` (`docs/arch-plan.md` M5-03).

#![allow(clippy::panic)]

mod support;

use std::sync::Arc;

use support::{
    Arg, BaseImage, Errno, NetworkConfig, VmRunConfig, WasmOs, WasmProg, WinSize, decode_i64s,
    linux, push_sleb, push_uleb,
};
use wasmos_abi::signal::{
    CLD_CONTINUED, CLD_STOPPED, SA_NOCLDWAIT, SI_QUEUE, SIG_BLOCK, SIGCHLD, SIGCONT, SIGINT,
    SIGKILL, SIGRTMIN, SIGSTOP, SigInfo,
};
use wasmos_abi::wire::KSigAction;
use wasmos_vm::{DEFAULT_MODULE_CACHE_BYTES, DEFAULT_TASK_SIZE, Host};

const THREAD_FLAGS: u64 = linux::CLONE_VM
    | linux::CLONE_FS
    | linux::CLONE_FILES
    | linux::CLONE_SIGHAND
    | linux::CLONE_THREAD
    | linux::CLONE_CHILD_SETTID
    | linux::CLONE_CHILD_CLEARTID;

fn i32_u32(v: u32) -> i32 {
    i32::from_ne_bytes(v.to_ne_bytes())
}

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

fn run_base_on_4vcpus(base: BaseImage, argv0: &str) -> support::RunOutput {
    let host = Arc::new(
        Host::with_workers(None, DEFAULT_MODULE_CACHE_BYTES, DEFAULT_TASK_SIZE, 4)
            .unwrap_or_else(|e| panic!("Host::with_workers: {e}")),
    );
    let os = WasmOs::with_host(host, 128 << 20).with_vcpus(4);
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
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("tokio runtime: {e}"));
    let out = rt
        .block_on(os.run_vm(cfg, None, None))
        .unwrap_or_else(|e| panic!("run_vm: {e:?}"));
    assert_eq!(os.budget().used(), 0, "OS memory budget leaked after 4-vCPU run");
    out
}

#[test]
fn multi_vcpu_stop_continue_waitid_and_sigkill_priority() {
    // 1. `/bin/bg`: pure Wasm infinite spinner keeping sibling vCPUs occupied.
    let mut bg = WasmProg::new();
    bg.raw(&[0x03, 0x40, 0x0c, 0x00, 0x0b]); // loop { br 0 }
    let bg_wasm = bg.finish();

    // 2. `/bin/target`: spawns a sibling thread that signals fd 4 and blocks on `FUTEX_WAIT`,
    //    while the main thread spins in a pure Wasm loop (no syscalls, testing epoch preemption).
    let mut target = WasmProg::new().with_kernel_block();
    let fut_word = target.scratch(16);
    let ready_byte = target.data(b"R");
    let boot = target.scratch(32);
    let ctid = target.scratch(16);
    let th_stack = target.scratch(16_384);

    let f_write = target.import_sys("SYS_write");
    let f_futex = target.import_sys("SYS_futex");
    let _ = target.import_sys("SYS_thread_clone");

    let mut th = Vec::new();
    // Notify parent on pipe fd 4 that worker thread is up, then block in `FUTEX_WAIT(fut_word, 0)`.
    emit_i32(&mut th, 4);
    emit_i64(&mut th, ready_byte);
    emit_i64(&mut th, 1);
    emit_call(&mut th, f_write);
    th.push(0x1a);

    th.extend_from_slice(&[0x03, 0x40]); // loop $forever
    emit_i64(&mut th, fut_word);
    emit_i32(&mut th, i32_u32(linux::FUTEX_WAIT));
    emit_i32(&mut th, 0);
    emit_i64(&mut th, 0);
    emit_i64(&mut th, 0);
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_futex);
    th.push(0x1a);
    th.extend_from_slice(&[0x0c, 0x00, 0x0b]);
    let _ = target.add_exported_func("__submilli_thread_start", &[0x7e], &[], &[], th);

    let sp_top = th_stack.saturating_add(16_384);
    target.sys(
        "SYS_thread_clone",
        &[
            Arg::U64(THREAD_FLAGS),
            Arg::I64(sp_top),
            Arg::I64(ctid),
            Arg::I64(boot),
            Arg::I64(ctid),
        ],
    );
    target.drop_top();
    target.raw(&[0x03, 0x40, 0x0c, 0x00, 0x0b]); // main thread spins in pure Wasm loop!
    let target_wasm = target.finish();

    // 3. `/bin/pid1`: spawns `/bin/target` + 2x `/bin/bg`, exercises 3 stop/continue cycles via
    //    `SYS_waitid` on 4 vCPUs, verifies no bogus `WCONTINUED` on running child, then tests
    //    `SIGKILL` priority over `SIGINT` + `SIGSTOP`.
    let mut pid1 = WasmProg::new();
    let pipe_fds = pid1.scratch(16);
    let rbuf = pid1.scratch(16);
    let infop = pid1.scratch(128);
    let wstatus = pid1.scratch(16);
    let tmp_slot = pid1.scratch(16);
    let t_exe = pid1.cstr("/bin/target");
    let t_argv = pid1.str_vec(&["/bin/target"]);
    let b_exe = pid1.cstr("/bin/bg");
    let b_argv = pid1.str_vec(&["/bin/bg"]);
    let empty_env = pid1.str_vec(&[]);

    pid1.sys("SYS_pipe2", &[Arg::I64(pipe_fds), Arg::I32(0)]);
    pid1.drop_top();
    // Close read end fd 3 on exec in child; keep write end fd 4.
    pid1.sys("SYS_fcntl", &[Arg::I32(3), Arg::I32(linux::F_SETFD), Arg::I64(1)]);
    pid1.drop_top();
    let target_pid = pid1.local_i64();
    pid1.sys("SYS_spawn", &[Arg::I64(t_exe), Arg::I64(t_argv), Arg::I64(empty_env), Arg::I64(0)]);
    pid1.local_set(target_pid);
    pid1.sys("SYS_close", &[Arg::I32(4)]);
    pid1.drop_top();
    // Wait until target's worker thread has started and written 'R' to fd 3.
    pid1.sys("SYS_read", &[Arg::I32(3), Arg::I64(rbuf), Arg::I64(1)]);
    pid1.drop_top();
    pid1.sys("SYS_close", &[Arg::I32(3)]);
    pid1.drop_top();

    // Spawn 2 background spinners on sibling vCPUs.
    let bg1 = pid1.local_i64();
    let bg2 = pid1.local_i64();
    pid1.sys("SYS_spawn", &[Arg::I64(b_exe), Arg::I64(b_argv), Arg::I64(empty_env), Arg::I64(0)]);
    pid1.local_set(bg1);
    pid1.sys("SYS_spawn", &[Arg::I64(b_exe), Arg::I64(b_argv), Arg::I64(empty_env), Arg::I64(0)]);
    pid1.local_set(bg2);

    // Sending SIGCONT to already-running `target_pid` must NOT report WCONTINUED (`si_pid == 0`).
    pid1.sys("SYS_kill", &[Arg::WrapLocalI64(target_pid), Arg::I32(i32::from(SIGCONT))]);
    pid1.drop_top();
    pid1.store_i32_at(infop.saturating_add(16), 999);
    let _ = pid1.record_sys(
        "SYS_waitid",
        &[
            Arg::I32(linux::P_PID),
            Arg::WrapLocalI64(target_pid),
            Arg::I64(infop),
            Arg::I32(linux::WCONTINUED | linux::WNOHANG),
            Arg::I64(0),
        ],
    );
    pid1.load_i32_sext_at(infop.saturating_add(16)); // si_pid == 0
    let si_pid_loc = pid1.local_i64();
    pid1.local_set(si_pid_loc);
    pid1.record_local_i64(si_pid_loc);

    // 3 full multi-vCPU stop + continue cycles!
    for _ in 0..3 {
        pid1.sys("SYS_kill", &[Arg::WrapLocalI64(target_pid), Arg::I32(i32::from(SIGSTOP))]);
        pid1.drop_top();
        let _ = pid1.record_sys(
            "SYS_waitid",
            &[
                Arg::I32(linux::P_PID),
                Arg::WrapLocalI64(target_pid),
                Arg::I64(infop),
                Arg::I32(linux::WSTOPPED),
                Arg::I64(0),
            ],
        );
        // Record `si_code` (offset 8) and `si_status` (offset 24).
        for off in [8_i64, 24] {
            pid1.i64_const(tmp_slot);
            pid1.load_i32_sext_at(infop.saturating_add(off));
            pid1.raw(&[0x37, 0x03, 0x00]);
            pid1.write_stdout(tmp_slot, 8);
        }

        pid1.sys("SYS_kill", &[Arg::WrapLocalI64(target_pid), Arg::I32(i32::from(SIGCONT))]);
        pid1.drop_top();
        let _ = pid1.record_sys(
            "SYS_waitid",
            &[
                Arg::I32(linux::P_PID),
                Arg::WrapLocalI64(target_pid),
                Arg::I64(infop),
                Arg::I32(linux::WCONTINUED),
                Arg::I64(0),
            ],
        );
        pid1.i64_const(tmp_slot);
        pid1.load_i32_sext_at(infop.saturating_add(8)); // si_code == CLD_CONTINUED
        pid1.raw(&[0x37, 0x03, 0x00]);
        pid1.write_stdout(tmp_slot, 8);
    }

    // Stop `target_pid`, then queue SIGINT (2) + SIGKILL (9): must die with SIGKILL (status == 9)!
    pid1.sys("SYS_kill", &[Arg::WrapLocalI64(target_pid), Arg::I32(i32::from(SIGSTOP))]);
    pid1.drop_top();
    pid1.sys(
        "SYS_waitid",
        &[
            Arg::I32(linux::P_PID),
            Arg::WrapLocalI64(target_pid),
            Arg::I64(infop),
            Arg::I32(linux::WSTOPPED),
            Arg::I64(0),
        ],
    );
    pid1.drop_top();
    pid1.sys("SYS_kill", &[Arg::WrapLocalI64(target_pid), Arg::I32(i32::from(SIGINT))]);
    pid1.drop_top();
    pid1.sys("SYS_kill", &[Arg::WrapLocalI64(target_pid), Arg::I32(i32::from(SIGKILL))]);
    pid1.drop_top();
    pid1.sys(
        "SYS_wait4",
        &[Arg::WrapLocalI64(target_pid), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)],
    );
    pid1.drop_top();
    pid1.i64_const(tmp_slot);
    pid1.load_i32_sext_at(wstatus);
    pid1.raw(&[0x37, 0x03, 0x00]);
    pid1.write_stdout(tmp_slot, 8);

    // Clean up both background spinners.
    for bg_loc in [bg1, bg2] {
        pid1.sys("SYS_kill", &[Arg::WrapLocalI64(bg_loc), Arg::I32(i32::from(SIGKILL))]);
        pid1.drop_top();
        pid1.sys("SYS_wait4", &[Arg::WrapLocalI64(bg_loc), Arg::I64(0), Arg::I32(0), Arg::I64(0)]);
        pid1.drop_top();
    }
    let pid1_wasm = pid1.finish();

    let mut base = BaseImage::new();
    base.insert_file("/bin/pid1", 0o755, pid1_wasm);
    base.insert_file("/bin/target", 0o755, target_wasm);
    base.insert_file("/bin/bg", 0o755, bg_wasm);

    let out = run_base_on_4vcpus(base, "/bin/pid1");
    assert_eq!(out.exit_code, 0);
    let vals = decode_i64s(&out.stdout);
    let mut expected = vec![0_i64, 0]; // waitid(WCONTINUED|WNOHANG) == 0, si_pid == 0
    for _ in 0..3 {
        expected.extend_from_slice(&[
            0,
            i64::from(CLD_STOPPED),
            i64::from(SIGSTOP),
            0,
            i64::from(CLD_CONTINUED),
        ]);
    }
    expected.push(i64::from(SIGKILL));
    assert_eq!(vals, expected);
}

#[test]
fn multi_vcpu_rt_sigqueue_fifo_tgsigqueue_sigtimedwait_signalfd_and_nocldwait() {
    let rt0 = SIGRTMIN;
    let rt2 = SIGRTMIN.saturating_add(2);
    let rt4 = SIGRTMIN.saturating_add(4);

    // `/bin/sender`: sends 3 queued RT signals (`rt2=0x300`, `rt0=0x100`, `rt0=0x200`) to `ppid`.
    let mut sender = WasmProg::new();
    let ppid = sender.local_i64();
    sender.sys("SYS_getppid", &[]);
    sender.local_set(ppid);
    let my_pid = sender.local_i64();
    sender.sys("SYS_getpid", &[]);
    sender.local_set(my_pid);

    for (sig, val) in [(rt2, 0x300_u64), (rt0, 0x100), (rt0, 0x200)] {
        let si = SigInfo {
            si_signo: i32::from(sig),
            si_code: SI_QUEUE,
            si_value: val,
            ..SigInfo::default()
        };
        let si_ptr = sender.data(&si.encode());
        sender.store_local_i32_at(si_ptr.saturating_add(16), my_pid);
        sender.sys(
            "SYS_rt_sigqueueinfo",
            &[Arg::WrapLocalI64(ppid), Arg::I32(i32::from(sig)), Arg::I64(si_ptr)],
        );
        sender.drop_top();
    }
    let sender_wasm = sender.finish();

    // `/bin/pid1`: blocks `rt0 | rt2 | rt4`, sets `SA_NOCLDWAIT` on `SIGCHLD`, spawns `/bin/sender`,
    // waits until `wait4` returns `-ECHILD`, consumes `rt0` FIFO via `rt_sigtimedwait`, consumes
    // `rt2` via `signalfd4` + `read`, and tests thread-directed `rt_tgsigqueueinfo` on a worker thread!
    let mut pid1 = WasmProg::new().with_kernel_block();
    let blk_mask = sig_bit(rt0) | sig_bit(rt2) | sig_bit(rt4);
    let mask_all = pid1.data(&blk_mask.to_le_bytes());
    let mask_rt2 = pid1.data(&sig_bit(rt2).to_le_bytes());
    let mask_rt4 = pid1.data(&sig_bit(rt4).to_le_bytes());
    let nocld_act = KSigAction {
        handler: 0,
        flags: SA_NOCLDWAIT,
        restorer: 0,
        mask: 0,
    };
    let act_ptr = pid1.data(&nocld_act.encode());
    let info_out = pid1.scratch(128);
    let sfd_buf = pid1.scratch(128);
    let worker_out = pid1.scratch(16);
    let worker_info = pid1.scratch(128);
    let boot = pid1.scratch(32);
    let ctid = pid1.scratch(16);
    let th_stack = pid1.scratch(16_384);
    let s_exe = pid1.cstr("/bin/sender");
    let s_argv = pid1.str_vec(&["/bin/sender"]);
    let empty_env = pid1.str_vec(&[]);

    let f_timedwait = pid1.import_sys("SYS_rt_sigtimedwait");
    let f_exit = pid1.import_sys("SYS_exit");
    let _ = pid1.import_sys("SYS_thread_clone");

    // Worker thread blocks in `rt_sigtimedwait(mask_rt4)` and stores `si_value` to `worker_out`.
    let mut th = Vec::new();
    emit_i64(&mut th, mask_rt4);
    emit_i64(&mut th, worker_info);
    emit_i64(&mut th, 0);
    emit_i64(&mut th, 8);
    emit_call(&mut th, f_timedwait);
    th.push(0x1a);
    emit_i64(&mut th, worker_out);
    emit_i64(&mut th, worker_info.saturating_add(24)); // si_value offset 24
    th.extend_from_slice(&[0x29, 0x03, 0x00, 0x37, 0x03, 0x00]); // i64.load, i64.store
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_exit);
    th.push(0x1a);
    let _ = pid1.add_exported_func("__submilli_thread_start", &[0x7e], &[], &[], th);

    pid1.sys("SYS_rt_sigprocmask", &[Arg::I32(SIG_BLOCK), Arg::I64(mask_all), Arg::I64(0), Arg::I64(8)]);
    pid1.drop_top();
    pid1.sys(
        "SYS_rt_sigaction",
        &[Arg::I32(i32::from(SIGCHLD)), Arg::I64(act_ptr), Arg::I64(0), Arg::I64(8)],
    );
    pid1.drop_top();
    pid1.sys("SYS_spawn", &[Arg::I64(s_exe), Arg::I64(s_argv), Arg::I64(empty_env), Arg::I64(0)]);
    pid1.drop_top();
    // With `SA_NOCLDWAIT`, `wait4` blocks until `/bin/sender` exits and returns `-ECHILD`.
    let _ = pid1.record_sys("SYS_wait4", &[Arg::I32(-1), Arg::I64(0), Arg::I32(0), Arg::I64(0)]);

    // Pop first two signals via `rt_sigtimedwait(mask_all)`: must be `rt0` (0x100) then `rt0` (0x200)!
    for _ in 0..2 {
        let _ = pid1.record_sys(
            "SYS_rt_sigtimedwait",
            &[Arg::I64(mask_all), Arg::I64(info_out), Arg::I64(0), Arg::I64(8)],
        );
        pid1.write_stdout(info_out.saturating_add(24), 8); // si_value
    }

    // Read remaining `rt2` (0x300) via `signalfd4` + `read`.
    let sfd = pid1.local_i64();
    pid1.sys("SYS_signalfd4", &[Arg::I32(-1), Arg::I64(mask_rt2), Arg::I64(8), Arg::I32(0)]);
    pid1.local_set(sfd);
    let _ = pid1.record_sys(
        "SYS_read",
        &[Arg::WrapLocalI64(sfd), Arg::I64(sfd_buf), Arg::I64(128)],
    );
    pid1.write_stdout(sfd_buf.saturating_add(48), 8); // ssi_ptr at offset 48

    // Clone worker thread and deliver thread-directed `rt4` (val = 0x4444) via `rt_tgsigqueueinfo`.
    let sp_top = th_stack.saturating_add(16_384);
    let worker_tid = pid1.local_i64();
    pid1.sys(
        "SYS_thread_clone",
        &[Arg::U64(THREAD_FLAGS), Arg::I64(sp_top), Arg::I64(ctid), Arg::I64(boot), Arg::I64(ctid)],
    );
    pid1.local_set(worker_tid);
    let tg_si = SigInfo {
        si_signo: i32::from(rt4),
        si_code: SI_QUEUE,
        si_pid: 1,
        si_value: 0x4444,
        ..SigInfo::default()
    };
    let tg_si_ptr = pid1.data(&tg_si.encode());
    let _ = pid1.record_sys(
        "SYS_rt_tgsigqueueinfo",
        &[Arg::I32(1), Arg::WrapLocalI64(worker_tid), Arg::I32(i32::from(rt4)), Arg::I64(tg_si_ptr)],
    );

    // Join worker via `clear_child_tid` futex (`while *ctid != 0 { futex_wait }`).
    let cur_ctid = pid1.local_i32();
    pid1.raw(&[0x02, 0x40, 0x03, 0x40]);
    pid1.i64_const(ctid);
    pid1.raw(&[0x28, 0x02, 0x00]);
    pid1.local_tee(cur_ctid);
    pid1.raw(&[0x45, 0x0d, 0x01]); // i32.eqz -> br_if $done
    pid1.sys(
        "SYS_futex",
        &[
            Arg::I64(ctid),
            Arg::I32(i32_u32(linux::FUTEX_WAIT)),
            Arg::LocalI32(cur_ctid),
            Arg::I64(0),
            Arg::I64(0),
            Arg::I32(0),
        ],
    );
    pid1.drop_top();
    pid1.raw(&[0x0c, 0x00, 0x0b, 0x0b]);
    pid1.write_stdout(worker_out, 8);
    let pid1_wasm = pid1.finish();

    let mut base = BaseImage::new();
    base.insert_file("/bin/pid1", 0o755, pid1_wasm);
    base.insert_file("/bin/sender", 0o755, sender_wasm);

    let out = run_base_on_4vcpus(base, "/bin/pid1");
    let got = decode_i64s(&out.stdout);
    assert_eq!(out.exit_code, 0, "unexpected exit code, stdout i64s={got:?}");
    assert_eq!(
        got,
        vec![
            Errno::Echild.to_syscall_ret(),
            i64::from(rt0),
            0x100,
            i64::from(rt0),
            0x200,
            128,
            0x300,
            0,
            0x4444,
        ]
    );
}

//! Multi-vCPU VM cancellation and create/join/cancel stress tests for M5-05
//! (`docs/arch-plan.md` M5-05).
//!
//! Exercises thread-directed `SIGCANCEL` (signal 33) delivery across blocked `FUTEX_WAIT`
//! (including concurrent word mutation racing with `tkill`), blocked `SYS_nanosleep`, pure Wasm
//! spin loops interrupted via engine safepoints (`__submilli_signal_poll`), and a 4-vCPU
//! multi-process create/join/cancel stress workload (384 threads across 4 processes) with strict
//! zero-leak checks on `MemoryBudget` and `hostmem` reservations.

#![allow(clippy::panic)]

mod support;

use std::sync::Arc;

use support::{
    Arg, BaseImage, Errno, NetworkConfig, VmRunConfig, WasmOs, WasmProg, WinSize, decode_i64s,
    linux, push_sleb, push_uleb,
};
use wasmos_abi::signal::{SA_SIGINFO, SigFrame};
use wasmos_abi::wire::{KSigAction, Timespec};
use wasmos_vm::{DEFAULT_MODULE_CACHE_BYTES, DEFAULT_TASK_SIZE, Host};

const SIGCANCEL: i32 = 33;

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

fn emit_wake_flag(b: &mut Vec<u8>, addr: i64, f_futex: u32) {
    emit_i64(b, addr);
    emit_i32(b, 1);
    b.extend_from_slice(&[0x36, 0x02, 0x00]);
    emit_i64(b, addr);
    emit_i32(b, i32_u32(linux::FUTEX_WAKE));
    emit_i32(b, 1);
    emit_i64(b, 0);
    emit_i64(b, 0);
    emit_i32(b, 0);
    emit_call(b, f_futex);
    b.push(0x1a);
}

fn emit_join_ctid(p: &mut WasmProg, ctid_addr: i64) {
    let cur = p.local_i32();
    p.raw(&[0x02, 0x40, 0x03, 0x40]);
    p.i64_const(ctid_addr);
    p.raw(&[0x28, 0x02, 0x00]);
    p.local_tee(cur);
    p.raw(&[0x45, 0x0d, 0x01]);
    p.sys(
        "SYS_futex",
        &[
            Arg::I64(ctid_addr),
            Arg::I32(i32_u32(linux::FUTEX_WAIT)),
            Arg::LocalI32(cur),
            Arg::I64(0),
            Arg::I64(0),
            Arg::I32(0),
        ],
    );
    p.drop_top();
    p.raw(&[0x0c, 0x00, 0x0b, 0x0b]);
}

fn emit_wait_while_eq(p: &mut WasmProg, addr: i64, expected: i32) {
    p.raw(&[0x02, 0x40, 0x03, 0x40]);
    p.i64_const(addr);
    p.raw(&[0x28, 0x02, 0x00]);
    p.i32_const(expected);
    p.raw(&[0x47, 0x0d, 0x01]);
    p.sys(
        "SYS_futex",
        &[
            Arg::I64(addr),
            Arg::I32(i32_u32(linux::FUTEX_WAIT)),
            Arg::I32(expected),
            Arg::I64(0),
            Arg::I64(0),
            Arg::I32(0),
        ],
    );
    p.drop_top();
    p.raw(&[0x0c, 0x00, 0x0b, 0x0b]);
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
    assert_eq!(os.host().live_address_spaces(), 0, "hostmem reservation leaked");
    out
}

/// Exports `__submilli_signal_poll()` draining `SIGCANCEL` (33), incrementing `*cancel_count_addr`,
/// calling `SYS_rt_sigreturn(frame)`, and terminating the thread with `SYS_exit(0)`.
fn add_cancel_signal_poll(p: &mut WasmProg, cancel_count_addr: i64) -> u32 {
    let f_sigdeliver = p.import_sys("SYS_sigdeliver");
    let f_sigreturn = p.import_sys("SYS_rt_sigreturn");
    let f_exit = p.import_sys("SYS_exit");

    let mut b = Vec::new();
    b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    b.extend_from_slice(&[0x23, 0x01]);
    emit_call(&mut b, f_sigdeliver);
    b.extend_from_slice(&[0x22, 0x00, 0x50, 0x0d, 0x01]);
    b.extend_from_slice(&[0x20, 0x00, 0x28, 0x02]);
    push_uleb(&mut b, u64::try_from(SigFrame::SIGNO_OFFSET).unwrap_or(12));
    b.extend_from_slice(&[0x21, 0x01, 0x20, 0x00]);
    emit_call(&mut b, f_sigreturn);
    b.push(0x1a);
    b.extend_from_slice(&[0x20, 0x01]);
    emit_i32(&mut b, SIGCANCEL);
    b.extend_from_slice(&[0x46, 0x04, 0x40]);
    emit_i64(&mut b, cancel_count_addr);
    emit_i32(&mut b, 1);
    b.extend_from_slice(&[0xfe, 0x1e, 0x02, 0x00, 0x1a]);
    emit_i32(&mut b, 0);
    emit_call(&mut b, f_exit);
    b.extend_from_slice(&[0x1a, 0x0b, 0x0c, 0x00, 0x0b, 0x0b]);

    p.add_exported_func("__submilli_signal_poll", &[], &[], &[(1, 0x7e), (1, 0x7f)], b)
}

#[test]
fn cancellation_blocked_futex_nanosleep_and_async_spin_loop() {
    let mut p = WasmProg::new().with_mem_pages(10).with_kernel_block();
    // Register all imports before computing defined helper function indices.
    let f_futex = p.import_sys("SYS_futex");
    let f_nanosleep = p.import_sys("SYS_nanosleep");
    let f_exit = p.import_sys("SYS_exit");
    let _ = p.import_sys("SYS_sigdeliver");
    let _ = p.import_sys("SYS_rt_sigreturn");
    let _ = p.import_sys("SYS_rt_sigaction");
    let _ = p.import_sys("SYS_thread_clone");
    let _ = p.import_sys("SYS_tkill");
    let _ = p.import_sys("SYS_sched_yield");

    let (cancel_count, fut_a, ready_a, ret_a) =
        (p.scratch(16), p.scratch(16), p.scratch(16), p.scratch(16));
    let (ready_b, ready_c, ret_c) = (p.scratch(16), p.scratch(16), p.scratch(16));
    let (ctid_a, ctid_b, ctid_c) = (p.scratch(16), p.scratch(16), p.scratch(16));
    let sleep10 = p.data(&Timespec { secs: 10, nsecs: 0 }.encode());
    let (boot_a, boot_b, boot_c) = (p.scratch(32), p.scratch(32), p.scratch(32));
    let (stack_a, stack_b, stack_c) = (p.scratch(8192), p.scratch(8192), p.scratch(8192));

    let poll_off = add_cancel_signal_poll(&mut p, cancel_count);
    let f_poll = p.defined_func_index(poll_off);

    let mut th = Vec::new();
    th.extend_from_slice(&[0x20, 0x00, 0x28, 0x02, 0x00, 0x21, 0x01]);

    // mode 1: FUTEX_WAIT(fut_a, 1) racing with concurrent word mutation + SIGCANCEL
    th.extend_from_slice(&[0x20, 0x01, 0x41, 0x01, 0x46, 0x04, 0x40]);
    emit_wake_flag(&mut th, ready_a, f_futex);
    emit_i64(&mut th, ret_a);
    emit_i64(&mut th, fut_a);
    emit_i32(&mut th, i32_u32(linux::FUTEX_WAIT));
    emit_i32(&mut th, 1);
    emit_i64(&mut th, 0);
    emit_i64(&mut th, 0);
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_futex);
    th.extend_from_slice(&[0x37, 0x03, 0x00]);
    emit_call(&mut th, f_poll);
    emit_i32(&mut th, 1);
    emit_call(&mut th, f_exit);
    th.extend_from_slice(&[0x1a, 0x0b]);

    // mode 2: pure Wasm spin loop -> async safepoint cancellation
    th.extend_from_slice(&[0x20, 0x01, 0x41, 0x02, 0x46, 0x04, 0x40]);
    emit_wake_flag(&mut th, ready_b, f_futex);
    th.extend_from_slice(&[0x03, 0x40, 0x0c, 0x00, 0x0b, 0x0b]);

    // mode 3: nanosleep(10s) -> -EINTR -> cancel
    th.extend_from_slice(&[0x20, 0x01, 0x41, 0x03, 0x46, 0x04, 0x40]);
    emit_wake_flag(&mut th, ready_c, f_futex);
    emit_i64(&mut th, ret_c);
    emit_i64(&mut th, sleep10);
    emit_i64(&mut th, 0);
    emit_call(&mut th, f_nanosleep);
    th.extend_from_slice(&[0x37, 0x03, 0x00]);
    emit_call(&mut th, f_poll);
    emit_i32(&mut th, 1);
    emit_call(&mut th, f_exit);
    th.extend_from_slice(&[0x1a, 0x0b]);

    let _ = p.add_exported_func("__submilli_thread_start", &[0x7e], &[], &[(1, 0x7f)], th);

    let act = p.data(&KSigAction { handler: 2, flags: SA_SIGINFO, restorer: 0, mask: 0 }.encode());
    p.sys("SYS_rt_sigaction", &[Arg::I32(SIGCANCEL), Arg::I64(act), Arg::I64(0), Arg::I64(8)]);
    p.drop_top();

    // Worker A: FUTEX_WAIT + tkill + concurrent word flip (2)
    p.store_i32_at(fut_a, 1);
    p.store_i32_at(boot_a, 1);
    let tid_a = p.local_i64();
    p.sys(
        "SYS_thread_clone",
        &[
            Arg::U64(THREAD_FLAGS),
            Arg::I64(stack_a.saturating_add(8192)),
            Arg::I64(0),
            Arg::I64(boot_a),
            Arg::I64(ctid_a),
        ],
    );
    p.local_set(tid_a);
    emit_wait_while_eq(&mut p, ready_a, 0);
    p.sys("SYS_sched_yield", &[]);
    p.drop_top();
    p.sys("SYS_tkill", &[Arg::WrapLocalI64(tid_a), Arg::I32(SIGCANCEL)]);
    p.drop_top();
    p.store_i32_at(fut_a, 2);
    emit_join_ctid(&mut p, ctid_a);

    // Worker B: pure Wasm spin loop
    p.store_i32_at(boot_b, 2);
    let tid_b = p.local_i64();
    p.sys(
        "SYS_thread_clone",
        &[
            Arg::U64(THREAD_FLAGS),
            Arg::I64(stack_b.saturating_add(8192)),
            Arg::I64(0),
            Arg::I64(boot_b),
            Arg::I64(ctid_b),
        ],
    );
    p.local_set(tid_b);
    emit_wait_while_eq(&mut p, ready_b, 0);
    p.sys("SYS_tkill", &[Arg::WrapLocalI64(tid_b), Arg::I32(SIGCANCEL)]);
    p.drop_top();
    emit_join_ctid(&mut p, ctid_b);

    // Worker C: nanosleep(10s)
    p.store_i32_at(boot_c, 3);
    let tid_c = p.local_i64();
    p.sys(
        "SYS_thread_clone",
        &[
            Arg::U64(THREAD_FLAGS),
            Arg::I64(stack_c.saturating_add(8192)),
            Arg::I64(0),
            Arg::I64(boot_c),
            Arg::I64(ctid_c),
        ],
    );
    p.local_set(tid_c);
    emit_wait_while_eq(&mut p, ready_c, 0);
    p.sys("SYS_sched_yield", &[]);
    p.drop_top();
    p.sys("SYS_tkill", &[Arg::WrapLocalI64(tid_c), Arg::I32(SIGCANCEL)]);
    p.drop_top();
    emit_join_ctid(&mut p, ctid_c);

    p.write_stdout(ret_a, 8);
    p.write_stdout(ret_c, 8);
    let cc = p.local_i64();
    p.load_i32_sext_at(cancel_count);
    p.local_set(cc);
    p.record_local_i64(cc);
    p.exit_group(0);

    let mut base = BaseImage::new();
    base.insert_file("/bin/cancel_cases", 0o755, p.finish());
    let out = run_base_on_4vcpus(base, "/bin/cancel_cases");
    assert_eq!(out.exit_code, 0);
    let eintr = Errno::Eintr.to_syscall_ret();
    assert_eq!(decode_i64s(&out.stdout), vec![eintr, eintr, 3]);
}

fn build_stress_worker_binary(rounds: i32) -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(10).with_kernel_block();
    let f_futex = p.import_sys("SYS_futex");
    let f_exit = p.import_sys("SYS_exit");
    let _ = p.import_sys("SYS_sigdeliver");
    let _ = p.import_sys("SYS_rt_sigreturn");
    let _ = p.import_sys("SYS_rt_sigaction");
    let _ = p.import_sys("SYS_thread_clone");
    let _ = p.import_sys("SYS_tkill");
    let _ = p.import_sys("SYS_sched_yield");

    let (cancel_count, done_count, fut_block) = (p.scratch(16), p.scratch(16), p.scratch(16));
    let (ready_block, ready_spin) = (p.scratch(16), p.scratch(16));
    let slots = [
        (0_i32, p.scratch(32), p.scratch(4096), p.scratch(16)),
        (1, p.scratch(32), p.scratch(4096), p.scratch(16)),
        (2, p.scratch(32), p.scratch(4096), p.scratch(16)),
        (3, p.scratch(32), p.scratch(4096), p.scratch(16)),
    ];

    let poll_off = add_cancel_signal_poll(&mut p, cancel_count);
    let f_poll = p.defined_func_index(poll_off);

    let mut th = Vec::new();
    th.extend_from_slice(&[0x20, 0x00, 0x28, 0x02, 0x00, 0x21, 0x01]);
    // mode 0: atomic_inc(done_count); SYS_exit(0)
    th.extend_from_slice(&[0x20, 0x01, 0x45, 0x04, 0x40]);
    emit_i64(&mut th, done_count);
    emit_i32(&mut th, 1);
    th.extend_from_slice(&[0xfe, 0x1e, 0x02, 0x00, 0x1a]);
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_exit);
    th.extend_from_slice(&[0x1a, 0x0b]);
    // mode 1: atomic_inc(done_count); return
    th.extend_from_slice(&[0x20, 0x01, 0x41, 0x01, 0x46, 0x04, 0x40]);
    emit_i64(&mut th, done_count);
    emit_i32(&mut th, 1);
    th.extend_from_slice(&[0xfe, 0x1e, 0x02, 0x00, 0x1a, 0x0f, 0x0b]);
    // mode 2: block in FUTEX_WAIT -> SIGCANCEL -> poll exits
    th.extend_from_slice(&[0x20, 0x01, 0x41, 0x02, 0x46, 0x04, 0x40]);
    emit_wake_flag(&mut th, ready_block, f_futex);
    emit_i64(&mut th, fut_block);
    emit_i32(&mut th, i32_u32(linux::FUTEX_WAIT));
    emit_i32(&mut th, 0);
    emit_i64(&mut th, 0);
    emit_i64(&mut th, 0);
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_futex);
    th.push(0x1a);
    emit_call(&mut th, f_poll);
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_exit);
    th.extend_from_slice(&[0x1a, 0x0b]);
    // mode 3: pure Wasm spin loop -> async safepoint cancel
    th.extend_from_slice(&[0x20, 0x01, 0x41, 0x03, 0x46, 0x04, 0x40]);
    emit_wake_flag(&mut th, ready_spin, f_futex);
    th.extend_from_slice(&[0x03, 0x40, 0x0c, 0x00, 0x0b, 0x0b]);

    let _ = p.add_exported_func("__submilli_thread_start", &[0x7e], &[], &[(1, 0x7f)], th);

    let act = p.data(&KSigAction { handler: 2, flags: SA_SIGINFO, restorer: 0, mask: 0 }.encode());
    p.sys("SYS_rt_sigaction", &[Arg::I32(SIGCANCEL), Arg::I64(act), Arg::I64(0), Arg::I64(8)]);
    p.drop_top();

    let (iter_l, t2_l, t3_l) = (p.local_i32(), p.local_i64(), p.local_i64());
    p.i32_const(0);
    p.local_set(iter_l);

    p.raw(&[0x02, 0x40, 0x03, 0x40]);
    p.local_get(iter_l);
    p.i32_const(rounds);
    p.raw(&[0x4e, 0x0d, 0x01]);
    p.store_i32_at(ready_block, 0);
    p.store_i32_at(ready_spin, 0);

    for (mode, boot, stack, ctid) in slots {
        p.store_i32_at(boot, mode);
        p.sys(
            "SYS_thread_clone",
            &[
                Arg::U64(THREAD_FLAGS),
                Arg::I64(stack.saturating_add(4096)),
                Arg::I64(0),
                Arg::I64(boot),
                Arg::I64(ctid),
            ],
        );
        if mode == 2 {
            p.local_set(t2_l);
        } else if mode == 3 {
            p.local_set(t3_l);
        } else {
            p.drop_top();
        }
    }

    emit_wait_while_eq(&mut p, ready_block, 0);
    emit_wait_while_eq(&mut p, ready_spin, 0);
    p.sys("SYS_sched_yield", &[]);
    p.drop_top();
    p.sys("SYS_tkill", &[Arg::WrapLocalI64(t2_l), Arg::I32(SIGCANCEL)]);
    p.drop_top();
    p.sys("SYS_tkill", &[Arg::WrapLocalI64(t3_l), Arg::I32(SIGCANCEL)]);
    p.drop_top();
    for (_, _, _, ctid) in slots {
        emit_join_ctid(&mut p, ctid);
    }

    p.local_get(iter_l);
    p.i32_const(1);
    p.raw(&[0x6a]);
    p.local_set(iter_l);
    p.raw(&[0x0c, 0x00, 0x0b, 0x0b]);

    let expected = rounds.saturating_mul(2);
    p.i64_const(done_count);
    p.raw(&[0x28, 0x02, 0x00]);
    p.i32_const(expected);
    p.raw(&[0x46]);
    p.i64_const(cancel_count);
    p.raw(&[0x28, 0x02, 0x00]);
    p.i32_const(expected);
    p.raw(&[0x46, 0x71, 0x04, 0x40]);
    p.exit_group(0);
    p.raw(&[0x0b]);
    p.exit_group(1);
    p.finish()
}

#[test]
fn stress_create_join_and_cancel_across_four_vcpus() {
    let mut parent = WasmProg::new().with_kernel_block();
    let worker_path = parent.cstr("/bin/stress");
    let worker_argv = parent.str_vec(&["/bin/stress"]);
    let envp = parent.str_vec(&[]);
    let wstatus = parent.scratch(16);
    let pids_slot = parent.scratch(32);

    // 4 concurrent processes * 24 rounds * 4 threads = 384 threads across 4 vCPUs.
    for i in 0..4_i64 {
        let pid_l = parent.local_i64();
        parent.sys(
            "SYS_spawn",
            &[Arg::I64(worker_path), Arg::I64(worker_argv), Arg::I64(envp), Arg::I64(0)],
        );
        parent.local_set(pid_l);
        parent.store_local_i64_at(pids_slot.saturating_add(i.saturating_mul(8)), pid_l);
    }
    for i in 0..4_i64 {
        let pid_l = parent.local_i64();
        parent.load_i64_at(pids_slot.saturating_add(i.saturating_mul(8)));
        parent.local_set(pid_l);
        parent.sys(
            "SYS_wait4",
            &[Arg::WrapLocalI64(pid_l), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)],
        );
        parent.drop_top();
        let st_l = parent.local_i64();
        parent.load_i32_sext_at(wstatus);
        parent.local_set(st_l);
        parent.record_local_i64(st_l);
    }
    parent.exit_group(0);

    let mut base = BaseImage::new();
    base.insert_file("/bin/parent", 0o755, parent.finish());
    base.insert_file("/bin/stress", 0o755, build_stress_worker_binary(24));

    let out = run_base_on_4vcpus(base, "/bin/parent");
    assert_eq!(out.exit_code, 0);
    assert_eq!(decode_i64s(&out.stdout), vec![0, 0, 0, 0]);
}

//! Non-main thread `fork` and refusal tests across all three fork entries
//! (`SYS_fork`, `SYS_clone`, `SYS__syscall(SYS_clone)`) (`docs/abi.md` §7, §8; M3-08).

#![allow(clippy::panic)]

mod support;

use support::{
    Arg, Errno, TargetHeader, WasmProg, decode_i64s, kernel_block, linux, nr, push_sleb,
    push_uleb, run_wasm,
};
use wasmos_abi::signal::SIGCHLD;
use wasmos_vm::ForkRefusalReason;

const FI: u32 = TargetHeader::FLAG_FORK_INSTRUMENTED;

#[test]
fn non_main_thread_refuses_in_handler_and_forks_via_all_three_entries() {
    let mut p = WasmProg::new().with_flags(FI).with_kernel_block();
    let pipe_fds = p.scratch(8);
    let boot = p.scratch(32);
    let ctid = p.scratch(8);
    let th_stack = p.scratch(16_384);
    let phase_slot = p.scratch(8);
    let results_buf = p.scratch(80); // 3 refusal rets + 3*(child_pid, child_tid) = 9 i64s
    let wstatus = p.scratch(8);

    let f_write = p.import_sys("SYS_write");
    let f_exit_group = p.import_sys("SYS_exit_group");
    let f_fork = p.import_sys("SYS_fork");
    let f_clone = p.import_sys("SYS_clone");
    let f_indirect = p.import_sys("SYS__syscall");
    let f_getpid = p.import_sys("SYS_getpid");
    let f_gettid = p.import_sys("SYS_gettid");
    let f_wait4 = p.import_sys("SYS_wait4");
    let f_exit = p.import_sys("SYS_exit");
    let _ = p.import_sys("SYS_pipe2");
    let _ = p.import_sys("SYS_thread_clone");
    let _ = p.import_sys("SYS_futex");
    let _ = p.import_sys("SYS_read");

    let _ = p.add_exported_func("__wasm_init_tls", &[0x7e], &[], &[], vec![0x20, 0x00, 0x24, 0x02]);

    // Worker thread `__submilli_thread_start(boot)`:
    // Local 1: fork_res (i64), Local 2: phase (i32)
    let mut th = Vec::new();
    let emit_i32 = |b: &mut Vec<u8>, v: i32| {
        b.push(0x41);
        push_sleb(b, i64::from(v));
    };
    let emit_i64 = |b: &mut Vec<u8>, v: i64| {
        b.push(0x42);
        push_sleb(b, v);
    };
    let emit_call = |b: &mut Vec<u8>, idx: u32| {
        b.push(0x10);
        push_uleb(b, u64::from(idx));
    };
    let mut off_res = Vec::new();
    push_uleb(&mut off_res, kernel_block::FORK_RESULT_OFFSET);
    let mut off_sd = Vec::new();
    push_uleb(&mut off_sd, kernel_block::SIG_DEPTH_OFFSET);

    // If kb.state == REWINDING: fork_res = kb.fork_result; kb.state = 0;
    //   if fork_res == 0 { write (getpid, gettid) to pipe fd 4; exit_group(0); }
    //   else { wait4(-1, wstatus, 0, 0); phase++; }
    th.extend_from_slice(&[0x23, 0x00, 0x28, 0x02, 0x00]);
    emit_i32(&mut th, 2);
    th.extend_from_slice(&[0x46, 0x04, 0x40]);
    th.extend_from_slice(&[0x23, 0x00, 0x29, 0x03]);
    th.extend_from_slice(&off_res);
    th.extend_from_slice(&[0x21, 0x01, 0x23, 0x00]);
    emit_i32(&mut th, 0);
    th.extend_from_slice(&[0x36, 0x02, 0x00]);
    // if fork_res == 0 -> child
    th.extend_from_slice(&[0x20, 0x01, 0x50, 0x04, 0x40]);
    emit_i64(&mut th, results_buf.saturating_add(64));
    emit_call(&mut th, f_getpid);
    th.extend_from_slice(&[0x37, 0x03, 0x00]);
    emit_i64(&mut th, results_buf.saturating_add(72));
    emit_call(&mut th, f_gettid);
    th.extend_from_slice(&[0x37, 0x03, 0x00]);
    emit_i32(&mut th, 4);
    emit_i64(&mut th, results_buf.saturating_add(64));
    emit_i64(&mut th, 16);
    emit_call(&mut th, f_write);
    th.push(0x1a);
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_exit_group);
    th.extend_from_slice(&[0x1a, 0x05]);
    // parent: wait4 and phase++
    emit_i32(&mut th, -1);
    emit_i64(&mut th, wstatus);
    emit_i32(&mut th, 0);
    emit_i64(&mut th, 0);
    emit_call(&mut th, f_wait4);
    th.push(0x1a);
    emit_i64(&mut th, phase_slot);
    emit_i64(&mut th, phase_slot);
    th.extend_from_slice(&[0x28, 0x02, 0x00]);
    emit_i32(&mut th, 1);
    th.extend_from_slice(&[0x6a, 0x36, 0x02, 0x00, 0x0b, 0x0b]);

    // phase = *(i32*)phase_slot
    emit_i64(&mut th, phase_slot);
    th.extend_from_slice(&[0x28, 0x02, 0x00, 0x21, 0x02]);

    // phase == 0: test all 3 in-handler refusals first, then clear sig_depth and call SYS_fork
    th.extend_from_slice(&[0x20, 0x02, 0x45, 0x04, 0x40]);
    th.extend_from_slice(&[0x23, 0x00]);
    emit_i32(&mut th, 1);
    th.extend_from_slice(&[0x36, 0x02]);
    th.extend_from_slice(&off_sd);

    emit_i64(&mut th, results_buf);
    emit_call(&mut th, f_fork);
    th.extend_from_slice(&[0x37, 0x03, 0x00]);

    emit_i64(&mut th, results_buf.saturating_add(8));
    emit_i64(&mut th, i64::from(SIGCHLD));
    for _ in 0..4 {
        emit_i64(&mut th, 0);
    }
    emit_call(&mut th, f_clone);
    th.extend_from_slice(&[0x37, 0x03, 0x00]);

    emit_i64(&mut th, results_buf.saturating_add(16));
    emit_i64(&mut th, i64::from(nr::CLONE));
    emit_i64(&mut th, i64::from(SIGCHLD));
    for _ in 0..5 {
        emit_i64(&mut th, 0);
    }
    emit_call(&mut th, f_indirect);
    th.extend_from_slice(&[0x37, 0x03, 0x00]);

    th.extend_from_slice(&[0x23, 0x00]);
    emit_i32(&mut th, 0);
    th.extend_from_slice(&[0x36, 0x02]);
    th.extend_from_slice(&off_sd);

    emit_call(&mut th, f_fork);
    th.extend_from_slice(&[0x1a, 0x0f, 0x0b]);

    // phase == 1: fork via SYS_clone(SIGCHLD, 0, ...)
    th.extend_from_slice(&[0x20, 0x02]);
    emit_i32(&mut th, 1);
    th.extend_from_slice(&[0x46, 0x04, 0x40]);
    emit_i64(&mut th, i64::from(SIGCHLD));
    for _ in 0..4 {
        emit_i64(&mut th, 0);
    }
    emit_call(&mut th, f_clone);
    th.extend_from_slice(&[0x1a, 0x0f, 0x0b]);

    // phase == 2: fork via SYS__syscall(nr::CLONE, SIGCHLD, 0, ...)
    th.extend_from_slice(&[0x20, 0x02]);
    emit_i32(&mut th, 2);
    th.extend_from_slice(&[0x46, 0x04, 0x40]);
    emit_i64(&mut th, i64::from(nr::CLONE));
    emit_i64(&mut th, i64::from(SIGCHLD));
    for _ in 0..5 {
        emit_i64(&mut th, 0);
    }
    emit_call(&mut th, f_indirect);
    th.extend_from_slice(&[0x1a, 0x0f, 0x0b]);

    // phase == 3: exit worker thread cleanly
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_exit);
    th.push(0x1a);

    let _ = p.add_exported_func(
        "__submilli_thread_start",
        &[0x7e],
        &[],
        &[(1, 0x7e), (1, 0x7f)],
        th,
    );

    // Main thread creates pipe, spawns worker thread, joins via futex, reads 3*16 bytes from pipe.
    p.sys("SYS_pipe2", &[Arg::I64(pipe_fds), Arg::I32(0)]);
    p.drop_top();
    p.store_i64_at(boot.saturating_add(16), 0x6_4000);
    p.store_i32_at(ctid, 1);
    let clone_flags = linux::CLONE_VM
        | linux::CLONE_FS
        | linux::CLONE_FILES
        | linux::CLONE_SIGHAND
        | linux::CLONE_THREAD
        | linux::CLONE_CHILD_SETTID
        | linux::CLONE_CHILD_CLEARTID;
    p.sys(
        "SYS_thread_clone",
        &[
            Arg::U64(clone_flags),
            Arg::I64(th_stack.saturating_add(16_384) & !15),
            Arg::I64(0),
            Arg::I64(boot),
            Arg::I64(ctid),
        ],
    );
    p.drop_top();

    let ctid_val = p.local_i32();
    p.raw(&[0x02, 0x40, 0x03, 0x40]);
    p.i64_const(ctid);
    p.raw(&[0x28, 0x02, 0x00]);
    p.local_tee(ctid_val);
    p.raw(&[0x45, 0x0d, 0x01]);
    p.sys(
        "SYS_futex",
        &[
            Arg::I64(ctid),
            Arg::I32(0),
            Arg::LocalI32(ctid_val),
            Arg::I64(0),
            Arg::I64(0),
            Arg::I32(0),
        ],
    );
    p.drop_top();
    p.raw(&[0x0c, 0x00, 0x0b, 0x0b]);

    // Read 48 bytes (3 child reports of 16 bytes each) into results_buf + 24.
    p.sys(
        "SYS_read",
        &[Arg::I32(3), Arg::I64(results_buf.saturating_add(24)), Arg::I64(48)],
    );
    p.drop_top();
    p.write_stdout(results_buf, 72);

    let out = run_wasm(&p.finish(), &["/bin/th_all_forks"], &[], b"");
    assert_eq!(out.exit_code, 0);
    let words = decode_i64s(&out.stdout);
    let enosys = Errno::Enosys.to_syscall_ret();
    assert_eq!(words.len(), 9);
    assert_eq!(words.get(..3), Some(&[enosys, enosys, enosys][..]));
    let mut seen_pids = Vec::new();
    for &[pid, tid] in words.get(3..).unwrap_or(&[]).as_chunks::<2>().0 {
        assert!(pid > 1, "expected child pid > 1, got {pid}");
        assert_eq!(pid, tid, "forked child from non-main thread must have pid == tid");
        assert!(!seen_pids.contains(&pid), "each fork must produce a distinct child pid");
        seen_pids.push(pid);
    }
    assert_eq!(out.fork_refusals.len(), 3);
    for rec in &out.fork_refusals {
        assert_eq!(rec.pid, 1);
        assert!(
            rec.tid > 1,
            "refusal from worker thread must record worker tid, got {}",
            rec.tid
        );
        assert_eq!(rec.reason, ForkRefusalReason::InSignalHandler { sig_depth: 1 });
    }
}

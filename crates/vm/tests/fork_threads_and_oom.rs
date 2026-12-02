//! M1-09 secondary-thread `fork` (`__submilli_thread_start`, TLS & `sigaltstack` inheritance)
//! and tight-budget `fork` OOM rewind tests (`docs/abi.md` §7, §8, §10.4; `docs/arch.md` §3.7, §7.1).

#![allow(clippy::panic)]

mod support;

use support::{
    Arg, Errno, TargetHeader, WasmOs, WasmProg, decode_i64s, kernel_block, linux, push_sleb,
    push_uleb, run_wasm,
};
use wasmos_abi::signal::StackT;

#[test]
fn secondary_thread_fork_inherits_tls_and_sigaltstack_and_tight_budget_oom_keeps_parent_instance() {
    let alt_in = StackT {
        ss_sp: 0x5_0000,
        ss_flags: 0,
        ss_size: 0x4000,
    };
    let mut p = WasmProg::new()
        .with_mem_pages(8)
        .with_flags(TargetHeader::FLAG_FORK_INSTRUMENTED)
        .with_kernel_block();
    let alt_in_ptr = p.data(&alt_in.encode());
    let alt_out_ptr = p.scratch(24);
    let pipe_fds = p.scratch(8);
    let boot = p.scratch(32);
    let ctid = p.scratch(8);
    let th_stack = p.scratch(16_384);
    let child_report = p.scratch(32);
    let wstatus = p.scratch(8);

    let f_write = p.import_sys("SYS_write");
    let f_exit_group = p.import_sys("SYS_exit_group");
    let f_fork = p.import_sys("SYS_fork");
    let f_getpid = p.import_sys("SYS_getpid");
    let f_gettid = p.import_sys("SYS_gettid");
    let f_sigaltstack = p.import_sys("SYS_sigaltstack");
    let f_exit = p.import_sys("SYS_exit");
    let _ = p.import_sys("SYS_pipe2");
    let _ = p.import_sys("SYS_thread_clone");
    let _ = p.import_sys("SYS_futex");
    let _ = p.import_sys("SYS_read");
    let _ = p.import_sys("SYS_wait4");

    let _ = p.add_exported_func("__wasm_init_tls", &[0x7e], &[], &[], vec![0x20, 0x00, 0x24, 0x02]);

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

    th.extend_from_slice(&[0x23, 0x00, 0x28, 0x02, 0x00]);
    emit_i32(&mut th, 2);
    th.extend_from_slice(&[0x46, 0x04, 0x40, 0x23, 0x00, 0x29, 0x03]);
    push_uleb(&mut th, kernel_block::FORK_RESULT_OFFSET);
    th.extend_from_slice(&[0x21, 0x01, 0x23, 0x00]);
    emit_i32(&mut th, 0);
    th.extend_from_slice(&[0x36, 0x02, 0x00, 0x05]);

    emit_i64(&mut th, alt_in_ptr);
    emit_i64(&mut th, 0);
    emit_call(&mut th, f_sigaltstack);
    th.push(0x1a);
    emit_call(&mut th, f_fork);
    th.extend_from_slice(&[0x1a, 0x23, 0x00, 0x28, 0x02, 0x00]);
    emit_i32(&mut th, 1);
    th.extend_from_slice(&[0x46, 0x04, 0x40, 0x0f, 0x0b, 0x0b]);

    th.extend_from_slice(&[0x20, 0x01, 0x50, 0x04, 0x40]);
    emit_i64(&mut th, 0);
    emit_i64(&mut th, alt_out_ptr);
    emit_call(&mut th, f_sigaltstack);
    th.push(0x1a);
    emit_i64(&mut th, child_report);
    emit_call(&mut th, f_getpid);
    th.extend_from_slice(&[0x37, 0x03, 0x00]);
    emit_i64(&mut th, child_report.saturating_add(8));
    emit_call(&mut th, f_gettid);
    th.extend_from_slice(&[0x37, 0x03, 0x00]);
    emit_i64(&mut th, child_report.saturating_add(16));
    th.extend_from_slice(&[0x23, 0x02, 0x37, 0x03, 0x00]);
    emit_i64(&mut th, child_report.saturating_add(24));
    emit_i64(&mut th, alt_out_ptr);
    th.extend_from_slice(&[0x29, 0x03, 0x00, 0x37, 0x03, 0x00]);
    emit_i32(&mut th, 4);
    emit_i64(&mut th, child_report);
    emit_i64(&mut th, 32);
    emit_call(&mut th, f_write);
    th.push(0x1a);
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_exit_group);
    th.extend_from_slice(&[0x1a, 0x05]);
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_exit);
    th.extend_from_slice(&[0x1a, 0x0b]);

    let _ = p.add_exported_func("__submilli_thread_start", &[0x7e], &[], &[(1, 0x7e)], th);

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

    p.sys("SYS_read", &[Arg::I32(3), Arg::I64(child_report), Arg::I64(32)]);
    p.drop_top();
    p.sys("SYS_wait4", &[Arg::I32(-1), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)]);
    p.drop_top();
    p.write_stdout(child_report, 32);
    let out = run_wasm(&p.finish(), &["/bin/th_fork"], &[], b"");
    assert_eq!(out.exit_code, 0);
    let report = decode_i64s(&out.stdout);
    let &[r_pid, r_tid, r_tls, r_ss] = report.as_slice() else {
        panic!("expected 4 report words, got {report:?}");
    };
    assert!(r_pid > 1, "expected forked child pid > 1, got {r_pid}");
    assert_eq!(r_pid, r_tid, "forked child only has the calling thread (tid == pid)");
    assert_eq!(r_tls, 0x6_4000, "forked child must inherit calling worker thread's __tls_base");
    assert_eq!(r_ss, 0x5_0000, "forked child must inherit calling thread's sigaltstack");

    // Part B: tight-budget OOM on `fork` drops partial child Store and keeps parent at 1 instance.
    let mut oom = WasmProg::new()
        .with_mem_pages(3)
        .with_flags(TargetHeader::FLAG_FORK_INSTRUMENTED)
        .with_kernel_block();
    let oom_fork = oom.import_sys("SYS_fork");
    let _ = oom.import_sys("SYS_mmap");
    let oom_res = oom.local_i64();

    oom.raw(&[0x23, 0x00, 0x28, 0x02, 0x00]);
    oom.i32_const(2);
    oom.raw(&[0x46, 0x04, 0x40, 0x23, 0x00, 0x29, 0x03]);
    let mut off2 = Vec::new();
    push_uleb(&mut off2, kernel_block::FORK_RESULT_OFFSET);
    oom.raw(&off2);
    oom.local_set(oom_res);
    oom.raw(&[0x23, 0x00]);
    oom.i32_const(0);
    oom.raw(&[0x36, 0x02, 0x00, 0x05]);
    oom.sys(
        "SYS_mmap",
        &[
            Arg::I64(0),
            Arg::I64(12 << 20),
            Arg::I32(linux::PROT_READ | linux::PROT_WRITE),
            Arg::I32(linux::MAP_PRIVATE | linux::MAP_ANONYMOUS),
            Arg::I32(-1),
            Arg::I64(0),
        ],
    );
    oom.drop_top();
    let mut cf = vec![0x10];
    push_uleb(&mut cf, u64::from(oom_fork));
    oom.raw(&cf);
    oom.drop_top();
    oom.raw(&[0x0f, 0x0b]);
    oom.record_local_i64(oom_res);
    let oom_wasm = oom.finish();

    let tight_os = WasmOs::new(20 << 20)
        .unwrap_or_else(|e| panic!("WasmOs::new: {e:?}"))
        .with_oom_policy(wasmos_vm::OomPolicy::Fail);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("tokio runtime: {e}"));
    let oom_out = rt
        .block_on(tight_os.run_command(&oom_wasm, &["/bin/oom_fork"], &[], b""))
        .unwrap_or_else(|e| panic!("oom_fork failed: {e:?}"));
    assert_eq!(oom_out.exit_code, 0);
    assert_eq!(decode_i64s(&oom_out.stdout), vec![Errno::Enomem.to_syscall_ret()]);
    assert_eq!(tight_os.budget().used(), 0);
}

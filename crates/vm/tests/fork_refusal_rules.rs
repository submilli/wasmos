//! End-to-end VM tests for ABI v2 §8.3 fork refusal rules across all three fork entries
//! (`SYS_fork`, `SYS_clone`, `SYS__syscall(SYS_clone)`), refusal logging with module names,
//! and fork / refusal from a non-main thread (`docs/arch-plan.md` M3-08).

#![allow(clippy::panic)]

mod support;

use std::sync::Arc;
use std::time::Duration;

use support::{
    Arg, BaseImage, DynMod, Errno, NetworkConfig, TargetHeader, VmInputEvent, VmRunConfig, WasmOs,
    WasmProg, WinSize, decode_i64s, kernel_block, nr, push_sleb, push_uleb, run_wasm,
};
use tokio::sync::mpsc;
use wasmos_abi::signal::SIGCHLD;
use wasmos_vm::{ForkClass, ForkRefusalReason};

const FI: u32 = TargetHeader::FLAG_FORK_INSTRUMENTED;
const DMF: u32 = TargetHeader::FLAG_DYNCALL_MAY_FORK;
const FFT: u32 = TargetHeader::FLAG_FORK_FROM_TABLE;

/// Emits calls to `SYS_fork`, `SYS_clone(SIGCHLD, 0, ...)`, and `SYS__syscall(CLONE, SIGCHLD, 0, ...)`,
/// recording each `(ret, kb.state, kb.frame_buf_start)` triple to stdout (9 `i64`s total).
fn emit_record_three_refused_forks(p: &mut WasmProg) {
    let f_fork = p.import_sys("SYS_fork");
    let f_clone = p.import_sys("SYS_clone");
    let f_indirect = p.import_sys("SYS__syscall");
    let tmp = p.local_i64();
    let st = p.local_i64();
    let fb = p.local_i64();
    let sigchld = i64::from(SIGCHLD);

    // Helper: load `kb.state` (i32->i64) and `kb.frame_buf_start` (i64) after a call.
    let record_post = |p: &mut WasmProg| {
        p.local_set(tmp);
        p.record_local_i64(tmp);
        // st = i64.extend_i32_u(i32.load(kb + STATE_OFFSET))
        p.raw(&[0x23, 0x00, 0x28, 0x02, 0x00, 0xad]);
        p.local_set(st);
        p.record_local_i64(st);
        // fb = i64.load(kb + FRAME_BUF_START_OFFSET)
        p.raw(&[0x23, 0x00, 0x29, 0x03]);
        let mut off = Vec::new();
        push_uleb(&mut off, kernel_block::FRAME_BUF_START_OFFSET);
        p.raw(&off);
        p.local_set(fb);
        p.record_local_i64(fb);
    };

    // 1. SYS_fork()
    let mut c = vec![0x10];
    push_uleb(&mut c, u64::from(f_fork));
    p.raw(&c);
    record_post(p);

    // 2. SYS_clone(SIGCHLD, 0, 0, 0, 0)
    p.i64_const(sigchld);
    for _ in 0..4 {
        p.i64_const(0);
    }
    let mut c = vec![0x10];
    push_uleb(&mut c, u64::from(f_clone));
    p.raw(&c);
    record_post(p);

    // 3. SYS__syscall(nr::CLONE, SIGCHLD, 0, 0, 0, 0, 0)
    p.i64_const(i64::from(nr::CLONE));
    p.i64_const(sigchld);
    for _ in 0..5 {
        p.i64_const(0);
    }
    let mut c = vec![0x10];
    push_uleb(&mut c, u64::from(f_indirect));
    p.raw(&c);
    record_post(p);
}

#[test]
fn uninstrumented_binary_refuses_all_three_fork_entries_and_logs_module() {
    let mut p = WasmProg::new().with_flags(0).with_kernel_block();
    emit_record_three_refused_forks(&mut p);

    let out = run_wasm(&p.finish(), &["/bin/uninst"], &[], b"");
    assert_eq!(out.exit_code, 0);
    let enosys = Errno::Enosys.to_syscall_ret();
    assert_eq!(
        decode_i64s(&out.stdout),
        vec![enosys, 0, 0, enosys, 0, 0, enosys, 0, 0]
    );
    assert_eq!(
        out.pid1_fork_info.as_ref().map(|i| i.class),
        Some(ForkClass::CannotFork)
    );
    assert_eq!(out.fork_refusals.len(), 3);
    for rec in &out.fork_refusals {
        assert_eq!(rec.reason, ForkRefusalReason::NotForkInstrumented);
        assert_eq!(rec.fork_class, ForkClass::CannotFork);
        assert_eq!(rec.modules, vec!["/bin/uninst".to_string()]);
    }
}

#[test]
fn signal_handler_refuses_all_three_fork_entries_and_allows_after_exit() {
    let mut p = WasmProg::new().with_flags(FI).with_kernel_block();
    let _ = p.import_sys("SYS_wait4");
    let wstatus = p.scratch(8);

    // On unwind/rewind, `_start` re-enters from the top; handle rewind first.
    let fork_res = p.local_i64();
    p.raw(&[0x23, 0x00, 0x28, 0x02, 0x00]);
    p.i32_const(2);
    p.raw(&[0x46, 0x04, 0x40, 0x23, 0x00, 0x29, 0x03]);
    let mut off_res = Vec::new();
    push_uleb(&mut off_res, kernel_block::FORK_RESULT_OFFSET);
    p.raw(&off_res);
    p.local_set(fork_res);
    p.raw(&[0x23, 0x00]);
    p.i32_const(0);
    p.raw(&[0x36, 0x02, 0x00]);
    // else (first entry)
    p.raw(&[0x05]);
    // Set kb.sig_depth = 1
    p.raw(&[0x23, 0x00]);
    p.i32_const(1);
    p.raw(&[0x36, 0x02]);
    let mut off_sd = Vec::new();
    push_uleb(&mut off_sd, kernel_block::SIG_DEPTH_OFFSET);
    p.raw(&off_sd);

    emit_record_three_refused_forks(&mut p);

    // Clear kb.sig_depth = 0 and verify SYS_fork now succeeds.
    p.raw(&[0x23, 0x00]);
    p.i32_const(0);
    p.raw(&[0x36, 0x02]);
    p.raw(&off_sd);
    let f_fork = p.import_sys("SYS_fork");
    let mut cf = vec![0x10];
    push_uleb(&mut cf, u64::from(f_fork));
    p.raw(&cf);
    p.drop_top();
    p.raw(&[0x0f, 0x0b]);

    // After rewind: child exits 0, parent waits and records child pid.
    p.in_child(fork_res, |_p| {});
    p.sys(
        "SYS_wait4",
        &[Arg::I32(-1), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)],
    );
    p.drop_top();
    p.record_local_i64(fork_res);

    let out = run_wasm(&p.finish(), &["/bin/in_handler"], &[], b"");
    assert_eq!(out.exit_code, 0);
    let words = decode_i64s(&out.stdout);
    let enosys = Errno::Enosys.to_syscall_ret();
    assert_eq!(words.len(), 10);
    assert_eq!(
        words.get(..9),
        Some(&[enosys, 0, 0, enosys, 0, 0, enosys, 0, 0][..])
    );
    assert!(words.get(9).copied().unwrap_or(0) > 1);
    assert_eq!(out.fork_refusals.len(), 3);
    for rec in &out.fork_refusals {
        assert_eq!(rec.reason, ForkRefusalReason::InSignalHandler { sig_depth: 1 });
        assert_eq!(rec.modules, vec!["/bin/in_handler".to_string()]);
    }
}

fn run_with_dyncall_depth_at_gate(
    base: BaseImage,
    exe: &str,
    expected_class: ForkClass,
) -> support::RunOutput {
    let os_factory = Arc::new(
        WasmOs::new(64 << 20).unwrap_or_else(|e| panic!("WasmOs::new: {e:?}")),
    );
    let (in_tx, in_rx) = mpsc::unbounded_channel();
    let cfg = VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec![exe.to_string()],
        env: vec!["LD_LIBRARY_PATH=/lib".to_string()],
        workdir: "/".to_string(),
        interactive_tty: true,
        raw_host_tty: false,
        initial_winsize: WinSize::default(),
        initial_stdin: Vec::new(),
        network: NetworkConfig::default(),
    };
    let obs_factory = Arc::clone(&os_factory);
    let observer = std::thread::spawn(move || {
        for _ in 0..400 {
            if let Some(live) = obs_factory.active_os() {
                if let Some(class) = live.process_fork_class(1) {
                    assert_eq!(class, expected_class);
                    let mut k = live.lock_kernel().unwrap_or_else(|e| panic!("lock: {e:?}"));
                    if k.threads
                        .get(&1)
                        .is_some_and(|t| t.state == wasmos_kernel::state::ThreadState::Blocked)
                    {
                        assert_eq!(k.enter_dyncall_frame(1), Ok(1));
                        drop(k);
                        let _ = in_tx.send(VmInputEvent::Input(b"g\n".to_vec()));
                        return;
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("timed out waiting for guest at TTY gate");
    });

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("runtime: {e}"));
    let mut out = rt
        .block_on(os_factory.run_vm(cfg, Some(in_rx), None))
        .unwrap_or_else(|e| panic!("run_vm: {e:?}"));
    observer.join().unwrap_or_else(|_| panic!("observer panicked"));
    // Strip the interactive TTY's echoed `g\n` gate trigger bytes before decoding guest i64s.
    if let Some(rest) = out
        .stdout
        .strip_prefix(b"g\r\n")
        .or_else(|| out.stdout.strip_prefix(b"g\n"))
    {
        out.stdout = rest.to_vec();
    }
    out
}

#[test]
fn dyncall_frames_refuse_without_flag_log_missing_module_and_allow_with_flag() {
    // Part A: static binary with FORK_INSTRUMENTED | FORK_FROM_TABLE (no DYNCALL_MAY_FORK).
    let mut p = WasmProg::new().with_flags(FI | FFT).with_kernel_block();
    let _ = p.import_sys("SYS_read");
    let gate_buf = p.scratch(16);
    p.sys("SYS_read", &[Arg::I32(0), Arg::I64(gate_buf), Arg::I64(2)]);
    p.drop_top();
    emit_record_three_refused_forks(&mut p);
    let mut base_a = BaseImage::new();
    base_a.insert_file("/bin/no_dmf", 0o755, p.finish());

    let out_a = run_with_dyncall_depth_at_gate(
        base_a,
        "/bin/no_dmf",
        ForkClass::ReachableNotInstrumented,
    );
    assert_eq!(out_a.exit_code, 0);
    let enosys = Errno::Enosys.to_syscall_ret();
    assert_eq!(
        decode_i64s(&out_a.stdout),
        vec![enosys, 0, 0, enosys, 0, 0, enosys, 0, 0]
    );
    assert_eq!(out_a.fork_refusals.len(), 3);
    for rec in &out_a.fork_refusals {
        assert_eq!(
            rec.reason,
            ForkRefusalReason::DyncallWithoutFlag { dyncall_depth: 1 }
        );
        assert_eq!(rec.modules, vec!["/bin/no_dmf".to_string()]);
        assert_eq!(rec.fork_from_table_modules, vec!["/bin/no_dmf".to_string()]);
        assert!(rec.to_string().contains("/bin/no_dmf"));
    }

    // Part B: dynamic PIE (with DYNCALL_MAY_FORK) + shared lib `/lib/libplug.so` (FORK_INSTRUMENTED
    // only, no DYNCALL_MAY_FORK, with cross-library GOT.func table slot).
    let mut lib = DynMod {
        target_flags: FI,
        ..DynMod::default()
    };
    let t_void = lib.add_ty(&[], &[]);
    lib.add_fn(t_void, &[], "plug_fn", Vec::new());

    let mut pie = DynMod {
        needed: vec!["libplug.so"],
        target_flags: FI | DMF,
        extra_global_imports: vec![("GOT.func", "plug_fn")],
        ..DynMod::default()
    };
    let f_read = pie.import_sys("SYS_read");
    let f_write = pie.import_sys("SYS_write");
    let f_fork = pie.import_sys("SYS_fork");
    let f_clone = pie.import_sys("SYS_clone");
    let f_indirect = pie.import_sys("SYS__syscall");
    let f_exit = pie.import_sys("SYS_exit_group");
    let t_start = pie.add_ty(&[], &[]);
    let mut b = Vec::new();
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
    // Gate on TTY read into __memory_base (global 0)
    emit_i32(&mut b, 0);
    b.extend_from_slice(&[0x23, 0x00]);
    emit_i64(&mut b, 2);
    emit_call(&mut b, f_read);
    b.push(0x1a);
    // Call SYS_fork, SYS_clone, SYS__syscall(CLONE) and store 3 i64 results at __memory_base+8..32
    b.extend_from_slice(&[0x23, 0x00]);
    emit_i64(&mut b, 8);
    b.push(0x7c);
    emit_call(&mut b, f_fork);
    b.extend_from_slice(&[0x37, 0x03, 0x00]);

    b.extend_from_slice(&[0x23, 0x00]);
    emit_i64(&mut b, 16);
    b.push(0x7c);
    emit_i64(&mut b, i64::from(SIGCHLD));
    for _ in 0..4 {
        emit_i64(&mut b, 0);
    }
    emit_call(&mut b, f_clone);
    b.extend_from_slice(&[0x37, 0x03, 0x00]);

    b.extend_from_slice(&[0x23, 0x00]);
    emit_i64(&mut b, 24);
    b.push(0x7c);
    emit_i64(&mut b, i64::from(nr::CLONE));
    emit_i64(&mut b, i64::from(SIGCHLD));
    for _ in 0..5 {
        emit_i64(&mut b, 0);
    }
    emit_call(&mut b, f_indirect);
    b.extend_from_slice(&[0x37, 0x03, 0x00]);

    emit_i32(&mut b, 1);
    b.extend_from_slice(&[0x23, 0x00]);
    emit_i64(&mut b, 8);
    b.push(0x7c);
    emit_i64(&mut b, 24);
    emit_call(&mut b, f_write);
    b.push(0x1a);
    emit_i32(&mut b, 0);
    emit_call(&mut b, f_exit);
    b.push(0x1a);
    pie.add_fn(t_start, &[], "_start", b);

    let mut base_b = BaseImage::new();
    base_b.insert_file("/lib/libplug.so", 0o755, lib.encode());
    base_b.insert_file("/bin/pie_dmf", 0o755, pie.encode());
    let out_b = run_with_dyncall_depth_at_gate(
        base_b,
        "/bin/pie_dmf",
        ForkClass::ReachableNotInstrumented,
    );
    assert_eq!(out_b.exit_code, 0);
    assert_eq!(decode_i64s(&out_b.stdout), vec![enosys, enosys, enosys]);
    assert_eq!(out_b.fork_refusals.len(), 3);
    for rec in &out_b.fork_refusals {
        assert_eq!(
            rec.reason,
            ForkRefusalReason::DyncallWithoutFlag { dyncall_depth: 1 }
        );
        assert_eq!(rec.modules, vec!["/lib/libplug.so".to_string()]);
        assert_eq!(rec.fork_from_table_modules, vec!["/lib/libplug.so".to_string()]);
    }

    // Part C: a static binary with FORK_INSTRUMENTED | FORK_FROM_TABLE | DYNCALL_MAY_FORK forks
    // with dynamic-call frames counted on its thread. The count is all there is of them here;
    // `rv64_dyncall_fork.rs` has the forks under real RV64 frames.
    let mut ok = WasmProg::new().with_flags(FI | FFT | DMF).with_kernel_block();
    let _ = ok.import_sys("SYS_read");
    let _ = ok.import_sys("SYS_wait4");
    let gate_ok = ok.scratch(16);
    let wstatus = ok.scratch(8);
    let fork_res = ok.fork_after(|p| {
        p.sys("SYS_read", &[Arg::I32(0), Arg::I64(gate_ok), Arg::I64(2)]);
        p.drop_top();
    });
    ok.in_child(fork_res, |_p| {});
    ok.sys(
        "SYS_wait4",
        &[Arg::I32(-1), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)],
    );
    ok.drop_top();
    ok.record_local_i64(fork_res);
    let mut base_c = BaseImage::new();
    base_c.insert_file("/bin/with_dmf", 0o755, ok.finish());

    let out_c = run_with_dyncall_depth_at_gate(
        base_c,
        "/bin/with_dmf",
        ForkClass::ReachableInstrumented,
    );
    assert_eq!(out_c.exit_code, 0);
    assert!(out_c.fork_refusals.is_empty());
    let pids = decode_i64s(&out_c.stdout);
    assert_eq!(pids.len(), 1);
    assert!(pids.first().copied().unwrap_or(0) > 1);
}

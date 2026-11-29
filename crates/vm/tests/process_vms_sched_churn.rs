//! M1-08 scheduler fairness and high-churn multi-Store reclamation tests (`docs/arch.md` §3.1,
//! §4.2, §4.7, Appendix A G1):
//! - Round-robin scheduling over `ProcessVm`s (a multi-threaded process does not get N turns per
//!   single-threaded peer process).
//! - 2,600 sequential 4-module `dylink.0` spawns (10,400 Wasm instances > Wasmtime's 10,000
//!   single-Store cap) inside a tight 32 MiB OS budget with zero leaked Stores or budget bytes.

#![allow(clippy::panic)]

mod support;
mod wasm_builders;

use support::{
    Arg, BaseImage, NetworkConfig, VmRunConfig, WasmOs, WasmProg, WinSize, decode_i64s, linux,
    push_uleb,
};
use wasm_builders::{push_dylink0_section, push_section, push_str, push_target_v2_section};

fn encode_dylink_mod(needed: &[&str], funcs: &[(u32, &[u8], &str)]) -> Vec<u8> {
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    push_dylink0_section(&mut wasm, 64, 0, needed);
    push_target_v2_section(&mut wasm, 0);

    let mut ty_sec = Vec::new();
    push_uleb(&mut ty_sec, 2);
    ty_sec.extend_from_slice(&[0x60, 0x00, 0x00]);
    ty_sec.extend_from_slice(&[0x60, 0x01, 0x7f, 0x01, 0x7e]);
    push_section(&mut wasm, 1, &ty_sec);

    let has_exit = !funcs.is_empty();
    let imp_count = 6_u64.saturating_add(u64::from(has_exit));
    let mut imps = Vec::new();
    push_uleb(&mut imps, imp_count);
    push_str(&mut imps, "submilli");
    push_str(&mut imps, "memory");
    imps.extend_from_slice(&[0x02, 0x04, 0x00]);
    push_str(&mut imps, "env");
    push_str(&mut imps, "__indirect_function_table");
    imps.extend_from_slice(&[0x01, 0x70, 0x04, 0x00]);
    for (m, n, mutab) in [
        ("env", "__memory_base", 0x00_u8),
        ("env", "__table_base", 0x00),
        ("env", "__stack_pointer", 0x01),
        ("submilli", "__kernel_block", 0x01),
    ] {
        push_str(&mut imps, m);
        push_str(&mut imps, n);
        imps.extend_from_slice(&[0x03, 0x7e, mutab]);
    }
    if has_exit {
        push_str(&mut imps, "linux");
        push_str(&mut imps, "SYS_exit_group");
        imps.extend_from_slice(&[0x00, 0x01]);
    }
    push_section(&mut wasm, 2, &imps);

    let mut fn_sec = Vec::new();
    push_uleb(&mut fn_sec, u64::try_from(funcs.len()).unwrap_or(0));
    for &(ty_idx, _, _) in funcs {
        push_uleb(&mut fn_sec, u64::from(ty_idx));
    }
    push_section(&mut wasm, 3, &fn_sec);

    let fn_base = u64::from(has_exit);
    let mut exps = Vec::new();
    push_uleb(&mut exps, u64::try_from(funcs.len()).unwrap_or(0));
    for (i, &(_, _, exp_name)) in funcs.iter().enumerate() {
        push_str(&mut exps, exp_name);
        exps.push(0x00);
        push_uleb(&mut exps, fn_base.saturating_add(u64::try_from(i).unwrap_or(0)));
    }
    push_section(&mut wasm, 7, &exps);

    let mut code = Vec::new();
    push_uleb(&mut code, u64::try_from(funcs.len()).unwrap_or(0));
    for &(_, body, _) in funcs {
        let mut fb = vec![0x00];
        fb.extend_from_slice(body);
        fb.push(0x0b);
        push_uleb(&mut code, u64::try_from(fb.len()).unwrap_or(0));
        code.extend_from_slice(&fb);
    }
    push_section(&mut wasm, 10, &code);
    wasm
}

#[test]
fn scheduler_round_robins_over_process_vms_and_threads_within_process() {
    let mut w2 = WasmProg::new().with_mem_pages(2);
    let slot2 = w2.scratch(8);
    let pid2_loc = w2.local_i64();
    let i2 = w2.local_i32();
    w2.sys("SYS_getpid", &[]);
    w2.local_set(pid2_loc);
    w2.store_local_i64_at(slot2, pid2_loc);
    w2.raw(&[0x03, 0x40]);
    w2.sys("SYS_write", &[Arg::I32(4), Arg::I64(slot2), Arg::I64(8)]);
    w2.drop_top();
    w2.sys("SYS_sched_yield", &[]);
    w2.drop_top();
    w2.local_get(i2);
    w2.i32_const(1);
    w2.raw(&[0x6a]);
    w2.local_tee(i2);
    w2.i32_const(6);
    w2.raw(&[0x49, 0x0d, 0x00, 0x0b]);
    let worker2_wasm = w2.finish();

    let mut p1 = WasmProg::new().with_mem_pages(8);
    let pipe_fds = p1.scratch(8);
    let boot1 = p1.scratch(32);
    let boot2 = p1.scratch(32);
    let stack1 = p1.scratch(16_384);
    let stack2 = p1.scratch(16_384);
    let slot1 = p1.scratch(8);
    let read_buf = p1.scratch(256);
    let wstatus = p1.scratch(8);
    let w2_exe = p1.cstr("/bin/worker2");
    let w2_argv = p1.str_vec(&["/bin/worker2"]);
    let w2_env = p1.str_vec(&[]);
    p1.store_i64_at(slot1, 1);

    let f_write = p1.import_sys("SYS_write");
    let f_yield = p1.import_sys("SYS_sched_yield");
    let f_exit = p1.import_sys("SYS_exit");
    let _ = p1.import_sys("SYS_pipe2");
    let _ = p1.import_sys("SYS_fcntl");
    let _ = p1.import_sys("SYS_thread_clone");
    let _ = p1.import_sys("SYS_spawn");
    let _ = p1.import_sys("SYS_wait4");
    let _ = p1.import_sys("SYS_close");
    let _ = p1.import_sys("SYS_read");

    let mut th_body = vec![0x03, 0x40];
    let emit_i32 = |b: &mut Vec<u8>, v: i32| {
        b.push(0x41);
        support::push_sleb(b, i64::from(v));
    };
    let emit_i64 = |b: &mut Vec<u8>, v: i64| {
        b.push(0x42);
        support::push_sleb(b, v);
    };
    let emit_call = |b: &mut Vec<u8>, idx: u32| {
        b.push(0x10);
        push_uleb(b, u64::from(idx));
    };
    emit_i32(&mut th_body, 4);
    emit_i64(&mut th_body, slot1);
    emit_i64(&mut th_body, 8);
    emit_call(&mut th_body, f_write);
    th_body.push(0x1a);
    emit_call(&mut th_body, f_yield);
    th_body.push(0x1a);
    th_body.extend_from_slice(&[
        0x20, 0x01, 0x41, 0x01, 0x6a, 0x22, 0x01, 0x41, 0x03, 0x49, 0x0d, 0x00, 0x0b,
    ]);
    emit_i32(&mut th_body, 0);
    emit_call(&mut th_body, f_exit);
    th_body.push(0x1a);
    let _ = p1.add_exported_func(
        "__submilli_thread_start",
        &[0x7e],
        &[],
        &[(1, 0x7f)],
        th_body,
    );

    p1.sys("SYS_pipe2", &[Arg::I64(pipe_fds), Arg::I32(0)]);
    p1.drop_top();
    p1.sys("SYS_fcntl", &[Arg::I32(3), Arg::I32(linux::F_SETFD), Arg::I64(1)]);
    p1.drop_top();
    let clone_flags = linux::CLONE_VM
        | linux::CLONE_FS
        | linux::CLONE_FILES
        | linux::CLONE_SIGHAND
        | linux::CLONE_THREAD;
    p1.sys(
        "SYS_thread_clone",
        &[
            Arg::U64(clone_flags),
            Arg::I64((stack1 + 16_384) & !15),
            Arg::I64(0),
            Arg::I64(boot1),
            Arg::I64(0),
        ],
    );
    p1.drop_top();
    p1.sys(
        "SYS_thread_clone",
        &[
            Arg::U64(clone_flags),
            Arg::I64((stack2 + 16_384) & !15),
            Arg::I64(0),
            Arg::I64(boot2),
            Arg::I64(0),
        ],
    );
    p1.drop_top();
    let cpid = p1.local_i64();
    p1.sys(
        "SYS_spawn",
        &[Arg::I64(w2_exe), Arg::I64(w2_argv), Arg::I64(w2_env), Arg::I64(0)],
    );
    p1.local_set(cpid);

    let m_iter = p1.local_i32();
    p1.raw(&[0x03, 0x40]);
    p1.sys("SYS_write", &[Arg::I32(4), Arg::I64(slot1), Arg::I64(8)]);
    p1.drop_top();
    p1.sys("SYS_sched_yield", &[]);
    p1.drop_top();
    p1.local_get(m_iter);
    p1.i32_const(1);
    p1.raw(&[0x6a]);
    p1.local_tee(m_iter);
    p1.i32_const(3);
    p1.raw(&[0x49, 0x0d, 0x00, 0x0b]);

    p1.sys(
        "SYS_wait4",
        &[Arg::WrapLocalI64(cpid), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)],
    );
    p1.drop_top();
    for _ in 0..8 {
        p1.sys("SYS_sched_yield", &[]);
        p1.drop_top();
    }
    p1.sys("SYS_close", &[Arg::I32(4)]);
    p1.drop_top();
    let nread = p1.local_i64();
    p1.sys("SYS_read", &[Arg::I32(3), Arg::I64(read_buf), Arg::I64(256)]);
    p1.local_set(nread);
    p1.sys("SYS_write", &[Arg::I32(1), Arg::I64(read_buf), Arg::LocalI64(nread)]);
    p1.drop_top();
    let p1_wasm = p1.finish();

    let mut base = BaseImage::new();
    base.insert_file("/bin/worker2", 0o755, worker2_wasm);
    let out = support::run_wasm_with_env(
        &p1_wasm,
        base,
        Vec::new(),
        NetworkConfig::default(),
        vec!["/bin/p1".to_string()],
        Vec::new(),
    );
    assert_eq!(out.exit_code, 0);
    let trace = decode_i64s(&out.stdout);
    assert_eq!(trace.len(), 15, "unexpected trace length: {trace:?}");
    let max_consecutive_pid1_while_pid2_alive = {
        let last_pid2 = trace.iter().rposition(|&x| x == 2).unwrap_or(0);
        let window = trace.get(..=last_pid2).unwrap_or(&[]);
        let mut cur = 0_usize;
        let mut max_run = 0_usize;
        for &pid in window {
            if pid == 1 {
                cur += 1;
                max_run = max_run.max(cur);
            } else {
                cur = 0;
            }
        }
        max_run
    };
    assert!(
        max_consecutive_pid1_while_pid2_alive <= 2,
        "ProcessVm scheduler must round-robin by process rather than giving 3-thread PID 1 3x turns: {trace:?}"
    );
}

#[test]
fn dynamic_process_spawns_surpass_single_store_10k_instance_limit_in_tight_budget() {
    let lib_c = encode_dylink_mod(&[], &[]);
    let lib_b = encode_dylink_mod(&["libqc.so"], &[]);
    let lib_a = encode_dylink_mod(&["libqb.so"], &[]);
    let quad_pie =
        encode_dylink_mod(&["libqa.so"], &[(0, &[0x41, 0x00, 0x10, 0x00, 0x1a], "_start")]);

    let mut driver = WasmProg::new().with_mem_pages(2);
    let exe = driver.cstr("/bin/quad_pie");
    let argv = driver.str_vec(&["/bin/quad_pie"]);
    let envp = driver.str_vec(&[]);
    let wstatus = driver.scratch(8);
    let iter_loc = driver.local_i32();
    let child_loc = driver.local_i64();

    driver.raw(&[0x03, 0x40]);
    driver.sys("SYS_spawn", &[Arg::I64(exe), Arg::I64(argv), Arg::I64(envp), Arg::I64(0)]);
    driver.local_tee(child_loc);
    driver.i64_const(0);
    driver.raw(&[0x54, 0x04, 0x40, 0x00, 0x0b]);
    driver.sys(
        "SYS_wait4",
        &[Arg::WrapLocalI64(child_loc), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)],
    );
    driver.drop_top();
    driver.local_get(iter_loc);
    driver.i32_const(1);
    driver.raw(&[0x6a]);
    driver.local_tee(iter_loc);
    driver.i32_const(2_600);
    driver.raw(&[0x49, 0x0d, 0x00, 0x0b]);
    let driver_wasm = driver.finish();

    let mut base = BaseImage::new();
    base.insert_file("/lib/libqc.so", 0o755, lib_c);
    base.insert_file("/lib/libqb.so", 0o755, lib_b);
    base.insert_file("/lib/libqa.so", 0o755, lib_a);
    base.insert_file("/bin/quad_pie", 0o755, quad_pie);
    base.insert_file("/bin/driver", 0o755, driver_wasm);

    let os = WasmOs::new(32 << 20).unwrap_or_else(|e| panic!("WasmOs::new: {e:?}"));
    let cfg = VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec!["/bin/driver".to_string()],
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
        .unwrap_or_else(|e| panic!("2,600 x 4-instance dynamic spawns failed: {e:?}"));
    assert_eq!(out.exit_code, 0);
    assert_eq!(os.budget().used(), 0);
}

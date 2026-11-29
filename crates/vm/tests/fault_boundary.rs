//! Trap-to-signal fault boundary tests (`docs/arch.md` §3.5, `docs/arch-plan.md` M1-05):
//! - Child stack overflow (Wasm call-stack exhaustion and linear-memory stack underflow, even with
//!   `SIGSEGV` caught and masked) reports `SIGSEGV` to its parent via `wait4` while the OS continues.
//! - Every row of the `docs/arch.md` §3.5 trap table maps to its fatal signal (`SIGSEGV`,
//!   `SIGILL`, `SIGFPE`, `SIGBUS`, `SIGABRT`) without ending the OS or leaking `Store` state.
//! - PID 1 traps and multi-threaded child traps never escape the scheduler.

#![allow(clippy::panic)]

mod wasm_builders;

use wasmos_abi::signal::{SIG_BLOCK, SIGABRT, SIGBUS, SIGFPE, SIGILL, SIGSEGV};
use wasmos_abi::wire::KSigAction;
use wasmos_abi::{TargetHeader, kernel_block};
use wasmos_kernel::net::NetworkConfig;
use wasmos_kernel::tty::WinSize;
use wasmos_kernel::vfs::BaseImage;
use wasmos_vm::{RunOutput, VmRunConfig, WasmOs};

use wasm_builders::{DefinedFunc, WasmMod, fixture_bin, op_call, op_i32, op_i64, op_mem, run_async};

fn build_trapper(
    body: Vec<u8>,
    table_min: Option<u64>,
    extra_types: &[(&[u8], &[u8])],
    extra_funcs: Vec<DefinedFunc>,
    elem_at_2: Vec<u32>,
    tags: Vec<u32>,
    data_segs: Vec<(i64, Vec<u8>)>,
) -> Vec<u8> {
    let mut m = WasmMod {
        target_flags: Some(0),
        import_mem64_min: Some(4),
        table64_min: table_min,
        tags,
        globals: vec![(0x7e, true, 0x3_0000), (0x7e, true, 0x1_0000)],
        data_segs,
        ..WasmMod::default()
    };
    let ty_start = m.add_type(&[], &[]); // 0
    let ty_write = m.add_type(&[0x7f, 0x7e, 0x7e], &[0x7e]); // 1
    let ty_exit = m.add_type(&[0x7f], &[0x7e]); // 2
    for &(params, results) in extra_types {
        m.add_type(params, results);
    }
    m.import_funcs.push(("linux", "SYS_write", ty_write)); // 0
    m.import_funcs.push(("linux", "SYS_exit_group", ty_exit)); // 1

    let start_idx = u32::try_from(m.import_funcs.len()).unwrap_or(2);
    m.defined_funcs.push((ty_start, Vec::new(), body));
    for f in extra_funcs {
        m.defined_funcs.push(f);
    }
    m.elem_at_2 = elem_at_2;
    m.exports = vec![
        ("_start", 0x00, start_idx),
        ("__stack_pointer", 0x03, 0),
        ("__tls_base", 0x03, 1),
    ];
    if table_min.is_some() {
        m.exports.push(("__indirect_function_table", 0x01, 0));
    }
    m.encode()
}

fn stack_overflow_wasm() -> Vec<u8> {
    let mut start = Vec::new();
    op_call(&mut start, 3);
    let mut recurse = Vec::new();
    op_call(&mut recurse, 3);
    recurse.extend_from_slice(&[0x41, 0, 0x1a]);
    build_trapper(start, None, &[], vec![(0, Vec::new(), recurse)], Vec::new(), Vec::new(), Vec::new())
}

fn linear_stack_underflow_wasm() -> Vec<u8> {
    let mut start = Vec::new();
    op_call(&mut start, 3);
    let mut frame = Vec::new();
    frame.extend_from_slice(&[0x23, 0x00]);
    op_i64(&mut frame, 65_536);
    frame.extend_from_slice(&[0x7d, 0x24, 0x00, 0x23, 0x00, 0x41, 1, 0x36, 0x02, 0x00]);
    op_call(&mut frame, 3);
    frame.extend_from_slice(&[0x41, 0, 0x1a]);
    build_trapper(start, None, &[], vec![(0, Vec::new(), frame)], Vec::new(), Vec::new(), Vec::new())
}

fn run_busybox_sh(mut base: BaseImage, script: &str) -> RunOutput {
    let busybox = std::fs::read(fixture_bin("dyncall/busybox-v2.wasm"))
        .unwrap_or_else(|e| panic!("read busybox-v2.wasm: {e}"));
    base.insert_file("/bin/sh", 0o755, busybox);
    let os = WasmOs::new(128 << 20).unwrap_or_else(|e| panic!("WasmOs::new: {e:?}"));
    let cfg = VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec!["/bin/sh".into(), "-c".into(), script.into()],
        env: vec!["PATH=/bin".into()],
        workdir: "/".into(),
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
        .unwrap_or_else(|e| panic!("run_vm failed: {e:?}"));
    assert_eq!(os.budget().used(), 0, "OS memory budget leaked");
    out
}

#[test]
fn child_stack_overflow_reports_sigsegv_to_parent_and_os_continues() {
    // Part A: Direct `fork` + `wait4` where child has `SIGSEGV` both caught AND masked, proving
    // trap-derived `SIGSEGV` bypasses handlers/masks (`docs/arch.md` §3.5) and reports `WTERMSIG == 11`.
    let mut m = WasmMod {
        target_flags: Some(TargetHeader::FLAG_FORK_INSTRUMENTED),
        import_mem64_min: Some(4),
        import_kb_global: true,
        table64_min: Some(4),
        globals: vec![(0x7e, true, 0x3_0000), (0x7e, true, 0x1_0000)],
        ..WasmMod::default()
    };
    let ty_start = m.add_type(&[], &[]); // 0
    let ty_fork = m.add_type(&[], &[0x7e]); // 1
    let ty_wait4 = m.add_type(&[0x7f, 0x7e, 0x7f, 0x7e], &[0x7e]); // 2
    let ty_sigact = m.add_type(&[0x7f, 0x7e, 0x7e, 0x7e], &[0x7e]); // 3
    let ty_sigmask = m.add_type(&[0x7f, 0x7e, 0x7e, 0x7e], &[0x7e]); // 4
    let ty_write = m.add_type(&[0x7f, 0x7e, 0x7e], &[0x7e]); // 5
    let ty_exit = m.add_type(&[0x7f], &[0x7e]); // 6
    let ty_handler = m.add_type(&[0x7f], &[]); // 7

    m.import_funcs = vec![
        ("linux", "SYS_fork", ty_fork),               // 0
        ("linux", "SYS_wait4", ty_wait4),             // 1
        ("linux", "SYS_rt_sigaction", ty_sigact),     // 2
        ("linux", "SYS_rt_sigprocmask", ty_sigmask),  // 3
        ("linux", "SYS_write", ty_write),             // 4
        ("linux", "SYS_exit_group", ty_exit),         // 5
    ];

    let act_bytes = KSigAction { handler: 2, flags: 0, restorer: 0, mask: 0 }.encode();
    let segv_mask = (1_u64 << (SIGSEGV - 1)).to_le_bytes();
    m.data_segs = vec![
        (0x1_2000, act_bytes.to_vec()),
        (0x1_2040, segv_mask.to_vec()),
        (0x1_2080, b"PARENT_ALIVE\n".to_vec()),
    ];

    let mut start = Vec::new();
    start.extend_from_slice(&[0x23, 0x00]);
    op_mem(&mut start, 0x28, 2, kernel_block::STATE_OFFSET);
    op_i32(&mut start, 2);
    start.extend_from_slice(&[0x46, 0x04, 0x40, 0x23, 0x00]);
    op_mem(&mut start, 0x29, 3, kernel_block::FORK_RESULT_OFFSET);
    start.extend_from_slice(&[0x21, 0x00, 0x23, 0x00]);
    op_i32(&mut start, 0);
    op_mem(&mut start, 0x36, 2, kernel_block::STATE_OFFSET);
    start.push(0x05);
    op_i32(&mut start, i32::from(SIGSEGV));
    op_i64(&mut start, 0x1_2000);
    op_i64(&mut start, 0);
    op_i64(&mut start, 8);
    op_call(&mut start, 2);
    start.push(0x1a);
    op_i32(&mut start, SIG_BLOCK);
    op_i64(&mut start, 0x1_2040);
    op_i64(&mut start, 0);
    op_i64(&mut start, 8);
    op_call(&mut start, 3);
    start.push(0x1a);
    op_call(&mut start, 0);
    start.extend_from_slice(&[0x1a, 0x23, 0x00]);
    op_mem(&mut start, 0x28, 2, kernel_block::STATE_OFFSET);
    op_i32(&mut start, 1);
    start.extend_from_slice(&[0x46, 0x04, 0x40, 0x0f, 0x0b, 0x0b]);

    // Child (`local 0 == 0`): call func 7 (`recurse`) -> infinite Wasm stack recursion!
    start.extend_from_slice(&[0x20, 0x00, 0x50, 0x04, 0x40]);
    op_call(&mut start, 7);
    op_i32(&mut start, 99);
    op_call(&mut start, 5);
    start.extend_from_slice(&[0x1a, 0x0b]);

    // Parent: wait4(pid, 0x1_2100, 0, 0), write 4-byte wstatus + "PARENT_ALIVE\n", exit(0)
    start.extend_from_slice(&[0x20, 0x00, 0xa7]);
    op_i64(&mut start, 0x1_2100);
    op_i32(&mut start, 0);
    op_i64(&mut start, 0);
    op_call(&mut start, 1);
    start.push(0x1a);
    op_i32(&mut start, 1);
    op_i64(&mut start, 0x1_2100);
    op_i64(&mut start, 4);
    op_call(&mut start, 4);
    start.push(0x1a);
    op_i32(&mut start, 1);
    op_i64(&mut start, 0x1_2080);
    op_i64(&mut start, 13);
    op_call(&mut start, 4);
    start.push(0x1a);
    op_i32(&mut start, 0);
    op_call(&mut start, 5);
    start.push(0x1a);

    let mut recurse = Vec::new();
    op_call(&mut recurse, 7);
    recurse.extend_from_slice(&[0x41, 0, 0x1a]);
    let mut handler = Vec::new();
    op_i32(&mut handler, 77);
    op_call(&mut handler, 5);
    handler.push(0x1a);

    m.defined_funcs.push((ty_start, vec![(1, 0x7e)], start));
    m.defined_funcs.push((ty_start, Vec::new(), recurse));
    m.defined_funcs.push((ty_handler, Vec::new(), handler));
    m.elem_at_2 = vec![8];
    m.exports = vec![
        ("_start", 0x00, 6),
        ("__stack_pointer", 0x03, 0),
        ("__tls_base", 0x03, 1),
        ("__indirect_function_table", 0x01, 0),
    ];

    let os = WasmOs::new(64 << 20).unwrap_or_else(|e| panic!("WasmOs::new: {e:?}"));
    let out = run_async(os.run_command(&m.encode(), &["/bin/fork_segv"], &[], b""))
        .unwrap_or_else(|e| panic!("fork_segv failed: {e:?}"));
    assert_eq!(out.exit_code, 0);
    let wstatus = i32::from_le_bytes(
        out.stdout.get(..4).and_then(|s| s.try_into().ok()).unwrap_or([0; 4]),
    );
    assert_eq!(wstatus & 0x7f, i32::from(SIGSEGV), "expected WTERMSIG == SIGSEGV, got {wstatus:#x}");
    assert_eq!(out.stdout.get(4..), Some(b"PARENT_ALIVE\n".as_slice()));
    assert_eq!(os.budget().used(), 0);

    // Part B: Real BusyBox `/bin/sh` running both Wasm-call-stack overflow AND linear-stack
    // underflow children, reporting `$? = 139` (`128 + SIGSEGV`) for both and continuing!
    let mut base = BaseImage::new();
    base.insert_file("/bin/ovf_wasm", 0o755, stack_overflow_wasm());
    base.insert_file("/bin/ovf_mem", 0o755, linear_stack_underflow_wasm());
    let sh_out = run_busybox_sh(
        base,
        "/bin/ovf_wasm; echo wasm=$?; /bin/ovf_mem; echo mem=$?; echo os_continues",
    );
    assert_eq!(sh_out.exit_code, 0);
    assert_eq!(sh_out.stdout, b"wasm=139\nmem=139\nos_continues\n");
}

#[test]
fn every_arch_3_5_wasm_trap_maps_to_its_signal_in_one_continuing_os() {
    let mut oob_mem = Vec::new();
    op_i64(&mut oob_mem, 0x1000_0000);
    oob_mem.extend_from_slice(&[0x28, 0x02, 0x00, 0x1a]);

    let mut atomic_wait = Vec::new();
    op_i64(&mut atomic_wait, 0x1_0000);
    atomic_wait.extend_from_slice(&[0x41, 0, 0x42, 0, 0xfe, 0x01, 0x02, 0x00, 0x1a]);

    let mut div_zero = Vec::new();
    op_i32(&mut div_zero, 1);
    op_i64(&mut div_zero, 0x1_0000);
    div_zero.extend_from_slice(&[0x28, 0x02, 0x00, 0x6d, 0x1a]);

    let mut int_ovf = Vec::new();
    op_i64(&mut int_ovf, i64::MIN);
    int_ovf.extend_from_slice(&[0x42, 0x7f, 0x7f, 0x1a]);

    let mut misalign = Vec::new();
    op_i64(&mut misalign, 0x1_0001);
    misalign.extend_from_slice(&[0xfe, 0x11, 0x03, 0x00, 0x1a]);

    let mut caught_exn = vec![0x02, 0x40, 0x1f, 0x40, 0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x0b, 0x0b];
    op_i32(&mut caught_exn, 1);
    op_i64(&mut caught_exn, 0x1_2000);
    op_i64(&mut caught_exn, 14);
    op_call(&mut caught_exn, 0);
    caught_exn.push(0x1a);
    op_i32(&mut caught_exn, 0);
    op_call(&mut caught_exn, 1);
    caught_exn.push(0x1a);

    let mut base = BaseImage::new();
    base.insert_file("/bin/t_oob_mem", 0o755, build_trapper(oob_mem, None, &[], Vec::new(), Vec::new(), Vec::new(), Vec::new()));
    base.insert_file("/bin/t_oob_tab", 0o755, build_trapper(vec![0x42, 99, 0x11, 0x00, 0x00], Some(4), &[], Vec::new(), Vec::new(), Vec::new(), Vec::new()));
    base.insert_file("/bin/t_null", 0o755, build_trapper(vec![0x42, 0, 0x11, 0x00, 0x00], Some(4), &[], Vec::new(), Vec::new(), Vec::new(), Vec::new()));
    base.insert_file(
        "/bin/t_badsig",
        0o755,
        build_trapper(vec![0x41, 7, 0x42, 2, 0x11, 0x03, 0x00], Some(4), &[(&[0x7f], &[])], vec![(0, Vec::new(), Vec::new())], vec![3], Vec::new(), Vec::new()),
    );
    base.insert_file("/bin/t_stack", 0o755, stack_overflow_wasm());
    base.insert_file("/bin/t_unreach", 0o755, build_trapper(vec![0x00], None, &[], Vec::new(), Vec::new(), Vec::new(), Vec::new()));
    base.insert_file("/bin/t_wait", 0o755, build_trapper(atomic_wait, None, &[], Vec::new(), Vec::new(), Vec::new(), Vec::new()));
    base.insert_file("/bin/t_div0", 0o755, build_trapper(div_zero, None, &[], Vec::new(), Vec::new(), Vec::new(), Vec::new()));
    base.insert_file("/bin/t_ovf", 0o755, build_trapper(int_ovf, None, &[], Vec::new(), Vec::new(), Vec::new(), Vec::new()));
    base.insert_file("/bin/t_f2i", 0o755, build_trapper(vec![0x44, 0, 0, 0, 0, 0, 0, 0xf8, 0x7f, 0xaa, 0x1a], None, &[], Vec::new(), Vec::new(), Vec::new(), Vec::new()));
    base.insert_file("/bin/t_bus", 0o755, build_trapper(misalign, None, &[], Vec::new(), Vec::new(), Vec::new(), Vec::new()));
    base.insert_file("/bin/t_exn", 0o755, build_trapper(vec![0x08, 0x00], None, &[], Vec::new(), Vec::new(), vec![0], Vec::new()));
    base.insert_file(
        "/bin/t_catch",
        0o755,
        build_trapper(caught_exn, None, &[], Vec::new(), Vec::new(), vec![0], vec![(0x1_2000, b"EXN_CAUGHT_OK\n".to_vec())]),
    );

    let script = concat!(
        "/bin/t_oob_mem; echo m=$?; ",
        "/bin/t_oob_tab; echo t=$?; ",
        "/bin/t_null; echo n=$?; ",
        "/bin/t_badsig; echo s=$?; ",
        "/bin/t_stack; echo k=$?; ",
        "/bin/t_unreach; echo u=$?; ",
        "/bin/t_wait; echo w=$?; ",
        "/bin/t_div0; echo d=$?; ",
        "/bin/t_ovf; echo o=$?; ",
        "/bin/t_f2i; echo f=$?; ",
        "/bin/t_bus; echo b=$?; ",
        "/bin/t_exn; echo e=$?; ",
        "/bin/t_catch; echo c=$?"
    );
    let out = run_busybox_sh(base, script);
    assert_eq!(out.exit_code, 0);
    let expected = format!(
        "m={segv}\nt={segv}\nn={segv}\ns={segv}\nk={segv}\n\
         u={ill}\nw={ill}\nd={fpe}\no={fpe}\nf={fpe}\n\
         b={bus}\ne={abrt}\nEXN_CAUGHT_OK\nc=0\n",
        segv = 128 + i32::from(SIGSEGV),
        ill = 128 + i32::from(SIGILL),
        fpe = 128 + i32::from(SIGFPE),
        bus = 128 + i32::from(SIGBUS),
        abrt = 128 + i32::from(SIGABRT),
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), expected);
}

#[test]
fn pid1_trap_and_multithreaded_child_trap_never_escape_scheduler() {
    let os = WasmOs::new(64 << 20).unwrap_or_else(|e| panic!("WasmOs::new: {e:?}"));

    for (wasm, sig) in [
        (stack_overflow_wasm(), SIGSEGV),
        (build_trapper(vec![0x00], None, &[], Vec::new(), Vec::new(), Vec::new(), Vec::new()), SIGILL),
        (build_trapper(vec![0x08, 0x00], None, &[], Vec::new(), Vec::new(), vec![0], Vec::new()), SIGABRT),
    ] {
        let out = run_async(os.run_command(&wasm, &["/bin/pid1_trap"], &[], b""))
            .unwrap_or_else(|e| panic!("PID 1 trap escaped scheduler: {e:?}"));
        assert_eq!(out.exit_code, 128 + i32::from(sig));
        assert_eq!(os.budget().used(), 0);
    }

    let mut mt = WasmMod {
        target_flags: Some(0),
        import_mem64_min: Some(4),
        globals: vec![(0x7e, true, 0x3_0000), (0x7e, true, 0x1_0000)],
        ..WasmMod::default()
    };
    let ty_start = mt.add_type(&[], &[]); // 0
    let ty_tclone = mt.add_type(&[0x7e, 0x7e, 0x7e, 0x7e, 0x7e], &[0x7e]); // 1
    let ty_futex = mt.add_type(&[0x7e, 0x7f, 0x7f, 0x7e, 0x7e, 0x7f], &[0x7e]); // 2
    let ty_thread = mt.add_type(&[0x7e], &[]); // 3
    mt.import_funcs = vec![
        ("linux", "SYS_thread_clone", ty_tclone), // 0
        ("linux", "SYS_futex", ty_futex),         // 1
    ];
    let mut mt_start = Vec::new();
    op_i64(&mut mt_start, 0x0001_0f00);
    op_i64(&mut mt_start, 0x2_8000);
    op_i64(&mut mt_start, 0);
    op_i64(&mut mt_start, 0x1_1000);
    op_i64(&mut mt_start, 0);
    op_call(&mut mt_start, 0);
    mt_start.push(0x1a);
    op_i64(&mut mt_start, 0x1_2000);
    op_i32(&mut mt_start, 0);
    op_i32(&mut mt_start, 0);
    op_i64(&mut mt_start, 0);
    op_i64(&mut mt_start, 0);
    op_i32(&mut mt_start, 0);
    op_call(&mut mt_start, 1);
    mt_start.push(0x1a);

    let mut worker = Vec::new();
    op_i32(&mut worker, 1);
    op_i64(&mut worker, 0x1_0000);
    worker.extend_from_slice(&[0x28, 0x02, 0x00, 0x6d, 0x1a]);

    mt.defined_funcs.push((ty_start, Vec::new(), mt_start));
    mt.defined_funcs.push((ty_thread, Vec::new(), worker));
    mt.exports = vec![
        ("_start", 0x00, 2),
        ("__submilli_thread_start", 0x00, 3),
        ("__stack_pointer", 0x03, 0),
        ("__tls_base", 0x03, 1),
    ];

    let mut base = BaseImage::new();
    base.insert_file("/bin/mt_fpe", 0o755, mt.encode());
    let out = run_busybox_sh(base, "/bin/mt_fpe; echo mt=$?; echo done");
    assert_eq!(out.exit_code, 0);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("mt={}\ndone\n", 128 + i32::from(SIGFPE))
    );
}

//! End-to-end crash backtrace, DWARF v4 symbolication, Rust/C++ demangling, `.cwasm` DWARF
//! survival, and cross-DSO crash attribution tests (`SUB-2567`).

#![allow(clippy::panic)]

#[path = "support/dwarf.rs"]
mod dwarf;
mod wasm_builders;

use std::fs;
use std::sync::Arc;
use std::time::SystemTime;

use wasmos_abi::signal::{SIGABRT, SIGBUS, SIGFPE, SIGILL, SIGSEGV};
use wasmos_kernel::vfs::BaseImage;
use wasmos_vm::{CrashReason, Host, HostConfig, KernelError, OsConfig, RunOutput};

use dwarf::{
    DwarfSubprogramSpec, append_dwarf_v4_sections, find_defined_func_code_ranges, push_name_section,
};
use wasm_builders::{
    WasmMod, fixture_bin, op_call, op_i32, op_i64, push_dylink0_section, push_section, push_str,
    push_target_v2_section, push_uleb, run_async,
};

/// Runs `config` as an OS on `host` and waits for it to end.
fn run_os(host: &Arc<Host>, config: OsConfig) -> Result<RunOutput, KernelError> {
    run_async(host.create_os(config)?.run())
}

/// An OS with 64 MiB whose command is `wasm`, installed at `exe` in an otherwise empty root.
fn command(wasm: &[u8], exe: &str) -> OsConfig {
    let mut rootfs = BaseImage::new();
    rootfs.insert_file(exe, 0o755, wasm.to_vec());
    OsConfig { rootfs, argv: vec![exe.to_string()], memory_max: 64 << 20, ..OsConfig::default() }
}

fn build_dwarf_crasher_module() -> Vec<u8> {
    let mut m = WasmMod {
        target_flags: Some(0),
        import_mem64_min: Some(4),
        globals: vec![(0x7e, true, 0x3_0000), (0x7e, true, 0x1_0000)],
        ..WasmMod::default()
    };
    let ty_void = m.add_type(&[], &[]);
    let mut start = Vec::new();
    op_call(&mut start, 1);
    let mut engine_run = Vec::new();
    op_call(&mut engine_run, 2);
    let mut boom = Vec::new();
    op_i64(&mut boom, 0x1000_0000);
    boom.extend_from_slice(&[0x28, 0x02, 0x00, 0x1a]);

    m.defined_funcs.push((ty_void, Vec::new(), start));
    m.defined_funcs.push((ty_void, Vec::new(), engine_run));
    m.defined_funcs.push((ty_void, Vec::new(), boom));
    m.exports = vec![
        ("_start", 0x00, 0),
        ("__stack_pointer", 0x03, 0),
        ("__tls_base", 0x03, 1),
    ];

    let mut wasm = m.encode();
    let ranges = find_defined_func_code_ranges(&wasm);
    let (r0, r1, r2) = (
        ranges.first().copied().unwrap_or((0, 1)),
        ranges.get(1).copied().unwrap_or((0, 1)),
        ranges.get(2).copied().unwrap_or((0, 1)),
    );
    push_name_section(
        &mut wasm,
        &[
            (0, "_start"),
            (1, "_ZN5myapp6Engine3runEi"),
            (2, "_ZN5myapp5inner4boom17h0123456789abcdefE"),
        ],
    );
    append_dwarf_v4_sections(
        &mut wasm,
        &["src/boom.rs", "src/engine.cpp"],
        &[
            DwarfSubprogramSpec {
                name: "_start",
                low_pc: r0.0,
                high_pc: r0.1,
                file_idx: 2,
                line: 5,
                col: 1,
                inlined: None,
            },
            DwarfSubprogramSpec {
                name: "_ZN5myapp6Engine3runEi",
                low_pc: r1.0,
                high_pc: r1.1,
                file_idx: 2,
                line: 17,
                col: 5,
                inlined: None,
            },
            DwarfSubprogramSpec {
                name: "_ZN5myapp5inner4boom17h0123456789abcdefE",
                low_pc: r2.0,
                high_pc: r2.1,
                file_idx: 1,
                line: 42,
                col: 9,
                inlined: Some(("_ZN5myapp12inline_deref17hfedcba9876543210E", 1, 30, 3)),
            },
        ],
    );
    wasm
}

#[test]
fn dwarf_crash_backtrace_demangles_inlines_and_survives_cwasm_disk_cache() {
    let wasm = build_dwarf_crasher_module();
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let cache_dir = std::env::temp_dir().join(format!(
        "wasmos-dwarf-crash-{}-{nanos}",
        std::process::id()
    ));

    // Pass 1: Cold compile writes `.cwasm` with embedded DWARF.
    // Pass 2: Fresh Host hits zero-copy `.cwasm` mmap cache and still resolves DWARF.
    for (pass, expect_hits) in [(1_u8, 0_usize), (2_u8, 1_usize)] {
        let host = Arc::new(
            Host::new(HostConfig { cache_dir: Some(&cache_dir), ..HostConfig::default() })
                .unwrap_or_else(|e| panic!("pass {pass} Host: {e:?}")),
        );
        let out = run_os(&host, command(&wasm, "/bin/dwarf_crasher"))
            .unwrap_or_else(|e| panic!("pass {pass} run: {e:?}"));

        assert_eq!(out.exit_code, 128 + i32::from(SIGSEGV));
        assert_eq!(host.cache_stats().map(|(h, _)| h), Some(expect_hits));

        let crash = out
            .main_crash()
            .unwrap_or_else(|| panic!("pass {pass}: expected PID 1 CrashReport"));
        assert_eq!(crash.pid, 1);
        assert_eq!(crash.tid, 1);
        assert_eq!(crash.exe_path, "/bin/dwarf_crasher");
        assert_eq!(crash.signal, SIGSEGV);
        assert_eq!(crash.signal_name, "SIGSEGV");
        assert_eq!(crash.reason, CrashReason::MemoryOutOfBounds);
        assert_eq!(crash.fault_address, Some(0x1000_0000));
        assert!(
            crash.frames.len() >= 4,
            "expected >= 4 frames (inlined + boom + Engine::run + _start), got: {:#?}",
            crash.frames
        );

        let f0 = crash.frames.first().unwrap_or_else(|| panic!("missing frame 0"));
        assert!(f0.inlined, "frame 0 should be DWARF-inlined: {f0:?}");
        assert!(f0.has_dwarf);
        assert_eq!(f0.func_name.as_deref(), Some("myapp::inline_deref"));
        assert_eq!(f0.file.as_deref(), Some("src/boom.rs"));
        assert_eq!(f0.line, Some(42));
        assert_eq!(f0.column, Some(9));
        assert_eq!(f0.module.as_deref(), Some("/bin/dwarf_crasher"));

        let f1 = crash.frames.get(1).unwrap_or_else(|| panic!("missing frame 1"));
        assert!(!f1.inlined);
        assert_eq!(f1.func_name.as_deref(), Some("myapp::inner::boom"));
        assert_eq!(f1.file.as_deref(), Some("src/boom.rs"));
        assert_eq!(f1.line, Some(30));

        let f2 = crash.frames.get(2).unwrap_or_else(|| panic!("missing frame 2"));
        assert_eq!(f2.func_name.as_deref(), Some("myapp::Engine::run(int)"));
        assert_eq!(f2.file.as_deref(), Some("src/engine.cpp"));
        assert_eq!(f2.line, Some(17));

        let rendered = crash.to_string();
        assert!(rendered.contains("SIGSEGV (signal 11): memory out of bounds at 0x10000000"));
        assert!(rendered.contains("myapp::inline_deref [inlined]"));
        assert!(rendered.contains("at src/boom.rs:42:9"));
        assert!(rendered.contains("myapp::Engine::run(int)"));
    }

    let _ = fs::remove_dir_all(&cache_dir);
}

#[test]
fn captures_crash_reports_for_sigabrt_tkill_sigill_sigfpe_sigbus_and_cross_dso() {
    let host = Arc::new(
        Host::new(HostConfig::default()).unwrap_or_else(|e| panic!("Host::new: {e:?}")),
    );

    // 1. Self-raised SIGABRT via SYS_tkill (same path as musl `abort()`).
    let mut abrt = WasmMod {
        target_flags: Some(0),
        import_mem64_min: Some(4),
        globals: vec![(0x7e, true, 0x3_0000), (0x7e, true, 0x1_0000)],
        ..WasmMod::default()
    };
    let ty_void = abrt.add_type(&[], &[]);
    let ty_tkill = abrt.add_type(&[0x7f, 0x7f], &[0x7e]);
    abrt.import_funcs.push(("linux", "SYS_tkill", ty_tkill));
    let mut start_body = Vec::new();
    op_call(&mut start_body, 2);
    let mut helper_body = Vec::new();
    op_i32(&mut helper_body, 1);
    op_i32(&mut helper_body, i32::from(SIGABRT));
    op_call(&mut helper_body, 0);
    helper_body.push(0x1a);
    abrt.defined_funcs.push((ty_void, Vec::new(), start_body));
    abrt.defined_funcs.push((ty_void, Vec::new(), helper_body));
    abrt.exports = vec![
        ("_start", 0x00, 1),
        ("__stack_pointer", 0x03, 0),
        ("__tls_base", 0x03, 1),
    ];
    let mut abrt_wasm = abrt.encode();
    push_name_section(&mut abrt_wasm, &[(1, "_start"), (2, "my_abort_helper")]);

    let out = run_os(&host, command(&abrt_wasm, "/bin/aborter"))
        .unwrap_or_else(|e| panic!("aborter: {e:?}"));
    assert_eq!(out.exit_code, 128 + i32::from(SIGABRT));
    let crash = out.main_crash().unwrap_or_else(|| panic!("expected SIGABRT report"));
    assert_eq!(crash.signal, SIGABRT);
    assert_eq!(crash.reason, CrashReason::Signal);
    assert_eq!(
        crash.frames.first().and_then(|f| f.func_name.as_deref()),
        Some("my_abort_helper")
    );

    // 2. SIGILL (unreachable), SIGFPE (div0), SIGBUS (misaligned atomic).
    for (body, expected_sig, expected_reason) in [
        (vec![0x00], SIGILL, CrashReason::Unreachable),
        (
            {
                let mut b = Vec::new();
                op_i32(&mut b, 1);
                op_i64(&mut b, 0x1_0000);
                b.extend_from_slice(&[0x28, 0x02, 0x00, 0x6d, 0x1a]);
                b
            },
            SIGFPE,
            CrashReason::IntegerDivisionByZero,
        ),
        (
            {
                let mut b = Vec::new();
                op_i64(&mut b, 0x1_0001);
                b.extend_from_slice(&[0xfe, 0x11, 0x03, 0x00, 0x1a]);
                b
            },
            SIGBUS,
            CrashReason::HeapMisaligned,
        ),
    ] {
        let mut m = WasmMod {
            target_flags: Some(0),
            import_mem64_min: Some(4),
            globals: vec![(0x7e, true, 0x3_0000), (0x7e, true, 0x1_0000)],
            ..WasmMod::default()
        };
        let t = m.add_type(&[], &[]);
        m.defined_funcs.push((t, Vec::new(), body));
        m.exports = vec![
            ("_start", 0x00, 0),
            ("__stack_pointer", 0x03, 0),
            ("__tls_base", 0x03, 1),
        ];
        let mut w = m.encode();
        push_name_section(&mut w, &[(0, "trap_entry")]);
        let r = run_os(&host, command(&w, "/bin/trapper"))
            .unwrap_or_else(|e| panic!("trapper: {e:?}"));
        assert_eq!(r.exit_code, 128 + i32::from(expected_sig));
        let c = r.main_crash().unwrap_or_else(|| panic!("expected crash report"));
        assert_eq!(c.signal, expected_sig);
        assert_eq!(c.reason, expected_reason);
        assert_eq!(c.frames.first().and_then(|f| f.func_name.as_deref()), Some("trap_entry"));
    }

    // 3. Cross-DSO (`dylink.0`) crash attributes frames to `/lib/libcrash.so` and `/bin/dso_app`.
    let encode_dso = |needed: &[&str], imp_fn: Option<&str>, exp_fn: &str, body: &[u8]| -> Vec<u8> {
        let mut w = b"\0asm\x01\0\0\0".to_vec();
        push_dylink0_section(&mut w, 64, 0, needed);
        push_target_v2_section(&mut w, 0);
        push_section(&mut w, 1, &[1, 0x60, 0, 0]);
        let mut imps = Vec::new();
        push_uleb(&mut imps, if imp_fn.is_some() { 7 } else { 6 });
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
        if let Some(f) = imp_fn {
            push_str(&mut imps, "env");
            push_str(&mut imps, f);
            imps.extend_from_slice(&[0x00, 0x00]);
        }
        push_section(&mut w, 2, &imps);
        push_section(&mut w, 3, &[1, 0]);
        let fn_idx = u32::from(imp_fn.is_some());
        let mut exps = Vec::new();
        push_uleb(&mut exps, 1);
        push_str(&mut exps, exp_fn);
        exps.push(0x00);
        push_uleb(&mut exps, u64::from(fn_idx));
        push_section(&mut w, 7, &exps);
        let mut fb = vec![0x00];
        fb.extend_from_slice(body);
        fb.push(0x0b);
        let mut code = vec![1];
        push_uleb(&mut code, u64::try_from(fb.len()).unwrap_or(0));
        code.extend_from_slice(&fb);
        push_section(&mut w, 10, &code);
        push_name_section(&mut w, &[(fn_idx, exp_fn)]);
        w
    };

    let mut base = BaseImage::new();
    base.insert_file("/lib/libcrash.so", 0o755, encode_dso(&[], None, "lib_explode", &[0x00]));
    base.insert_file(
        "/bin/dso_app",
        0o755,
        encode_dso(&["libcrash.so"], Some("lib_explode"), "_start", &[0x10, 0x00]),
    );
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("rt: {e}"));
    let dso_cfg = OsConfig {
        rootfs: base,
        argv: vec!["/bin/dso_app".into()],
        memory_max: 64 << 20,
        ..OsConfig::default()
    };
    let dso_out = rt
        .block_on(async { host.create_os(dso_cfg)?.run().await })
        .unwrap_or_else(|e| panic!("dso run: {e:?}"));
    assert_eq!(dso_out.exit_code, 128 + i32::from(SIGILL));
    let dso_crash = dso_out.main_crash().unwrap_or_else(|| panic!("expected DSO crash report"));
    assert_eq!(dso_crash.frames.len(), 2, "frames: {:#?}", dso_crash.frames);
    assert_eq!(
        dso_crash.frames.first().and_then(|f| f.module.as_deref()),
        Some("/lib/libcrash.so")
    );
    assert_eq!(
        dso_crash.frames.first().and_then(|f| f.func_name.as_deref()),
        Some("lib_explode")
    );
    assert_eq!(
        dso_crash.frames.get(1).and_then(|f| f.module.as_deref()),
        Some("/bin/dso_app")
    );
}

#[test]
fn child_crash_under_busybox_records_crash_report_while_os_continues() {
    let busybox = fs::read(fixture_bin("dyncall/busybox-v2.wasm"))
        .unwrap_or_else(|e| panic!("read busybox-v2.wasm: {e}"));
    let mut base = BaseImage::new();
    base.insert_file("/bin/sh", 0o755, busybox);
    base.insert_file("/bin/dwarf_crasher", 0o755, build_dwarf_crasher_module());

    let host = Arc::new(
        Host::new(HostConfig::default()).unwrap_or_else(|e| panic!("Host::new: {e:?}")),
    );
    let cfg = OsConfig {
        rootfs: base,
        argv: vec!["/bin/sh".into(), "-c".into(), "/bin/dwarf_crasher; echo status=$?".into()],
        env: vec!["PATH=/bin".into()],
        memory_max: 128 << 20,
        ..OsConfig::default()
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("rt: {e}"));
    let (out, budget) = rt.block_on(async {
        let handle = host
            .create_os(cfg)
            .unwrap_or_else(|e| panic!("create_os: {e:?}"))
            .start()
            .await
            .unwrap_or_else(|e| panic!("start: {e:?}"));
        let budget = Arc::clone(handle.budget());
        (handle.wait().await.unless_faulted().unwrap_or_else(|e| panic!("wait: {e}")), budget)
    });

    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout, b"status=139\n");
    assert!(out.main_crash().is_none(), "PID 1 exited cleanly");
    assert_eq!(out.crashes.len(), 1, "expected 1 child crash report: {:#?}", out.crashes);
    let child_crash = out.crashes.first().unwrap_or_else(|| panic!("missing child crash"));
    assert_ne!(child_crash.pid, 1);
    assert_eq!(child_crash.exe_path, "/bin/dwarf_crasher");
    assert_eq!(child_crash.signal, SIGSEGV);
    assert_eq!(child_crash.fault_address, Some(0x1000_0000));
    assert_eq!(
        child_crash.frames.first().and_then(|f| f.func_name.as_deref()),
        Some("myapp::inline_deref")
    );
    assert_eq!(
        child_crash.frames.first().and_then(|f| f.file.as_deref()),
        Some("src/boom.rs")
    );
    assert_eq!(budget.used(), 0, "OS memory budget leaked");
}

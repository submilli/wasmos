//! M1-07 integration tests: single immutable Host-level `Linker`, explicit import resolution
//! per instantiation, and byte-budgeted LRU `ModuleCache` shared across OSes (`docs/arch.md` §3.4).

#![allow(clippy::panic)]

mod support;
mod wasm_builders;

use std::sync::Arc;

use support::{Arg, WasmOs, WasmProg, decode_i64s};
use wasm_builders::{WasmMod, op_call, op_i32, op_i64};
use wasmos_abi::Errno;
use wasmos_kernel::signal::SIGSEGV;
use wasmos_vm::{GuestFault, Host, KernelError, Os};
use wasmtime::Module;

fn build_tagged_echo_wasm(tag: i64) -> Vec<u8> {
    let mut p = WasmProg::new().with_kernel_block();
    let tag_loc = p.local_i64();
    p.i64_const(tag);
    p.local_set(tag_loc);
    p.record_local_i64(tag_loc);
    let _ = p.record_sys("SYS_getpid", &[]);
    p.finish()
}

fn build_dyncall_static_wasm(invoke_dyncall: bool) -> Vec<u8> {
    let mut m = WasmMod {
        target_flags: Some(0),
        import_mem64_min: Some(4),
        import_kb_global: true,
        globals: vec![(0x7e, true, 0x3_0000), (0x7e, true, 0x1_0000)],
        exports: vec![
            ("_start", 0x00, 2),
            ("__stack_pointer", 0x03, 1),
            ("__tls_base", 0x03, 2),
        ],
        ..WasmMod::default()
    };
    let ty_dyncall = m.add_type(&[0x7e], &[]);
    let ty_exit = m.add_type(&[0x7f], &[0x7e]);
    let ty_start = m.add_type(&[], &[]);
    m.import_funcs = vec![
        ("submilli", "dyncall_v", ty_dyncall),
        ("linux", "SYS_exit_group", ty_exit),
    ];
    let mut body = Vec::new();
    if invoke_dyncall {
        op_i64(&mut body, 0x0100_0000);
        op_call(&mut body, 0);
    }
    op_i32(&mut body, 0);
    op_call(&mut body, 1);
    body.push(0x1a);
    m.defined_funcs.push((ty_start, Vec::new(), body));
    m.encode()
}

fn build_unknown_import_static_wasm() -> Vec<u8> {
    let mut m = WasmMod {
        target_flags: Some(0),
        import_mem64_min: Some(4),
        globals: vec![(0x7e, true, 0x3_0000), (0x7e, true, 0x1_0000)],
        exports: vec![
            ("_start", 0x00, 1),
            ("__stack_pointer", 0x03, 0),
            ("__tls_base", 0x03, 1),
        ],
        ..WasmMod::default()
    };
    let ty_void = m.add_type(&[], &[]);
    m.import_funcs = vec![("env", "missing_host_fn", ty_void)];
    m.defined_funcs.push((ty_void, Vec::new(), Vec::new()));
    m.encode()
}

#[test]
fn host_and_os_are_send_and_sync() {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Host>();
    assert_send_sync::<Os>();
    assert_send_sync::<WasmOs>();
}

#[test]
fn two_oses_on_one_host_share_compiled_module_and_immutable_linker() {
    let host = Arc::new(Host::new().unwrap_or_else(|e| panic!("Host::new: {e:?}")));
    let os1 = WasmOs::with_host(Arc::clone(&host), 64 << 20);
    let os2 = WasmOs::with_host(Arc::clone(&host), 64 << 20);

    let wasm = build_tagged_echo_wasm(42);

    let (m1, h1) = os1
        .compile(&wasm)
        .unwrap_or_else(|e| panic!("os1.compile: {e:?}"));
    let (m2, h2) = os2
        .compile(&wasm)
        .unwrap_or_else(|e| panic!("os2.compile: {e:?}"));
    assert!(
        Module::same(&m1, &m2),
        "two OSes on one Host must share the exact same compiled Module"
    );
    assert_eq!(h1, h2);

    let st_after_compile = host.module_cache_stats();
    assert_eq!(st_after_compile.entries, 1);
    assert_eq!(st_after_compile.misses, 1);
    assert_eq!(st_after_compile.hits, 1);
    assert!(st_after_compile.used_bytes > 0);
    assert!(st_after_compile.used_bytes <= st_after_compile.max_bytes);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("tokio runtime: {e}"));

    let out1 = rt
        .block_on(os1.run_command(&wasm, &["/bin/echo42"], &[], b""))
        .unwrap_or_else(|e| panic!("os1 run: {e:?}"));
    let out2 = rt
        .block_on(os2.run_command(&wasm, &["/bin/echo42"], &[], b""))
        .unwrap_or_else(|e| panic!("os2 run: {e:?}"));

    assert_eq!(out1.exit_code, 0);
    assert_eq!(out2.exit_code, 0);
    assert_eq!(decode_i64s(&out1.stdout), vec![42, 1]);
    assert_eq!(decode_i64s(&out2.stdout), vec![42, 1]);

    let st_after_runs = host.module_cache_stats();
    assert_eq!(
        st_after_runs.misses, 1,
        "subsequent runs across OSes must hit the Host module cache without recompiling"
    );
    assert_eq!(st_after_runs.hits, 3);
    assert_eq!(os1.budget().used(), 0);
    assert_eq!(os2.budget().used(), 0);
}

#[test]
fn host_module_cache_evicts_lru_entries_under_tight_byte_budget() {
    let wasm_a = build_tagged_echo_wasm(101);
    let wasm_b = build_tagged_echo_wasm(202);
    let wasm_c = build_tagged_echo_wasm(303);

    // Measure the exact compiled footprint of one module on this host architecture.
    let probe = Host::new().unwrap_or_else(|e| panic!("probe Host::new: {e:?}"));
    let _ = probe
        .compile(&wasm_a)
        .unwrap_or_else(|e| panic!("probe compile: {e:?}"));
    let one_entry_bytes = probe.module_cache_stats().used_bytes;
    assert!(one_entry_bytes > 0);

    // Size the Host module cache to fit exactly two modules.
    let budget_bytes = one_entry_bytes.saturating_mul(2);
    let host = Arc::new(
        Host::with_options(None, budget_bytes)
            .unwrap_or_else(|e| panic!("Host::with_options: {e:?}")),
    );

    let (mod_a1, _) = host
        .compile(&wasm_a)
        .unwrap_or_else(|e| panic!("compile A: {e:?}"));
    let _ = host
        .compile(&wasm_b)
        .unwrap_or_else(|e| panic!("compile B: {e:?}"));
    let st_two = host.module_cache_stats();
    assert_eq!(st_two.entries, 2);
    assert_eq!(st_two.misses, 2);
    assert_eq!(st_two.evictions, 0);
    assert!(st_two.used_bytes <= budget_bytes);

    // Touch A so B becomes the least recently used entry.
    let (mod_a2, _) = host
        .compile(&wasm_a)
        .unwrap_or_else(|e| panic!("hit A: {e:?}"));
    assert!(Module::same(&mod_a1, &mod_a2));
    assert_eq!(host.module_cache_stats().hits, 1);

    // Compiling C must evict B while keeping A cached within `budget_bytes`.
    let _ = host
        .compile(&wasm_c)
        .unwrap_or_else(|e| panic!("compile C: {e:?}"));
    let st_evict = host.module_cache_stats();
    assert!(st_evict.used_bytes <= budget_bytes);
    assert_eq!(st_evict.entries, 2);
    assert_eq!(st_evict.misses, 3);
    assert_eq!(st_evict.evictions, 1);

    // A must still be a cache hit (same compiled Module); B must miss and recompile.
    let (mod_a3, _) = host
        .compile(&wasm_a)
        .unwrap_or_else(|e| panic!("still hit A: {e:?}"));
    assert!(Module::same(&mod_a1, &mod_a3));
    assert_eq!(host.module_cache_stats().hits, 2);
    assert_eq!(host.module_cache_stats().misses, 3);

    let _ = host
        .compile(&wasm_b)
        .unwrap_or_else(|e| panic!("recompile B: {e:?}"));
    let st_final = host.module_cache_stats();
    assert!(st_final.used_bytes <= budget_bytes);
    assert_eq!(st_final.misses, 4);
    assert!(st_final.evictions >= 2);

    // Every module still executes cleanly through `WasmOs::with_host`.
    let os = WasmOs::with_host(Arc::clone(&host), 64 << 20);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("tokio runtime: {e}"));
    for (wasm, expected_tag) in [(&wasm_a, 101_i64), (&wasm_b, 202), (&wasm_c, 303)] {
        let out = rt
            .block_on(os.run_command(wasm, &["/bin/tag"], &[], b""))
            .unwrap_or_else(|e| panic!("run {expected_tag}: {e:?}"));
        assert_eq!(out.exit_code, 0);
        assert_eq!(decode_i64s(&out.stdout), vec![expected_tag, 1]);
    }
    assert_eq!(os.budget().used(), 0);
}

#[test]
fn explicit_static_imports_resolve_dyncall_imports_and_reject_unknown_imports() {
    let host = Arc::new(Host::new().unwrap_or_else(|e| panic!("Host::new: {e:?}")));
    let os = WasmOs::with_host(Arc::clone(&host), 64 << 20);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("tokio runtime: {e}"));

    // 1. Static module importing `submilli.dyncall_v` + `submilli.__kernel_block` runs cleanly
    //    when the import is not called.
    let safe_wasm = build_dyncall_static_wasm(false);
    let out_ok = rt
        .block_on(os.run_command(&safe_wasm, &["/bin/dyncall_ok"], &[], b""))
        .unwrap_or_else(|e| panic!("safe dyncall run: {e:?}"));
    assert_eq!(out_ok.exit_code, 0);

    // 2. Calling the explicitly bound `submilli.dyncall_v` import enters the RV64 interpreter;
    //    nothing is mapped at the target, so the process ends with SIGSEGV.
    let trap_wasm = build_dyncall_static_wasm(true);
    let out_trap = rt
        .block_on(os.run_command(&trap_wasm, &["/bin/dyncall_trap"], &[], b""))
        .unwrap_or_else(|e| panic!("trap dyncall run: {e:?}"));
    assert_eq!(out_trap.exit_code, 128 + i32::from(SIGSEGV));

    // 3. Static module with an unknown `env.missing_host_fn` import fails with ENOEXEC guest fault.
    let bad_wasm = build_unknown_import_static_wasm();
    let err = rt.block_on(os.run_command(&bad_wasm, &["/bin/bad_imp"], &[], b""));
    assert!(
        matches!(
            err,
            Err(KernelError::Guest(GuestFault::InvalidBinary {
                errno: Errno::Enoexec,
                ..
            }))
        ),
        "unknown static import must fail with ENOEXEC GuestFault, got {err:?}"
    );
    assert_eq!(os.budget().used(), 0);
}

#[test]
fn concurrent_oses_share_immutable_linker_and_module_cache_across_threads() {
    let host = Arc::new(Host::new().unwrap_or_else(|e| panic!("Host::new: {e:?}")));
    let wasm = Arc::new(build_tagged_echo_wasm(777));

    // Also include a static module performing `SYS_write` so syscalls execute concurrently.
    let mut writer = WasmProg::new();
    let msg = writer.cstr("CONCURRENT_OK\n");
    writer.sys("SYS_write", &[Arg::I32(1), Arg::I64(msg), Arg::I64(14)]);
    writer.drop_top();
    let writer_wasm = Arc::new(writer.finish());

    let mut handles = Vec::new();
    for worker in 0..4_i64 {
        let host_c = Arc::clone(&host);
        let wasm_c = Arc::clone(&wasm);
        let writer_c = Arc::clone(&writer_wasm);
        handles.push(std::thread::spawn(move || {
            let os = WasmOs::with_host(host_c, 64 << 20);
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap_or_else(|e| panic!("worker {worker} rt: {e}"));
            for _ in 0..5 {
                let out1 = rt
                    .block_on(os.run_command(&wasm_c, &["/bin/echo777"], &[], b""))
                    .unwrap_or_else(|e| panic!("worker {worker} run1: {e:?}"));
                assert_eq!(out1.exit_code, 0);
                assert_eq!(decode_i64s(&out1.stdout), vec![777, 1]);

                let out2 = rt
                    .block_on(os.run_command(&writer_c, &["/bin/writer"], &[], b""))
                    .unwrap_or_else(|e| panic!("worker {worker} run2: {e:?}"));
                assert_eq!(out2.exit_code, 0);
                assert_eq!(out2.stdout, b"CONCURRENT_OK\n");
            }
            assert_eq!(os.budget().used(), 0);
        }));
    }

    for h in handles {
        h.join().unwrap_or_else(|_| panic!("worker thread panicked"));
    }

    let st = host.module_cache_stats();
    assert_eq!(st.entries, 2);
    assert!(st.hits >= 32, "expected heavy cache reuse across 40 runs, got {st:?}");
}

//! Lifecycle, dynamic-linking, OOM, and kernel-bug fault boundary tests (`docs/arch.md` §3.3,
//! §3.5; `docs/arch-plan.md` M1-05, M1-10):
//! - Failed `execve` (missing `_start`, missing `DT_NEEDED` `.so`, trapping
//!   `__wasm_apply_data_relocs`) builds before destroying, returns `-ENOEXEC` to the caller, and
//!   never kills the caller or crashes the OS.
//! - `fork` under a tight OS memory budget rewinds the parent with `-ENOMEM` and keeps running.
//! - Dynamic `GOT.func` unresolved calls, mistyped cross-DSO calls, and unbounded `GOT.func`
//!   host-reentry recursion terminate the faulting process with `SIGSEGV`: at the nesting cap
//!   when the frames are small, and at the Wasm stack limit the nested entries share when they
//!   are not (`docs/arch.md` §3.6, §13.3; **[E9]** from a guest binary).
//! - Genuine host/kernel failures (`BrokenEntropy`) surface as `KernelError::Bug(KernelBug::Host)`.

#![allow(clippy::panic)]

mod support;
mod wasm_builders;

use std::sync::Arc;

use support::{new_host, run_os, run_os_blocking, strs, wasm_config};
use wasmos_abi::signal::SIGSEGV;
use wasmos_abi::{Errno, TargetHeader, kernel_block};
use wasmos_kernel::entropy::Entropy;
use wasmos_kernel::vfs::BaseImage;
use wasmos_vm::{GuestFault, KernelBug, KernelError, OsConfig, RunOutput};

use wasm_builders::{
    WasmMod, fixture_bin, op_call, op_i32, op_i64, op_mem, push_dylink0_section, push_section,
    push_sleb, push_str, push_target_v2_section, push_uleb, run_async,
};

fn run_busybox_sh(mut base: BaseImage, script: &str) -> RunOutput {
    let busybox = std::fs::read(fixture_bin("dyncall/busybox-v2.wasm"))
        .unwrap_or_else(|e| panic!("read busybox-v2.wasm: {e}"));
    base.insert_file("/bin/sh", 0o755, busybox);
    let cfg = OsConfig {
        rootfs: base,
        argv: strs(&["/bin/sh", "-c", script]),
        env: strs(&["PATH=/bin"]),
        memory_max: 128 << 20,
        ..OsConfig::default()
    };
    // `run_os` asserts that the OS memory budget did not leak.
    run_os_blocking(&new_host(), cfg).unwrap_or_else(|e| panic!("run failed: {e:?}"))
}

/// Encodes a minimal `dylink.0` module for testing dynamic-linker fault paths.
fn encode_minimal_dylink(
    needed: &[&str],
    types: &[(&[u8], &[u8])],
    func_imports: &[(&str, &str, u32)],
    funcs: &[(u32, &[u8], &str)],
) -> Vec<u8> {
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    push_dylink0_section(&mut wasm, 64, 0, needed);
    push_target_v2_section(&mut wasm, 0);

    let mut ty_sec = Vec::new();
    push_uleb(&mut ty_sec, u64::try_from(types.len()).unwrap_or(0));
    for &(params, results) in types {
        ty_sec.push(0x60);
        push_uleb(&mut ty_sec, u64::try_from(params.len()).unwrap_or(0));
        ty_sec.extend_from_slice(params);
        push_uleb(&mut ty_sec, u64::try_from(results.len()).unwrap_or(0));
        ty_sec.extend_from_slice(results);
    }
    push_section(&mut wasm, 1, &ty_sec);

    let mut imps = Vec::new();
    push_uleb(&mut imps, u64::try_from(6_usize.saturating_add(func_imports.len())).unwrap_or(0));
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
    for &(m, n, ty_idx) in func_imports {
        push_str(&mut imps, m);
        push_str(&mut imps, n);
        imps.push(0x00);
        push_uleb(&mut imps, u64::from(ty_idx));
    }
    push_section(&mut wasm, 2, &imps);

    let mut fn_sec = Vec::new();
    push_uleb(&mut fn_sec, u64::try_from(funcs.len()).unwrap_or(0));
    for &(ty_idx, _, _) in funcs {
        push_uleb(&mut fn_sec, u64::from(ty_idx));
    }
    push_section(&mut wasm, 3, &fn_sec);

    let fn_base = u64::try_from(func_imports.len()).unwrap_or(0);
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
        let mut fb = vec![0x00]; // 0 locals
        fb.extend_from_slice(body);
        fb.push(0x0b);
        push_uleb(&mut code, u64::try_from(fb.len()).unwrap_or(0));
        code.extend_from_slice(&fb);
    }
    push_section(&mut wasm, 10, &code);
    wasm
}

#[test]
fn bad_execve_returns_errno_and_dylink_runtime_faults_terminate_child_without_crashing_os() {
    // 1. Valid v2 static binary missing `_start` -> `execve` builds before destroying, returns `ENOEXEC`.
    let mut no_start = WasmMod {
        target_flags: Some(0),
        import_mem64_min: Some(2),
        globals: vec![(0x7e, true, 0x2_0000), (0x7e, true, 0x1_0000)],
        ..WasmMod::default()
    };
    let ty0 = no_start.add_type(&[], &[]);
    no_start.defined_funcs.push((ty0, Vec::new(), Vec::new()));
    no_start.exports = vec![("__stack_pointer", 0x03, 0), ("__tls_base", 0x03, 1)];

    // 2. Dynamic PIE missing `DT_NEEDED` `libnope.so` -> `execve` returns `ENOEXEC` to caller.
    let missing_dep_pie = encode_minimal_dylink(&["libnope.so"], &[(&[], &[])], &[], &[(0, &[], "_start")]);

    // 3. Dynamic PIE whose `.so` `__wasm_apply_data_relocs` traps (`unreachable`) -> `execve` returns `ENOEXEC`.
    let trap_reloc_so = encode_minimal_dylink(&[], &[(&[], &[])], &[], &[(0, &[0x00], "__wasm_apply_data_relocs")]);
    let trap_reloc_pie = encode_minimal_dylink(&["libtrapreloc.so"], &[(&[], &[])], &[], &[(0, &[], "_start")]);

    // 4. Dynamic PIE calling an unresolved `env.missing_fn` (`GOT.func` slot == 0) -> `SIGSEGV` (`139`).
    let unres_pie = encode_minimal_dylink(
        &[],
        &[(&[], &[])],
        &[("env", "missing_fn", 0)],
        &[(0, &[0x10, 0x00], "_start")],
    );

    // 5. Dynamic PIE calling a cross-DSO `env.mismatch_fn` whose definition has a different Wasm
    //    signature -> `make_got_func_trampoline` catches `!func_types_equal` -> `SIGSEGV` (`139`).
    let mismatch_so = encode_minimal_dylink(&[], &[(&[0x7e, 0x7e], &[])], &[], &[(0, &[], "mismatch_fn")]);
    let mismatch_pie = encode_minimal_dylink(
        &["libmismatch.so"],
        &[(&[], &[])],
        &[("env", "mismatch_fn", 0)],
        &[(0, &[0x10, 0x00], "_start")],
    );

    // 6. Mutual cross-DSO recursion through `GOT.func` trampolines (`call_on_fiber`) hits
    //    `MAX_HOST_TO_WASM_ENTRY_DEPTH` (`Trap::StackOverflow`) -> `SIGSEGV` (`139`), never aborts host!
    //    `libping.so` imports `env.pong` (created before `pong` exists -> `GOT.func` trampoline!)
    //    and exports `ping`, which calls `pong`; PIE exports `pong` (calls `ping`) and `_start` (calls `ping`).
    let ping_so = encode_minimal_dylink(
        &[],
        &[(&[], &[])],
        &[("env", "pong", 0)],
        &[(0, &[0x10, 0x00, 0x41, 0, 0x1a], "ping")],
    );
    let pong_pie = encode_minimal_dylink(
        &["libping.so"],
        &[(&[], &[])],
        &[("env", "ping", 0)],
        &[
            (0, &[0x10, 0x00, 0x41, 0, 0x1a], "pong"),
            (0, &[0x10, 0x00], "_start"),
        ],
    );

    let mut base = BaseImage::new();
    base.insert_file("/bin/no_start", 0o755, no_start.encode());
    base.insert_file("/bin/bad_pie", 0o755, missing_dep_pie);
    base.insert_file("/lib/libtrapreloc.so", 0o755, trap_reloc_so);
    base.insert_file("/bin/trap_reloc", 0o755, trap_reloc_pie);
    base.insert_file("/bin/unres_pie", 0o755, unres_pie);
    base.insert_file("/lib/libmismatch.so", 0o755, mismatch_so);
    base.insert_file("/bin/mismatch_pie", 0o755, mismatch_pie);
    base.insert_file("/lib/libping.so", 0o755, ping_so);
    base.insert_file("/bin/pong_pie", 0o755, pong_pie);

    // Subshells `(exec /bin/...)` exercise `SYS_execve` directly: with M1-10 build-before-destroy,
    // `execve` returns `-ENOEXEC` to BusyBox `sh` (which stays alive and does not die by signal,
    // exiting 2 on shell fallback), while direct invocations exercise runtime `GOT.func` faults (`SIGSEGV`).
    let script = concat!(
        "(exec /bin/no_start); echo a=$?; ",
        "(exec /bin/bad_pie); echo b=$?; ",
        "(exec /bin/trap_reloc); echo c=$?; ",
        "/bin/unres_pie; echo d=$?; ",
        "/bin/mismatch_pie; echo e=$?; ",
        "/bin/pong_pie; echo f=$?; ",
        "echo ok"
    );
    let out = run_busybox_sh(base, script);
    assert_eq!(out.exit_code, 0);
    let expected = format!(
        "a=2\nb=2\nc=2\nd={segv}\ne={segv}\nf={segv}\nok\n",
        segv = 128 + i32::from(SIGSEGV),
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), expected);
}

/// A dynamic executable whose `pong` recurses `depth` frames deep and then calls `ping` in
/// `libping.so`, which calls back to `pong` through a `GOT.func` trampoline: every round is a
/// nested host-to-Wasm entry on the same fiber, with `depth` Wasm frames under it.
fn deep_ping_pong(depth: i64) -> BaseImage {
    let ping_so = encode_minimal_dylink(
        &[],
        &[(&[], &[])],
        &[("env", "pong", 0)],
        &[(0, &[0x10, 0x00, 0x41, 0, 0x1a], "ping")],
    );
    // pong: deep(depth)
    let mut pong = vec![0x42];
    push_sleb(&mut pong, depth);
    pong.extend_from_slice(&[0x10, 0x02, 0x41, 0, 0x1a]);
    // deep(n): if n == 0 { ping() } else { deep(n - 1) }, and something after the call so that
    // it is not a tail call.
    let deep: &[u8] = &[
        0x20, 0x00, 0x50, 0x04, 0x40, 0x10, 0x00, 0x05, 0x20, 0x00, 0x42, 0x01, 0x7d, 0x10, 0x02,
        0x0b, 0x41, 0, 0x1a,
    ];
    let pong_pie = encode_minimal_dylink(
        &["libping.so"],
        &[(&[], &[]), (&[0x7e], &[])],
        &[("env", "ping", 0)],
        &[(0, &pong, "pong"), (1, deep, "deep"), (0, &[0x10, 0x01], "_start")],
    );
    let mut base = BaseImage::new();
    base.insert_file("/lib/libping.so", 0o755, ping_so);
    base.insert_file("/bin/pong_pie", 0o755, pong_pie);
    base
}

#[test]
fn deep_recursion_across_nested_entries_ends_the_process_not_the_host() {
    // 200,000 frames are a few megabytes: far below the Wasm stack limit of one entry, and
    // with 128 entries nested (`MAX_HOST_TO_WASM_ENTRY_DEPTH`) far beyond the fiber stack. A
    // nested entry that got a stack limit of its own would run off the end of the fiber, and
    // the engine aborts the host process for that. They share the limit of the outermost
    // entry, so the recursion ends where one entry's would: `SIGSEGV` for this process.
    for depth in [200_000, 3_000_000] {
        let cfg = OsConfig {
            rootfs: deep_ping_pong(depth),
            argv: strs(&["/bin/pong_pie"]),
            memory_max: 256 << 20,
            ..OsConfig::default()
        };
        let out = run_os_blocking(&new_host(), cfg).unwrap_or_else(|e| panic!("run failed: {e:?}"));
        assert_eq!(out.exit_code, 128 + i32::from(SIGSEGV), "depth {depth}: {}", out.outcome);
        let crash = out.main_crash().unwrap_or_else(|| panic!("depth {depth}: no crash report"));
        assert_eq!(crash.signal, SIGSEGV, "depth {depth}");
    }
}

#[test]
fn fork_under_tight_budget_rewinds_parent_with_enomem_and_host_bug_surfaces_cleanly() {
    // 1. `fork` under a tight OS memory budget rewinds the parent with `-ENOMEM` (`-12`) and continues.
    let mut fork_oom = WasmMod {
        target_flags: Some(TargetHeader::FLAG_FORK_INSTRUMENTED),
        import_mem64_min: Some(20),
        import_kb_global: true,
        globals: vec![(0x7e, true, 0x3_0000), (0x7e, true, 0x1_0000)],
        data_segs: vec![(0x1_2000, b"FORK_OOM_OK\n".to_vec())],
        ..WasmMod::default()
    };
    let t_s = fork_oom.add_type(&[], &[]);
    let t_f = fork_oom.add_type(&[], &[0x7e]);
    let t_w = fork_oom.add_type(&[0x7f, 0x7e, 0x7e], &[0x7e]);
    let t_x = fork_oom.add_type(&[0x7f], &[0x7e]);
    fork_oom.import_funcs = vec![
        ("linux", "SYS_fork", t_f),       // 0
        ("linux", "SYS_write", t_w),      // 1
        ("linux", "SYS_exit_group", t_x), // 2
    ];
    let mut fbody = Vec::new();
    fbody.extend_from_slice(&[0x23, 0x00]);
    op_mem(&mut fbody, 0x28, 2, kernel_block::STATE_OFFSET);
    op_i32(&mut fbody, 2);
    fbody.extend_from_slice(&[0x46, 0x04, 0x40, 0x23, 0x00]);
    op_mem(&mut fbody, 0x29, 3, kernel_block::FORK_RESULT_OFFSET);
    fbody.extend_from_slice(&[0x21, 0x00, 0x23, 0x00]);
    op_i32(&mut fbody, 0);
    op_mem(&mut fbody, 0x36, 2, kernel_block::STATE_OFFSET);
    fbody.push(0x05);
    op_call(&mut fbody, 0);
    fbody.extend_from_slice(&[0x1a, 0x23, 0x00]);
    op_mem(&mut fbody, 0x28, 2, kernel_block::STATE_OFFSET);
    op_i32(&mut fbody, 1);
    fbody.extend_from_slice(&[0x46, 0x04, 0x40, 0x0f, 0x0b, 0x0b]);
    fbody.extend_from_slice(&[0x20, 0x00, 0x42]);
    push_sleb(&mut fbody, Errno::Enomem.to_syscall_ret());
    fbody.extend_from_slice(&[0x51, 0x04, 0x40]);
    op_i32(&mut fbody, 1);
    op_i64(&mut fbody, 0x1_2000);
    op_i64(&mut fbody, 12);
    op_call(&mut fbody, 1);
    fbody.push(0x1a);
    op_i32(&mut fbody, 0);
    op_call(&mut fbody, 2);
    fbody.extend_from_slice(&[0x1a, 0x05]);
    op_i32(&mut fbody, 1);
    op_call(&mut fbody, 2);
    fbody.extend_from_slice(&[0x1a, 0x0b]);
    fork_oom.defined_funcs.push((t_s, vec![(1, 0x7e)], fbody));
    fork_oom.exports = vec![
        ("_start", 0x00, 3),
        ("__stack_pointer", 0x03, 1),
        ("__tls_base", 0x03, 2),
    ];

    // Budget fits PID 1's image + fork frame buffer + 4 MiB fiber stack (~5.7 MiB) once, not twice.
    let tight_cfg = OsConfig {
        memory_max: 8_000_000,
        oom_policy: wasmos_vm::OomPolicy::Fail,
        ..wasm_config(&fork_oom.encode(), &["/bin/foom"], &[], b"")
    };
    // `run_os` asserts that the OS memory budget returns to 0.
    let oom_out = run_async(run_os(&new_host(), tight_cfg))
        .unwrap_or_else(|e| panic!("fork OOM escaped scheduler: {e:?}"));
    assert_eq!(oom_out.exit_code, 0);
    assert_eq!(oom_out.stdout, b"FORK_OOM_OK\n");

    // 2. Host CSPRNG failure surfaces as `KernelError::Bug(KernelBug::Host(_))`, never masked.
    struct BrokenEntropy;
    impl Entropy for BrokenEntropy {
        fn fill_bytes(&self, _dest: &mut [u8]) -> Result<(), Errno> {
            Err(Errno::Eio)
        }
    }

    let mut ok = WasmMod {
        target_flags: Some(0),
        import_mem64_min: Some(2),
        globals: vec![(0x7e, true, 0x2_0000), (0x7e, true, 0x1_0000)],
        ..WasmMod::default()
    };
    let ok_s = ok.add_type(&[], &[]);
    let ok_x = ok.add_type(&[0x7f], &[0x7e]);
    ok.import_funcs.push(("linux", "SYS_exit_group", ok_x));
    ok.defined_funcs.push((ok_s, Vec::new(), vec![0x41, 0, 0x10, 0x00, 0x1a]));
    ok.exports = vec![("_start", 0x00, 1), ("__stack_pointer", 0x03, 0), ("__tls_base", 0x03, 1)];

    let host = new_host();
    let broken_os = host
        .create_os(OsConfig {
            memory_max: 64 << 20,
            entropy: Arc::new(BrokenEntropy),
            ..wasm_config(&ok.encode(), &["/bin/app"], &[], b"")
        })
        .unwrap_or_else(|e| panic!("create_os: {e:?}"));
    let broken_budget = Arc::clone(broken_os.budget());
    let res = run_async(broken_os.run());
    assert!(
        matches!(res, Err(KernelError::Bug(KernelBug::Host(_)))),
        "expected KernelError::Bug(KernelBug::Host(_)), got {res:?}"
    );
    assert_eq!(broken_budget.used(), 0);

    assert!(matches!(
        host.compile(b"not a wasm file"),
        Err(KernelError::Guest(GuestFault::InvalidBinary {
            errno: Errno::Enoexec,
            ..
        }))
    ));
}

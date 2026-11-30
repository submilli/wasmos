//! M1-10 integration tests: `execve` constructs the new `ProcessVm` completely before destroying
//! the old one and returns exact `-errno` on any failure while keeping the caller's `Store`,
//! memory, FDs, signal handlers, and sibling threads intact (`docs/arch.md` §3.3, §7.3).

#![allow(clippy::panic)]

mod support;
mod wasm_builders;

use std::sync::Arc;
use std::time::Duration;

use support::{
    Arg, BaseImage, Errno, NetworkConfig, VmInputEvent, VmRunConfig, WasmOs, WasmProg, WinSize,
    decode_i64s, linux, push_section, push_sleb, push_str, push_uleb, run_wasm_with_env,
};
use tokio::sync::mpsc;
use wasmos_abi::ARG_SINGLE_MAX_BYTES;
use wasmos_abi::signal::{SIG_BLOCK, SIG_SETMASK, SIGUSR1};
use wasmos_abi::wire::KSigAction;
use wasmos_kernel::signal::sig_bit;
use wasmos_kernel::state::WaitReason;
use wasm_builders::{WasmMod, push_dylink0_section, push_target_v2_section};

fn encode_dylink(
    needed: &[&str],
    types: &[(&[u8], &[u8])],
    func_imports: &[(&str, &str, u32)],
    funcs: &[(u32, &[u8], &[u8], &str)],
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
    for &(ty_idx, _, _, _) in funcs {
        push_uleb(&mut fn_sec, u64::from(ty_idx));
    }
    push_section(&mut wasm, 3, &fn_sec);
    let fn_base = u64::try_from(func_imports.len()).unwrap_or(0);
    let mut exps = Vec::new();
    push_uleb(&mut exps, u64::try_from(funcs.len()).unwrap_or(0));
    for (i, &(_, _, _, name)) in funcs.iter().enumerate() {
        push_str(&mut exps, name);
        exps.push(0x00);
        push_uleb(&mut exps, fn_base.saturating_add(u64::try_from(i).unwrap_or(0)));
    }
    push_section(&mut wasm, 7, &exps);
    let mut code = Vec::new();
    push_uleb(&mut code, u64::try_from(funcs.len()).unwrap_or(0));
    for &(_, locals, body, _) in funcs {
        let mut fb = locals.to_vec();
        fb.extend_from_slice(body);
        fb.push(0x0b);
        push_uleb(&mut code, u64::try_from(fb.len()).unwrap_or(0));
        code.extend_from_slice(&fb);
    }
    push_section(&mut wasm, 10, &code);
    wasm
}

fn bad_static_wasm(unknown_import: bool) -> Vec<u8> {
    let mut m = WasmMod {
        target_flags: Some(0),
        import_mem64_min: Some(2),
        globals: vec![(0x7e, true, 0x2_0000), (0x7e, true, 0x1_0000)],
        ..WasmMod::default()
    };
    let ty0 = m.add_type(&[], &[]);
    if unknown_import {
        m.import_funcs.push(("bogus", "nope", ty0));
        m.exports.push(("_start", 0x00, 1));
    }
    m.defined_funcs.push((ty0, Vec::new(), Vec::new()));
    m.exports.extend_from_slice(&[("__stack_pointer", 0x03, 0), ("__tls_base", 0x03, 1)]);
    m.encode()
}

fn write_fd_i64(p: &mut WasmProg, fd: i32, slot: i64, loc: u32) {
    p.store_local_i64_at(slot, loc);
    p.sys("SYS_write", &[Arg::I32(fd), Arg::I64(slot), Arg::I64(8)]);
    p.drop_top();
}

fn record_fd_sys(p: &mut WasmProg, fd: i32, slot: i64, name: &'static str, args: &[Arg]) -> u32 {
    let loc = p.local_i64();
    p.sys(name, args);
    p.local_set(loc);
    write_fd_i64(p, fd, slot, loc);
    loc
}

#[test]
fn failed_execve_returns_errno_and_leaves_caller_store_memory_fds_and_signals_intact() {
    let mut after = WasmProg::new().with_mem_pages(2);
    let (after_slot, after_tty) = (after.scratch(8), after.scratch(8));
    let _ = record_fd_sys(&mut after, 4, after_slot, "SYS_fcntl", &[Arg::I32(3), Arg::I32(linux::F_GETFD), Arg::I64(0)]);
    after.sys("SYS_read", &[Arg::I32(0), Arg::I64(after_tty), Arg::I64(2)]);
    after.drop_top();
    let after_wasm = after.finish();

    let mut caller = WasmProg::new().with_mem_pages(16);
    let (tty_buf, canary, old_act, slot) = (caller.scratch(8), caller.scratch(8), caller.scratch(32), caller.scratch(8));
    let new_act = caller.data(&KSigAction { handler: 2, flags: 0, restorer: 0, mask: 0 }.encode());
    let (file_path, log_path) = (caller.cstr("/tmp/keep.txt"), caller.cstr("/tmp/log.bin"));
    let (empty_vec, ok_argv) = (caller.str_vec(&[]), caller.str_vec(&["/bin/after"]));
    let paths = [
        caller.cstr("/bin/missing_exec"),
        caller.cstr("/tmp"),
        caller.cstr("/bin/not_wasm"),
        caller.cstr("/bin/corrupt_wasm"),
        caller.cstr("/bin/no_start"),
        caller.cstr("/bin/bad_import"),
        caller.cstr("/bin/bad_pie"),
        caller.cstr("/bin/trap_reloc"),
        caller.cstr("/bin/huge_oom"),
    ];
    let p_ok = caller.cstr("/bin/after");

    let single_too_big = caller.cstr(&"A".repeat(ARG_SINGLE_MAX_BYTES));
    let single_argv = caller.data(&[single_too_big.to_le_bytes(), 0_i64.to_le_bytes()].concat());
    let chunk_100k = caller.cstr(&"B".repeat(100 << 10));
    let mut vec_12 = Vec::with_capacity(13 * 8);
    for _ in 0..12 {
        vec_12.extend_from_slice(&chunk_100k.to_le_bytes());
    }
    vec_12.extend_from_slice(&0_i64.to_le_bytes());
    let vec_12_ptr = caller.data(&vec_12);

    caller.store_i64_at(canary, 0x55aa_1234_5678_9abc);
    let fd3 = caller.local_i64();
    caller.sys(
        "SYS_openat",
        &[Arg::I32(linux::AT_FDCWD), Arg::I64(file_path), Arg::I32(linux::O_CREAT | linux::O_RDWR | linux::O_CLOEXEC), Arg::I32(0o644)],
    );
    caller.local_set(fd3);
    caller.sys(
        "SYS_openat",
        &[Arg::I32(linux::AT_FDCWD), Arg::I64(log_path), Arg::I32(linux::O_CREAT | linux::O_RDWR), Arg::I32(0o644)],
    );
    caller.drop_top();
    write_fd_i64(&mut caller, 4, slot, fd3);
    let _ = record_fd_sys(&mut caller, 4, slot, "SYS_rt_sigaction", &[Arg::I32(i32::from(SIGUSR1)), Arg::I64(new_act), Arg::I64(0), Arg::I64(8)]);
    caller.sys("SYS_read", &[Arg::I32(0), Arg::I64(tty_buf), Arg::I64(2)]);
    caller.drop_top();

    for p in paths {
        let _ = record_fd_sys(&mut caller, 4, slot, "SYS_execve", &[Arg::I64(p), Arg::I64(ok_argv), Arg::I64(empty_vec)]);
    }
    let _ = record_fd_sys(&mut caller, 4, slot, "SYS_execve", &[Arg::I64(p_ok), Arg::I64(single_argv), Arg::I64(empty_vec)]);
    let _ = record_fd_sys(&mut caller, 4, slot, "SYS_execve", &[Arg::I64(p_ok), Arg::I64(vec_12_ptr), Arg::I64(vec_12_ptr)]);

    let _ = record_fd_sys(&mut caller, 4, slot, "SYS_fcntl", &[Arg::WrapLocalI64(fd3), Arg::I32(linux::F_GETFD), Arg::I64(0)]);
    let _ = record_fd_sys(&mut caller, 4, slot, "SYS_rt_sigaction", &[Arg::I32(i32::from(SIGUSR1)), Arg::I64(0), Arg::I64(old_act), Arg::I64(8)]);
    for addr in [old_act, canary] {
        let l = caller.local_i64();
        caller.load_i64_at(addr);
        caller.local_set(l);
        write_fd_i64(&mut caller, 4, slot, l);
    }
    caller.sys("SYS_read", &[Arg::I32(0), Arg::I64(tty_buf), Arg::I64(2)]);
    caller.drop_top();
    caller.sys("SYS_execve", &[Arg::I64(p_ok), Arg::I64(ok_argv), Arg::I64(empty_vec)]);
    caller.drop_top();

    let mut base = BaseImage::new();
    base.insert_dir("/tmp", 0o755);
    base.insert_file("/bin/caller", 0o755, caller.finish());
    base.insert_file("/bin/after", 0o755, after_wasm);
    base.insert_file("/bin/not_wasm", 0o755, b"not a wasm binary".to_vec());
    base.insert_file("/bin/corrupt_wasm", 0o755, b"\0asm\x01\0\0\0\x01\xff\xff".to_vec());
    base.insert_file("/bin/no_start", 0o755, bad_static_wasm(false));
    base.insert_file("/bin/bad_import", 0o755, bad_static_wasm(true));
    base.insert_file("/bin/bad_pie", 0o755, encode_dylink(&["libmissing.so"], &[(&[], &[])], &[], &[(0, &[0], &[], "_start")]));
    base.insert_file("/lib/libtrapreloc.so", 0o755, encode_dylink(&[], &[(&[], &[])], &[], &[(0, &[0], &[0x00], "__wasm_apply_data_relocs")]));
    base.insert_file("/bin/trap_reloc", 0o755, encode_dylink(&["libtrapreloc.so"], &[(&[], &[])], &[], &[(0, &[0], &[], "_start")]));
    base.insert_file("/bin/huge_oom", 0o755, WasmProg::new().with_mem_pages(400).finish());

    let wasm_os = Arc::new(WasmOs::new(16 << 20).unwrap_or_else(|e| panic!("WasmOs::new: {e:?}")));
    let (in_tx, in_rx) = mpsc::unbounded_channel::<VmInputEvent>();
    let cfg = VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec!["/bin/caller".to_string()],
        env: Vec::new(),
        workdir: "/".to_string(),
        interactive_tty: true,
        raw_host_tty: true,
        initial_winsize: WinSize::default(),
        initial_stdin: Vec::new(),
        network: NetworkConfig::default(),
    };
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap_or_else(|e| panic!("{e}"));
    let driver_os = Arc::clone(&wasm_os);
    let (out, log_bytes) = rt.block_on(async {
        let observer = tokio::spawn(async move {
            let (os, store_before) = loop {
                if let Some(os) = driver_os.active_os() {
                    let waiting = os.lock_kernel().unwrap_or_else(|e| panic!("{e}")).threads.get(&1).is_some_and(|t| t.wait_reason == Some(WaitReason::TtyRead));
                    if waiting {
                        assert_eq!(os.live_store_count(), 1);
                        let sid = os.process_store_id(1).unwrap_or_else(|| panic!("missing PID 1"));
                        break (os, sid);
                    }
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            };
            let _ = in_tx.send(VmInputEvent::Input(b"a\n".to_vec()));
            loop {
                let (waiting, log_len) = {
                    let k = os.lock_kernel().unwrap_or_else(|e| panic!("{e}"));
                    let view = k.build_proc_view();
                    let len = k.vfs.stat("/tmp/log.bin", &view).map_or(0, |st| st.size);
                    (k.threads.get(&1).is_some_and(|t| t.wait_reason == Some(WaitReason::TtyRead)), len)
                };
                if waiting && log_len >= 17 * 8 {
                    assert_eq!(os.live_store_count(), 1, "failed execve must leak zero Stores");
                    assert_eq!(os.process_store_id(1), Some(store_before));
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            let _ = in_tx.send(VmInputEvent::Input(b"b\n".to_vec()));
            let log_bytes = loop {
                let maybe_log = {
                    let k = os.lock_kernel().unwrap_or_else(|e| panic!("{e}"));
                    let switched = k.processes.get(&1).is_some_and(|p| p.exe_path == "/bin/after")
                        && k.threads.get(&1).is_some_and(|t| t.wait_reason == Some(WaitReason::TtyRead));
                    if switched {
                        let view = k.build_proc_view();
                        k.vfs.read_all("/tmp/log.bin", &view).ok()
                    } else {
                        None
                    }
                };
                if let Some(bytes) = maybe_log {
                    assert_eq!(os.live_store_count(), 1);
                    assert_ne!(os.process_store_id(1), Some(store_before));
                    break bytes;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            };
            let _ = in_tx.send(VmInputEvent::Input(b"c\n".to_vec()));
            let _ = in_tx.send(VmInputEvent::Eof);
            log_bytes
        });
        let res = wasm_os.run_vm(cfg, Some(in_rx), None).await.unwrap_or_else(|e| panic!("{e:?}"));
        let bytes = observer.await.unwrap_or_else(|e| panic!("{e}"));
        (res, bytes)
    });

    assert_eq!(out.exit_code, 0);
    assert_eq!(wasm_os.budget().used(), 0);
    assert_eq!(
        decode_i64s(&log_bytes),
        vec![
            3, 0,
            Errno::Enoent.to_syscall_ret(),
            Errno::Eacces.to_syscall_ret(),
            Errno::Enoexec.to_syscall_ret(),
            Errno::Enoexec.to_syscall_ret(),
            Errno::Enoexec.to_syscall_ret(),
            Errno::Enoexec.to_syscall_ret(),
            Errno::Enoexec.to_syscall_ret(),
            Errno::Enoexec.to_syscall_ret(),
            Errno::Enomem.to_syscall_ret(),
            Errno::E2big.to_syscall_ret(),
            Errno::E2big.to_syscall_ret(),
            1, 0, 2, 0x55aa_1234_5678_9abc,
            Errno::Ebadf.to_syscall_ret(),
        ]
    );
}

#[test]
fn multithreaded_worker_execve_recovers_on_failure_and_preserves_worker_sigmask() {
    let mut after = WasmProg::new().with_mem_pages(4);
    let mask_out = after.scratch(8);
    let _ = after.record_sys("SYS_getpid", &[]);
    let _ = after.record_sys("SYS_gettid", &[]);
    after.sys("SYS_rt_sigprocmask", &[Arg::I32(SIG_SETMASK), Arg::I64(0), Arg::I64(mask_out), Arg::I64(8)]);
    after.drop_top();
    let m = after.local_i64();
    after.load_i64_at(mask_out);
    after.local_set(m);
    after.record_local_i64(m);

    let mut main = WasmProg::new().with_mem_pages(8);
    let (futex_word, th_stack, slot, boot) = (main.scratch(8), main.scratch(16_384), main.scratch(8), main.scratch(32));
    let w_mask = main.data(&sig_bit(SIGUSR1).to_le_bytes());
    let (p_bad, p_good) = (main.cstr("/bin/no_start"), main.cstr("/bin/after_mt"));
    let (argv_bad, argv_good, envp) = (main.str_vec(&["/bin/no_start"]), main.str_vec(&["/bin/after_mt"]), main.str_vec(&[]));
    let (f_write, f_mask, f_exec) = (main.import_sys("SYS_write"), main.import_sys("SYS_rt_sigprocmask"), main.import_sys("SYS_execve"));

    let mut wb = Vec::new();
    wb.push(0x41); push_sleb(&mut wb, i64::from(SIG_BLOCK));
    wb.push(0x42); push_sleb(&mut wb, w_mask);
    wb.extend_from_slice(&[0x42, 0, 0x42, 8, 0x10]); push_uleb(&mut wb, u64::from(f_mask)); wb.push(0x1a);
    wb.push(0x42); push_sleb(&mut wb, slot);
    for a in [p_bad, argv_bad, envp] { wb.push(0x42); push_sleb(&mut wb, a); }
    wb.push(0x10); push_uleb(&mut wb, u64::from(f_exec));
    wb.extend_from_slice(&[0x37, 0x03, 0x00, 0x41, 1, 0x42]); push_sleb(&mut wb, slot);
    wb.extend_from_slice(&[0x42, 8, 0x10]); push_uleb(&mut wb, u64::from(f_write)); wb.push(0x1a);
    for a in [p_good, argv_good, envp] { wb.push(0x42); push_sleb(&mut wb, a); }
    wb.push(0x10); push_uleb(&mut wb, u64::from(f_exec)); wb.push(0x1a);
    let _ = main.add_exported_func("__submilli_thread_start", &[0x7e], &[], &[], wb);

    main.sys(
        "SYS_thread_clone",
        &[
            Arg::U64(linux::CLONE_VM | linux::CLONE_FS | linux::CLONE_FILES | linux::CLONE_SIGHAND | linux::CLONE_THREAD),
            Arg::I64(th_stack.saturating_add(16_384) & !15),
            Arg::I64(0),
            Arg::I64(boot),
            Arg::I64(0),
        ],
    );
    main.drop_top();
    main.sys("SYS_futex", &[Arg::I64(futex_word), Arg::I32(0), Arg::I32(0), Arg::I64(0), Arg::I64(0), Arg::I32(0)]);
    main.drop_top();

    let mut base = BaseImage::new();
    base.insert_file("/bin/no_start", 0o755, bad_static_wasm(false));
    base.insert_file("/bin/after_mt", 0o755, after.finish());
    let out = run_wasm_with_env(&main.finish(), base, Vec::new(), NetworkConfig::default(), vec!["/bin/mt_main".into()], Vec::new());
    assert_eq!(out.exit_code, 0);
    assert_eq!(decode_i64s(&out.stdout), vec![Errno::Enoexec.to_syscall_ret(), 1, 1, i64::from_ne_bytes(sig_bit(SIGUSR1).to_ne_bytes())]);
}

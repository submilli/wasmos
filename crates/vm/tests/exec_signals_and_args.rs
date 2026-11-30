//! M1-10 integration tests: `execve` signal mask/pending preservation, handler/altstack reset,
//! and 128 KiB per-argument / 2 MiB combined `ARG_MAX` delivery in static and `dylink.0` images
//! (`docs/arch.md` §7.3; `docs/abi.md` §4).

#![allow(clippy::panic)]

mod support;
mod wasm_builders;

use support::{
    Arg, BaseImage, Errno, NetworkConfig, WasmProg, decode_i64s, linux, push_section, push_str,
    push_uleb, run_wasm_with_env,
};
use wasmos_abi::ARG_SINGLE_MAX_BYTES;
use wasmos_abi::signal::{
    SIG_BLOCK, SIG_DFL, SIG_IGN, SIG_SETMASK, SIGPIPE, SIGUSR1, SIGUSR2, SS_DISABLE,
};
use wasmos_abi::wire::KSigAction;
use wasmos_kernel::signal::sig_bit;
use wasm_builders::{WasmMod, push_dylink0_section, push_target_v2_section};

fn encode_dylink_inspector(body: &[u8]) -> Vec<u8> {
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    push_dylink0_section(&mut wasm, 64, 0, &[]);
    push_target_v2_section(&mut wasm, 0);
    let mut ty_sec = Vec::new();
    push_uleb(&mut ty_sec, 3);
    ty_sec.extend_from_slice(&[0x60, 0, 0, 0x60, 3, 0x7f, 0x7e, 0x7e, 1, 0x7e, 0x60, 1, 0x7f, 1, 0x7e]);
    push_section(&mut wasm, 1, &ty_sec);
    let mut imps = Vec::new();
    push_uleb(&mut imps, 8);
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
    for (n, ty) in [("SYS_write", 1_u8), ("SYS_exit_group", 2)] {
        push_str(&mut imps, "linux");
        push_str(&mut imps, n);
        imps.extend_from_slice(&[0x00, ty]);
    }
    push_section(&mut wasm, 2, &imps);
    push_section(&mut wasm, 3, &[1, 0]);
    let mut exps = Vec::new();
    push_uleb(&mut exps, 1);
    push_str(&mut exps, "_start");
    exps.extend_from_slice(&[0x00, 0x02]);
    push_section(&mut wasm, 7, &exps);
    let mut code = Vec::new();
    push_uleb(&mut code, 1);
    let mut fb = vec![0x01, 0x05, 0x7e];
    fb.extend_from_slice(body);
    fb.push(0x0b);
    push_uleb(&mut code, u64::try_from(fb.len()).unwrap_or(0));
    code.extend_from_slice(&fb);
    push_section(&mut wasm, 10, &code);
    wasm
}

#[test]
fn successful_execve_preserves_signal_mask_and_pending_signals_resets_handlers_and_altstack() {
    let mut after = WasmProg::new().with_mem_pages(4);
    let (mask_out, pend_out) = (after.scratch(8), after.scratch(8));
    let (act1_out, act2_out, alt_out) = (after.scratch(32), after.scratch(32), after.scratch(24));
    after.sys("SYS_rt_sigprocmask", &[Arg::I32(SIG_SETMASK), Arg::I64(0), Arg::I64(mask_out), Arg::I64(8)]);
    after.drop_top();
    after.sys("SYS_rt_sigpending", &[Arg::I64(pend_out), Arg::I64(8)]);
    after.drop_top();
    after.sys("SYS_rt_sigaction", &[Arg::I32(i32::from(SIGUSR1)), Arg::I64(0), Arg::I64(act1_out), Arg::I64(8)]);
    after.drop_top();
    after.sys("SYS_rt_sigaction", &[Arg::I32(i32::from(SIGPIPE)), Arg::I64(0), Arg::I64(act2_out), Arg::I64(8)]);
    after.drop_top();
    after.sys("SYS_sigaltstack", &[Arg::I64(0), Arg::I64(alt_out)]);
    after.drop_top();
    let _ = after.record_sys("SYS_fcntl", &[Arg::I32(3), Arg::I32(linux::F_GETFD), Arg::I64(0)]);
    let _ = after.record_sys("SYS_fcntl", &[Arg::I32(4), Arg::I32(linux::F_GETFD), Arg::I64(0)]);
    for addr in [mask_out, pend_out, act1_out, act2_out] {
        let l = after.local_i64();
        after.load_i64_at(addr);
        after.local_set(l);
        after.record_local_i64(l);
    }
    let alt_flags = after.local_i64();
    after.load_i32_sext_at(alt_out.saturating_add(8));
    after.local_set(alt_flags);
    after.record_local_i64(alt_flags);

    let mut before = WasmProg::new().with_mem_pages(4);
    let mask_val = sig_bit(SIGUSR1) | sig_bit(SIGUSR2);
    let mask_in = before.data(&mask_val.to_le_bytes());
    let caught_act = before.data(&KSigAction { handler: 2, flags: 0, restorer: 0, mask: 0 }.encode());
    let ign_act = before.data(&KSigAction { handler: SIG_IGN, flags: 0, restorer: 0, mask: 0 }.encode());
    let (alt_buf, alt_in) = (before.scratch(16_384), before.scratch(24));
    let (f_clo, f_keep) = (before.cstr("/tmp/clo.txt"), before.cstr("/tmp/keep.txt"));
    let (exe, argv, envp) = (before.cstr("/bin/after_sig"), before.str_vec(&["/bin/after_sig"]), before.str_vec(&[]));

    before.store_i64_at(alt_in, alt_buf);
    before.store_i32_at(alt_in.saturating_add(8), 0);
    before.store_i64_at(alt_in.saturating_add(16), 16_384);
    for (name, args) in [
        ("SYS_sigaltstack", vec![Arg::I64(alt_in), Arg::I64(0)]),
        ("SYS_rt_sigprocmask", vec![Arg::I32(SIG_BLOCK), Arg::I64(mask_in), Arg::I64(0), Arg::I64(8)]),
        ("SYS_rt_sigaction", vec![Arg::I32(i32::from(SIGUSR1)), Arg::I64(caught_act), Arg::I64(0), Arg::I64(8)]),
        ("SYS_rt_sigaction", vec![Arg::I32(i32::from(SIGPIPE)), Arg::I64(ign_act), Arg::I64(0), Arg::I64(8)]),
        ("SYS_kill", vec![Arg::I32(1), Arg::I32(i32::from(SIGUSR1))]),
        ("SYS_tkill", vec![Arg::I32(1), Arg::I32(i32::from(SIGUSR2))]),
        ("SYS_openat", vec![Arg::I32(linux::AT_FDCWD), Arg::I64(f_clo), Arg::I32(linux::O_CREAT | linux::O_RDWR | linux::O_CLOEXEC), Arg::I32(0o644)]),
        ("SYS_openat", vec![Arg::I32(linux::AT_FDCWD), Arg::I64(f_keep), Arg::I32(linux::O_CREAT | linux::O_RDWR), Arg::I32(0o644)]),
        ("SYS_execve", vec![Arg::I64(exe), Arg::I64(argv), Arg::I64(envp)]),
    ] {
        before.sys(name, &args);
        before.drop_top();
    }

    let mut base = BaseImage::new();
    base.insert_dir("/tmp", 0o755);
    base.insert_file("/bin/after_sig", 0o755, after.finish());
    let out = run_wasm_with_env(&before.finish(), base, Vec::new(), NetworkConfig::default(), vec!["/bin/before_sig".into()], Vec::new());
    assert_eq!(out.exit_code, 0);
    assert_eq!(
        decode_i64s(&out.stdout),
        vec![
            Errno::Ebadf.to_syscall_ret(),
            0,
            i64::from_ne_bytes(mask_val.to_ne_bytes()),
            i64::from_ne_bytes(mask_val.to_ne_bytes()),
            i64::from_ne_bytes(SIG_DFL.to_ne_bytes()),
            i64::from_ne_bytes(SIG_IGN.to_ne_bytes()),
            i64::from(SS_DISABLE),
        ]
    );
}

fn build_arg_inspector_body(sp_global_idx: u8, write_fn_idx: u8, exit_fn_idx: u8) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&[0x23, sp_global_idx, 0x22, 0x00, 0x29, 0x03, 0x00, 0x21, 0x01]);
    b.extend_from_slice(&[0x20, 0x00, 0x42, 16, 0x7c, 0x29, 0x03, 0x00, 0x21, 0x02]);
    b.extend_from_slice(&[0x03, 0x40, 0x20, 0x02, 0x20, 0x03, 0x7c, 0x31, 0x00, 0x00]);
    b.extend_from_slice(&[0x22, 0x04, 0x50, 0x04, 0x40, 0x05, 0x20, 0x03, 0x42, 1, 0x7c, 0x21, 0x03, 0x0c, 0x01, 0x0b, 0x0b]);
    b.extend_from_slice(&[0x20, 0x00, 0x42, 32, 0x7d, 0x21, 0x00]);
    b.extend_from_slice(&[0x20, 0x00, 0x20, 0x01, 0x37, 0x03, 0x00]);
    b.extend_from_slice(&[0x20, 0x00, 0x20, 0x03, 0x37, 0x03, 0x08]);
    b.extend_from_slice(&[0x20, 0x00, 0x20, 0x02, 0x31, 0x00, 0x00, 0x37, 0x03, 0x10]);
    b.extend_from_slice(&[0x20, 0x00, 0x20, 0x02, 0x20, 0x03, 0x7c, 0x42, 1, 0x7d, 0x31, 0x00, 0x00, 0x37, 0x03, 0x18]);
    b.extend_from_slice(&[0x41, 1, 0x20, 0x00, 0x42, 32, 0x10, write_fn_idx, 0x1a]);
    b.extend_from_slice(&[0x41, 0, 0x10, exit_fn_idx, 0x1a]);
    b
}

#[test]
fn execve_supports_128k_single_arg_and_large_combined_argv_env_static_and_dynamic() {
    let mut stat_tgt = WasmMod {
        target_flags: Some(0),
        import_mem64_min: Some(4),
        globals: vec![(0x7e, true, 0x3_0000), (0x7e, true, 0x1_0000)],
        ..WasmMod::default()
    };
    let (t_s, t_w, t_x) = (
        stat_tgt.add_type(&[], &[]),
        stat_tgt.add_type(&[0x7f, 0x7e, 0x7e], &[0x7e]),
        stat_tgt.add_type(&[0x7f], &[0x7e]),
    );
    stat_tgt.import_funcs = vec![("linux", "SYS_write", t_w), ("linux", "SYS_exit_group", t_x)];
    stat_tgt.defined_funcs.push((t_s, vec![(5, 0x7e)], build_arg_inspector_body(0, 0, 1)));
    stat_tgt.exports = vec![("_start", 0x00, 2), ("__stack_pointer", 0x03, 0), ("__tls_base", 0x03, 1)];
    let dyn_wasm = encode_dylink_inspector(&build_arg_inspector_body(2, 0, 1));

    let max_single_len = ARG_SINGLE_MAX_BYTES.saturating_sub(1);
    let mut big_arg = vec![b'M'; max_single_len];
    if let Some(first) = big_arg.first_mut() { *first = b'S'; }
    if let Some(last) = big_arg.last_mut() { *last = b'E'; }
    let big_arg_str = String::from_utf8(big_arg).unwrap_or_else(|e| panic!("{e}"));
    let filler = "F".repeat(120 << 10);

    for (target_path, target_bytes) in [("/bin/static_tgt", stat_tgt.encode()), ("/bin/dyn_tgt", dyn_wasm)] {
        let mut launcher = WasmProg::new().with_mem_pages(16);
        let (p_tgt, p_big, p_fill) = (launcher.cstr(target_path), launcher.cstr(&big_arg_str), launcher.cstr(&filler));
        let mut av = Vec::with_capacity(9 * 8);
        av.extend_from_slice(&p_tgt.to_le_bytes());
        av.extend_from_slice(&p_big.to_le_bytes());
        for _ in 0..6 { av.extend_from_slice(&p_fill.to_le_bytes()); }
        av.extend_from_slice(&0_i64.to_le_bytes());
        let av_ptr = launcher.data(&av);
        let mut ev = Vec::with_capacity(5 * 8);
        for _ in 0..4 { ev.extend_from_slice(&p_fill.to_le_bytes()); }
        ev.extend_from_slice(&0_i64.to_le_bytes());
        let ev_ptr = launcher.data(&ev);
        launcher.sys("SYS_execve", &[Arg::I64(p_tgt), Arg::I64(av_ptr), Arg::I64(ev_ptr)]);
        launcher.drop_top();
        launcher.exit_group(99);

        let mut base = BaseImage::new();
        base.insert_file(target_path, 0o755, target_bytes);
        let out = run_wasm_with_env(&launcher.finish_raw(), base, Vec::new(), NetworkConfig::default(), vec!["/bin/launcher".into()], Vec::new());
        assert_eq!(out.exit_code, 0, "execve to {target_path} failed");
        assert_eq!(
            decode_i64s(&out.stdout),
            vec![8, i64::try_from(max_single_len).unwrap_or(0), i64::from(b'S'), i64::from(b'E')],
            "initial stack mismatch for {target_path}"
        );
    }
}

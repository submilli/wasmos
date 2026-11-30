//! CLI `--crash-log` (`pid1`, `all`, `off`) end-to-end integration tests (`SUB-2567`).

#![allow(clippy::panic)]

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::SystemTime;

fn append_tar_file(tar: &mut Vec<u8>, path: &str, mode: u32, data: &[u8]) {
    let mut hdr = [0_u8; 512];
    let name_bytes = path.as_bytes();
    if let Some(slot) = hdr.get_mut(..name_bytes.len().min(100)) {
        slot.copy_from_slice(name_bytes.get(..slot.len()).unwrap_or(&[]));
    }
    let write_oct = |buf: &mut [u8], off: usize, width: usize, val: u64| {
        let s = format!("{val:0width$o}\0", width = width.saturating_sub(1));
        if let Some(slot) = buf.get_mut(off..off.saturating_add(s.len().min(width))) {
            slot.copy_from_slice(s.as_bytes().get(..slot.len()).unwrap_or(&[]));
        }
    };
    write_oct(&mut hdr, 100, 8, u64::from(mode));
    write_oct(&mut hdr, 108, 8, 0);
    write_oct(&mut hdr, 116, 8, 0);
    write_oct(&mut hdr, 124, 12, u64::try_from(data.len()).unwrap_or(0));
    write_oct(&mut hdr, 136, 12, 0);
    if let Some(chk) = hdr.get_mut(148..156) {
        chk.fill(b' ');
    }
    if let Some(ty) = hdr.get_mut(156) {
        *ty = b'0';
    }
    if let Some(magic) = hdr.get_mut(257..263) {
        magic.copy_from_slice(b"ustar\0");
    }
    if let Some(ver) = hdr.get_mut(263..265) {
        ver.copy_from_slice(b"00");
    }
    let sum: u64 = hdr.iter().map(|&b| u64::from(b)).sum();
    write_oct(&mut hdr, 148, 7, sum);
    if let Some(sp) = hdr.get_mut(155) {
        *sp = b' ';
    }
    tar.extend_from_slice(&hdr);
    tar.extend_from_slice(data);
    let rem = data.len() % 512;
    if rem != 0 {
        tar.resize(tar.len().saturating_add(512_usize.saturating_sub(rem)), 0);
    }
}

fn push_uleb(out: &mut Vec<u8>, mut val: u64) {
    loop {
        let mut b = u8::try_from(val & 0x7f).unwrap_or(0);
        val >>= 7;
        if val != 0 {
            b |= 0x80;
        }
        out.push(b);
        if val == 0 {
            break;
        }
    }
}

fn push_section(wasm: &mut Vec<u8>, id: u8, payload: &[u8]) {
    wasm.push(id);
    push_uleb(wasm, u64::try_from(payload.len()).unwrap_or(0));
    wasm.extend_from_slice(payload);
}

fn push_str(buf: &mut Vec<u8>, s: &str) {
    push_uleb(buf, u64::try_from(s.len()).unwrap_or(0));
    buf.extend_from_slice(s.as_bytes());
}

fn minimal_crashing_wasm() -> Vec<u8> {
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    let mut target = Vec::new();
    push_str(&mut target, "submilli.target");
    target.extend_from_slice(b"smli\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00");
    push_section(&mut wasm, 0, &target);
    push_section(&mut wasm, 1, &[1, 0x60, 0, 0]);
    let mut imp = vec![1];
    push_str(&mut imp, "submilli");
    push_str(&mut imp, "memory");
    imp.extend_from_slice(&[0x02, 0x04, 4]);
    push_section(&mut wasm, 2, &imp);
    push_section(&mut wasm, 3, &[1, 0]);
    push_section(
        &mut wasm,
        6,
        &[
            2, 0x7e, 1, 0x42, 0x80, 0x80, 0x0c, 0x0b, 0x7e, 1, 0x42, 0x80, 0x80, 0x04, 0x0b,
        ],
    );
    let mut exp = vec![3];
    for (n, k, idx) in [
        ("_start", 0x00_u8, 0_u8),
        ("__stack_pointer", 0x03, 0),
        ("__tls_base", 0x03, 1),
    ] {
        push_str(&mut exp, n);
        exp.push(k);
        exp.push(idx);
    }
    push_section(&mut wasm, 7, &exp);
    // Body: unreachable
    push_section(&mut wasm, 10, &[1, 3, 0, 0x00, 0x0b]);
    // Name section with Rust-mangled function name
    let mut sub = vec![1, 0];
    push_str(&mut sub, "_ZN8cli_demo4boom17h0123456789abcdefE");
    let mut name_payload = vec![1];
    push_uleb(&mut name_payload, u64::try_from(sub.len()).unwrap_or(0));
    name_payload.extend_from_slice(&sub);
    let mut name_custom = Vec::new();
    push_str(&mut name_custom, "name");
    name_custom.extend_from_slice(&name_payload);
    push_section(&mut wasm, 0, &name_custom);
    wasm
}

#[test]
fn cli_crash_log_modes_print_demangled_traces_for_pid1_and_children() {
    let busybox_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../kernel/tests/fixtures/dyncall/busybox-v2.wasm");
    let busybox = fs::read(&busybox_path)
        .unwrap_or_else(|e| panic!("read {}: {e}", busybox_path.display()));

    let mut tar = Vec::new();
    append_tar_file(&mut tar, "bin/sh", 0o755, &busybox);
    append_tar_file(&mut tar, "bin/crasher", 0o755, &minimal_crashing_wasm());
    tar.resize(tar.len().saturating_add(1024), 0);

    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let work = std::env::temp_dir().join(format!(
        "wasmos-cli-crash-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&work).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let tar_path = work.join("rootfs.tar");
    let store_dir = work.join("store");
    fs::write(&tar_path, &tar).unwrap_or_else(|e| panic!("write tar: {e}"));

    let bin = env!("CARGO_BIN_EXE_wasmos");
    let run_cli = |extra: &[&str], cmd: &[&str]| {
        Command::new(bin)
            .arg("--store-dir")
            .arg(&store_dir)
            .arg("run")
            .arg("--no-cache")
            .arg("--network")
            .arg("none")
            .args(extra)
            .arg(&tar_path)
            .args(cmd)
            .output()
            .unwrap_or_else(|e| panic!("spawn wasmos: {e}"))
    };

    // 1. Default (`pid1`): PID 1 crash prints symbolicated report to host stderr.
    let pid1_default = run_cli(&[], &["/bin/crasher"]);
    assert_eq!(pid1_default.status.code(), Some(132)); // 128 + SIGILL (4)
    let err_default = String::from_utf8_lossy(&pid1_default.stderr);
    assert!(
        err_default.contains("crashed with SIGILL") && err_default.contains("cli_demo::boom"),
        "expected demangled crash report on stderr, got: {err_default}"
    );

    // 2. `--crash-log=off`: suppresses PID 1 crash trace on host stderr.
    let pid1_off = run_cli(&["--crash-log=off"], &["/bin/crasher"]);
    assert_eq!(pid1_off.status.code(), Some(132));
    assert!(
        pid1_off.stderr.is_empty(),
        "expected empty stderr with --crash-log=off, got: {}",
        String::from_utf8_lossy(&pid1_off.stderr)
    );

    // 3. Default (`pid1`) with child crash: host stderr stays clean.
    let child_pid1 = run_cli(&[], &["/bin/sh", "-c", "/bin/crasher; echo ok"]);
    assert_eq!(child_pid1.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&child_pid1.stdout).ends_with("ok\n"),
        "unexpected stdout: {}",
        String::from_utf8_lossy(&child_pid1.stdout)
    );
    assert!(
        child_pid1.stderr.is_empty(),
        "expected no stderr for child crash in pid1 mode, got: {}",
        String::from_utf8_lossy(&child_pid1.stderr)
    );

    // 4. `--crash-log=all`: prints child crash trace to host stderr too.
    let child_all = run_cli(&["--crash-log=all"], &["/bin/sh", "-c", "/bin/crasher; echo ok"]);
    assert_eq!(child_all.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&child_all.stdout).ends_with("ok\n"),
        "unexpected stdout: {}",
        String::from_utf8_lossy(&child_all.stdout)
    );
    let err_all = String::from_utf8_lossy(&child_all.stderr);
    assert!(
        err_all.contains("crashed with SIGILL") && err_all.contains("cli_demo::boom"),
        "expected child crash report with --crash-log=all, got: {err_all}"
    );

    let _ = fs::remove_dir_all(&work);
}

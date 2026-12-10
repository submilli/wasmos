//! End-to-end 1-vCPU VM regression tests of host work a process waits for off its vCPU:
//! 1. `SYS_dlopen` of a shared object on a bind mount: a sibling process keeps running on a
//!    1-vCPU `Os` while a dynamic process waits for the host to read the object.
//! 2. `MAP_SHARED` exit teardown: a sibling process keeps running on a 1-vCPU `Os` while a dying
//!    process writes its dirty `MAP_SHARED` pages back to the host file, the run queue does not
//!    report a false `IdleDeadlock` while `wait4` waits on the teardown, and what `wait4` reaps
//!    has its bytes in the host file already.

#![allow(clippy::panic)]

mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::sync::mpsc;
use wasmos_kernel::vfs::{HostOp, HostProbe};

use support::{
    Arg, BaseImage, Console, Mount, OsConfig, TargetHeader, WasmProg, WasmScalar, linux,
    lookup_by_import_name, new_host, precompile, passive_data, push_section, push_sleb, push_str, push_uleb,
    run_os, strs,
};

/// A probed host directory, and whether any operation on it ran on a vCPU worker thread.
struct BindHost {
    probe: Arc<HostProbe>,
    on_worker: Arc<AtomicBool>,
}

impl BindHost {
    /// A directory holding the file `name` with `data`.
    fn with_file(name: &str, data: &[u8]) -> Self {
        let probe = HostProbe::new();
        assert_eq!(probe.fs().write(name, data), Ok(()));
        let on_worker = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&on_worker);
        probe.before(
            |_, _| true,
            move |_, _| {
                if std::thread::current().name().is_some_and(|n| n.starts_with("wasmos-worker")) {
                    seen.store(true, Ordering::Release);
                }
            },
        );
        Self { probe, on_worker }
    }

    fn assert_off_workers(&self) {
        assert!(
            !self.on_worker.load(Ordering::Acquire),
            "a host operation ran on a vCPU worker thread: {:?}",
            self.probe.log()
        );
    }
}

fn build_sleeping_ticker(msg: &[u8], sleep_nsec: i64) -> Vec<u8> {
    let mut p = WasmProg::new();
    let mut ts = [0_u8; 16];
    if let Some(ns_dst) = ts.get_mut(8..16) {
        ns_dst.copy_from_slice(&sleep_nsec.to_le_bytes());
    }
    let ts_ptr = p.data(&ts);
    let msg_ptr = p.data(msg);
    p.sys(
        "SYS_clock_nanosleep",
        &[Arg::I32(1), Arg::I32(0), Arg::I64(ts_ptr), Arg::I64(0)],
    );
    p.drop_top();
    p.write_stdout(msg_ptr, i64::try_from(msg.len()).unwrap_or(0));
    p.finish()
}

#[rustfmt::skip]
fn encode_minimal_dylink_plugin() -> Vec<u8> {
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    let mut dy = Vec::new();
    push_str(&mut dy, "dylink.0");
    dy.extend_from_slice(&[1, 4, 16, 4, 0, 0]);
    push_section(&mut wasm, 0, &dy);
    let mut tgt = Vec::new();
    push_str(&mut tgt, "submilli.target");
    tgt.extend_from_slice(&(TargetHeader { major: 2, minor: 0, profile: 0, flags: 0 }).encode());
    push_section(&mut wasm, 0, &tgt);
    let mut ty = Vec::new();
    push_uleb(&mut ty, 1); ty.extend_from_slice(&[0x60, 0, 1, 0x7f]);
    push_section(&mut wasm, 1, &ty);
    let mut imps = Vec::new();
    push_uleb(&mut imps, 6);
    push_str(&mut imps, "submilli"); push_str(&mut imps, "memory"); imps.extend_from_slice(&[0x02, 0x04, 0x00]);
    push_str(&mut imps, "env"); push_str(&mut imps, "__indirect_function_table"); imps.extend_from_slice(&[0x01, 0x70, 0x04, 0x00]);
    for (m, n, mu) in [("env", "__memory_base", 0_u8), ("env", "__table_base", 0), ("env", "__stack_pointer", 1), ("submilli", "__kernel_block", 1)] {
        push_str(&mut imps, m); push_str(&mut imps, n); imps.extend_from_slice(&[0x03, 0x7e, mu]);
    }
    push_section(&mut wasm, 2, &imps);
    push_section(&mut wasm, 3, &[1, 0]);
    let mut exp = Vec::new();
    push_uleb(&mut exp, 1); push_str(&mut exp, "plug_val"); exp.extend_from_slice(&[0x00, 0x00]);
    push_section(&mut wasm, 7, &exp);
    push_section(&mut wasm, 10, &[1, 4, 0, 0x41, 42, 0x0b]);
    wasm
}

#[rustfmt::skip]
fn encode_dynamic_dlopen_spawner() -> Vec<u8> {
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    let mut dy = Vec::new();
    push_str(&mut dy, "dylink.0");
    dy.extend_from_slice(&[1, 5, 128, 1, 4, 0, 0]);
    push_section(&mut wasm, 0, &dy);
    let mut tgt = Vec::new();
    push_str(&mut tgt, "submilli.target");
    tgt.extend_from_slice(&(TargetHeader { major: 2, minor: 0, profile: 0, flags: 0 }).encode());
    push_section(&mut wasm, 0, &tgt);

    let sys_names = ["SYS_spawn", "SYS_dlopen", "SYS_wait4", "SYS_write", "SYS_exit_group"];
    let mut ty = Vec::new();
    push_uleb(&mut ty, u64::try_from(sys_names.len().saturating_add(1)).unwrap_or(0));
    for name in sys_names {
        let spec = lookup_by_import_name(name).unwrap_or_else(|| panic!("sys {name}"));
        ty.push(0x60);
        push_uleb(&mut ty, u64::try_from(spec.params.len()).unwrap_or(0));
        for p in spec.params { ty.push(if *p == WasmScalar::I32 { 0x7f } else { 0x7e }); }
        ty.extend_from_slice(&[1, 0x7e]);
    }
    ty.extend_from_slice(&[0x60, 0, 0]);
    push_section(&mut wasm, 1, &ty);

    let mut imps = Vec::new();
    push_uleb(&mut imps, 6_u64.saturating_add(u64::try_from(sys_names.len()).unwrap_or(0)));
    push_str(&mut imps, "submilli"); push_str(&mut imps, "memory"); imps.extend_from_slice(&[0x02, 0x04, 0x00]);
    push_str(&mut imps, "env"); push_str(&mut imps, "__indirect_function_table"); imps.extend_from_slice(&[0x01, 0x70, 0x04, 0x00]);
    for (m, n, mu) in [("env", "__memory_base", 0_u8), ("env", "__table_base", 0), ("env", "__stack_pointer", 1), ("submilli", "__kernel_block", 1)] {
        push_str(&mut imps, m); push_str(&mut imps, n); imps.extend_from_slice(&[0x03, 0x7e, mu]);
    }
    for (i, name) in sys_names.iter().enumerate() {
        push_str(&mut imps, "linux"); push_str(&mut imps, name); imps.push(0x00);
        push_uleb(&mut imps, u64::try_from(i).unwrap_or(0));
    }
    push_section(&mut wasm, 2, &imps);
    push_section(&mut wasm, 3, &[1, 5]);
    let mut exp = Vec::new();
    push_uleb(&mut exp, 1); push_str(&mut exp, "_start"); exp.extend_from_slice(&[0x00, 0x05]);
    push_section(&mut wasm, 7, &exp);

    // Data segment at `__memory_base` (which is 0x1_0000 for main PIE):
    // +0:  "/bin/ticker\0" (12)
    // +16: [0x1_0000_u64, 0_u64] (argv)
    // +32: [0_u64] (envp)
    // +40: [0_u8; 48] (SpawnArgs)
    // +96: "/mnt/libplug.so\0" (16)
    // +112: "DLOPEN_DONE\n" (12)
    let mut blob = vec![0_u8; 128];
    if let Some(s) = blob.get_mut(0..12) { s.copy_from_slice(b"/bin/ticker\0"); }
    if let Some(s) = blob.get_mut(16..24) { s.copy_from_slice(&0x1_0000_u64.to_le_bytes()); }
    if let Some(s) = blob.get_mut(96..112) { s.copy_from_slice(b"/mnt/libplug.so\0"); }
    if let Some(s) = blob.get_mut(112..124) { s.copy_from_slice(b"DLOPEN_DONE\n"); }

    let i64c = |b: &mut Vec<u8>, v: i64| { b.push(0x42); push_sleb(b, v); };
    let i32c = |b: &mut Vec<u8>, v: i32| { b.push(0x41); push_sleb(b, i64::from(v)); };
    let mut body = vec![1, 1, 0x7e]; // 1 local i64 (child_pid)
    // child_pid = SYS_spawn(0x1_0000, 0x1_0010, 0x1_0020, 0)
    i64c(&mut body, 0x1_0000); i64c(&mut body, 0x1_0010); i64c(&mut body, 0x1_0020); i64c(&mut body, 0);
    body.extend_from_slice(&[0x10, 0x00, 0x21, 0x00]);
    // handle = SYS_dlopen(0x1_0060, RTLD_NOW=2, 0, 0, 0, 0)
    i64c(&mut body, 0x1_0060); i32c(&mut body, linux::RTLD_NOW);
    for _ in 0..4 { i64c(&mut body, 0); }
    body.extend_from_slice(&[0x10, 0x01, 0x1a]);
    // SYS_wait4(child_pid as i32, 0, 0, 0)
    body.extend_from_slice(&[0x20, 0x00, 0xa7]);
    i64c(&mut body, 0); i32c(&mut body, 0); i64c(&mut body, 0);
    body.extend_from_slice(&[0x10, 0x02, 0x1a]);
    // SYS_write(1, 0x1_0070, 12); SYS_exit_group(0)
    i32c(&mut body, 1); i64c(&mut body, 0x1_0070); i64c(&mut body, 12);
    body.extend_from_slice(&[0x10, 0x03, 0x1a]);
    i32c(&mut body, 0); body.extend_from_slice(&[0x10, 0x04, 0x1a, 0x0b]);

    let mut code = Vec::new();
    push_uleb(&mut code, 1);
    push_uleb(&mut code, u64::try_from(body.len()).unwrap_or(0));
    code.extend_from_slice(&body);
    push_section(&mut wasm, 10, &code);

    let mut data = Vec::new();
    push_uleb(&mut data, 1);
    data.extend_from_slice(&[0x00, 0x23, 0x00, 0x0b]);
    push_uleb(&mut data, u64::try_from(blob.len()).unwrap_or(0));
    data.extend_from_slice(&blob);
    push_section(&mut wasm, 11, &data);
    passive_data(&wasm)
}

#[tokio::test]
async fn single_vcpu_sibling_process_runs_while_peer_blocks_in_bind_dlopen() {
    let fs = BindHost::with_file("libplug.so", &encode_minimal_dylink_plugin());
    let gate = fs
        .probe
        .hold(|op, path| matches!(op, HostOp::ReadAll { .. }) && path == "libplug.so");

    let ticker = build_sleeping_ticker(b"TICK_DURING_DLOPEN\n", 15_000_000);
    let main_dyn = encode_dynamic_dlopen_spawner();
    let host = new_host();
    precompile(&host, &[&ticker, &main_dyn]);
    let mut rootfs = BaseImage::new();
    rootfs.insert_file("/bin/ticker", 0o755, ticker);
    rootfs.insert_file("/bin/main_dyn", 0o755, main_dyn);

    let (out_tx, mut out_rx) = mpsc::unbounded_channel();
    let cfg = OsConfig {
        rootfs,
        mounts: vec![Mount::dir("/mnt", fs.probe.root(), true)],
        argv: strs(&["/bin/main_dyn"]),
        env: strs(&["PATH=/bin"]),
        memory_max: 64 << 20,
        vcpus: 1,
        console: Console { output: Some(out_tx), ..Console::default() },
        ..OsConfig::default()
    };

    let run_fut = tokio::spawn(async move { run_os(&host, cfg).await });
    let first_chunk = tokio::time::timeout(Duration::from_secs(3), out_rx.recv())
        .await
        .unwrap_or_else(|_| panic!("1-vCPU sibling starved while peer blocked in bind dlopen!"))
        .unwrap_or_default();
    assert_eq!(first_chunk, b"TICK_DURING_DLOPEN\n");
    assert!(gate.entered());

    gate.release();
    let second_chunk = tokio::time::timeout(Duration::from_secs(3), out_rx.recv())
        .await
        .unwrap_or_else(|_| panic!("dlopen completion timed out"))
        .unwrap_or_default();
    assert_eq!(second_chunk, b"DLOPEN_DONE\n");

    let run_out = run_fut
        .await
        .unwrap_or_else(|e| panic!("join: {e}"))
        .unwrap_or_else(|e| panic!("run: {e}"));
    assert_eq!(run_out.exit_code, 0);
    fs.assert_off_workers();
}

#[tokio::test]
async fn single_vcpu_sibling_runs_during_exit_map_shared_flush_and_wait4_sees_flushed_bytes() {
    let fs = BindHost::with_file("shared.bin", &[b'.'; 4096]);
    let gate = fs.probe.hold(|op, path| op.is_write() && path == "shared.bin");

    // `/bin/writer`: opens `/mnt/shared.bin`, mmaps `MAP_SHARED`, writes 8-byte stamp, exits immediately.
    let mut w = WasmProg::new();
    let p_sh = w.cstr("/mnt/shared.bin");
    let fd_loc = w.local_i64();
    let ptr_loc = w.local_i64();
    w.sys("SYS_openat", &[Arg::I32(linux::AT_FDCWD), Arg::I64(p_sh), Arg::I32(linux::O_RDWR), Arg::I32(0)]);
    w.local_set(fd_loc);
    w.sys(
        "SYS_mmap",
        &[
            Arg::I64(0),
            Arg::I64(4096),
            Arg::I32(linux::PROT_READ | linux::PROT_WRITE),
            Arg::I32(linux::MAP_SHARED),
            Arg::WrapLocalI64(fd_loc),
            Arg::I64(0),
        ],
    );
    w.local_set(ptr_loc);
    w.local_get(ptr_loc);
    w.i64_const(i64::from_le_bytes(*b"EXITFLSH"));
    w.raw(&[0x37, 0x03, 0x00]); // i64.store
    let writer_wasm = w.finish();

    let ticker_wasm = build_sleeping_ticker(b"TICK_DURING_EXIT\n", 15_000_000);

    // `/bin/coord`: spawns `/bin/writer` & `/bin/ticker`, waits for both, then reads `/mnt/shared.bin`!
    let mut c = WasmProg::new();
    let w_exe = c.cstr("/bin/writer");
    let w_argv = c.str_vec(&["/bin/writer"]);
    let t_exe = c.cstr("/bin/ticker");
    let t_argv = c.str_vec(&["/bin/ticker"]);
    let envp = c.str_vec(&["PATH=/bin"]);
    let sh_path = c.cstr("/mnt/shared.bin");
    let rbuf = c.scratch(16);
    let pid_w = c.local_i64();
    let pid_t = c.local_i64();
    let rfd = c.local_i64();
    c.sys("SYS_spawn", &[Arg::I64(w_exe), Arg::I64(w_argv), Arg::I64(envp), Arg::I64(0)]);
    c.local_set(pid_w);
    c.sys("SYS_spawn", &[Arg::I64(t_exe), Arg::I64(t_argv), Arg::I64(envp), Arg::I64(0)]);
    c.local_set(pid_t);
    c.sys("SYS_wait4", &[Arg::WrapLocalI64(pid_w), Arg::I64(0), Arg::I32(0), Arg::I64(0)]);
    c.drop_top();
    c.sys("SYS_wait4", &[Arg::WrapLocalI64(pid_t), Arg::I64(0), Arg::I32(0), Arg::I64(0)]);
    c.drop_top();
    c.sys("SYS_openat", &[Arg::I32(linux::AT_FDCWD), Arg::I64(sh_path), Arg::I32(linux::O_RDONLY), Arg::I32(0)]);
    c.local_set(rfd);
    c.sys("SYS_read", &[Arg::WrapLocalI64(rfd), Arg::I64(rbuf), Arg::I64(8)]);
    c.drop_top();
    c.write_stdout(rbuf, 8);
    let coord_wasm = c.finish();

    let host = new_host();
    precompile(&host, &[&writer_wasm, &ticker_wasm, &coord_wasm]);
    let mut rootfs = BaseImage::new();
    rootfs.insert_file("/bin/writer", 0o755, writer_wasm);
    rootfs.insert_file("/bin/ticker", 0o755, ticker_wasm);
    rootfs.insert_file("/bin/coord", 0o755, coord_wasm);

    let (out_tx, mut out_rx) = mpsc::unbounded_channel();
    let cfg = OsConfig {
        rootfs,
        mounts: vec![Mount::dir("/mnt", fs.probe.root(), false)],
        argv: strs(&["/bin/coord"]),
        env: strs(&["PATH=/bin"]),
        memory_max: 64 << 20,
        vcpus: 1,
        console: Console { output: Some(out_tx), ..Console::default() },
        ..OsConfig::default()
    };

    let run_fut = tokio::spawn(async move { run_os(&host, cfg).await });
    let tick_msg = tokio::time::timeout(Duration::from_secs(3), out_rx.recv())
        .await
        .unwrap_or_else(|_| panic!("1-vCPU sibling starved during exit MAP_SHARED flush!"))
        .unwrap_or_default();
    assert_eq!(tick_msg, b"TICK_DURING_EXIT\n");
    assert!(gate.entered());

    // Pause briefly while ONLY `coord` (`wait4`) and background exit teardown remain — verifies
    // `inflight_teardowns` prevents premature `IdleDeadlock`!
    tokio::time::sleep(Duration::from_millis(20)).await;
    gate.release();

    let flushed_stamp = tokio::time::timeout(Duration::from_secs(3), out_rx.recv())
        .await
        .unwrap_or_else(|_| panic!("wait4 did not wake after exit MAP_SHARED flush"))
        .unwrap_or_default();
    assert_eq!(flushed_stamp, b"EXITFLSH");
    let on_host = fs.probe.fs().read("shared.bin").unwrap_or_default();
    assert_eq!(on_host.get(..8), Some(b"EXITFLSH".as_slice()));

    let run_out = run_fut
        .await
        .unwrap_or_else(|e| panic!("join: {e}"))
        .unwrap_or_else(|e| panic!("run: {e}"));
    assert_eq!(run_out.exit_code, 0);
    fs.assert_off_workers();
}

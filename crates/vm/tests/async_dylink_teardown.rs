//! End-to-end 1-vCPU VM regression tests for Round 4 (`R4-H3`):
//! 1. Off-vCPU `SYS_dlopen` preloading: a sibling process continues executing on a 1-vCPU `Os`
//!    while a dynamic process is blocked in `HostFs::read_all` loading a shared object.
//! 2. Off-vCPU `MAP_SHARED` exit teardown: a sibling process continues executing on a 1-vCPU `Os`
//!    while a dying process flushes dirty `MAP_SHARED` pages to `HostFs::write_at`, `OsRunQueue`
//!    does not trigger false `IdleDeadlock` while `wait4` waits on the teardown, and `wait4`
//!    observes the flushed host bytes immediately upon reaping.

#![allow(clippy::panic)]

mod support;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use tokio::sync::mpsc;
use wasmos_kernel::vfs::{HostEntryKind, HostFs, HostMetadata};

use support::{
    Arg, BaseImage, BindMount, Errno, NetworkConfig, TargetHeader, VmRunConfig, WasmOs, WasmProg,
    WasmScalar, WinSize, linux, lookup_by_import_name, passive_data, push_section, push_sleb,
    push_str, push_uleb,
};

struct Gate {
    entered: AtomicBool,
    released: Mutex<bool>,
    cvar: Condvar,
}

impl Gate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            entered: AtomicBool::new(false),
            released: Mutex::new(false),
            cvar: Condvar::new(),
        })
    }

    fn wait_and_mark(&self) {
        self.entered.store(true, Ordering::Release);
        if let Ok(mut g) = self.released.lock() {
            while !*g {
                let Ok(next) = self.cvar.wait(g) else {
                    break;
                };
                g = next;
            }
        }
    }

    fn release(&self) {
        if let Ok(mut g) = self.released.lock() {
            *g = true;
            self.cvar.notify_all();
        }
    }
}

struct GatedBindFs {
    files: Mutex<BTreeMap<PathBuf, Vec<u8>>>,
    read_all_gate: Option<(PathBuf, Arc<Gate>)>,
    write_gate: Option<(PathBuf, Arc<Gate>)>,
}

impl GatedBindFs {
    fn check_not_worker() {
        let cur = std::thread::current();
        assert!(
            !cur.name().is_some_and(|n| n.starts_with("wasmos-worker")),
            "HostFs invoked on async wasmos-worker thread"
        );
    }
}

impl HostFs for GatedBindFs {
    fn canonicalize(&self, path: &Path) -> Result<PathBuf, Errno> {
        Self::check_not_worker();
        Ok(path.to_path_buf())
    }

    fn symlink_metadata(&self, path: &Path) -> Result<HostMetadata, Errno> {
        Self::check_not_worker();
        if path == Path::new("/mock") {
            return Ok(HostMetadata {
                kind: HostEntryKind::Dir,
                len: 0,
                mtime_sec: 1_700_000_000,
                mtime_nsec: 0, dev: 0, ino: 0, nlink: 0, mode: 0o755,
            });
        }
        let g = self.files.lock().map_err(|_| Errno::Eio)?;
        let data = g.get(path).ok_or(Errno::Enoent)?;
        Ok(HostMetadata {
            kind: HostEntryKind::File,
            len: u64::try_from(data.len()).unwrap_or(0),
            mtime_sec: 1_700_000_000,
            mtime_nsec: 0, dev: 0, ino: 0, nlink: 0, mode: 0o755,
        })
    }

    fn read_all(&self, path: &Path, _max: u64) -> Result<Vec<u8>, Errno> {
        Self::check_not_worker();
        if let Some((ref gated_p, ref gate)) = self.read_all_gate {
            if path == gated_p.as_path() {
                gate.wait_and_mark();
            }
        }
        let g = self.files.lock().map_err(|_| Errno::Eio)?;
        g.get(path).cloned().ok_or(Errno::Enoent)
    }

    fn read_at(&self, path: &Path, offset: u64, max_len: usize) -> Result<Vec<u8>, Errno> {
        Self::check_not_worker();
        let g = self.files.lock().map_err(|_| Errno::Eio)?;
        let data = g.get(path).ok_or(Errno::Enoent)?;
        let s = usize::try_from(offset).unwrap_or(usize::MAX).min(data.len());
        let e = s.saturating_add(max_len).min(data.len());
        Ok(data.get(s..e).unwrap_or(&[]).to_vec())
    }

    fn write_at(
        &self,
        path: &Path,
        offset: u64,
        data: &[u8],
        _append: bool,
        _limit: u64,
    ) -> Result<(usize, u64), Errno> {
        Self::check_not_worker();
        if let Some((ref gated_p, ref gate)) = self.write_gate {
            if path == gated_p.as_path() {
                gate.wait_and_mark();
            }
        }
        let mut g = self.files.lock().map_err(|_| Errno::Eio)?;
        let entry = g.entry(path.to_path_buf()).or_default();
        let off = usize::try_from(offset).map_err(|_| Errno::Efbig)?;
        let end = off.saturating_add(data.len());
        if entry.len() < end {
            entry.resize(end, 0);
        }
        if let Some(dst) = entry.get_mut(off..end) {
            dst.copy_from_slice(data);
        }
        Ok((data.len(), u64::try_from(entry.len()).unwrap_or(0)))
    }

    fn create_empty(&self, _: &Path) -> Result<(), Errno> { Err(Errno::Erofs) }
    fn truncate(&self, _: &Path, _: u64) -> Result<(), Errno> { Err(Errno::Erofs) }
    fn mkdir(&self, _: &Path, _: u32) -> Result<(), Errno> { Err(Errno::Erofs) }
    fn unlink(&self, _: &Path, _: bool) -> Result<(), Errno> { Err(Errno::Erofs) }
    fn rename(&self, _: &Path, _: &Path) -> Result<(), Errno> { Err(Errno::Erofs) }
    fn hard_link(&self, _: &Path, _: &Path) -> Result<(), Errno> { Err(Errno::Erofs) }
    fn symlink(&self, _: &str, _: &Path) -> Result<(), Errno> { Err(Errno::Erofs) }
    fn readlink(&self, _: &Path) -> Result<PathBuf, Errno> { Err(Errno::Einval) }
    fn readdir(&self, _: &Path) -> Result<Vec<(String, HostEntryKind)>, Errno> { Ok(Vec::new()) }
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
    let gate = Gate::new();
    let mut files = BTreeMap::new();
    files.insert(PathBuf::from("/mock/libplug.so"), encode_minimal_dylink_plugin());
    let fs = Arc::new(GatedBindFs {
        files: Mutex::new(files),
        read_all_gate: Some((PathBuf::from("/mock/libplug.so"), Arc::clone(&gate))),
        write_gate: None,
    });

    let mut os = WasmOs::new(64 << 20)
        .unwrap_or_else(|e| panic!("WasmOs: {e}"))
        .with_vcpus(1)
        .with_host_fs(fs);
    let ticker = build_sleeping_ticker(b"TICK_DURING_DLOPEN\n", 15_000_000);
    let main_dyn = encode_dynamic_dlopen_spawner();
    let _ = os.register_binary("/bin/ticker", &ticker).unwrap_or_else(|e| panic!("{e}"));
    let _ = os.register_binary("/bin/main_dyn", &main_dyn).unwrap_or_else(|e| panic!("{e}"));

    let (out_tx, mut out_rx) = mpsc::unbounded_channel();
    let cfg = VmRunConfig {
        base_image: BaseImage::new(),
        binds: vec![BindMount {
            guest_prefix: "/mnt".to_string(),
            host_root: PathBuf::from("/mock"),
            read_only: true,
        }],
        argv: vec!["/bin/main_dyn".to_string()],
        env: vec!["PATH=/bin".to_string()],
        workdir: "/".to_string(),
        interactive_tty: false,
        raw_host_tty: false,
        initial_winsize: WinSize::default(),
        initial_stdin: Vec::new(),
        network: NetworkConfig::default(),
    };

    let run_fut = tokio::spawn(async move { os.run_vm(cfg, None, Some(out_tx)).await });
    let first_chunk = tokio::time::timeout(Duration::from_secs(3), out_rx.recv())
        .await
        .unwrap_or_else(|_| panic!("1-vCPU sibling starved while peer blocked in bind dlopen!"))
        .unwrap_or_default();
    assert_eq!(first_chunk, b"TICK_DURING_DLOPEN\n");
    assert!(gate.entered.load(Ordering::Acquire));

    gate.release();
    let second_chunk = tokio::time::timeout(Duration::from_secs(3), out_rx.recv())
        .await
        .unwrap_or_else(|_| panic!("dlopen completion timed out"))
        .unwrap_or_default();
    assert_eq!(second_chunk, b"DLOPEN_DONE\n");

    let run_out = run_fut
        .await
        .unwrap_or_else(|e| panic!("join: {e}"))
        .unwrap_or_else(|e| panic!("run_vm: {e}"));
    assert_eq!(run_out.exit_code, 0);
}

#[tokio::test]
async fn single_vcpu_sibling_runs_during_exit_map_shared_flush_and_wait4_sees_flushed_bytes() {
    let gate = Gate::new();
    let mut files = BTreeMap::new();
    files.insert(PathBuf::from("/mock/shared.bin"), vec![b'.'; 4096]);
    let fs = Arc::new(GatedBindFs {
        files: Mutex::new(files),
        read_all_gate: None,
        write_gate: Some((PathBuf::from("/mock/shared.bin"), Arc::clone(&gate))),
    });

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

    let mut os = WasmOs::new(64 << 20)
        .unwrap_or_else(|e| panic!("WasmOs: {e}"))
        .with_vcpus(1)
        .with_host_fs(fs);
    let _ = os.register_binary("/bin/writer", &writer_wasm).unwrap_or_else(|e| panic!("{e}"));
    let _ = os.register_binary("/bin/ticker", &ticker_wasm).unwrap_or_else(|e| panic!("{e}"));
    let _ = os.register_binary("/bin/coord", &coord_wasm).unwrap_or_else(|e| panic!("{e}"));

    let (out_tx, mut out_rx) = mpsc::unbounded_channel();
    let cfg = VmRunConfig {
        base_image: BaseImage::new(),
        binds: vec![BindMount {
            guest_prefix: "/mnt".to_string(),
            host_root: PathBuf::from("/mock"),
            read_only: false,
        }],
        argv: vec!["/bin/coord".to_string()],
        env: vec!["PATH=/bin".to_string()],
        workdir: "/".to_string(),
        interactive_tty: false,
        raw_host_tty: false,
        initial_winsize: WinSize::default(),
        initial_stdin: Vec::new(),
        network: NetworkConfig::default(),
    };

    let run_fut = tokio::spawn(async move { os.run_vm(cfg, None, Some(out_tx)).await });
    let tick_msg = tokio::time::timeout(Duration::from_secs(3), out_rx.recv())
        .await
        .unwrap_or_else(|_| panic!("1-vCPU sibling starved during exit MAP_SHARED flush!"))
        .unwrap_or_default();
    assert_eq!(tick_msg, b"TICK_DURING_EXIT\n");
    assert!(gate.entered.load(Ordering::Acquire));

    // Pause briefly while ONLY `coord` (`wait4`) and background exit teardown remain — verifies
    // `inflight_teardowns` prevents premature `IdleDeadlock`!
    tokio::time::sleep(Duration::from_millis(20)).await;
    gate.release();

    let flushed_stamp = tokio::time::timeout(Duration::from_secs(3), out_rx.recv())
        .await
        .unwrap_or_else(|_| panic!("wait4 did not wake after exit MAP_SHARED flush"))
        .unwrap_or_default();
    assert_eq!(flushed_stamp, b"EXITFLSH");

    let run_out = run_fut
        .await
        .unwrap_or_else(|e| panic!("join: {e}"))
        .unwrap_or_else(|e| panic!("run_vm: {e}"));
    assert_eq!(run_out.exit_code, 0);
}

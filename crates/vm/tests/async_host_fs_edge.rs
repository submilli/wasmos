//! End-to-end VM regression tests for off-thread PID-1 bind-mount boot and multi-threaded
//! `dup3` FD replacement while a sibling fiber is parked in `HostFs::read_at`.

#![allow(clippy::panic)]

mod support;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::ThreadId;
use std::time::Duration;

use tokio::sync::mpsc;
use wasmos_abi::DEFAULT_TASK_SIZE;
use wasmos_kernel::vfs::{HostEntryKind, HostFs, HostMetadata};
use wasmos_vm::Host;

use support::{
    Arg, BaseImage, BindMount, Errno, NetworkConfig, VmInputEvent, VmRunConfig, WasmOs, WasmProg,
    WinSize, linux, push_sleb, push_uleb,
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
        if let Ok(mut guard) = self.released.lock() {
            while !*guard {
                let Ok(next) = self.cvar.wait(guard) else {
                    break;
                };
                guard = next;
            }
        }
    }

    fn release(&self) {
        if let Ok(mut guard) = self.released.lock() {
            *guard = true;
            self.cvar.notify_all();
        }
    }
}

struct EdgeVmHostFs {
    caller_thread: ThreadId,
    boot_wasm: Vec<u8>,
    gate: Option<Arc<Gate>>,
    canon_calls: AtomicUsize,
}

impl EdgeVmHostFs {
    fn check_thread(&self) {
        let cur = std::thread::current();
        assert!(
            !cur.name().is_some_and(|n| n.starts_with("wasmos-worker")),
            "HostFs invoked on async wasmos-worker thread"
        );
        assert_ne!(
            cur.id(),
            self.caller_thread,
            "HostFs invoked synchronously on async caller thread instead of blocking pool"
        );
    }
}

impl HostFs for EdgeVmHostFs {
    fn canonicalize(&self, path: &Path) -> Result<PathBuf, Errno> {
        self.check_thread();
        self.canon_calls.fetch_add(1, Ordering::Relaxed);
        Ok(path.to_path_buf())
    }

    fn symlink_metadata(&self, path: &Path) -> Result<HostMetadata, Errno> {
        self.check_thread();
        let (kind, len) = if path == Path::new("/mock") {
            (HostEntryKind::Dir, 0)
        } else if path == Path::new("/mock/boot.sh") {
            (HostEntryKind::File, 16)
        } else if path == Path::new("/mock/boot_app") {
            (HostEntryKind::File, u64::try_from(self.boot_wasm.len()).unwrap_or(0))
        } else if path == Path::new("/mock/slow.txt") {
            (HostEntryKind::File, 9)
        } else {
            return Err(Errno::Enoent);
        };
        Ok(HostMetadata { kind, len, mtime_sec: 1_700_000_000, mtime_nsec: 0, dev: 0, ino: 0, nlink: 0, mode: 0o755 })
    }

    fn read_all(&self, path: &Path, _max: u64) -> Result<Vec<u8>, Errno> {
        self.check_thread();
        if path == Path::new("/mock/boot.sh") {
            return Ok(b"#!/mnt/boot_app\n".to_vec());
        }
        if path == Path::new("/mock/boot_app") {
            return Ok(self.boot_wasm.clone());
        }
        Err(Errno::Enoent)
    }

    fn read_at(&self, path: &Path, offset: u64, max_len: usize) -> Result<Vec<u8>, Errno> {
        self.check_thread();
        if path != Path::new("/mock/slow.txt") {
            return Err(Errno::Enoent);
        }
        if let Some(g) = &self.gate {
            g.wait_and_mark();
        }
        let payload = b"PINNED_OK";
        let start = usize::try_from(offset).unwrap_or(usize::MAX).min(payload.len());
        let end = start.saturating_add(max_len).min(payload.len());
        Ok(payload.get(start..end).unwrap_or(&[]).to_vec())
    }

    fn create_empty(&self, _: &Path) -> Result<(), Errno> { Err(Errno::Erofs) }
    fn write_at(&self, _: &Path, _: u64, _: &[u8], _: bool, _: u64) -> Result<(usize, u64), Errno> {
        Err(Errno::Erofs)
    }
    fn truncate(&self, _: &Path, _: u64) -> Result<(), Errno> { Err(Errno::Erofs) }
    fn mkdir(&self, _: &Path, _: u32) -> Result<(), Errno> { Err(Errno::Erofs) }
    fn unlink(&self, _: &Path, _: bool) -> Result<(), Errno> { Err(Errno::Erofs) }
    fn rename(&self, _: &Path, _: &Path) -> Result<(), Errno> { Err(Errno::Erofs) }
    fn hard_link(&self, _: &Path, _: &Path) -> Result<(), Errno> { Err(Errno::Erofs) }
    fn symlink(&self, _: &str, _: &Path) -> Result<(), Errno> { Err(Errno::Erofs) }
    fn readlink(&self, _: &Path) -> Result<PathBuf, Errno> { Err(Errno::Einval) }
    fn readdir(&self, _: &Path) -> Result<Vec<(String, HostEntryKind)>, Errno> {
        self.check_thread();
        Ok(Vec::new())
    }
}

fn emit_i32(b: &mut Vec<u8>, v: i32) { b.push(0x41); push_sleb(b, i64::from(v)); }
fn emit_i64(b: &mut Vec<u8>, v: i64) { b.push(0x42); push_sleb(b, v); }
fn emit_call(b: &mut Vec<u8>, idx: u32) { b.push(0x10); push_uleb(b, u64::from(idx)); }

fn make_cfg(base: BaseImage, argv0: &str, interactive_tty: bool) -> VmRunConfig {
    VmRunConfig {
        base_image: base,
        binds: vec![BindMount {
            guest_prefix: "/mnt".to_string(),
            host_root: PathBuf::from("/mock"),
            read_only: true,
        }],
        argv: vec![argv0.to_string()],
        env: vec!["PATH=/bin".to_string()],
        workdir: "/".to_string(),
        interactive_tty,
        raw_host_tty: false,
        initial_winsize: WinSize::default(),
        initial_stdin: Vec::new(),
        network: NetworkConfig::default(),
    }
}

#[tokio::test]
async fn boot_pid1_shebang_from_bind_mount_runs_canonicalize_and_read_off_caller_and_workers() {
    let mut app = WasmProg::new();
    let msg = app.data(b"BOOT_BIND_OK");
    app.sys("SYS_write", &[Arg::I32(1), Arg::I64(msg), Arg::I64(12)]);
    app.drop_top();

    let host_fs = Arc::new(EdgeVmHostFs {
        caller_thread: std::thread::current().id(),
        boot_wasm: app.finish(),
        gate: None,
        canon_calls: AtomicUsize::new(0),
    });
    let host = Arc::new(
        Host::with_workers(None, 32 << 20, DEFAULT_TASK_SIZE, 2)
            .unwrap_or_else(|e| panic!("Host::with_workers failed: {e:?}")),
    );
    let os = WasmOs::with_host(host, 32 << 20)
        .with_vcpus(2)
        .with_host_fs(host_fs.clone());

    let out = os
        .run_vm(make_cfg(BaseImage::new(), "/mnt/boot.sh", false), None, None)
        .await
        .unwrap_or_else(|e| panic!("run_vm failed: {e:?}"));
    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout, b"BOOT_BIND_OK");
    assert!(host_fs.canon_calls.load(Ordering::Relaxed) >= 1);
    assert_eq!(os.budget().used(), 0);
}

#[tokio::test]
async fn sibling_thread_dup3_to_pipe_during_host_fs_read_completes_without_deadlock() {
    let gate = Gate::new();
    let host_fs = Arc::new(EdgeVmHostFs {
        caller_thread: std::thread::current().id(),
        boot_wasm: Vec::new(),
        gate: Some(Arc::clone(&gate)),
        canon_calls: AtomicUsize::new(0),
    });

    let mut p = WasmProg::new().with_mem_pages(8);
    let path = p.cstr("/mnt/slow.txt");
    let d_ch = p.data(b"D");
    let pipe_fds = p.scratch(8);
    let shared_fd = p.scratch(8);
    let in_buf = p.scratch(8);
    let rbuf = p.scratch(32);
    let boot = p.scratch(32);
    let ctid = p.scratch(8);
    let th_stack = p.scratch(16_384);

    let f_read = p.import_sys("SYS_read");
    let f_dup3 = p.import_sys("SYS_dup3");
    let f_write = p.import_sys("SYS_write");
    let f_exit = p.import_sys("SYS_exit");
    let _ = p.import_sys("SYS_pipe2");
    let _ = p.import_sys("SYS_openat");
    let _ = p.import_sys("SYS_thread_clone");
    let _ = p.import_sys("SYS_close");

    // Sibling thread: wait for stdin trigger ("G\n"), dup3(pipe_r, target_fd, 0), emit "D", exit(0).
    let mut th = Vec::new();
    emit_i32(&mut th, 0);
    emit_i64(&mut th, in_buf);
    emit_i64(&mut th, 2);
    emit_call(&mut th, f_read);
    th.push(0x1a);
    emit_i64(&mut th, pipe_fds);
    th.extend_from_slice(&[0x28, 0x02, 0x00]); // i32.load(pipe_fds) -> pipe_r
    emit_i64(&mut th, shared_fd);
    th.extend_from_slice(&[0x28, 0x02, 0x00]); // i32.load(shared_fd) -> target_fd
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_dup3);
    th.push(0x1a);
    emit_i32(&mut th, 1);
    emit_i64(&mut th, d_ch);
    emit_i64(&mut th, 1);
    emit_call(&mut th, f_write);
    th.push(0x1a);
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_exit);
    th.push(0x1a);
    let _ = p.add_exported_func("__submilli_thread_start", &[0x7e], &[], &[], th);

    // Main thread: pipe2 -> openat("/mnt/slow.txt") -> store fd -> clone sibling -> read(fd) -> write(1).
    p.sys("SYS_pipe2", &[Arg::I64(pipe_fds), Arg::I32(0)]);
    p.drop_top();
    let fd_loc = p.local_i64();
    p.sys(
        "SYS_openat",
        &[Arg::I32(linux::AT_FDCWD), Arg::I64(path), Arg::I32(linux::O_RDONLY), Arg::I32(0)],
    );
    p.local_set(fd_loc);
    // Store wrapped i32 `fd_loc` into `shared_fd`.
    let mut st_fd = Vec::new();
    emit_i64(&mut st_fd, shared_fd);
    st_fd.push(0x20);
    push_uleb(&mut st_fd, u64::from(fd_loc));
    st_fd.extend_from_slice(&[0xa7, 0x36, 0x02, 0x00]); // i32.wrap_i64; i32.store
    p.raw(&st_fd);

    let clone_flags = linux::CLONE_VM
        | linux::CLONE_FS
        | linux::CLONE_FILES
        | linux::CLONE_SIGHAND
        | linux::CLONE_THREAD;
    p.sys(
        "SYS_thread_clone",
        &[
            Arg::U64(clone_flags),
            Arg::I64(th_stack.saturating_add(16_384) & !15),
            Arg::I64(0),
            Arg::I64(boot),
            Arg::I64(ctid),
        ],
    );
    p.drop_top();

    let n_loc = p.local_i64();
    p.sys("SYS_read", &[Arg::WrapLocalI64(fd_loc), Arg::I64(rbuf), Arg::I64(16)]);
    p.local_set(n_loc);
    p.sys("SYS_write", &[Arg::I32(1), Arg::I64(rbuf), Arg::LocalI64(n_loc)]);
    p.drop_top();
    p.sys("SYS_close", &[Arg::WrapLocalI64(fd_loc)]);
    p.drop_top();

    let mut base = BaseImage::new();
    base.insert_file("/bin/app", 0o755, p.finish());

    let host = Arc::new(
        Host::with_workers(None, 32 << 20, DEFAULT_TASK_SIZE, 1)
            .unwrap_or_else(|e| panic!("Host::with_workers(1) failed: {e:?}")),
    );
    let os = WasmOs::with_host(host, 32 << 20)
        .with_vcpus(1)
        .with_host_fs(host_fs);

    let (in_tx, in_rx) = mpsc::unbounded_channel::<VmInputEvent>();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let gate_in = Arc::clone(&gate);
    let trig = tokio::spawn(async move {
        while !gate_in.entered.load(Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let _ = in_tx.send(VmInputEvent::Input(b"G\n".to_vec()));
    });
    let gate_out = Arc::clone(&gate);
    let watcher = tokio::spawn(async move {
        let mut out = Vec::new();
        while let Some(chunk) = out_rx.recv().await {
            if chunk.contains(&b'D') {
                gate_out.release();
            }
            out.extend_from_slice(&chunk);
        }
        out
    });

    let res = tokio::time::timeout(
        Duration::from_secs(10),
        os.run_vm(make_cfg(base, "/bin/app", true), Some(in_rx), Some(out_tx)),
    )
    .await;
    gate.release();
    let _ = trig.await;
    let out = res
        .unwrap_or_else(|_| panic!("timed out: dup3 mid-HostFs read stalled thread 1"))
        .unwrap_or_else(|e| panic!("run_vm failed: {e:?}"));
    let live = watcher.await.unwrap_or_default();
    assert_eq!(out.exit_code, 0);
    assert!(
        String::from_utf8_lossy(&live).contains("PINNED_OK"),
        "expected PINNED_OK after mid-flight dup3, got {:?}",
        String::from_utf8_lossy(&live)
    );
    assert_eq!(os.budget().used(), 0);
}

#[tokio::test]
async fn concurrent_o_append_processes_on_real_host_dir_preserve_all_writes_and_ro_rejects_rdwr() {
    let dir = std::env::temp_dir().join(format!(
        "wasmos_m2_07_append_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir temp: {e}"));
    let ro_file = dir.join("existing.txt");
    std::fs::write(&ro_file, b"ro").unwrap_or_else(|e| panic!("write existing: {e}"));

    // Child writer: opens `/rw/log.txt` with O_CREAT|O_WRONLY|O_APPEND and appends 64 x 8-byte records.
    let mut writer = WasmProg::new();
    let log_p = writer.cstr("/rw/log.txt");
    let rec = writer.data(b"REC_LINE");
    let f_write = writer.import_sys("SYS_write");
    let fd_loc = writer.local_i64();
    let cnt_loc = writer.local_i64();
    writer.sys(
        "SYS_openat",
        &[
            Arg::I32(linux::AT_FDCWD),
            Arg::I64(log_p),
            Arg::I32(linux::O_CREAT | linux::O_WRONLY | linux::O_APPEND),
            Arg::I32(0o644),
        ],
    );
    writer.local_set(fd_loc);
    let mut wloop = Vec::new();
    emit_i64(&mut wloop, 64);
    wloop.push(0x21);
    push_uleb(&mut wloop, u64::from(cnt_loc));
    wloop.extend_from_slice(&[0x03, 0x40]); // loop {
    wloop.push(0x20);
    push_uleb(&mut wloop, u64::from(fd_loc));
    wloop.push(0xa7);
    emit_i64(&mut wloop, rec);
    emit_i64(&mut wloop, 8);
    emit_call(&mut wloop, f_write);
    wloop.push(0x1a);
    wloop.push(0x20);
    push_uleb(&mut wloop, u64::from(cnt_loc));
    emit_i64(&mut wloop, 1);
    wloop.push(0x7d); // i64.sub
    wloop.push(0x22);
    push_uleb(&mut wloop, u64::from(cnt_loc));
    emit_i64(&mut wloop, 0);
    wloop.extend_from_slice(&[0x55, 0x0d, 0x00, 0x0b]); // i64.gt_s -> br_if 0; end
    writer.raw(&wloop);
    writer.sys("SYS_close", &[Arg::WrapLocalI64(fd_loc)]);
    writer.drop_top();

    // Parent: verifies O_RDWR on `/ro/existing.txt` fails with -EROFS (-30), spawns 4 concurrent writers, reaps all 4.
    let mut parent = WasmProg::new();
    let ro_p = parent.cstr("/ro/existing.txt");
    let child_p = parent.cstr("/bin/writer");
    let child_argv = parent.str_vec(&["/bin/writer"]);
    let child_envp = parent.str_vec(&["PATH=/bin"]);
    let wstatus = parent.scratch(8);
    let ro_ret = parent.local_i64();
    parent.sys(
        "SYS_openat",
        &[Arg::I32(linux::AT_FDCWD), Arg::I64(ro_p), Arg::I32(linux::O_RDWR), Arg::I32(0)],
    );
    parent.local_set(ro_ret);
    let mut pids = Vec::new();
    for _ in 0..4 {
        let pl = parent.local_i64();
        parent.sys(
            "SYS_spawn",
            &[Arg::I64(child_p), Arg::I64(child_argv), Arg::I64(child_envp), Arg::I64(0)],
        );
        parent.local_set(pl);
        pids.push(pl);
    }
    for pl in pids {
        parent.sys("SYS_wait4", &[Arg::WrapLocalI64(pl), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)]);
        parent.drop_top();
    }
    // Exit with `ro_ret + 30` (0 iff `ro_ret == -30` EROFS).
    let mut ex = Vec::new();
    let f_exit_group = parent.import_sys("SYS_exit_group");
    ex.push(0x20);
    push_uleb(&mut ex, u64::from(ro_ret));
    emit_i64(&mut ex, 30);
    ex.extend_from_slice(&[0x7c, 0xa7]); // i64.add; i32.wrap_i64
    emit_call(&mut ex, f_exit_group);
    ex.push(0x1a);
    parent.raw(&ex);

    let mut base = BaseImage::new();
    base.insert_file("/bin/parent", 0o755, parent.finish());
    base.insert_file("/bin/writer", 0o755, writer.finish());

    let host = Arc::new(
        Host::with_workers(None, 32 << 20, DEFAULT_TASK_SIZE, 4)
            .unwrap_or_else(|e| panic!("Host::with_workers(4) failed: {e:?}")),
    );
    let os = WasmOs::with_host(host, 32 << 20).with_vcpus(4);
    let cfg = VmRunConfig {
        base_image: base,
        binds: vec![
            BindMount { guest_prefix: "/rw".into(), host_root: dir.clone(), read_only: false },
            BindMount { guest_prefix: "/ro".into(), host_root: dir.clone(), read_only: true },
        ],
        argv: vec!["/bin/parent".into()],
        env: vec!["PATH=/bin".into()],
        workdir: "/".into(),
        interactive_tty: false,
        raw_host_tty: false,
        initial_winsize: WinSize::default(),
        initial_stdin: Vec::new(),
        network: NetworkConfig::default(),
    };
    let out = os.run_vm(cfg, None, None).await.unwrap_or_else(|e| panic!("run_vm: {e:?}"));
    let log_bytes = std::fs::read(dir.join("log.txt")).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(out.exit_code, 0, "expected -EROFS (-30) on ro openat(O_RDWR)");
    assert_eq!(log_bytes.len(), 4 * 64 * 8, "concurrent O_APPEND must preserve all 256 records");
    assert!(log_bytes.as_chunks::<8>().0.iter().all(|c| c == b"REC_LINE"));
    assert_eq!(os.budget().used(), 0);
}

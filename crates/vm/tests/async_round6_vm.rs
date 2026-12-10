//! End-to-end VM regression tests for Round 6:
//! - Multi-chunk bind `MAP_SHARED` `munmap` interrupted by `SIGKILL` flushes ALL remaining dirty
//!   chunks and awaits any in-flight chunk before waking `wait4` in the parent process.
//! - `SIGKILL` delivered to a process whose `execve` old-VM `MAP_SHARED` teardown is still in
//!   flight waits for the old-VM flush to reach `HostFs` before waking `wait4` in the parent.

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
    Arg, BaseImage, BindMount, Console, Errno, OsConfig, WasmProg, linux, new_host, precompile, start_os, strs,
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

struct Round6VmFs {
    files: Mutex<BTreeMap<PathBuf, Vec<u8>>>,
    write_gate: Mutex<Option<(PathBuf, u64, Arc<Gate>)>>,
}

impl Round6VmFs {
    fn get_bytes(&self, p: &str) -> Option<Vec<u8>> {
        self.files.lock().ok()?.get(Path::new(p)).cloned()
    }
}

impl HostFs for Round6VmFs {
    fn canonicalize(&self, path: &Path) -> Result<PathBuf, Errno> {
        Ok(path.to_path_buf())
    }

    fn symlink_metadata(&self, path: &Path) -> Result<HostMetadata, Errno> {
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
        let g = self.files.lock().map_err(|_| Errno::Eio)?;
        g.get(path).cloned().ok_or(Errno::Enoent)
    }

    fn read_at(&self, path: &Path, offset: u64, max_len: usize) -> Result<Vec<u8>, Errno> {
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
        let gate_hit = self.write_gate.lock().ok().and_then(|g| {
            let (gp, goff, gate) = g.as_ref()?;
            (path == gp.as_path() && offset == *goff).then(|| Arc::clone(gate))
        });
        if let Some(gate) = gate_hit {
            gate.wait_and_mark();
        }
        let mut g = self.files.lock().map_err(|_| Errno::Eio)?;
        let entry = g.entry(path.to_path_buf()).or_default();
        let off = usize::try_from(offset).map_err(|_| Errno::Efbig)?;
        let end = off.checked_add(data.len()).ok_or(Errno::Efbig)?;
        if entry.len() < end {
            entry.resize(end, 0);
        }
        if let Some(dst) = entry.get_mut(off..end) {
            dst.copy_from_slice(data);
        }
        Ok((data.len(), u64::try_from(end).unwrap_or(0)))
    }

    fn create_empty(&self, path: &Path) -> Result<(), Errno> {
        let mut g = self.files.lock().map_err(|_| Errno::Eio)?;
        g.insert(path.to_path_buf(), Vec::new());
        Ok(())
    }

    fn truncate(&self, path: &Path, len: u64) -> Result<(), Errno> {
        let mut g = self.files.lock().map_err(|_| Errno::Eio)?;
        let entry = g.get_mut(path).ok_or(Errno::Enoent)?;
        entry.resize(usize::try_from(len).unwrap_or(0), 0);
        Ok(())
    }

    fn readdir(&self, _path: &Path) -> Result<Vec<(String, HostEntryKind)>, Errno> {
        Ok(Vec::new())
    }

    fn readlink(&self, _path: &Path) -> Result<PathBuf, Errno> {
        Err(Errno::Einval)
    }

    fn mkdir(&self, _path: &Path, _mode: u32) -> Result<(), Errno> {
        Err(Errno::Erofs)
    }

    fn unlink(&self, _path: &Path, _remove_dir: bool) -> Result<(), Errno> {
        Err(Errno::Erofs)
    }

    fn rename(&self, _from: &Path, _to: &Path) -> Result<(), Errno> {
        Err(Errno::Erofs)
    }

    fn symlink(&self, _target: &str, _link: &Path) -> Result<(), Errno> {
        Err(Errno::Erofs)
    }

    fn hard_link(&self, _from: &Path, _to: &Path) -> Result<(), Errno> {
        Err(Errno::Erofs)
    }
}

#[tokio::test]
async fn sigkill_during_multichunk_munmap_persists_all_dirty_chunks_before_wait4_returns() {
    let total_len: i64 = 2 << 20;
    let gate = Gate::new();
    let mut files = BTreeMap::new();
    files.insert(PathBuf::from("/mock/big.bin"), vec![b'.'; usize::try_from(total_len).unwrap_or(0)]);
    let fs = Arc::new(Round6VmFs {
        files: Mutex::new(files),
        write_gate: Mutex::new(Some((PathBuf::from("/mock/big.bin"), 0, Arc::clone(&gate)))),
    });

    // `/bin/child`: mmaps `/mnt/big.bin` (2 MiB) `MAP_SHARED`, writes `CHUNK1!!` at 0 and
    // `CHUNK2!!` at 1 MiB, then calls `munmap(ptr, 2 MiB)`.
    let mut c = WasmProg::new();
    let p_c = c.cstr("/mnt/big.bin");
    let cfd = c.local_i64();
    let cptr = c.local_i64();
    c.sys("SYS_openat", &[Arg::I32(linux::AT_FDCWD), Arg::I64(p_c), Arg::I32(linux::O_RDWR), Arg::I32(0)]);
    c.local_set(cfd);
    c.sys(
        "SYS_mmap",
        &[
            Arg::I64(0),
            Arg::I64(total_len),
            Arg::I32(linux::PROT_READ | linux::PROT_WRITE),
            Arg::I32(linux::MAP_SHARED),
            Arg::WrapLocalI64(cfd),
            Arg::I64(0),
        ],
    );
    c.local_set(cptr);
    c.local_get(cptr);
    c.i64_const(i64::from_le_bytes(*b"CHUNK1!!"));
    c.raw(&[0x37, 0x03, 0x00]); // i64.store align=8 offset=0
    c.local_get(cptr);
    c.i64_const(1 << 20);
    c.raw(&[0x7c]); // i64.add
    c.i64_const(i64::from_le_bytes(*b"CHUNK2!!"));
    c.raw(&[0x37, 0x03, 0x00]); // i64.store align=8 offset=0
    c.sys("SYS_munmap", &[Arg::LocalI64(cptr), Arg::I64(total_len)]);
    c.drop_top();
    let child_wasm = c.finish();

    // `/bin/driver`: spawns `/bin/child`, waits for 1 byte on stdin (host triggers once chunk 1
    // enters `write_at`), sends `SIGKILL`, waits in `wait4`, then reads offset 0 and offset 1 MiB
    // of `/mnt/big.bin` and prints all 16 bytes to stdout!
    let mut d = WasmProg::new();
    let c_exe = d.cstr("/bin/child");
    let c_argv = d.str_vec(&["/bin/child"]);
    let envp = d.str_vec(&["PATH=/bin"]);
    let p_d = d.cstr("/mnt/big.bin");
    let killed_msg = d.cstr("KILLED");
    let sbuf = d.scratch(8);
    let rbuf = d.scratch(32);
    let cpid = d.local_i64();
    let dfd = d.local_i64();
    d.sys("SYS_spawn", &[Arg::I64(c_exe), Arg::I64(c_argv), Arg::I64(envp), Arg::I64(0)]);
    d.local_set(cpid);
    d.sys("SYS_read", &[Arg::I32(0), Arg::I64(sbuf), Arg::I64(2)]);
    d.drop_top();
    d.sys("SYS_kill", &[Arg::WrapLocalI64(cpid), Arg::I32(9)]); // SIGKILL
    d.drop_top();
    d.write_stdout(killed_msg, 6);
    d.sys("SYS_wait4", &[Arg::WrapLocalI64(cpid), Arg::I64(0), Arg::I32(0), Arg::I64(0)]);
    d.drop_top();
    d.sys("SYS_openat", &[Arg::I32(linux::AT_FDCWD), Arg::I64(p_d), Arg::I32(linux::O_RDONLY), Arg::I32(0)]);
    d.local_set(dfd);
    d.sys("SYS_pread64", &[Arg::WrapLocalI64(dfd), Arg::I64(rbuf), Arg::I64(8), Arg::I64(0)]);
    d.drop_top();
    d.sys(
        "SYS_pread64",
        &[Arg::WrapLocalI64(dfd), Arg::I64(rbuf.saturating_add(8)), Arg::I64(8), Arg::I64(1 << 20)],
    );
    d.drop_top();
    d.write_stdout(rbuf, 16);
    let driver_wasm = d.finish();

    let host = new_host();
    precompile(&host, &[&child_wasm, &driver_wasm]);
    let mut rootfs = BaseImage::new();
    rootfs.insert_file("/bin/child", 0o755, child_wasm);
    rootfs.insert_file("/bin/driver", 0o755, driver_wasm);

    let (in_tx, in_rx) = mpsc::unbounded_channel();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel();
    let cfg = OsConfig {
        rootfs,
        mounts: vec![BindMount {
            guest_prefix: "/mnt".to_string(),
            host_root: PathBuf::from("/mock"),
            read_only: false,
        }],
        argv: strs(&["/bin/driver"]),
        env: strs(&["PATH=/bin"]),
        memory_max: 64 << 20,
        vcpus: 2,
        host_fs: Arc::clone(&fs) as _,
        console: Console {
            tty: true,
            raw: true,
            input: Some(in_rx),
            output: Some(out_tx),
            ..Console::default()
        },
        ..OsConfig::default()
    };

    let run_fut = tokio::spawn(async move {
        let handle = start_os(&host, cfg).await;
        let budget = Arc::clone(handle.budget());
        let out = handle.wait().await.unless_faulted();
        (out, budget.used())
    });
    while !gate.entered.load(Ordering::Acquire) {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    let _ = in_tx.send(wasmos_vm::VmInputEvent::Input(b"K\n".to_vec()));
    let mut seen = Vec::new();
    while !seen.windows(6).any(|w| w == b"KILLED") {
        let chunk = tokio::time::timeout(Duration::from_secs(3), out_rx.recv())
            .await
            .unwrap_or_else(|_| panic!("driver did not send KILLED (seen={seen:?})"))
            .unwrap_or_default();
        seen.extend_from_slice(&chunk);
    }
    // Wait briefly while chunk 1 is still gated: `driver` MUST NOT finish `wait4` yet!
    let early = tokio::time::timeout(Duration::from_millis(30), out_rx.recv()).await;
    gate.release();
    assert!(
        early.is_err(),
        "parent wait4 returned while child's in-flight munmap chunk was still blocked: {early:?}"
    );
    drop(in_tx);

    let got = tokio::time::timeout(Duration::from_secs(5), out_rx.recv())
        .await
        .unwrap_or_else(|_| panic!("driver timed out waiting for output"))
        .unwrap_or_default();
    assert_eq!(got, b"CHUNK1!!CHUNK2!!");

    let (run_res, used_after) = run_fut.await.unwrap_or_else(|e| panic!("join: {e}"));
    let run_out = run_res.unwrap_or_else(|e| panic!("wait: {e}"));
    assert_eq!(run_out.exit_code, 0);
    assert_eq!(used_after, 0);
}

#[tokio::test]
async fn sigkill_during_execve_old_vm_flush_waits_for_writeback_before_wait4_returns() {
    let gate = Gate::new();
    let mut files = BTreeMap::new();
    files.insert(PathBuf::from("/mock/exec_kill.bin"), vec![b'.'; 4096]);
    let fs = Arc::new(Round6VmFs {
        files: Mutex::new(files),
        write_gate: Mutex::new(Some((PathBuf::from("/mock/exec_kill.bin"), 0, Arc::clone(&gate)))),
    });

    let after_wasm = WasmProg::new().finish();

    let mut b = WasmProg::new();
    let p_b = b.cstr("/mnt/exec_kill.bin");
    let a_exe = b.cstr("/bin/after");
    let a_argv = b.str_vec(&["/bin/after"]);
    let envp_b = b.str_vec(&["PATH=/bin"]);
    let bfd = b.local_i64();
    let bptr = b.local_i64();
    b.sys("SYS_openat", &[Arg::I32(linux::AT_FDCWD), Arg::I64(p_b), Arg::I32(linux::O_RDWR), Arg::I32(0)]);
    b.local_set(bfd);
    b.sys(
        "SYS_mmap",
        &[
            Arg::I64(0),
            Arg::I64(4096),
            Arg::I32(linux::PROT_READ | linux::PROT_WRITE),
            Arg::I32(linux::MAP_SHARED),
            Arg::WrapLocalI64(bfd),
            Arg::I64(0),
        ],
    );
    b.local_set(bptr);
    b.local_get(bptr);
    b.i64_const(i64::from_le_bytes(*b"EXECKILL"));
    b.raw(&[0x37, 0x03, 0x00]);
    b.sys("SYS_execve", &[Arg::I64(a_exe), Arg::I64(a_argv), Arg::I64(envp_b)]);
    b.drop_top();
    let before_wasm = b.finish();

    let mut d = WasmProg::new();
    let b_exe = d.cstr("/bin/before");
    let b_argv = d.str_vec(&["/bin/before"]);
    let envp_d = d.str_vec(&["PATH=/bin"]);
    let p_d = d.cstr("/mnt/exec_kill.bin");
    let killed_msg = d.cstr("KILLED");
    let sbuf = d.scratch(8);
    let rbuf = d.scratch(16);
    let cpid = d.local_i64();
    let dfd = d.local_i64();
    d.sys("SYS_spawn", &[Arg::I64(b_exe), Arg::I64(b_argv), Arg::I64(envp_d), Arg::I64(0)]);
    d.local_set(cpid);
    d.sys("SYS_read", &[Arg::I32(0), Arg::I64(sbuf), Arg::I64(2)]);
    d.drop_top();
    d.sys("SYS_kill", &[Arg::WrapLocalI64(cpid), Arg::I32(9)]); // SIGKILL during execve flush
    d.drop_top();
    d.write_stdout(killed_msg, 6);
    d.sys("SYS_wait4", &[Arg::WrapLocalI64(cpid), Arg::I64(0), Arg::I32(0), Arg::I64(0)]);
    d.drop_top();
    d.sys("SYS_openat", &[Arg::I32(linux::AT_FDCWD), Arg::I64(p_d), Arg::I32(linux::O_RDONLY), Arg::I32(0)]);
    d.local_set(dfd);
    d.sys("SYS_read", &[Arg::WrapLocalI64(dfd), Arg::I64(rbuf), Arg::I64(8)]);
    d.drop_top();
    d.write_stdout(rbuf, 8);
    let driver_wasm = d.finish();

    let host = new_host();
    precompile(&host, &[&after_wasm, &before_wasm, &driver_wasm]);
    let mut rootfs = BaseImage::new();
    rootfs.insert_file("/bin/after", 0o755, after_wasm);
    rootfs.insert_file("/bin/before", 0o755, before_wasm);
    rootfs.insert_file("/bin/driver", 0o755, driver_wasm);

    let (in_tx, in_rx) = mpsc::unbounded_channel();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel();
    let cfg = OsConfig {
        rootfs,
        mounts: vec![BindMount {
            guest_prefix: "/mnt".to_string(),
            host_root: PathBuf::from("/mock"),
            read_only: false,
        }],
        argv: strs(&["/bin/driver"]),
        env: strs(&["PATH=/bin"]),
        memory_max: 64 << 20,
        vcpus: 2,
        host_fs: Arc::clone(&fs) as _,
        console: Console {
            tty: true,
            raw: true,
            input: Some(in_rx),
            output: Some(out_tx),
            ..Console::default()
        },
        ..OsConfig::default()
    };

    let run_fut = tokio::spawn(async move {
        let handle = start_os(&host, cfg).await;
        let budget = Arc::clone(handle.budget());
        let out = handle.wait().await.unless_faulted();
        (out, budget.used())
    });
    while !gate.entered.load(Ordering::Acquire) {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    let _ = in_tx.send(wasmos_vm::VmInputEvent::Input(b"K\n".to_vec()));
    let mut seen = Vec::new();
    while !seen.windows(6).any(|w| w == b"KILLED") {
        let chunk = tokio::time::timeout(Duration::from_secs(3), out_rx.recv())
            .await
            .unwrap_or_else(|_| panic!("driver did not send KILLED (seen={seen:?})"))
            .unwrap_or_default();
        seen.extend_from_slice(&chunk);
    }
    let early = tokio::time::timeout(Duration::from_millis(30), out_rx.recv()).await;
    gate.release();
    assert!(
        early.is_err(),
        "parent wait4 returned while execve old-VM MAP_SHARED writeback was still blocked: {early:?}"
    );
    drop(in_tx);

    let got = tokio::time::timeout(Duration::from_secs(5), out_rx.recv())
        .await
        .unwrap_or_else(|_| panic!("driver timed out"))
        .unwrap_or_default();
    assert_eq!(got, b"EXECKILL");
    assert_eq!(
        fs.get_bytes("/mock/exec_kill.bin").and_then(|b| b.get(..8).map(<[u8]>::to_vec)),
        Some(b"EXECKILL".to_vec())
    );

    let (run_res, used_after) = run_fut.await.unwrap_or_else(|e| panic!("join: {e}"));
    let run_out = run_res.unwrap_or_else(|e| panic!("wait: {e}"));
    assert_eq!(run_out.exit_code, 0);
    assert_eq!(used_after, 0);
}

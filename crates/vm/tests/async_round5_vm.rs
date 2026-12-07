//! End-to-end VM regression tests for Round 5:
//! - R5-H4: PID 1 exit while orphan child's `MAP_SHARED` exit teardown is in flight yields
//!   asynchronously (`finish_os_teardown`) without stalling a `current_thread` Tokio executor,
//!   and waits for host writeback + `Store` drop (`os.budget().used() == 0`) before returning.
//! - R5-M2: `SIGSTOP` + `SIGCONT` delivered while `execve` old-VM `MAP_SHARED` writeback is in
//!   flight cannot prematurely wake `new_proc_vm` before the flushed bytes reach `HostFs`.

#![allow(clippy::panic)]

mod support;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use wasmos_kernel::vfs::{HostEntryKind, HostFs, HostMetadata};

use support::{
    Arg, BaseImage, BindMount, Errno, NetworkConfig, VmRunConfig, WasmOs, WasmProg, WinSize, linux,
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

struct Round5VmFs {
    files: Mutex<BTreeMap<PathBuf, Vec<u8>>>,
    write_gate: Option<(PathBuf, Arc<Gate>)>,
}

impl Round5VmFs {
    fn get_bytes(&self, p: &str) -> Option<Vec<u8>> {
        self.files.lock().ok()?.get(Path::new(p)).cloned()
    }
}

impl HostFs for Round5VmFs {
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
        if let Some((ref gp, ref gate)) = self.write_gate {
            if path == gp.as_path() {
                gate.wait_and_mark();
            }
        }
        let mut g = self.files.lock().map_err(|_| Errno::Eio)?;
        let entry = g.entry(path.to_path_buf()).or_default();
        let pos = usize::try_from(offset).unwrap_or(0);
        let needed = pos.saturating_add(data.len());
        if entry.len() < needed {
            entry.resize(needed, 0);
        }
        if let Some(dst) = entry.get_mut(pos..needed) {
            dst.copy_from_slice(data);
        }
        Ok((data.len(), u64::try_from(entry.len()).unwrap_or(0)))
    }

    fn create_empty(&self, path: &Path) -> Result<(), Errno> {
        let mut g = self.files.lock().map_err(|_| Errno::Eio)?;
        g.insert(path.to_path_buf(), Vec::new());
        Ok(())
    }

    fn truncate(&self, path: &Path, len: u64) -> Result<(), Errno> {
        let mut g = self.files.lock().map_err(|_| Errno::Eio)?;
        let e = g.get_mut(path).ok_or(Errno::Enoent)?;
        e.resize(usize::try_from(len).unwrap_or(0), 0);
        Ok(())
    }

    fn mkdir(&self, _: &Path, _: u32) -> Result<(), Errno> {
        Err(Errno::Erofs)
    }
    fn unlink(&self, _: &Path, _: bool) -> Result<(), Errno> {
        Err(Errno::Erofs)
    }
    fn rename(&self, _: &Path, _: &Path) -> Result<(), Errno> {
        Err(Errno::Erofs)
    }
    fn hard_link(&self, _: &Path, _: &Path) -> Result<(), Errno> {
        Err(Errno::Erofs)
    }
    fn symlink(&self, _: &str, _: &Path) -> Result<(), Errno> {
        Err(Errno::Erofs)
    }
    fn readlink(&self, _: &Path) -> Result<PathBuf, Errno> {
        Err(Errno::Einval)
    }
    fn readdir(&self, _: &Path) -> Result<Vec<(String, HostEntryKind)>, Errno> {
        Ok(Vec::new())
    }
}

#[test]
fn pid1_exit_awaits_orphan_map_shared_teardown_without_stalling_current_thread_executor() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("rt: {e}"));

    rt.block_on(async {
        let gate = Gate::new();
        let mut files = BTreeMap::new();
        files.insert(PathBuf::from("/mock/orphan.bin"), vec![b'.'; 4096]);
        let fs = Arc::new(Round5VmFs {
            files: Mutex::new(files),
            write_gate: Some((PathBuf::from("/mock/orphan.bin"), Arc::clone(&gate))),
        });

        // `/bin/orphan`: mmaps `/mnt/orphan.bin`, writes `ORPHANOK`, prints `READY` to stdout, exits.
        let mut w = WasmProg::new();
        let p_sh = w.cstr("/mnt/orphan.bin");
        let ready = w.cstr("READY");
        let fd_l = w.local_i64();
        let ptr_l = w.local_i64();
        w.sys("SYS_openat", &[Arg::I32(linux::AT_FDCWD), Arg::I64(p_sh), Arg::I32(linux::O_RDWR), Arg::I32(0)]);
        w.local_set(fd_l);
        w.sys(
            "SYS_mmap",
            &[
                Arg::I64(0),
                Arg::I64(4096),
                Arg::I32(linux::PROT_READ | linux::PROT_WRITE),
                Arg::I32(linux::MAP_SHARED),
                Arg::WrapLocalI64(fd_l),
                Arg::I64(0),
            ],
        );
        w.local_set(ptr_l);
        w.local_get(ptr_l);
        w.i64_const(i64::from_le_bytes(*b"ORPHANOK"));
        w.raw(&[0x37, 0x03, 0x00]); // i64.store
        w.write_stdout(ready, 5);
        let orphan_wasm = w.finish();

        // `/bin/pid1`: spawns `/bin/orphan`, sleeps 10ms so orphan enters gated exit teardown, then
        // exits WITHOUT `wait4`!
        let mut p1 = WasmProg::new();
        let o_exe = p1.cstr("/bin/orphan");
        let o_argv = p1.str_vec(&["/bin/orphan"]);
        let envp = p1.str_vec(&["PATH=/bin"]);
        let ts = p1.scratch(16);
        p1.sys("SYS_spawn", &[Arg::I64(o_exe), Arg::I64(o_argv), Arg::I64(envp), Arg::I64(0)]);
        p1.drop_top();
        p1.i64_const(ts);
        p1.i64_const(0);
        p1.raw(&[0x37, 0x03, 0x00]);
        p1.i64_const(ts.saturating_add(8));
        p1.i64_const(10_000_000);
        p1.raw(&[0x37, 0x03, 0x00]);
        p1.sys("SYS_nanosleep", &[Arg::I64(ts), Arg::I64(0)]);
        p1.drop_top();
        let pid1_wasm = p1.finish();

        let mut os = WasmOs::new(64 << 20)
            .unwrap_or_else(|e| panic!("WasmOs: {e}"))
            .with_vcpus(1)
            .with_host_fs(Arc::clone(&fs) as _);
        let _ = os.register_binary("/bin/orphan", &orphan_wasm).unwrap_or_else(|e| panic!("{e}"));
        let _ = os.register_binary("/bin/pid1", &pid1_wasm).unwrap_or_else(|e| panic!("{e}"));

        let cfg = VmRunConfig {
            base_image: BaseImage::new(),
            binds: vec![BindMount {
                guest_prefix: "/mnt".to_string(),
                host_root: PathBuf::from("/mock"),
                read_only: false,
            }],
            argv: vec!["/bin/pid1".to_string()],
            env: vec!["PATH=/bin".to_string()],
            workdir: "/".to_string(),
            interactive_tty: false,
            raw_host_tty: false,
            initial_winsize: WinSize::default(),
            initial_stdin: Vec::new(),
            network: NetworkConfig::default(),
        };

        // Spawn an unblocker ON THE SAME `current_thread` executor! If `run_vm` blocked the
        // executor thread synchronously via `Condvar::wait_timeout`, this task could NEVER run!
        let gate_unblocker = Arc::clone(&gate);
        let unblocker = tokio::spawn(async move {
            while !gate_unblocker.entered.load(Ordering::Acquire) {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            gate_unblocker.release();
        });

        let start = Instant::now();
        let out = os.run_vm(cfg, None, None).await.unwrap_or_else(|e| panic!("run_vm: {e}"));
        let elapsed = start.elapsed();
        let _ = unblocker.await;

        assert_eq!(out.exit_code, 0);
        assert!(
            elapsed < Duration::from_secs(2),
            "current_thread executor stalled synchronously ({elapsed:?})!"
        );
        assert_eq!(
            fs.get_bytes("/mock/orphan.bin").and_then(|b| b.get(..8).map( <[u8]>::to_vec )),
            Some(b"ORPHANOK".to_vec()),
            "orphan MAP_SHARED writeback must finish before run_vm returns"
        );
        assert_eq!(os.budget().used(), 0);
    });
}

#[tokio::test]
async fn sigcont_cannot_wake_execve_replacement_before_old_vm_map_shared_flush_completes() {
    let gate = Gate::new();
    let mut files = BTreeMap::new();
    files.insert(PathBuf::from("/mock/exec_sh.bin"), vec![b'.'; 4096]);
    let fs = Arc::new(Round5VmFs {
        files: Mutex::new(files),
        write_gate: Some((PathBuf::from("/mock/exec_sh.bin"), Arc::clone(&gate))),
    });

    // `/bin/after`: reads first 8 bytes of `/mnt/exec_sh.bin` and writes them to stdout!
    let mut r = WasmProg::new();
    let p_r = r.cstr("/mnt/exec_sh.bin");
    let rbuf = r.scratch(16);
    let rfd = r.local_i64();
    r.sys("SYS_openat", &[Arg::I32(linux::AT_FDCWD), Arg::I64(p_r), Arg::I32(linux::O_RDONLY), Arg::I32(0)]);
    r.local_set(rfd);
    r.sys("SYS_read", &[Arg::WrapLocalI64(rfd), Arg::I64(rbuf), Arg::I64(8)]);
    r.drop_top();
    r.write_stdout(rbuf, 8);
    let after_wasm = r.finish();

    // `/bin/before`: mmaps `/mnt/exec_sh.bin` `MAP_SHARED`, stores `EXECFLSH`, calls `execve("/bin/after")`.
    let mut b = WasmProg::new();
    let p_b = b.cstr("/mnt/exec_sh.bin");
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
    b.i64_const(i64::from_le_bytes(*b"EXECFLSH"));
    b.raw(&[0x37, 0x03, 0x00]);
    b.sys("SYS_execve", &[Arg::I64(a_exe), Arg::I64(a_argv), Arg::I64(envp_b)]);
    b.drop_top();
    let before_wasm = b.finish();

    // `/bin/driver`: spawns `/bin/before`, reads 1 byte from stdin (host signals once `gate.entered`),
    // sends `SIGSTOP` + `SIGCONT` to child WHILE `gate` is still held, writes `"SENT"` to stdout,
    // then `wait4`s for child!
    let mut d = WasmProg::new();
    let b_exe = d.cstr("/bin/before");
    let b_argv = d.str_vec(&["/bin/before"]);
    let envp_d = d.str_vec(&["PATH=/bin"]);
    let sbuf = d.scratch(8);
    let sent_msg = d.cstr("SENT");
    let cpid = d.local_i64();
    d.sys("SYS_spawn", &[Arg::I64(b_exe), Arg::I64(b_argv), Arg::I64(envp_d), Arg::I64(0)]);
    d.local_set(cpid);
    d.sys("SYS_read", &[Arg::I32(0), Arg::I64(sbuf), Arg::I64(1)]);
    d.drop_top();
    d.sys("SYS_kill", &[Arg::WrapLocalI64(cpid), Arg::I32(19)]); // SIGSTOP
    d.drop_top();
    d.sys("SYS_kill", &[Arg::WrapLocalI64(cpid), Arg::I32(18)]); // SIGCONT
    d.drop_top();
    d.write_stdout(sent_msg, 4);
    d.sys("SYS_wait4", &[Arg::WrapLocalI64(cpid), Arg::I64(0), Arg::I32(0), Arg::I64(0)]);
    d.drop_top();
    let driver_wasm = d.finish();

    let mut os = WasmOs::new(64 << 20)
        .unwrap_or_else(|e| panic!("WasmOs: {e}"))
        .with_vcpus(1)
        .with_host_fs(fs);
    let _ = os.register_binary("/bin/after", &after_wasm).unwrap_or_else(|e| panic!("{e}"));
    let _ = os.register_binary("/bin/before", &before_wasm).unwrap_or_else(|e| panic!("{e}"));
    let _ = os.register_binary("/bin/driver", &driver_wasm).unwrap_or_else(|e| panic!("{e}"));

    let (in_tx, in_rx) = mpsc::unbounded_channel();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel();
    let cfg = VmRunConfig {
        base_image: BaseImage::new(),
        binds: vec![BindMount {
            guest_prefix: "/mnt".to_string(),
            host_root: PathBuf::from("/mock"),
            read_only: false,
        }],
        argv: vec!["/bin/driver".to_string()],
        env: vec!["PATH=/bin".to_string()],
        workdir: "/".to_string(),
        interactive_tty: false,
        raw_host_tty: false,
        initial_winsize: WinSize::default(),
        initial_stdin: Vec::new(),
        network: NetworkConfig::default(),
    };

    let run_fut = tokio::spawn(async move { os.run_vm(cfg, Some(in_rx), Some(out_tx)).await });
    while !gate.entered.load(Ordering::Acquire) {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    // Tell driver to deliver `SIGSTOP` + `SIGCONT` to the `execve`-ing child while `gate` is CLOSED!
    let _ = in_tx.send(wasmos_vm::VmInputEvent::Input(b"G".to_vec()));
    let first = tokio::time::timeout(Duration::from_secs(3), out_rx.recv())
        .await
        .unwrap_or_else(|_| panic!("driver did not send SIGCONT"))
        .unwrap_or_default();
    assert_eq!(first, b"SENT");

    // Give vCPU time: `/bin/after` MUST NOT run yet (`........` would be printed if woken early!).
    tokio::time::sleep(Duration::from_millis(25)).await;
    gate.release();
    drop(in_tx);

    let second = tokio::time::timeout(Duration::from_secs(3), out_rx.recv())
        .await
        .unwrap_or_else(|_| panic!("/bin/after did not run after gate release"))
        .unwrap_or_default();
    assert_eq!(second, b"EXECFLSH");

    let run_out = run_fut
        .await
        .unwrap_or_else(|e| panic!("join: {e}"))
        .unwrap_or_else(|e| panic!("run_vm: {e}"));
    assert_eq!(run_out.exit_code, 0);
}

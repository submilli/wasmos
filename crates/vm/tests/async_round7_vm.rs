//! End-to-end VM regression tests for Round 7 `IdleDeadlock` teardown handoff races:
//! - Finding 1: 2-vCPU child exit with bind-backed `MAP_SHARED` flush while PID 1 waits in `wait4`
//!   must never trigger premature `IdleDeadlock` between `remove_running_for_teardown` and
//!   `inc_inflight_teardowns`.
//! - Finding 2: 1-vCPU PID 1 `execve` with bind-backed `MAP_SHARED` flush must wake `new_proc_vm`
//!   under `os.lock_kernel()` before decrementing `inflight_teardowns` so repeated runs never
//!   abort early with `IdleDeadlock`.

#![allow(clippy::panic)]

mod support;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use wasmos_kernel::vfs::{HostEntryKind, HostFs, HostMetadata};

use support::{
    Arg, BaseImage, BindMount, Errno, NetworkConfig, VmRunConfig, WasmOs, WasmProg, WinSize, linux,
};

struct FastMemFs {
    files: Mutex<BTreeMap<PathBuf, Vec<u8>>>,
}

impl FastMemFs {
    fn new(name: &str, init: Vec<u8>) -> Arc<Self> {
        let mut files = BTreeMap::new();
        files.insert(PathBuf::from(name), init);
        Arc::new(Self { files: Mutex::new(files) })
    }
}

impl HostFs for FastMemFs {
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
async fn single_vcpu_pid1_execve_bind_flush_never_hits_premature_idle_deadlock() {
    // `/bin/after` reads 8 bytes from `/mnt/e.bin`, writes them to stdout, and exits 42.
    let mut a = WasmProg::new();
    let p_a = a.cstr("/mnt/e.bin");
    let rbuf = a.scratch(16);
    let rfd = a.local_i64();
    a.sys("SYS_openat", &[Arg::I32(linux::AT_FDCWD), Arg::I64(p_a), Arg::I32(linux::O_RDONLY), Arg::I32(0)]);
    a.local_set(rfd);
    a.sys("SYS_read", &[Arg::WrapLocalI64(rfd), Arg::I64(rbuf), Arg::I64(8)]);
    a.drop_top();
    a.write_stdout(rbuf, 8);
    a.sys("SYS_exit_group", &[Arg::I32(42)]);
    a.drop_top();
    let after_wasm = a.finish();

    // `/bin/before` mmaps `/mnt/e.bin` `MAP_SHARED`, writes `EXECSAFE`, calls `execve("/bin/after")`.
    let mut b = WasmProg::new();
    let p_b = b.cstr("/mnt/e.bin");
    let a_exe = b.cstr("/bin/after");
    let a_argv = b.str_vec(&["/bin/after"]);
    let envp = b.str_vec(&["PATH=/bin"]);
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
    b.i64_const(i64::from_le_bytes(*b"EXECSAFE"));
    b.raw(&[0x37, 0x03, 0x00]);
    b.sys("SYS_execve", &[Arg::I64(a_exe), Arg::I64(a_argv), Arg::I64(envp)]);
    b.drop_top();
    let before_wasm = b.finish();

    for iter in 0..16 {
        let fs = FastMemFs::new("/mock/e.bin", vec![b'.'; 4096]);
        let mut os = WasmOs::new(32 << 20)
            .unwrap_or_else(|e| panic!("WasmOs: {e}"))
            .with_vcpus(1)
            .with_host_fs(fs);
        let _ = os.register_binary("/bin/after", &after_wasm).unwrap_or_else(|e| panic!("{e}"));
        let _ = os.register_binary("/bin/before", &before_wasm).unwrap_or_else(|e| panic!("{e}"));
        let cfg = VmRunConfig {
            base_image: BaseImage::new(),
            binds: vec![BindMount {
                guest_prefix: "/mnt".to_string(),
                host_root: PathBuf::from("/mock"),
                read_only: false,
            }],
            argv: vec!["/bin/before".to_string()],
            env: vec!["PATH=/bin".to_string()],
            workdir: "/".to_string(),
            interactive_tty: false,
            raw_host_tty: false,
            initial_winsize: WinSize::default(),
            initial_stdin: Vec::new(),
            network: NetworkConfig::default(),
        };
        let out = os.run_vm(cfg, None, None).await.unwrap_or_else(|e| panic!("iter {iter}: {e}"));
        assert_eq!(out.exit_code, 42, "iter {iter}: premature IdleDeadlock skipped /bin/after");
        assert_eq!(out.stdout, b"EXECSAFE", "iter {iter}: /bin/after read stale data");
        assert_eq!(os.budget().used(), 0);
    }
}

#[tokio::test]
async fn multi_vcpu_child_exit_bind_flush_with_waiting_parent_never_hits_idle_deadlock() {
    let mut c = WasmProg::new();
    let p_c = c.cstr("/mnt/x.bin");
    let cfd = c.local_i64();
    let cptr = c.local_i64();
    c.sys("SYS_openat", &[Arg::I32(linux::AT_FDCWD), Arg::I64(p_c), Arg::I32(linux::O_RDWR), Arg::I32(0)]);
    c.local_set(cfd);
    c.sys(
        "SYS_mmap",
        &[
            Arg::I64(0),
            Arg::I64(4096),
            Arg::I32(linux::PROT_READ | linux::PROT_WRITE),
            Arg::I32(linux::MAP_SHARED),
            Arg::WrapLocalI64(cfd),
            Arg::I64(0),
        ],
    );
    c.local_set(cptr);
    c.local_get(cptr);
    c.i64_const(i64::from_le_bytes(*b"EXITSAFE"));
    c.raw(&[0x37, 0x03, 0x00]);
    c.sys("SYS_exit_group", &[Arg::I32(0)]);
    c.drop_top();
    let child_wasm = c.finish();

    let mut p = WasmProg::new();
    let c_exe = p.cstr("/bin/child");
    let c_argv = p.str_vec(&["/bin/child"]);
    let envp = p.str_vec(&["PATH=/bin"]);
    let p_f = p.cstr("/mnt/x.bin");
    let rbuf = p.scratch(16);
    let cpid = p.local_i64();
    let pfd = p.local_i64();
    p.sys("SYS_spawn", &[Arg::I64(c_exe), Arg::I64(c_argv), Arg::I64(envp), Arg::I64(0)]);
    p.local_set(cpid);
    p.sys("SYS_wait4", &[Arg::WrapLocalI64(cpid), Arg::I64(0), Arg::I32(0), Arg::I64(0)]);
    p.drop_top();
    p.sys("SYS_openat", &[Arg::I32(linux::AT_FDCWD), Arg::I64(p_f), Arg::I32(linux::O_RDONLY), Arg::I32(0)]);
    p.local_set(pfd);
    p.sys("SYS_read", &[Arg::WrapLocalI64(pfd), Arg::I64(rbuf), Arg::I64(8)]);
    p.drop_top();
    p.write_stdout(rbuf, 8);
    p.sys("SYS_exit_group", &[Arg::I32(7)]);
    p.drop_top();
    let parent_wasm = p.finish();

    for iter in 0..16 {
        let fs = FastMemFs::new("/mock/x.bin", vec![b'.'; 4096]);
        let mut os = WasmOs::new(32 << 20)
            .unwrap_or_else(|e| panic!("WasmOs: {e}"))
            .with_vcpus(2)
            .with_host_fs(fs);
        let _ = os.register_binary("/bin/child", &child_wasm).unwrap_or_else(|e| panic!("{e}"));
        let _ = os.register_binary("/bin/parent", &parent_wasm).unwrap_or_else(|e| panic!("{e}"));
        let cfg = VmRunConfig {
            base_image: BaseImage::new(),
            binds: vec![BindMount {
                guest_prefix: "/mnt".to_string(),
                host_root: PathBuf::from("/mock"),
                read_only: false,
            }],
            argv: vec!["/bin/parent".to_string()],
            env: vec!["PATH=/bin".to_string()],
            workdir: "/".to_string(),
            interactive_tty: false,
            raw_host_tty: false,
            initial_winsize: WinSize::default(),
            initial_stdin: Vec::new(),
            network: NetworkConfig::default(),
        };
        let out = os.run_vm(cfg, None, None).await.unwrap_or_else(|e| panic!("iter {iter}: {e}"));
        assert_eq!(out.exit_code, 7, "iter {iter}: premature IdleDeadlock killed waiting PID 1");
        assert_eq!(out.stdout, b"EXITSAFE");
        assert_eq!(os.budget().used(), 0);
    }
}

//! Deterministic async unit tests for off-thread `HostFs` bind-mount syscalls.

#![allow(clippy::panic)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use wasmos_abi::Errno;
use wasmos_abi::linux::{AT_FDCWD, O_CREAT, O_RDONLY, O_RDWR};
use wasmos_abi::wire::KStat;

use super::{BaseImage, HostEntryKind, HostFs, HostMetadata, Vfs};
use crate::mem::{GuestMem, GuestMemExt};
use crate::signal::{KSigAction, SIGUSR1};
use crate::syscall::fs::{
    sys_getdents64, sys_mkdirat, sys_newfstatat, sys_openat, sys_renameat, sys_unlinkat,
};
use crate::syscall::io::{sys_close, sys_read, sys_write};
use crate::syscall::{SyscallHarness, SyscallOutcome};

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

struct GateHostFs {
    files: Mutex<BTreeMap<PathBuf, Vec<u8>>>,
    dirs: Mutex<Vec<PathBuf>>,
    read_gate: Mutex<Option<Arc<Gate>>>,
    calls: AtomicUsize,
    read_calls: AtomicUsize,
}

impl GateHostFs {
    fn new() -> Arc<Self> {
        let mut files = BTreeMap::new();
        files.insert(PathBuf::from("/mock/hello.txt"), b"hello-async".to_vec());
        Arc::new(Self {
            files: Mutex::new(files),
            dirs: Mutex::new(vec![PathBuf::from("/mock"), PathBuf::from("/mock/sub")]),
            read_gate: Mutex::new(None),
            calls: AtomicUsize::new(0),
            read_calls: AtomicUsize::new(0),
        })
    }

    fn arm_read_gate(&self, gate: Option<Arc<Gate>>) {
        if let Ok(mut g) = self.read_gate.lock() {
            *g = gate;
        }
    }
}

impl HostFs for GateHostFs {
    fn canonicalize(&self, path: &Path) -> Result<PathBuf, Errno> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok(path.to_path_buf())
    }

    fn symlink_metadata(&self, path: &Path) -> Result<HostMetadata, Errno> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if self.dirs.lock().is_ok_and(|d| d.iter().any(|p| p == path)) {
            return Ok(HostMetadata {
                kind: HostEntryKind::Dir,
                len: 0,
                mtime_sec: 1_700_000_000,
                mtime_nsec: 0, dev: 0, ino: 0, nlink: 0, mode: 0o755,
            });
        }
        if let Some(len) = self
            .files
            .lock()
            .ok()
            .and_then(|f| f.get(path).map(|v| u64::try_from(v.len()).unwrap_or(0)))
        {
            return Ok(HostMetadata {
                kind: HostEntryKind::File,
                len,
                mtime_sec: 1_700_000_000,
                mtime_nsec: 0, dev: 0, ino: 0, nlink: 0, mode: 0o755,
            });
        }
        Err(Errno::Enoent)
    }

    fn read_all(&self, path: &Path, _max: u64) -> Result<Vec<u8>, Errno> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.files
            .lock()
            .ok()
            .and_then(|f| f.get(path).cloned())
            .ok_or(Errno::Enoent)
    }

    fn read_at(&self, path: &Path, offset: u64, max_len: usize) -> Result<Vec<u8>, Errno> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.read_calls.fetch_add(1, Ordering::Relaxed);
        let gate = self.read_gate.lock().ok().and_then(|g| g.clone());
        if let Some(g) = gate {
            g.wait_and_mark();
        }
        let data = self
            .files
            .lock()
            .ok()
            .and_then(|f| f.get(path).cloned())
            .ok_or(Errno::Enoent)?;
        let start = usize::try_from(offset).unwrap_or(usize::MAX).min(data.len());
        let end = start.saturating_add(max_len).min(data.len());
        Ok(data.get(start..end).unwrap_or(&[]).to_vec())
    }

    fn create_empty(&self, path: &Path) -> Result<(), Errno> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut f) = self.files.lock() {
            f.insert(path.to_path_buf(), Vec::new());
        }
        Ok(())
    }

    fn write_at(
        &self,
        path: &Path,
        offset: u64,
        data: &[u8],
        append: bool,
        _max_end: u64,
    ) -> Result<(usize, u64), Errno> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let Ok(mut files) = self.files.lock() else {
            return Err(Errno::Eio);
        };
        let entry = files.entry(path.to_path_buf()).or_default();
        let start = if append {
            entry.len()
        } else {
            usize::try_from(offset).unwrap_or(usize::MAX)
        };
        let end = start.saturating_add(data.len());
        if entry.len() < end {
            entry.resize(end, 0);
        }
        if let Some(dst) = entry.get_mut(start..end) {
            dst.copy_from_slice(data);
        }
        Ok((data.len(), u64::try_from(end).unwrap_or(u64::MAX)))
    }

    fn truncate(&self, path: &Path, length: u64) -> Result<(), Errno> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut files) = self.files.lock() {
            if let Some(v) = files.get_mut(path) {
                v.resize(usize::try_from(length).unwrap_or(0), 0);
                return Ok(());
            }
        }
        Err(Errno::Enoent)
    }

    fn mkdir(&self, path: &Path, _mode: u32) -> Result<(), Errno> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut d) = self.dirs.lock() {
            d.push(path.to_path_buf());
        }
        Ok(())
    }

    fn unlink(&self, path: &Path, _remove_dir: bool) -> Result<(), Errno> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut f) = self.files.lock() {
            if f.remove(path).is_some() {
                return Ok(());
            }
        }
        if let Ok(mut d) = self.dirs.lock() {
            let before = d.len();
            d.retain(|p| p != path);
            if d.len() != before {
                return Ok(());
            }
        }
        Err(Errno::Enoent)
    }

    fn rename(&self, from: &Path, to: &Path) -> Result<(), Errno> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut f) = self.files.lock() {
            if let Some(v) = f.remove(from) {
                f.insert(to.to_path_buf(), v);
                return Ok(());
            }
        }
        Err(Errno::Enoent)
    }

    fn hard_link(&self, _src: &Path, _dst: &Path) -> Result<(), Errno> {
        Err(Errno::Eopnotsupp)
    }

    fn symlink(&self, _target: &str, _link_path: &Path) -> Result<(), Errno> {
        Err(Errno::Eopnotsupp)
    }

    fn readlink(&self, _path: &Path) -> Result<PathBuf, Errno> {
        Err(Errno::Einval)
    }

    fn readdir(&self, path: &Path) -> Result<Vec<(String, HostEntryKind)>, Errno> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let mut out = Vec::new();
        if let Ok(files) = self.files.lock() {
            for p in files.keys() {
                if p.parent() == Some(path) {
                    if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                        out.push((name.to_string(), HostEntryKind::File));
                    }
                }
            }
        }
        Ok(out)
    }
}

async fn run_async_syscall(
    h: &mut SyscallHarness,
    mut f: impl FnMut(&mut crate::syscall::SyscallCtx<'_>) -> SyscallOutcome,
) -> SyscallOutcome {
    crate::syscall::seam::begin_syscall(&mut h.kernel, h.tid);
    loop {
        let out = {
            let mut ctx = crate::syscall::SyscallCtx::new(
                &mut h.kernel,
                h.pid,
                h.tid,
                h.sp,
                &mut h.mem,
            );
            crate::syscall::seam::run_handler_step(&mut ctx, &mut f)
        };
        if out != SyscallOutcome::Block {
            return out;
        }
        let notify = Arc::clone(h.kernel.fs_async.wake_queue().notify_handle());
        h.kernel.flush_net_wakes();
        if !h.kernel.is_thread_runnable(h.tid) {
            notify.notified().await;
            h.kernel.flush_net_wakes();
        }
    }
}

#[tokio::test]
async fn bind_mount_syscalls_block_off_thread_survive_spurious_signal_and_close_is_zero_io() {
    let host = GateHostFs::new();
    let mut h = SyscallHarness::new();
    let budget = Arc::clone(&h.kernel.budget);
    h.kernel.vfs = Vfs::with_host_fs(&BaseImage::new(), budget, host.clone());
    h.kernel.vfs.add_bind_mount("/mnt", PathBuf::from("/mock"), false);

    // 1. Open bind file asynchronously -> returns Block then fd 3.
    let path_p = h.alloc_cstr("/mnt/hello.txt");
    let SyscallOutcome::Done(fd_i64) =
        run_async_syscall(&mut h, |c| sys_openat(c, AT_FDCWD, path_p, O_RDONLY, 0)).await
    else {
        panic!("expected open fd");
    };
    let fd = i32::try_from(fd_i64).unwrap_or(-1);
    assert!(fd >= 3);

    // 2. Arm read gate + caught SIGUSR1 handler; verify read blocks, spurious signal re-entry
    //    does NOT duplicate HostFs::read_at, and releasing gate completes read cleanly.
    let gate = Gate::new();
    host.arm_read_gate(Some(Arc::clone(&gate)));
    let _ = h.kernel.active_proc_mut().map(|p| {
        let _ = p.sig_actions.set(
            SIGUSR1,
            KSigAction {
                handler: 0x4000,
                flags: 0,
                restorer: 0,
                mask: 0,
            },
        );
    });
    let rbuf = h.alloc(32);
    crate::syscall::seam::begin_syscall(&mut h.kernel, h.tid);
    let step1 = {
        let mut ctx = crate::syscall::SyscallCtx::new(&mut h.kernel, h.pid, h.tid, h.sp, &mut h.mem);
        crate::syscall::seam::run_handler_step(&mut ctx, |c| sys_read(c, fd, rbuf, 16))
    };
    assert_eq!(step1, SyscallOutcome::Block);
    assert!(h.kernel.fs_async.has_active_waiters(|tid| tid == h.tid));

    // Wait until blocking pool thread enters GateHostFs::read_at.
    while !gate.entered.load(Ordering::Acquire) {
        tokio::task::yield_now().await;
    }

    // Spurious wakeup via SIGUSR1 while disk read is still in flight must stay Blocked and NOT
    // spawn a second HostFs::read_at call.
    h.kernel.send_signal_to_tid(h.tid, SIGUSR1);
    let step2 = {
        let mut ctx = crate::syscall::SyscallCtx::new(&mut h.kernel, h.pid, h.tid, h.sp, &mut h.mem);
        crate::syscall::seam::run_handler_step(&mut ctx, |c| sys_read(c, fd, rbuf, 16))
    };
    assert_eq!(step2, SyscallOutcome::Block);
    assert_eq!(host.read_calls.load(Ordering::Relaxed), 1);

    // Release gate and wait for completion wakeup via NetWakeQueue.
    let notify = Arc::clone(h.kernel.fs_async.wake_queue().notify_handle());
    gate.release();
    h.kernel.flush_net_wakes();
    while !h.kernel.is_thread_runnable(h.tid) {
        notify.notified().await;
        h.kernel.flush_net_wakes();
    }
    let step3 = {
        let mut ctx = crate::syscall::SyscallCtx::new(&mut h.kernel, h.pid, h.tid, h.sp, &mut h.mem);
        crate::syscall::seam::run_handler_step(&mut ctx, |c| sys_read(c, fd, rbuf, 16))
    };
    assert_eq!(step3, SyscallOutcome::ok(11));
    assert_eq!(h.mem.read_bytes(rbuf, 11), Ok(b"hello-async".to_vec()));
    assert!(!h.kernel.fs_async.has_active_waiters(|_| true));
    host.arm_read_gate(None);

    // 3. close(fd) on a bind-mounted file must invoke ZERO HostFs methods.
    let calls_before_close = host.calls.load(Ordering::Relaxed);
    assert_eq!(h.call(|c| sys_close(c, fd)), SyscallOutcome::ok(0));
    assert_eq!(
        host.calls.load(Ordering::Relaxed),
        calls_before_close,
        "close(fd) must not call HostFs"
    );

    // 4. Write, stat, readdir, mkdir, rename, unlink, and bind-escape back to overlay.
    let new_p = h.alloc_cstr("/mnt/created.txt");
    let ren_p = h.alloc_cstr("/mnt/renamed.txt");
    let dir_p = h.alloc_cstr("/mnt/newdir");
    let mnt_p = h.alloc_cstr("/mnt");
    let wbuf = h.alloc(16);
    assert_eq!(h.mem.write_bytes(wbuf, b"payload"), Ok(()));
    let SyscallOutcome::Done(wfd_i64) =
        run_async_syscall(&mut h, |c| sys_openat(c, AT_FDCWD, new_p, O_CREAT | O_RDWR, 0o644)).await
    else {
        panic!("expected created fd");
    };
    let wfd = i32::try_from(wfd_i64).unwrap_or(-1);
    assert_eq!(
        run_async_syscall(&mut h, |c| sys_write(c, wfd, wbuf, 7)).await,
        SyscallOutcome::ok(7)
    );
    assert_eq!(h.call(|c| sys_close(c, wfd)), SyscallOutcome::ok(0));

    let st_buf = h.alloc(128);
    assert_eq!(
        run_async_syscall(&mut h, |c| sys_newfstatat(c, AT_FDCWD, new_p, st_buf, 0)).await,
        SyscallOutcome::ok(0)
    );
    assert_eq!(h.mem.read_struct::<KStat>(st_buf).map(|s| s.size), Ok(7));
    assert_eq!(
        run_async_syscall(&mut h, |c| sys_mkdirat(c, AT_FDCWD, dir_p, 0o755)).await,
        SyscallOutcome::ok(0)
    );
    assert_eq!(
        run_async_syscall(&mut h, |c| sys_renameat(c, AT_FDCWD, new_p, AT_FDCWD, ren_p)).await,
        SyscallOutcome::ok(0)
    );
    let SyscallOutcome::Done(dfd_i64) =
        run_async_syscall(&mut h, |c| sys_openat(c, AT_FDCWD, mnt_p, O_RDONLY, 0)).await
    else {
        panic!("expected dir fd");
    };
    let dfd = i32::try_from(dfd_i64).unwrap_or(-1);
    let dent_buf = h.alloc(512);
    assert!(matches!(
        run_async_syscall(&mut h, |c| sys_getdents64(c, dfd, dent_buf, 512)).await,
        SyscallOutcome::Done(n) if n > 0
    ));
    assert_eq!(h.call(|c| sys_close(c, dfd)), SyscallOutcome::ok(0));
    assert_eq!(
        run_async_syscall(&mut h, |c| sys_unlinkat(c, AT_FDCWD, ren_p, 0)).await,
        SyscallOutcome::ok(0)
    );

    // 5. Path escaping out of bind mount back into OverlayTmpFs (`/mnt/sub/../../overlay_etc/ok.txt`).
    assert_eq!(h.kernel.vfs.mkdir("/overlay_etc", 0o755), Ok(()));
    assert_eq!(
        h.kernel.vfs.ensure_file("/overlay_etc/ok.txt", 0o644, true, false),
        Ok(())
    );
    let esc_p = h.alloc_cstr("/mnt/sub/../../overlay_etc/ok.txt");
    assert_eq!(
        run_async_syscall(&mut h, |c| sys_newfstatat(c, AT_FDCWD, esc_p, st_buf, 0)).await,
        SyscallOutcome::ok(0)
    );
}

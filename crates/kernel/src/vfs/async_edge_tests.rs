//! Regression tests for edge cases in async off-thread `HostFs` resolution, OFD pinning,
//! `MemoryBudget` retention, `F_SETLKW` `SEEK_END` interruption, and `execve` TOCTOU snapshots.

#![allow(clippy::panic)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use wasmos_abi::Errno;
use wasmos_abi::linux::{AT_FDCWD, F_SETLKW, F_WRLCK, O_RDONLY, O_RDWR, SEEK_CUR, SEEK_END};
use wasmos_abi::syscalls::nr;
use wasmos_abi::wire::{Flock, KStat};

use super::{BaseImage, HostEntryKind, HostFs, HostMetadata, Vfs};
use crate::fd::OpenFileKind;
use crate::mem::{GuestMem, GuestMemExt};
use crate::signal::{KSigAction, SIGUSR1};
use crate::syscall::fs::{sys_newfstatat, sys_openat, sys_renameat};
use crate::syscall::io::{sys_close, sys_read};
use crate::syscall::seam::{
    SyscallControl, SyscallCtx, SyscallOutcome, begin_syscall, run_handler_step, run_syscall_step,
};
use crate::syscall::spawn_async::sys_execve_async;
use crate::syscall::SyscallHarness;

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

struct EdgeHostFs {
    files: Mutex<BTreeMap<PathBuf, Vec<u8>>>,
    dirs: Mutex<Vec<PathBuf>>,
    links: Mutex<BTreeMap<PathBuf, PathBuf>>,
    read_gate: Mutex<Option<Arc<Gate>>>,
    read_all_gate: Mutex<Option<Arc<Gate>>>,
    stat_calls: AtomicUsize,
}

impl EdgeHostFs {
    fn new() -> Arc<Self> {
        let mut files = BTreeMap::new();
        files.insert(PathBuf::from("/mock1/hello.txt"), b"hello-async".to_vec());
        files.insert(PathBuf::from("/mock1/other.txt"), b"other-bytes".to_vec());
        files.insert(PathBuf::from("/mock1/app.wasm"), b"\0asm\x01\0\0\0".to_vec());
        let mut links = BTreeMap::new();
        links.insert(PathBuf::from("/mock1/a/b/up"), PathBuf::from("../.."));
        links.insert(PathBuf::from("/mock1/host_loop"), PathBuf::from("../overlay_loop"));
        Arc::new(Self {
            files: Mutex::new(files),
            dirs: Mutex::new(vec![
                PathBuf::from("/mock1"),
                PathBuf::from("/mock1/sub"),
                PathBuf::from("/mock1/a"),
                PathBuf::from("/mock1/a/b"),
                PathBuf::from("/mock2"),
                PathBuf::from("/mock2/sub"),
            ]),
            links: Mutex::new(links),
            read_gate: Mutex::new(None),
            read_all_gate: Mutex::new(None),
            stat_calls: AtomicUsize::new(0),
        })
    }
}

impl HostFs for EdgeHostFs {
    fn canonicalize(&self, path: &Path) -> Result<PathBuf, Errno> {
        Ok(path.to_path_buf())
    }

    fn symlink_metadata(&self, path: &Path) -> Result<HostMetadata, Errno> {
        self.stat_calls.fetch_add(1, Ordering::Relaxed);
        let meta = |kind, len| HostMetadata { kind, len, mtime_sec: 1_700_000_000, mtime_nsec: 0, dev: 0, ino: 0, nlink: 0, mode: 0o755 };
        if self.links.lock().is_ok_and(|l| l.contains_key(path)) {
            return Ok(meta(HostEntryKind::Symlink, 0));
        }
        if self.dirs.lock().is_ok_and(|d| d.iter().any(|p| p == path)) {
            return Ok(meta(HostEntryKind::Dir, 0));
        }
        self.files
            .lock()
            .ok()
            .and_then(|f| f.get(path).map(|v| meta(HostEntryKind::File, u64::try_from(v.len()).unwrap_or(0))))
            .ok_or(Errno::Enoent)
    }

    fn read_all(&self, path: &Path, _max: u64) -> Result<Vec<u8>, Errno> {
        if let Some(g) = self.read_all_gate.lock().ok().and_then(|g| g.clone()) {
            g.wait_and_mark();
        }
        self.files
            .lock()
            .ok()
            .and_then(|f| f.get(path).cloned())
            .ok_or(Errno::Enoent)
    }

    fn read_at(&self, path: &Path, offset: u64, max_len: usize) -> Result<Vec<u8>, Errno> {
        if let Some(g) = self.read_gate.lock().ok().and_then(|g| g.clone()) {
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
    fn readlink(&self, path: &Path) -> Result<PathBuf, Errno> {
        self.links
            .lock()
            .ok()
            .and_then(|l| l.get(path).cloned())
            .ok_or(Errno::Einval)
    }
    fn readdir(&self, _: &Path) -> Result<Vec<(String, HostEntryKind)>, Errno> {
        Ok(Vec::new())
    }
}

async fn run_async(
    h: &mut SyscallHarness,
    mut f: impl FnMut(&mut SyscallCtx<'_>) -> SyscallOutcome,
) -> SyscallOutcome {
    begin_syscall(&mut h.kernel, h.tid);
    loop {
        let out = {
            let mut ctx = SyscallCtx::new(&mut h.kernel, h.pid, h.tid, h.sp, &mut h.mem);
            run_handler_step(&mut ctx, &mut f)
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
async fn pinned_ofd_survives_dup3_to_pipe_or_other_file_retains_budget_and_fault_preserves_offset() {
    let host = EdgeHostFs::new();
    let mut h = SyscallHarness::new();
    let budget = Arc::clone(&h.kernel.budget);
    h.kernel.vfs = Vfs::with_host_fs(&BaseImage::new(), budget, host.clone());
    h.kernel.vfs.add_bind_mount("/mnt", PathBuf::from("/mock1"), false);

    let p1 = h.alloc_cstr("/mnt/hello.txt");
    let p2 = h.alloc_cstr("/mnt/other.txt");
    let SyscallOutcome::Done(fd1_i64) =
        run_async(&mut h, |c| sys_openat(c, AT_FDCWD, p1, O_RDONLY, 0)).await
    else {
        panic!("open hello.txt");
    };
    let SyscallOutcome::Done(fd2_i64) =
        run_async(&mut h, |c| sys_openat(c, AT_FDCWD, p2, O_RDONLY, 0)).await
    else {
        panic!("open other.txt");
    };
    let fd1 = i32::try_from(fd1_i64).unwrap_or(-1);
    let fd2 = i32::try_from(fd2_i64).unwrap_or(-1);

    // Create a blocking pipe `(pipe_r, pipe_w)`.
    let pipe_fds = h.alloc(8);
    assert_eq!(
        h.step_nr(nr::PIPE2, &[pipe_fds, 0]),
        SyscallOutcome::ok(0)
    );
    let pipe_r = h.mem.read_i32(pipe_fds).unwrap_or(-1);

    // 1. Start gated read on `fd1`, swap `fd1` to `pipe_r` via `dup3` mid-flight, verify budget is
    //    charged while queued in `FsAsyncQueue`, and verify `sys_read` finishes from pinned OFD!
    let gate = Gate::new();
    if let Ok(mut g) = host.read_gate.lock() {
        *g = Some(Arc::clone(&gate));
    }
    let baseline_budget = h.kernel.budget.used();
    let rbuf = h.alloc(32);
    begin_syscall(&mut h.kernel, h.tid);
    assert_eq!(
        h.call(|c| run_handler_step(c, |ctx| sys_read(ctx, fd1, rbuf, 11))),
        SyscallOutcome::Block
    );
    while !gate.entered.load(Ordering::Acquire) {
        tokio::task::yield_now().await;
    }

    // Simulate sibling thread (`tid = 2`) replacing `fd1` with `pipe_r` via `DUP3` mid-flight!
    let mut t2 = crate::state::ThreadEntry::new(2, h.pid, SyscallHarness::KB_ADDR);
    t2.state = crate::state::ThreadState::Running;
    h.kernel.threads.insert(2, t2);
    if let Some(p) = h.kernel.processes.get_mut(&h.pid) {
        p.threads.push(2);
    }
    {
        let mut ctx2 = SyscallCtx::new(&mut h.kernel, h.pid, 2, h.sp, &mut h.mem);
        assert_eq!(
            run_syscall_step(&mut ctx2, nr::DUP3, &[pipe_r as u64, fd1 as u64, 0]),
            SyscallOutcome::ok(i64::from(fd1))
        );
    }

    let notify = Arc::clone(h.kernel.fs_async.wake_queue().notify_handle());
    gate.release();
    h.kernel.flush_net_wakes();
    while !h.kernel.is_thread_runnable(h.tid) {
        notify.notified().await;
        h.kernel.flush_net_wakes();
    }
    // Completed 11-byte buffer sitting in `FsAsyncQueue` MUST hold a `BudgetGuard`!
    assert_eq!(
        h.kernel.budget.used(),
        baseline_budget.saturating_add(11),
        "FsAsyncQueue must retain BudgetGuard until caller consumes completed ReadBytes"
    );

    assert_eq!(
        h.call(|c| run_handler_step(c, |ctx| sys_read(ctx, fd1, rbuf, 11))),
        SyscallOutcome::ok(11)
    );
    assert_eq!(h.mem.read_bytes(rbuf, 11), Ok(b"hello-async".to_vec()));
    assert!(!h.kernel.fs_async.has_active_waiters(|_| true));
    assert_eq!(h.kernel.fs_async.pinned_ofd(h.tid), None);
    assert_eq!(h.kernel.budget.used(), baseline_budget);
    if let Ok(mut g) = host.read_gate.lock() {
        *g = None;
    }

    // 2. Guest destination EFAULT on `fd2` must NOT advance `fd2`'s file offset.
    assert_eq!(
        run_async(&mut h, |c| sys_read(c, fd2, 0x10, 5)).await,
        SyscallOutcome::err(Errno::Efault)
    );
    assert_eq!(
        h.step_nr(nr::LSEEK, &[fd2 as u64, 0, SEEK_CUR as u64]),
        SyscallOutcome::ok(0)
    );
    assert_eq!(h.call(|c| sys_close(c, fd1)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_close(c, fd2)), SyscallOutcome::ok(0));
}

#[tokio::test]
async fn bind_escapes_symlinks_missing_dotdot_two_path_escapes_and_mount_ancestor_eperm() {
    let host = EdgeHostFs::new();
    let mut h = SyscallHarness::new();
    let budget = Arc::clone(&h.kernel.budget);
    h.kernel.vfs = Vfs::with_host_fs(&BaseImage::new(), budget, host);
    assert_eq!(h.kernel.vfs.mkdir("/parent", 0o755), Ok(()));
    assert_eq!(h.kernel.vfs.mkdir("/parent/mnt1", 0o755), Ok(()));
    assert_eq!(h.kernel.vfs.mkdir("/mnt2", 0o755), Ok(()));
    assert_eq!(h.kernel.vfs.mkdir("/overlay_etc", 0o755), Ok(()));
    assert_eq!(
        h.kernel.vfs.ensure_file("/overlay_etc/ok.txt", 0o644, true, false),
        Ok(())
    );
    assert_eq!(
        h.kernel.vfs.symlink("/parent/mnt1/a/b/up/../../overlay_loop", "/overlay_loop"),
        Ok(())
    );
    h.kernel
        .vfs
        .add_bind_mount("/parent/mnt1", PathBuf::from("/mock1"), false);
    h.kernel
        .vfs
        .add_bind_mount("/mnt2", PathBuf::from("/mock2"), false);

    let st_buf = h.alloc(128);
    // 1. Depth-shortening host symlink (`/parent/mnt1/a/b/up -> ../..`) + `..` escapes to `/parent`.
    let sym_esc = h.alloc_cstr("/parent/mnt1/a/b/up/../../overlay_etc/ok.txt");
    assert_eq!(
        run_async(&mut h, |c| sys_newfstatat(c, AT_FDCWD, sym_esc, st_buf, 0)).await,
        SyscallOutcome::ok(0)
    );
    assert!(h.mem.read_struct::<KStat>(st_buf).is_ok());

    // 2. Multi-hop escape bouncing through `/parent/mnt1` -> `/` -> `/mnt2` -> `/` -> `/overlay_etc/ok.txt`.
    let bounce = h.alloc_cstr("/parent/mnt1/sub/../../../mnt2/sub/../../overlay_etc/ok.txt");
    assert_eq!(
        run_async(&mut h, |c| sys_newfstatat(c, AT_FDCWD, bounce, st_buf, 0)).await,
        SyscallOutcome::ok(0)
    );

    // 3. Nonexistent or regular-file component before `..` inside bind mount returns ENOENT / ENOTDIR.
    let bad_missing = h.alloc_cstr("/mnt2/does_not_exist/..");
    assert_eq!(
        run_async(&mut h, |c| sys_newfstatat(c, AT_FDCWD, bad_missing, st_buf, 0)).await,
        SyscallOutcome::err(Errno::Enoent)
    );
    let bad_notdir = h.alloc_cstr("/parent/mnt1/hello.txt/..");
    assert_eq!(
        run_async(&mut h, |c| sys_newfstatat(c, AT_FDCWD, bad_notdir, st_buf, 0)).await,
        SyscallOutcome::err(Errno::Enotdir)
    );

    // 4. Cross-layer symlink cycle preserves `MAX_SYMLINKS` across `Escaped` -> ELOOP.
    let loop_p = h.alloc_cstr("/overlay_loop");
    assert_eq!(
        run_async(&mut h, |c| sys_newfstatat(c, AT_FDCWD, loop_p, st_buf, 0)).await,
        SyscallOutcome::err(Errno::Eloop)
    );

    // 5. Two-path `renameat` where BOTH paths escape different bind mounts back to `OverlayTmpFs`.
    let two_old = h.alloc_cstr("/parent/mnt1/sub/../../../overlay_etc/ok.txt");
    let two_new = h.alloc_cstr("/mnt2/sub/../../overlay_etc/moved.txt");
    assert_eq!(
        run_async(&mut h, |c| sys_renameat(c, AT_FDCWD, two_old, AT_FDCWD, two_new)).await,
        SyscallOutcome::ok(0)
    );

    // 6. Renaming an ancestor directory of a bind mount (`/parent`) must return `EPERM`.
    let anc_old = h.alloc_cstr("/parent");
    let anc_new = h.alloc_cstr("/parent_renamed");
    assert_eq!(
        run_async(&mut h, |c| sys_renameat(c, AT_FDCWD, anc_old, AT_FDCWD, anc_new)).await,
        SyscallOutcome::err(Errno::Eperm)
    );
}

#[tokio::test]
async fn fcntl_setlkw_seek_end_interrupts_on_signal_without_restat_and_execve_snapshots_argv() {
    let host = EdgeHostFs::new();
    let mut h = SyscallHarness::new();
    let budget = Arc::clone(&h.kernel.budget);
    h.kernel.vfs = Vfs::with_host_fs(&BaseImage::new(), budget, host.clone());
    h.kernel.vfs.add_bind_mount("/mnt", PathBuf::from("/mock1"), false);

    // Install non-SA_RESTART caught handler for SIGUSR1.
    if let Ok(p) = h.kernel.active_proc_mut() {
        let _ = p.sig_actions.set(
            SIGUSR1,
            KSigAction { handler: 0x4000, flags: 0, restorer: 0, mask: 0 },
        );
    }

    let p_hello = h.alloc_cstr("/mnt/hello.txt");
    let SyscallOutcome::Done(fd_i64) =
        run_async(&mut h, |c| sys_openat(c, AT_FDCWD, p_hello, O_RDWR, 0)).await
    else {
        panic!("open hello.txt");
    };
    let fd = i32::try_from(fd_i64).unwrap_or(-1);

    // Pre-insert a conflicting write lock owned by PID 99 on `/mnt/hello.txt`'s inode key.
    let ofd_id = h
        .kernel
        .active_proc()
        .ok()
        .and_then(|p| p.fds.get(&fd).map(|e| e.ofd_id))
        .unwrap_or(0);
    assert!(matches!(
        h.kernel.open_files.get(&ofd_id).map(|o| &o.kind),
        Some(OpenFileKind::VfsFile { .. })
    ));
    let Some((inode_key, _)) = crate::fd::locks::resolve_ofd_inode_key(&h.kernel, ofd_id) else {
        panic!("inode_key");
    };
    assert_eq!(
        h.kernel.file_locks.set_lock(inode_key, 99, F_WRLCK, 0, u64::MAX),
        Ok(false)
    );

    let fl_ptr = h.alloc(32);
    let fl = Flock {
        l_type: F_WRLCK,
        l_whence: SEEK_END,
        l_start: -4,
        l_len: 4,
        l_pid: 0,
    };
    assert_eq!(h.mem.write_struct(fl_ptr, &fl), Ok(()));

    let stats_before = host.stat_calls.load(Ordering::Relaxed);
    begin_syscall(&mut h.kernel, h.tid);
    // Step 1: dispatches SEEK_END `stat` onto blocking pool -> Block.
    assert_eq!(
        h.step_nr(nr::FCNTL, &[fd as u64, F_SETLKW as u64, fl_ptr]),
        SyscallOutcome::Block
    );
    let notify = Arc::clone(h.kernel.fs_async.wake_queue().notify_handle());
    h.kernel.flush_net_wakes();
    while !h.kernel.is_thread_runnable(h.tid) {
        notify.notified().await;
        h.kernel.flush_net_wakes();
    }
    // Step 2: consumes `stat`, sees PID 99 conflict, enters `SyscallBlockState::LockWait` -> Block.
    assert_eq!(
        h.step_nr(nr::FCNTL, &[fd as u64, F_SETLKW as u64, fl_ptr]),
        SyscallOutcome::Block
    );
    let stats_after_lock_wait = host.stat_calls.load(Ordering::Relaxed);
    assert!(stats_after_lock_wait > stats_before);

    // Deliver SIGUSR1 -> must immediately return `-EINTR` with ZERO extra `HostFs::symlink_metadata` calls!
    h.kernel.send_signal_to_tid(h.tid, SIGUSR1);
    assert_eq!(
        h.step_nr(nr::FCNTL, &[fd as u64, F_SETLKW as u64, fl_ptr]),
        SyscallOutcome::err(Errno::Eintr)
    );
    assert_eq!(host.stat_calls.load(Ordering::Relaxed), stats_after_lock_wait);
    if let Some(t) = h.kernel.threads.get_mut(&h.tid) {
        t.sig_pending.clear();
    }
    if let Some(p) = h.kernel.processes.get_mut(&1) {
        p.sig_pending.clear();
    }

    // Now test `sys_execve_async` guest-memory TOCTOU snapshot while gated in `HostFs::read_all`.
    let exec_gate = Gate::new();
    if let Ok(mut g) = host.read_all_gate.lock() {
        *g = Some(Arc::clone(&exec_gate));
    }
    let app_p = h.alloc_cstr("/mnt/app.wasm");
    let arg0_p = h.alloc_cstr("orig_arg");
    let argv_p = h.alloc(16);
    assert_eq!(h.mem.write_u64(argv_p, arg0_p), Ok(()));
    assert_eq!(h.mem.write_u64(argv_p.saturating_add(8), 0), Ok(()));

    begin_syscall(&mut h.kernel, h.tid);
    assert_eq!(
        h.call(|c| run_handler_step(c, |ctx| sys_execve_async(ctx, app_p, argv_p, 0))),
        SyscallOutcome::Block
    );
    while !exec_gate.entered.load(Ordering::Acquire) {
        tokio::task::yield_now().await;
    }
    // Mutate guest `argv` memory while `execve` is blocked in `HostFs::read_all`.
    assert_eq!(h.mem.put_cstr(arg0_p, "MUTATED!"), Ok(()));
    assert_eq!(h.mem.write_u64(argv_p, 0), Ok(()));

    let notify2 = Arc::clone(h.kernel.fs_async.wake_queue().notify_handle());
    exec_gate.release();
    h.kernel.flush_net_wakes();
    while !h.kernel.is_thread_runnable(h.tid) {
        notify2.notified().await;
        h.kernel.flush_net_wakes();
    }
    let exec_out = h.call(|c| run_handler_step(c, |ctx| sys_execve_async(ctx, app_p, argv_p, 0)));
    let SyscallOutcome::Control(SyscallControl::Exec(req)) = exec_out else {
        panic!("expected Exec control, got {exec_out:?}");
    };
    assert_eq!(req.argv, vec!["orig_arg".to_string()]);
}

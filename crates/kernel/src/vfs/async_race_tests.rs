//! Regression tests for multi-threaded async `HostFs` races, `iovec`/`symlinkat`/`utimensat`
//! TOCTOU snapshots, `1 MiB` budgeted write chunking, `f_pos_lock` serialization, `MAP_SHARED`
//! `munmap`/`msync` safety, atomic `O_APPEND`, read-only `openat`, and `ExecRequest` budget guards.

#![allow(clippy::panic)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    AT_FDCWD, MAP_SHARED, O_APPEND, O_CREAT, O_RDWR, O_WRONLY, PROT_READ, PROT_WRITE,
};
use wasmos_abi::wire::{IoVec, KStat, Timespec};

use super::{BaseImage, HostEntryKind, HostFs, HostMetadata, Vfs};
use crate::budget::MemoryBudget;
use crate::mem::{GuestMem, GuestMemExt};
use crate::state::tests::insert_test_proc_and_thread;
use crate::syscall::fs::{sys_newfstatat, sys_openat, sys_symlinkat, sys_utimensat};
use crate::syscall::io::{
    sys_close, sys_dup, sys_preadv, sys_pwritev, sys_read, sys_write,
};
use crate::syscall::mm::{sys_mmap, sys_msync, sys_munmap};
use crate::syscall::seam::{
    SyscallControl, SyscallCtx, SyscallOutcome, begin_syscall, run_handler_step,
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
                let Ok(next) = self.cvar.wait(guard) else { break };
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

struct RaceHostFs {
    files: Mutex<BTreeMap<PathBuf, Vec<u8>>>,
    dirs: Mutex<Vec<PathBuf>>,
    symlinks: Mutex<BTreeMap<PathBuf, String>>,
    read_gate: Mutex<Option<Arc<Gate>>>,
    write_gate: Mutex<Option<Arc<Gate>>>,
    meta_gate: Mutex<Option<Arc<Gate>>>,
    fail_writes: AtomicBool,
    budget: Arc<MemoryBudget>,
    max_write_budget_delta: AtomicU64,
    max_write_chunk: AtomicU64,
}

impl RaceHostFs {
    fn new(budget: Arc<MemoryBudget>) -> Arc<Self> {
        let mut files = BTreeMap::new();
        files.insert(PathBuf::from("/mock1/ten.bin"), b"0123456789".to_vec());
        files.insert(PathBuf::from("/mock1/app.wasm"), b"\0asm\x01\0\0\0pad-bytes!".to_vec());
        Arc::new(Self {
            files: Mutex::new(files),
            dirs: Mutex::new(vec![
                PathBuf::from("/mock1"),
                PathBuf::from("/mock1/sub"),
                PathBuf::from("/mock2"),
                PathBuf::from("/ro"),
            ]),
            symlinks: Mutex::new(BTreeMap::new()),
            read_gate: Mutex::new(None),
            write_gate: Mutex::new(None),
            meta_gate: Mutex::new(None),
            fail_writes: AtomicBool::new(false),
            budget,
            max_write_budget_delta: AtomicU64::new(0),
            max_write_chunk: AtomicU64::new(0),
        })
    }
}

impl HostFs for RaceHostFs {
    fn canonicalize(&self, path: &Path) -> Result<PathBuf, Errno> {
        Ok(path.to_path_buf())
    }

    fn symlink_metadata(&self, path: &Path) -> Result<HostMetadata, Errno> {
        if let Some(g) = self.meta_gate.lock().ok().and_then(|g| g.clone()) {
            g.wait_and_mark();
        }
        let meta = |kind, len| HostMetadata { kind, len, mtime_sec: 1_700_000_000, mtime_nsec: 0, dev: 0, ino: 0, nlink: 0, mode: 0o755 };
        if self.symlinks.lock().is_ok_and(|s| s.contains_key(path)) {
            return Ok(meta(HostEntryKind::Symlink, 0));
        }
        if self.dirs.lock().is_ok_and(|d| d.iter().any(|p| p == path)) {
            return Ok(meta(HostEntryKind::Dir, 0));
        }
        if path == Path::new("/ro/hello.txt") {
            return Ok(meta(HostEntryKind::File, 5));
        }
        self.files
            .lock()
            .ok()
            .and_then(|f| f.get(path).map(|v| meta(HostEntryKind::File, u64::try_from(v.len()).unwrap_or(0))))
            .ok_or(Errno::Enoent)
    }

    fn read_all(&self, path: &Path, _max: u64) -> Result<Vec<u8>, Errno> {
        self.files.lock().ok().and_then(|f| f.get(path).cloned()).ok_or(Errno::Enoent)
    }

    fn read_at(&self, path: &Path, offset: u64, max_len: usize) -> Result<Vec<u8>, Errno> {
        if let Some(g) = self.read_gate.lock().ok().and_then(|g| g.clone()) {
            g.wait_and_mark();
        }
        let data = self.files.lock().ok().and_then(|f| f.get(path).cloned()).ok_or(Errno::Enoent)?;
        let start = usize::try_from(offset).unwrap_or(usize::MAX).min(data.len());
        let end = start.saturating_add(max_len).min(data.len());
        Ok(data.get(start..end).unwrap_or(&[]).to_vec())
    }

    fn create_empty(&self, path: &Path) -> Result<(), Errno> {
        if let Ok(mut f) = self.files.lock() {
            f.entry(path.to_path_buf()).or_default();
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
        let len_u64 = u64::try_from(data.len()).unwrap_or(0);
        self.max_write_chunk.fetch_max(len_u64, Ordering::Relaxed);
        self.max_write_budget_delta.fetch_max(self.budget.used(), Ordering::Relaxed);
        if let Some(g) = self.write_gate.lock().ok().and_then(|g| g.clone()) {
            g.wait_and_mark();
        }
        if self.fail_writes.load(Ordering::Acquire) {
            return Err(Errno::Eio);
        }
        let Ok(mut files) = self.files.lock() else { return Err(Errno::Eio) };
        let entry = files.entry(path.to_path_buf()).or_default();
        let start = if append { entry.len() } else { usize::try_from(offset).unwrap_or(usize::MAX) };
        let end = start.saturating_add(data.len());
        if entry.len() < end {
            entry.resize(end, 0);
        }
        if let Some(dst) = entry.get_mut(start..end) {
            dst.copy_from_slice(data);
        }
        Ok((data.len(), u64::try_from(end).unwrap_or(u64::MAX)))
    }

    fn truncate(&self, _: &Path, _: u64) -> Result<(), Errno> { Ok(()) }
    fn mkdir(&self, _: &Path, _: u32) -> Result<(), Errno> { Ok(()) }
    fn unlink(&self, _: &Path, _: bool) -> Result<(), Errno> { Ok(()) }
    fn rename(&self, _: &Path, _: &Path) -> Result<(), Errno> { Ok(()) }
    fn hard_link(&self, _: &Path, _: &Path) -> Result<(), Errno> { Err(Errno::Eopnotsupp) }
    fn symlink(&self, target: &str, link_path: &Path) -> Result<(), Errno> {
        if let Ok(mut s) = self.symlinks.lock() {
            s.insert(link_path.to_path_buf(), target.to_string());
        }
        Ok(())
    }
    fn readlink(&self, path: &Path) -> Result<PathBuf, Errno> {
        self.symlinks.lock().ok().and_then(|s| s.get(path).map(PathBuf::from)).ok_or(Errno::Einval)
    }
    fn readdir(&self, _: &Path) -> Result<Vec<(String, HostEntryKind)>, Errno> { Ok(Vec::new()) }
}

fn step_tid(
    h: &mut SyscallHarness,
    pid: i32,
    tid: i32,
    f: impl FnOnce(&mut SyscallCtx<'_>) -> SyscallOutcome,
) -> SyscallOutcome {
    let mut ctx = SyscallCtx::new(&mut h.kernel, pid, tid, h.sp, &mut h.mem);
    run_handler_step(&mut ctx, f)
}

async fn finish_tid(
    h: &mut SyscallHarness,
    pid: i32,
    tid: i32,
    mut f: impl FnMut(&mut SyscallCtx<'_>) -> SyscallOutcome,
) -> SyscallOutcome {
    loop {
        let n = Arc::clone(h.kernel.fs_async.wake_queue().notify_handle());
        h.kernel.flush_net_wakes();
        if !h.kernel.is_thread_runnable(tid) {
            n.notified().await;
            h.kernel.flush_net_wakes();
        }
        let out = step_tid(h, pid, tid, &mut f);
        if out != SyscallOutcome::Block {
            return out;
        }
    }
}

async fn run_async_tid(
    h: &mut SyscallHarness,
    pid: i32,
    tid: i32,
    mut f: impl FnMut(&mut SyscallCtx<'_>) -> SyscallOutcome,
) -> SyscallOutcome {
    begin_syscall(&mut h.kernel, tid);
    let first = step_tid(h, pid, tid, &mut f);
    if first != SyscallOutcome::Block {
        return first;
    }
    finish_tid(h, pid, tid, f).await
}

#[tokio::test]
async fn iovec_toctou_short_transfer_chunked_budget_write_and_shared_ofd_pos_serialization() {
    let mut h = SyscallHarness::new();
    // Grow VecGuestMem to 4 MiB for multi-MiB chunked write test.
    assert!(h.grow_scratch(64).is_ok());
    let budget = Arc::clone(&h.kernel.budget);
    let host = RaceHostFs::new(Arc::clone(&budget));
    h.kernel.vfs = Vfs::with_host_fs(&BaseImage::new(), budget, host.clone());
    h.kernel.vfs.add_bind_mount("/mnt", PathBuf::from("/mock1"), false);
    h.kernel.vfs.add_bind_mount("/ro", PathBuf::from("/ro"), true);

    // M1: read-only bind mount must reject O_RDWR and O_WRONLY even without O_CREAT / O_TRUNC.
    let ro_p = h.alloc_cstr("/ro/hello.txt");
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, ro_p, O_RDWR, 0)).await,
        SyscallOutcome::err(Errno::Erofs)
    );
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, ro_p, O_WRONLY, 0)).await,
        SyscallOutcome::err(Errno::Erofs)
    );

    let ten_p = h.alloc_cstr("/mnt/ten.bin");
    let SyscallOutcome::Done(fd_i64) =
        run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, ten_p, O_RDWR, 0)).await
    else {
        panic!("open ten.bin");
    };
    let fd = i32::try_from(fd_i64).unwrap_or(-1);

    // H1: preadv iovec TOCTOU — shrinking iov[0].iov_len to 0 mid-flight must NOT overflow buf1!
    let buf0 = h.alloc(16);
    let buf1 = h.alloc(16);
    assert_eq!(h.mem.write_bytes(buf1, &[0xaa; 16]), Ok(()));
    let iov_arr = h.alloc(32);
    assert_eq!(h.mem.write_struct(iov_arr, &IoVec { iov_base: buf0, iov_len: 8 }), Ok(()));
    assert_eq!(h.mem.write_struct(iov_arr.saturating_add(16), &IoVec { iov_base: buf1, iov_len: 2 }), Ok(()));

    let rgate = Gate::new();
    if let Ok(mut g) = host.read_gate.lock() { *g = Some(Arc::clone(&rgate)); }
    begin_syscall(&mut h.kernel, 1);
    assert_eq!(
        h.call(|c| run_handler_step(c, |ctx| sys_preadv(ctx, fd, iov_arr, 2, 0))),
        SyscallOutcome::Block
    );
    while !rgate.entered.load(Ordering::Acquire) { tokio::task::yield_now().await; }
    // Sibling thread overwrites iov[0].iov_len = 0 while read #0 is blocked!
    assert_eq!(h.mem.write_struct(iov_arr, &IoVec { iov_base: buf0, iov_len: 0 }), Ok(()));
    if let Ok(mut g) = host.read_gate.lock() { *g = None; }
    rgate.release();
    assert_eq!(finish_tid(&mut h, 1, 1, |ctx| sys_preadv(ctx, fd, iov_arr, 2, 0)).await, SyscallOutcome::ok(10));
    assert_eq!(h.mem.read_bytes(buf0, 8), Ok(b"01234567".to_vec()));
    assert_eq!(h.mem.read_bytes(buf1, 4), Ok(vec![b'8', b'9', 0xaa, 0xaa]));

    // M4: pwritev partial transfer followed by EFAULT on iov[1] returns short count (5), not -EFAULT.
    let w_ok = h.alloc(16);
    assert_eq!(h.mem.write_bytes(w_ok, b"HELLO"), Ok(()));
    let w_iov = h.alloc(32);
    assert_eq!(h.mem.write_struct(w_iov, &IoVec { iov_base: w_ok, iov_len: 5 }), Ok(()));
    assert_eq!(h.mem.write_struct(w_iov.saturating_add(16), &IoVec { iov_base: 0x10, iov_len: 5 }), Ok(()));
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| sys_pwritev(c, fd, w_iov, 2, 0)).await,
        SyscallOutcome::ok(5)
    );

    // M3: shared OFD (`dup`) concurrent reads serialize via `f_pos_lock` (`[0..5)` then `[5..10)`).
    let SyscallOutcome::Done(dup_i64) = h.call(|c| sys_dup(c, fd, 0, false)) else { panic!("dup") };
    let dup_fd = i32::try_from(dup_i64).unwrap_or(-1);
    insert_test_proc_and_thread(&mut h.kernel, 1, 2, SyscallHarness::KB_ADDR);
    let rgate2 = Gate::new();
    if let Ok(mut g) = host.read_gate.lock() { *g = Some(Arc::clone(&rgate2)); }
    let rbuf_a = h.alloc(16);
    let rbuf_b = h.alloc(16);
    begin_syscall(&mut h.kernel, 1);
    assert_eq!(step_tid(&mut h, 1, 1, |c| sys_read(c, fd, rbuf_a, 5)), SyscallOutcome::Block);
    begin_syscall(&mut h.kernel, 2);
    assert_eq!(step_tid(&mut h, 1, 2, |c| sys_read(c, dup_fd, rbuf_b, 5)), SyscallOutcome::Block);
    assert!(!h.kernel.fs_async.has_pending(2), "thread 2 must wait on pos_wq before issuing HostFs read");
    if let Ok(mut g) = host.read_gate.lock() { *g = None; }
    rgate2.release();
    assert_eq!(finish_tid(&mut h, 1, 1, |c| sys_read(c, fd, rbuf_a, 5)).await, SyscallOutcome::ok(5));
    assert!(h.kernel.is_thread_runnable(2));
    assert_eq!(finish_tid(&mut h, 1, 2, |c| sys_read(c, dup_fd, rbuf_b, 5)).await, SyscallOutcome::ok(5));
    assert_eq!(h.mem.read_bytes(rbuf_a, 5), Ok(b"HELLO".to_vec()));
    assert_eq!(h.mem.read_bytes(rbuf_b, 5), Ok(b"56789".to_vec()));

    // H2: 2.25 MiB bind write chunks at `<= 1 MiB` and charges `MemoryBudget` during `write_at`.
    let big_p = h.alloc_cstr("/mnt/big.bin");
    let SyscallOutcome::Done(big_fd_i64) =
        run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, big_p, O_CREAT | O_RDWR | O_APPEND, 0o644)).await
    else {
        panic!("open big.bin");
    };
    let big_fd = i32::try_from(big_fd_i64).unwrap_or(-1);
    let big_len: u64 = (2 << 20) + 262_144;
    let big_buf = h.alloc(big_len);
    let base_used = h.kernel.budget.used();
    host.max_write_chunk.store(0, Ordering::Relaxed);
    host.max_write_budget_delta.store(0, Ordering::Relaxed);
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| sys_write(c, big_fd, big_buf, big_len)).await,
        SyscallOutcome::ok(i64::try_from(big_len).unwrap_or(0))
    );
    assert_eq!(host.max_write_chunk.load(Ordering::Relaxed), 1 << 20);
    let peak_used = host.max_write_budget_delta.load(Ordering::Relaxed);
    assert!(peak_used >= base_used + (1 << 20) && peak_used <= base_used + (1 << 20) + 4096);
    assert_eq!(h.call(|c| sys_close(c, big_fd)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_close(c, dup_fd)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_close(c, fd)), SyscallOutcome::ok(0));
}

#[tokio::test]
async fn munmap_vma_race_msync_error_symlinkat_utimensat_escapes_and_exec_budget_guard() {
    let mut h = SyscallHarness::new();
    let budget = Arc::clone(&h.kernel.budget);
    let host = RaceHostFs::new(Arc::clone(&budget));
    h.kernel.vfs = Vfs::with_host_fs(&BaseImage::new(), budget, host.clone());
    assert_eq!(h.kernel.vfs.mkdir("/parent", 0o755), Ok(()));
    assert_eq!(h.kernel.vfs.mkdir("/parent/mnt1", 0o755), Ok(()));
    assert_eq!(h.kernel.vfs.mkdir("/mnt2", 0o755), Ok(()));
    assert_eq!(h.kernel.vfs.ensure_file("/local_ts.txt", 0o644, true, false), Ok(()));
    h.kernel.vfs.add_bind_mount("/parent/mnt1", PathBuf::from("/mock1"), false);
    h.kernel.vfs.add_bind_mount("/mnt2", PathBuf::from("/mock2"), false);

    // M2: `symlinkat` across `Bind -> Escaped -> Bind` preserves snapshotted `target` despite guest mutation.
    let tgt_p = h.alloc_cstr("/real/target");
    let lnk_p = h.alloc_cstr("/parent/mnt1/sub/../../../mnt2/escaped_link");
    let mgate = Gate::new();
    if let Ok(mut g) = host.meta_gate.lock() { *g = Some(Arc::clone(&mgate)); }
    begin_syscall(&mut h.kernel, 1);
    assert_eq!(
        h.call(|c| run_handler_step(c, |ctx| sys_symlinkat(ctx, tgt_p, AT_FDCWD, lnk_p))),
        SyscallOutcome::Block
    );
    while !mgate.entered.load(Ordering::Acquire) { tokio::task::yield_now().await; }
    assert_eq!(h.mem.put_cstr(tgt_p, "/CORRUPTED"), Ok(()));
    if let Ok(mut g) = host.meta_gate.lock() { *g = None; }
    mgate.release();
    assert_eq!(
        finish_tid(&mut h, 1, 1, |ctx| sys_symlinkat(ctx, tgt_p, AT_FDCWD, lnk_p)).await,
        SyscallOutcome::ok(0)
    );
    assert_eq!(
        host.symlinks.lock().ok().and_then(|s| s.get(Path::new("/mock2/escaped_link")).cloned()),
        Some("/real/target".to_string())
    );

    // M7: `utimensat` escaping bind mount to `OverlayTmpFs` preserves step-0 timestamps despite mutation.
    let ts_ptr = h.alloc(32);
    assert_eq!(h.mem.write_struct(ts_ptr, &Timespec { secs: 123_456, nsecs: 789 }), Ok(()));
    assert_eq!(h.mem.write_struct(ts_ptr.saturating_add(16), &Timespec { secs: 654_321, nsecs: 987 }), Ok(()));
    let esc_ts_p = h.alloc_cstr("/parent/mnt1/sub/../../../local_ts.txt");
    let mgate2 = Gate::new();
    if let Ok(mut g) = host.meta_gate.lock() { *g = Some(Arc::clone(&mgate2)); }
    begin_syscall(&mut h.kernel, 1);
    assert_eq!(step_tid(&mut h, 1, 1, |ctx| sys_utimensat(ctx, AT_FDCWD, esc_ts_p, ts_ptr, 0)), SyscallOutcome::Block);
    while !mgate2.entered.load(Ordering::Acquire) { tokio::task::yield_now().await; }
    assert_eq!(h.mem.write_struct(ts_ptr.saturating_add(16), &Timespec { secs: 999_999, nsecs: 0 }), Ok(()));
    if let Ok(mut g) = host.meta_gate.lock() { *g = None; }
    mgate2.release();
    assert_eq!(
        finish_tid(&mut h, 1, 1, |ctx| sys_utimensat(ctx, AT_FDCWD, esc_ts_p, ts_ptr, 0)).await,
        SyscallOutcome::ok(0)
    );
    let st_buf = h.alloc(128);
    let local_p = h.alloc_cstr("/local_ts.txt");
    assert_eq!(h.call(|c| sys_newfstatat(c, AT_FDCWD, local_p, st_buf, 0)), SyscallOutcome::ok(0));
    assert_eq!(h.mem.read_struct::<KStat>(st_buf).map(|s| s.mtime_sec), Ok(654_321));

    // M5 + H3: `msync` propagates HostFs write errors, and concurrent `munmap` + `mmap` never aliases!
    let map_p = h.alloc_cstr("/parent/mnt1/ten.bin");
    let SyscallOutcome::Done(mfd_i64) =
        run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, map_p, O_RDWR, 0)).await
    else {
        panic!("open ten.bin");
    };
    let mfd = i32::try_from(mfd_i64).unwrap_or(-1);
    let SyscallOutcome::Done(maddr_i64) =
        run_async_tid(&mut h, 1, 1, |c| sys_mmap(c, 0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0)).await
    else {
        panic!("mmap shared");
    };
    let maddr = u64::try_from(maddr_i64).unwrap_or(0);
    host.fail_writes.store(true, Ordering::Release);
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| sys_msync(c, maddr, 4096, wasmos_abi::linux::MS_SYNC)).await,
        SyscallOutcome::err(Errno::Eio)
    );
    host.fail_writes.store(false, Ordering::Release);

    // Gate `munmap` writeback on tid 1; verify sibling tid 2 calling `munmap` + `mmap` gets a distinct VMA!
    insert_test_proc_and_thread(&mut h.kernel, 1, 2, SyscallHarness::KB_ADDR);
    let wgate = Gate::new();
    if let Ok(mut g) = host.write_gate.lock() { *g = Some(Arc::clone(&wgate)); }
    begin_syscall(&mut h.kernel, 1);
    assert_eq!(
        h.call(|c| run_handler_step(c, |ctx| sys_munmap(ctx, maddr, 4096))),
        SyscallOutcome::Block
    );
    while !wgate.entered.load(Ordering::Acquire) { tokio::task::yield_now().await; }
    // Sibling tid 2 calls `munmap(maddr, 4096)` then `mmap(0, 4096, ANON)` while tid 1 is flushing.
    assert_eq!(
        run_async_tid(&mut h, 1, 2, |c| sys_munmap(c, maddr, 4096)).await,
        SyscallOutcome::ok(0)
    );
    let SyscallOutcome::Done(addr2_i64) = run_async_tid(&mut h, 1, 2, |c| {
        sys_mmap(c, 0, 4096, PROT_READ | PROT_WRITE, 0x22, -1, 0)
    })
    .await
    else {
        panic!("sibling mmap");
    };
    assert_ne!(u64::try_from(addr2_i64).unwrap_or(0), maddr);
    if let Ok(mut g) = host.write_gate.lock() { *g = None; }
    wgate.release();
    assert_eq!(finish_tid(&mut h, 1, 1, |ctx| sys_munmap(ctx, maddr, 4096)).await, SyscallOutcome::ok(0));

    // M6: `sys_execve_async` on bind-mounted Wasm binary retains `wasm_budget` until dropped.
    let base_b = h.kernel.budget.used();
    let app_p = h.alloc_cstr("/parent/mnt1/app.wasm");
    let exec_out = run_async_tid(&mut h, 1, 1, |c| sys_execve_async(c, app_p, 0, 0)).await;
    let SyscallOutcome::Control(SyscallControl::Exec(req)) = exec_out else {
        panic!("expected Exec control");
    };
    assert!(req.wasm_budget.is_some());
    assert_eq!(h.kernel.budget.used(), base_b + u64::try_from(req.wasm_bytes.len()).unwrap_or(0));
    drop(req);
    assert_eq!(h.kernel.budget.used(), base_b);
}

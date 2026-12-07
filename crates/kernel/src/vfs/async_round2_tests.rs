//! Regression tests for Round 2 zero-headroom `MAP_SHARED` `munmap`/`msync` writeback,
//! overlapping partial `munmap` + `MAP_FIXED` VMA interval safety, and root bind mount
//! (`guest_prefix == "/"`) synthetic `/proc` & `/dev` preservation.

#![forbid(unsafe_code)]
#![allow(clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    AT_FDCWD, MAP_ANONYMOUS, MAP_FIXED, MAP_PRIVATE, MAP_SHARED, MS_SYNC, O_RDONLY, O_RDWR,
    PROT_READ, PROT_WRITE,
};

use super::{BaseImage, HostEntryKind, HostFs, HostMetadata, Vfs};
use crate::mem::GuestMem;
use crate::state::tests::insert_test_proc_and_thread;
use crate::syscall::fs::{sys_openat, sys_unlinkat};
use crate::syscall::io::{sys_read, sys_write};
use crate::syscall::mm::{sys_mmap, sys_msync, sys_munmap};
use crate::syscall::seam::{SyscallCtx, SyscallOutcome, begin_syscall, run_handler_step};
use crate::syscall::SyscallHarness;

pub(super) struct Gate {
    pub(super) entered: AtomicBool,
    released: Mutex<bool>,
    cvar: Condvar,
}

impl Gate {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            entered: AtomicBool::new(false),
            released: Mutex::new(false),
            cvar: Condvar::new(),
        })
    }

    pub(super) fn wait_and_mark(&self) {
        self.entered.store(true, Ordering::Release);
        if let Ok(mut g) = self.released.lock() {
            while !*g {
                let Ok(next) = self.cvar.wait(g) else { break };
                g = next;
            }
        }
    }

    pub(super) fn release(&self) {
        if let Ok(mut g) = self.released.lock() {
            *g = true;
            self.cvar.notify_all();
        }
    }
}

#[derive(Default)]
pub(super) struct Round2MockFs {
    pub(super) files: Mutex<BTreeMap<PathBuf, Vec<u8>>>,
    pub(super) dirs: Mutex<BTreeSet<PathBuf>>,
    pub(super) symlinks: Mutex<BTreeMap<PathBuf, PathBuf>>,
    pub(super) read_gate: Mutex<Option<Arc<Gate>>>,
    pub(super) write_gate: Mutex<Option<Arc<Gate>>>,
    pub(super) write_calls: AtomicUsize,
    pub(super) grow_on_read_all: AtomicUsize,
    pub(super) seen_max_bytes: Mutex<Vec<u64>>,
}

impl Round2MockFs {
    pub(super) fn new() -> Arc<Self> {
        let fs = Arc::new(Self::default());
        if let Ok(mut d) = fs.dirs.lock() {
            d.insert(PathBuf::from("/"));
            d.insert(PathBuf::from("/host"));
            d.insert(PathBuf::from("/ro"));
        }
        fs
    }

    pub(super) fn put_file(&self, path: &str, data: &[u8]) {
        if let Ok(mut f) = self.files.lock() {
            f.insert(PathBuf::from(path), data.to_vec());
        }
    }

    pub(super) fn get_file(&self, path: &str) -> Option<Vec<u8>> {
        self.files.lock().ok()?.get(Path::new(path)).cloned()
    }
}

impl HostFs for Round2MockFs {
    fn canonicalize(&self, path: &Path) -> Result<PathBuf, Errno> {
        Ok(path.to_path_buf())
    }

    fn symlink_metadata(&self, path: &Path) -> Result<HostMetadata, Errno> {
        if self.symlinks.lock().ok().is_some_and(|s| s.contains_key(path)) {
            return Ok(HostMetadata { kind: HostEntryKind::Symlink, len: 4, mtime_sec: 1, mtime_nsec: 0, dev: 0, ino: 0, nlink: 0, mode: 0o755 });
        }
        if self.dirs.lock().ok().is_some_and(|d| d.contains(path)) {
            return Ok(HostMetadata {
                kind: HostEntryKind::Dir,
                len: 4096,
                mtime_sec: 1,
                mtime_nsec: 0, dev: 0, ino: 0, nlink: 0, mode: 0o755,
            });
        }
        let files = self.files.lock().map_err(|_| Errno::Eio)?;
        let Some(data) = files.get(path) else {
            return Err(Errno::Enoent);
        };
        Ok(HostMetadata {
            kind: HostEntryKind::File,
            len: u64::try_from(data.len()).unwrap_or(0),
            mtime_sec: 1,
            mtime_nsec: 0, dev: 0, ino: 0, nlink: 0, mode: 0o755,
        })
    }

    fn read_all(&self, path: &Path, max_bytes: u64) -> Result<Vec<u8>, Errno> {
        if let Ok(mut seen) = self.seen_max_bytes.lock() {
            seen.push(max_bytes);
        }
        let grow = self.grow_on_read_all.swap(0, Ordering::SeqCst);
        if grow > 0 {
            if let Ok(mut files) = self.files.lock() {
                files.insert(path.to_path_buf(), vec![0x5A; grow]);
            }
        }
        let files = self.files.lock().map_err(|_| Errno::Eio)?;
        let data = files.get(path).ok_or(Errno::Enoent)?;
        if u64::try_from(data.len()).unwrap_or(u64::MAX) > max_bytes {
            return Err(Errno::Enomem);
        }
        Ok(data.clone())
    }

    fn read_at(&self, path: &Path, offset: u64, max_len: usize) -> Result<Vec<u8>, Errno> {
        if let Some(gate) = self.read_gate.lock().ok().and_then(|g| g.clone()) {
            gate.wait_and_mark();
        }
        let files = self.files.lock().map_err(|_| Errno::Eio)?;
        let data = files.get(path).ok_or(Errno::Enoent)?;
        let start = usize::try_from(offset).unwrap_or(data.len()).min(data.len());
        let end = start.saturating_add(max_len).min(data.len());
        Ok(data.get(start..end).unwrap_or(&[]).to_vec())
    }

    fn write_at(
        &self,
        path: &Path,
        offset: u64,
        data: &[u8],
        append: bool,
        _limit: u64,
    ) -> Result<(usize, u64), Errno> {
        self.write_calls.fetch_add(1, Ordering::SeqCst);
        let gate_opt = self.write_gate.lock().ok().and_then(|g| g.clone());
        if let Some(gate) = gate_opt {
            gate.wait_and_mark();
        }
        let mut files = self.files.lock().map_err(|_| Errno::Eio)?;
        let entry = files.entry(path.to_path_buf()).or_default();
        let pos = if append { entry.len() } else { usize::try_from(offset).unwrap_or(0) };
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
        if let Ok(mut files) = self.files.lock() {
            files.insert(path.to_path_buf(), Vec::new());
        }
        Ok(())
    }

    fn truncate(&self, path: &Path, length: u64) -> Result<(), Errno> {
        let mut files = self.files.lock().map_err(|_| Errno::Eio)?;
        let entry = files.get_mut(path).ok_or(Errno::Enoent)?;
        entry.resize(usize::try_from(length).unwrap_or(0), 0);
        Ok(())
    }

    fn mkdir(&self, path: &Path, _mode: u32) -> Result<(), Errno> {
        if let Ok(mut d) = self.dirs.lock() {
            d.insert(path.to_path_buf());
        }
        Ok(())
    }

    /// Keeps no modes: a `chmod` of something that exists succeeds and changes nothing.
    fn set_mode(&self, path: &Path, _mode: u32) -> Result<(), Errno> {
        self.symlink_metadata(path).map(drop)
    }

    fn unlink(&self, path: &Path, remove_dir: bool) -> Result<(), Errno> {
        if remove_dir {
            let removed = self.dirs.lock().ok().is_some_and(|mut d| d.remove(path));
            return removed.then_some(()).ok_or(Errno::Enoent);
        }
        let removed = self.files.lock().ok().is_some_and(|mut f| f.remove(path).is_some());
        removed.then_some(()).ok_or(Errno::Enoent)
    }

    fn rename(&self, _from: &Path, _to: &Path) -> Result<(), Errno> {
        Err(Errno::Exdev)
    }

    fn hard_link(&self, _src: &Path, _dst: &Path) -> Result<(), Errno> {
        Err(Errno::Exdev)
    }

    fn symlink(&self, target: &str, link_path: &Path) -> Result<(), Errno> {
        if let Ok(mut s) = self.symlinks.lock() {
            s.insert(link_path.to_path_buf(), PathBuf::from(target));
        }
        Ok(())
    }

    fn readlink(&self, path: &Path) -> Result<PathBuf, Errno> {
        self.symlinks.lock().ok().and_then(|s| s.get(path).cloned()).ok_or(Errno::Einval)
    }

    fn readdir(&self, _path: &Path) -> Result<Vec<(String, HostEntryKind)>, Errno> {
        Ok(vec![("hello.txt".to_string(), HostEntryKind::File)])
    }
}

pub(super) fn add_sibling_thread(h: &mut SyscallHarness, tid: i32) {
    insert_test_proc_and_thread(&mut h.kernel, 1, tid, SyscallHarness::KB_ADDR);
}

pub(super) fn step_tid(
    h: &mut SyscallHarness,
    pid: i32,
    tid: i32,
    f: impl FnOnce(&mut SyscallCtx<'_>) -> SyscallOutcome,
) -> SyscallOutcome {
    let mut ctx = SyscallCtx::new(&mut h.kernel, pid, tid, h.sp, &mut h.mem);
    run_handler_step(&mut ctx, f)
}

pub(super) async fn finish_tid(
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

pub(super) async fn run_async_tid(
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

#[test]
fn munmap_and_msync_flush_dirty_shared_pages_even_at_zero_budget_headroom() {
    let mock = Round2MockFs::new();
    let len = 131_072_u64;
    mock.put_file("/host/shared.bin", &vec![0x11; 131_072]);

    let mut h = SyscallHarness::new();
    let budget = Arc::clone(&h.kernel.budget);
    h.kernel.vfs = Vfs::with_host_fs(&BaseImage::new(), Arc::clone(&budget), mock.clone());
    h.kernel.vfs.add_bind_mount("/mnt", PathBuf::from("/host"), false);

    let p = h.alloc_cstr("/mnt/shared.bin");
    let SyscallOutcome::Done(fd_i64) = h.call(|c| sys_openat(c, AT_FDCWD, p, O_RDWR, 0)) else {
        panic!("open failed");
    };
    let fd = i32::try_from(fd_i64).unwrap_or(-1);
    let SyscallOutcome::Done(addr_i64) =
        h.call(|c| sys_mmap(c, 0, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0))
    else {
        panic!("mmap failed");
    };
    let addr = u64::try_from(addr_i64).unwrap_or(0);
    assert_eq!(h.mem.write_bytes(addr, &vec![0xAA; 131_072]), Ok(()));

    let rem = budget.limit().saturating_sub(budget.used());
    let held = budget.try_reserve(rem).unwrap_or_else(|_| panic!("reserve failed"));
    assert_eq!(budget.used(), budget.limit());

    assert_eq!(h.call(|c| sys_msync(c, addr, len, MS_SYNC)), SyscallOutcome::ok(0));
    assert_eq!(mock.get_file("/host/shared.bin"), Some(vec![0xAA; 131_072]));

    assert_eq!(h.mem.write_bytes(addr, &vec![0xBB; 131_072]), Ok(()));
    assert_eq!(h.call(|c| sys_munmap(c, addr, len)), SyscallOutcome::ok(0));
    assert_eq!(mock.get_file("/host/shared.bin"), Some(vec![0xBB; 131_072]));
    drop(held);
}

#[tokio::test]
async fn overlapping_partial_munmap_and_map_fixed_never_double_free_or_corrupt_vmas() {
    let mock = Round2MockFs::new();
    mock.put_file("/host/vma.bin", &vec![0x22; 196_608]);

    let mut h = SyscallHarness::new();
    add_sibling_thread(&mut h, 2);
    let budget = Arc::clone(&h.kernel.budget);
    h.kernel.vfs = Vfs::with_host_fs(&BaseImage::new(), budget, mock.clone());
    h.kernel.vfs.add_bind_mount("/mnt", PathBuf::from("/host"), false);

    let p = h.alloc_cstr("/mnt/vma.bin");
    let SyscallOutcome::Done(fd_i64) =
        run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, p, O_RDWR, 0)).await
    else {
        panic!("open");
    };
    let fd = i32::try_from(fd_i64).unwrap_or(-1);

    let SyscallOutcome::Done(m3_i64) = run_async_tid(&mut h, 1, 1, |c| {
        sys_mmap(c, 0, 196_608, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0)
    })
    .await
    else {
        panic!("mmap3");
    };
    let m3 = u64::try_from(m3_i64).unwrap_or(0);
    let m3_mid = m3.saturating_add(65_536);
    assert_eq!(h.mem.write_bytes(m3, &vec![0x33; 65_536]), Ok(()));
    assert_eq!(h.mem.write_bytes(m3.saturating_add(131_072), &vec![0x44; 65_536]), Ok(()));
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| {
            sys_mmap(
                c,
                m3_mid,
                65_536,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS,
                -1,
                0,
            )
        })
        .await,
        SyscallOutcome::ok(i64::try_from(m3_mid).unwrap_or(0))
    );
    assert_eq!(h.mem.write_bytes(m3_mid, &vec![0xFF; 65_536]), Ok(()));
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| sys_munmap(c, m3, 196_608)).await,
        SyscallOutcome::ok(0)
    );
    let disk = mock.get_file("/host/vma.bin").unwrap_or_default();
    assert_eq!(disk.get(..65_536), Some(vec![0x33; 65_536].as_slice()));
    assert_eq!(disk.get(65_536..131_072), Some(vec![0x22; 65_536].as_slice()));
    assert_eq!(disk.get(131_072..196_608), Some(vec![0x44; 65_536].as_slice()));

    let SyscallOutcome::Done(base_i64) = run_async_tid(&mut h, 1, 1, |c| {
        sys_mmap(c, 0, 131_072, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0)
    })
    .await
    else {
        panic!("mmap2");
    };
    let base = u64::try_from(base_i64).unwrap_or(0);
    let gate = Gate::new();
    if let Ok(mut g) = mock.write_gate.lock() {
        *g = Some(Arc::clone(&gate));
    }

    begin_syscall(&mut h.kernel, 1);
    assert_eq!(step_tid(&mut h, 1, 1, |c| sys_munmap(c, base, 131_072)), SyscallOutcome::Block);
    while !gate.entered.load(Ordering::Acquire) {
        tokio::task::yield_now().await;
    }

    assert_eq!(
        run_async_tid(&mut h, 1, 2, |c| sys_munmap(c, base, 65_536)).await,
        SyscallOutcome::ok(0)
    );
    assert_eq!(
        run_async_tid(&mut h, 1, 2, |c| {
            sys_mmap(c, base, 65_536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS, -1, 0)
        })
        .await,
        SyscallOutcome::ok(i64::try_from(base).unwrap_or(0))
    );

    if let Ok(mut g) = mock.write_gate.lock() {
        *g = None;
    }
    gate.release();
    assert_eq!(
        finish_tid(&mut h, 1, 1, |c| sys_munmap(c, base, 131_072)).await,
        SyscallOutcome::ok(0)
    );

    let SyscallOutcome::Done(next_i64) = run_async_tid(&mut h, 1, 1, |c| {
        sys_mmap(c, 0, 65_536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0)
    })
    .await
    else {
        panic!("next mmap");
    };
    assert_ne!(u64::try_from(next_i64).unwrap_or(0), base);
}

#[test]
fn root_bind_mount_preserves_synthetic_proc_and_dev_mounts() {
    let mock = Round2MockFs::new();
    mock.put_file("/host/hello.txt", b"ROOT_BIND_OK");
    if let Ok(mut d) = mock.dirs.lock() {
        d.insert(PathBuf::from("/host/sub"));
    }

    let mut h = SyscallHarness::new();
    let budget = Arc::clone(&h.kernel.budget);
    h.kernel.vfs = Vfs::with_host_fs(&BaseImage::new(), budget, mock);
    h.kernel.vfs.add_bind_mount("/", PathBuf::from("/host"), false);

    let root_file = h.alloc_cstr("/hello.txt");
    let proc_stat = h.alloc_cstr("/proc/self/stat");
    let escaped_proc = h.alloc_cstr("/sub/../proc/self/stat");
    let dev_null = h.alloc_cstr("/dev/null");
    let buf = h.alloc(128);

    let SyscallOutcome::Done(rfd) = h.call(|c| sys_openat(c, AT_FDCWD, root_file, O_RDONLY, 0)) else {
        panic!("root file open");
    };
    assert_eq!(h.call(|c| sys_read(c, i32::try_from(rfd).unwrap_or(-1), buf, 32)), SyscallOutcome::ok(12));
    assert_eq!(h.mem.read_bytes(buf, 12), Ok(b"ROOT_BIND_OK".to_vec()));

    let SyscallOutcome::Done(pfd) = h.call(|c| sys_openat(c, AT_FDCWD, proc_stat, O_RDONLY, 0)) else {
        panic!("/proc/self/stat open");
    };
    assert!(matches!(h.call(|c| sys_read(c, i32::try_from(pfd).unwrap_or(-1), buf, 64)), SyscallOutcome::Done(n) if n > 0));

    let SyscallOutcome::Done(epfd) = h.call(|c| sys_openat(c, AT_FDCWD, escaped_proc, O_RDONLY, 0)) else {
        panic!("/sub/../proc/self/stat open");
    };
    assert!(matches!(h.call(|c| sys_read(c, i32::try_from(epfd).unwrap_or(-1), buf, 64)), SyscallOutcome::Done(n) if n > 0));

    let SyscallOutcome::Done(nfd) = h.call(|c| sys_openat(c, AT_FDCWD, dev_null, O_RDWR, 0)) else {
        panic!("/dev/null open");
    };
    assert_eq!(h.call(|c| sys_write(c, i32::try_from(nfd).unwrap_or(-1), buf, 8)), SyscallOutcome::ok(8));
    assert_eq!(h.call(|c| sys_read(c, i32::try_from(nfd).unwrap_or(-1), buf, 8)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_unlinkat(c, AT_FDCWD, dev_null, 0)), SyscallOutcome::err(Errno::Eperm));
}

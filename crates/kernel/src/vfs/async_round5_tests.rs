//! Regression tests for Round 5 VFS bind security, mount boundaries, ancestors, and `readdir`:
//! - R5-H1: `symlinkat` escape containment (`EACCES`) + `BindTable` `ns_lock` TOCTOU serialization.
//! - R5-H2: Post-plan `BindTable` ops enforce nested `:ro` mounts (`EROFS`) & `/proc`/`/dev` (`EACCES`).
//! - R5-M1: Missing intermediate nested-mount ancestors synthesize dirs, populate `readdir`, block `rmdir`.
//! - R5-M5: `sys_getdents64` enforces `MemoryBudget` (`ENOMEM` at 0 free, paged streaming under tight cap).

#![forbid(unsafe_code)]
#![allow(clippy::panic)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    AT_FDCWD, AT_REMOVEDIR, O_APPEND, O_DIRECTORY, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY, S_IFDIR,
    S_IFMT, SEEK_CUR,
};

use super::async_round2_tests::{Gate, Round2MockFs, run_async_tid};
use super::{BaseImage, HostEntryKind, HostFile, HostFs, HostMetadata, StdHostFs, Vfs};
use crate::budget::MemoryBudget;
use crate::mem::GuestMem;
use crate::syscall::SyscallHarness;
use crate::syscall::fs::{
    sys_getdents64, sys_mkdirat, sys_openat, sys_symlinkat, sys_unlinkat,
};
use crate::syscall::io::{sys_lseek, sys_write};
use crate::syscall::seam::SyscallOutcome;

#[tokio::test]
async fn bind_toctou_symlink_swap_blocked_by_ns_lock_and_std_host_fs_nofollow() {
    let mock = Round2MockFs::new();
    mock.put_file("/host/ok.txt", b"SAFE_DATA");
    if let Ok(mut d) = mock.dirs.lock() {
        d.insert(PathBuf::from("/host/sub"));
    }

    let mut h = SyscallHarness::new();
    let budget = Arc::clone(&h.kernel.budget);
    h.kernel.vfs = Vfs::with_host_fs(&BaseImage::new(), budget, Arc::clone(&mock) as _);
    h.kernel
        .vfs
        .add_bind_mount("/mnt", PathBuf::from("/host"), false);

    let t_abs = h.alloc_cstr("/etc/passwd");
    let l_abs = h.alloc_cstr("/mnt/abs_sym");
    let t_rel_bad = h.alloc_cstr("../../etc/passwd");
    let l_rel_bad = h.alloc_cstr("/mnt/sub/rel_bad");
    let t_rel_ok = h.alloc_cstr("../ok.txt");
    let l_rel_ok = h.alloc_cstr("/mnt/sub/rel_ok");

    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| sys_symlinkat(c, t_abs, AT_FDCWD, l_abs)).await,
        SyscallOutcome::ok(0)
    );
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| sys_symlinkat(c, t_rel_bad, AT_FDCWD, l_rel_bad)).await,
        SyscallOutcome::ok(0)
    );
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| sys_symlinkat(c, t_rel_ok, AT_FDCWD, l_rel_ok)).await,
        SyscallOutcome::ok(0)
    );
    // Dereferencing escaping symlinks via `openat` or post-plan `BindTable` ops must fail `EACCES`!
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, l_abs, O_RDONLY, 0)).await,
        SyscallOutcome::err(Errno::Eacces)
    );
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, l_rel_bad, O_RDONLY, 0)).await,
        SyscallOutcome::err(Errno::Eacces)
    );

    // R5-H1 TOCTOU test: while `read_path_at_budgeted("/mnt/ok.txt")` is in flight inside `read_gate`,
    // a racing namespace mutation (`unlink_path` / `rename_paths`) blocks on `ns_lock.write()`!
    let gate = Gate::new();
    if let Ok(mut rg) = mock.read_gate.lock() {
        *rg = Some(Arc::clone(&gate));
    }
    let Some(binds) = h.kernel.vfs.bind_snapshot() else {
        panic!("expected bind snapshot");
    };
    let binds_r = binds.clone();
    let reader = std::thread::spawn(move || binds_r.read_path_at_budgeted("/mnt/ok.txt", 0, 16));
    while !gate.entered.load(Ordering::Acquire) {
        std::thread::sleep(Duration::from_millis(1));
    }
    let writer_done = Arc::new(AtomicBool::new(false));
    let wd_clone = Arc::clone(&writer_done);
    let binds_w = binds.clone();
    let writer = std::thread::spawn(move || {
        let res = binds_w.unlink_path("/mnt/ok.txt", false);
        wd_clone.store(true, Ordering::Release);
        res
    });
    std::thread::sleep(Duration::from_millis(15));
    assert!(
        !writer_done.load(Ordering::Acquire),
        "namespace mutation must wait on ns_lock while read_path_at_budgeted is in flight"
    );
    gate.release();
    let r_out = reader.join().ok().and_then(Result::ok).map(|(b, _)| b);
    assert_eq!(r_out.as_deref(), Some(b"SAFE_DATA".as_slice()));
    assert_eq!(writer.join().ok(), Some(Ok(())));
    assert_eq!(binds.write_path_at("/mnt/abs_sym", 0, b"X", false, 4096), Err(Errno::Eacces));
}

#[test]
fn bind_post_plan_ops_enforce_nested_ro_and_proc_dev_boundaries() {
    let mock = Round2MockFs::new();
    mock.put_file("/host/outer/ro/shadowed", b"OUTER_SHADOW");
    mock.put_file("/host/inner/shadowed", b"INNER_RO");
    mock.put_file("/host/root/proc/version", b"FAKE_HOST_PROC");
    if let Ok(mut d) = mock.dirs.lock() {
        d.insert(PathBuf::from("/host/outer"));
        d.insert(PathBuf::from("/host/outer/ro"));
        d.insert(PathBuf::from("/host/inner"));
        d.insert(PathBuf::from("/host/root"));
        d.insert(PathBuf::from("/host/root/proc"));
    }
    if let Ok(mut s) = mock.symlinks.lock() {
        s.insert(PathBuf::from("/host/outer/work"), PathBuf::from("ro/shadowed"));
        s.insert(PathBuf::from("/host/root/evil_proc"), PathBuf::from("proc/version"));
        s.insert(PathBuf::from("/host/root/evil_dev"), PathBuf::from("dev/null"));
    }

    let mut vfs = Vfs::with_host_fs(&BaseImage::new(), MemoryBudget::new(4 << 20), mock.clone());
    vfs.add_bind_mount("/mnt", PathBuf::from("/host/outer"), false);
    vfs.add_bind_mount("/mnt/ro", PathBuf::from("/host/inner"), true);
    let Some(binds) = vfs.bind_snapshot() else {
        panic!("expected binds");
    };
    assert_eq!(binds.write_path_at("/mnt/work", 0, b"PWN", false, 1 << 20), Err(Errno::Erofs));
    assert_eq!(
        binds.open_resolved("/mnt/work".to_string(), O_WRONLY | O_TRUNC, 0o644).err(),
        Some(Errno::Erofs)
    );
    assert_eq!(binds.truncate_path("/mnt/work", 0), Err(Errno::Erofs));
    assert_eq!(mock.get_file("/host/outer/ro/shadowed").as_deref(), Some(b"OUTER_SHADOW".as_slice()));
    assert_eq!(mock.get_file("/host/inner/shadowed").as_deref(), Some(b"INNER_RO".as_slice()));

    let mut root_vfs = Vfs::with_host_fs(&BaseImage::new(), MemoryBudget::new(4 << 20), mock.clone());
    root_vfs.add_bind_mount("/", PathBuf::from("/host/root"), false);
    let Some(root_binds) = root_vfs.bind_snapshot() else {
        panic!("expected root binds");
    };
    assert_eq!(root_binds.write_path_at("/evil_proc", 0, b"X", false, 1 << 20), Err(Errno::Eacces));
    assert_eq!(root_binds.write_path_at("/evil_dev", 0, b"X", false, 1 << 20), Err(Errno::Eacces));
    assert_eq!(mock.get_file("/host/root/proc/version").as_deref(), Some(b"FAKE_HOST_PROC".as_slice()));
}

#[tokio::test]
async fn missing_nested_mount_ancestors_synthesize_dirs_readdir_and_block_rmdir() {
    let mock = Round2MockFs::new();
    mock.put_file("/host/inner/leaf.txt", b"NESTED_OK");
    if let Ok(mut d) = mock.dirs.lock() {
        d.insert(PathBuf::from("/host/outer"));
        d.insert(PathBuf::from("/host/inner"));
    }

    let mut h = SyscallHarness::new();
    let budget = Arc::clone(&h.kernel.budget);
    h.kernel.vfs = Vfs::with_host_fs(&BaseImage::new(), budget, mock);
    h.kernel
        .vfs
        .add_bind_mount("/mnt", PathBuf::from("/host/outer"), false);
    h.kernel
        .vfs
        .add_bind_mount("/mnt/a/b", PathBuf::from("/host/inner"), true);

    let view = h.kernel.build_proc_view();
    assert_eq!(h.kernel.vfs.stat("/mnt/a", &view).map(|s| s.mode & S_IFMT), Ok(S_IFDIR));
    let mnt_names: Vec<String> = h
        .kernel
        .vfs
        .readdir("/mnt", &view)
        .unwrap_or_default()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert!(mnt_names.iter().any(|n| n == "a"));
    let a_names: Vec<String> = h
        .kernel
        .vfs
        .readdir("/mnt/a", &view)
        .unwrap_or_default()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert!(a_names.iter().any(|n| n == "b"));

    let p_a = h.alloc_cstr("/mnt/a");
    let p_leaf = h.alloc_cstr("/mnt/a/b/leaf.txt");
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| sys_mkdirat(c, AT_FDCWD, p_a, 0o755)).await,
        SyscallOutcome::err(Errno::Eexist)
    );
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| sys_unlinkat(c, AT_FDCWD, p_a, AT_REMOVEDIR)).await,
        SyscallOutcome::err(Errno::Eperm)
    );
    let SyscallOutcome::Done(dir_fd) =
        run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, p_a, O_RDONLY | O_DIRECTORY, 0)).await
    else {
        panic!("open /mnt/a dir");
    };
    let dir_buf = h.alloc(512);
    let SyscallOutcome::Done(nbytes) = run_async_tid(&mut h, 1, 1, |c| {
        sys_getdents64(c, i32::try_from(dir_fd).unwrap_or(-1), dir_buf, 512)
    })
    .await
    else {
        panic!("getdents64 /mnt/a");
    };
    assert!(nbytes > 0);
    let SyscallOutcome::Done(leaf_fd) =
        run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, p_leaf, O_RDONLY, 0)).await
    else {
        panic!("open /mnt/a/b/leaf.txt");
    };
    assert!(leaf_fd >= 3);
}

#[tokio::test]
async fn bind_getdents64_enforces_memory_budget_and_streams_under_tight_cap() {
    let dir = std::env::temp_dir().join(format!("wasmos-r5-readdir-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(std::fs::create_dir_all(&dir).is_ok());
    for i in 0..60_u32 {
        assert!(std::fs::write(dir.join(format!("entry_{i:03}.txt")), b"x").is_ok());
    }

    let tight_budget = MemoryBudget::new(512);
    let mut h = SyscallHarness::new();
    h.kernel.budget = Arc::clone(&tight_budget);
    h.kernel.vfs = Vfs::from_base_image(&BaseImage::new(), Arc::clone(&tight_budget));
    h.kernel.vfs.add_bind_mount("/mnt", dir.clone(), true);

    let p_mnt = h.alloc_cstr("/mnt");
    let SyscallOutcome::Done(fd) =
        run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, p_mnt, O_RDONLY | O_DIRECTORY, 0)).await
    else {
        panic!("open /mnt");
    };
    let fd_i = i32::try_from(fd).unwrap_or(-1);
    let buf = h.alloc(4096);

    let full_guard = tight_budget.try_reserve(512).ok();
    assert!(full_guard.is_some());
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| sys_getdents64(c, fd_i, buf, 4096)).await,
        SyscallOutcome::err(Errno::Enomem)
    );
    drop(full_guard);

    let mut seen = BTreeSet::new();
    loop {
        let SyscallOutcome::Done(n) =
            run_async_tid(&mut h, 1, 1, |c| sys_getdents64(c, fd_i, buf, 4096)).await
        else {
            panic!("expected getdents64 page");
        };
        assert_eq!(tight_budget.used(), 0);
        if n == 0 {
            break;
        }
        let bytes = h.mem.read_bytes(buf, u64::try_from(n).unwrap_or(0)).unwrap_or_default();
        let mut off = 0_usize;
        while off.saturating_add(19) <= bytes.len() {
            let rl = u16::from_le_bytes([
                bytes.get(off.saturating_add(16)).copied().unwrap_or(0),
                bytes.get(off.saturating_add(17)).copied().unwrap_or(0),
            ]);
            let step = usize::from(rl);
            if step == 0 {
                break;
            }
            let name_slice = bytes.get(off.saturating_add(19)..off.saturating_add(step)).unwrap_or(&[]);
            let nul = name_slice.iter().position(|&b| b == 0).unwrap_or(name_slice.len());
            let name = String::from_utf8_lossy(name_slice.get(..nul).unwrap_or(&[])).into_owned();
            assert!(seen.insert(name), "duplicate dirent emitted across pages");
            off = off.saturating_add(step);
        }
    }
    assert_eq!(seen.len(), 62);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn per_mount_ns_lock_isolates_unrelated_mounts_and_self_rename_checks_exists_and_ro() {
    let mock = Round2MockFs::new();
    mock.put_file("/host1/slow.txt", b"SLOW_M1");
    mock.put_file("/host2/other.txt", b"FAST_M2");
    mock.put_file("/host_ro/fixed.txt", b"RO_DATA");
    if let Ok(mut d) = mock.dirs.lock() {
        d.insert(PathBuf::from("/host1"));
        d.insert(PathBuf::from("/host2"));
        d.insert(PathBuf::from("/host_ro"));
    }

    let mut vfs = Vfs::with_host_fs(&BaseImage::new(), MemoryBudget::new(8 << 20), Arc::clone(&mock) as _);
    vfs.add_bind_mount("/mnt1", PathBuf::from("/host1"), false);
    vfs.add_bind_mount("/mnt2", PathBuf::from("/host2"), false);
    vfs.add_bind_mount("/mnt_ro", PathBuf::from("/host_ro"), true);
    let Some(binds) = vfs.bind_snapshot() else {
        panic!("expected bind snapshot");
    };

    // Finding 5: `rename_paths` on `old_norm == new_norm` enforces ENOENT and EROFS.
    assert_eq!(binds.rename_paths("/mnt1/missing", "/mnt1/missing"), Err(Errno::Enoent));
    assert_eq!(binds.rename_paths("/mnt_ro/fixed.txt", "/mnt_ro/fixed.txt"), Err(Errno::Erofs));
    assert_eq!(binds.rename_paths("/mnt1/slow.txt", "/mnt1/slow.txt"), Ok(()));

    // Finding 4: slow read on `/mnt1` must NOT block mutations on unrelated `/mnt2`.
    let gate = Gate::new();
    if let Ok(mut rg) = mock.read_gate.lock() {
        *rg = Some(Arc::clone(&gate));
    }
    let binds_r = binds.clone();
    let reader = std::thread::spawn(move || binds_r.read_path_at_budgeted("/mnt1/slow.txt", 0, 16));
    while !gate.entered.load(Ordering::Acquire) {
        std::thread::sleep(Duration::from_millis(1));
    }
    let m2_done = Arc::new(AtomicBool::new(false));
    let m2_flag = Arc::clone(&m2_done);
    let binds_m2 = binds.clone();
    let writer_m2 = std::thread::spawn(move || {
        let r = binds_m2.unlink_path("/mnt2/other.txt", false);
        m2_flag.store(true, Ordering::Release);
        r
    });
    assert_eq!(writer_m2.join().ok(), Some(Ok(())));
    assert!(m2_done.load(Ordering::Acquire), "mutation on unrelated /mnt2 stalled behind /mnt1 read");
    gate.release();
    assert!(reader.join().ok().and_then(Result::ok).is_some());
}

struct GatedHostFile {
    inner: Box<dyn HostFile>,
    gate: Arc<Gate>,
}

impl HostFile for GatedHostFile {
    fn metadata(&self) -> Result<HostMetadata, Errno> { self.inner.metadata() }
    fn read_all(&mut self, max_bytes: u64) -> Result<Vec<u8>, Errno> {
        self.gate.wait_and_mark();
        self.inner.read_all(max_bytes)
    }
    fn read_at(&mut self, offset: u64, max_len: usize) -> Result<Vec<u8>, Errno> {
        self.gate.wait_and_mark();
        self.inner.read_at(offset, max_len)
    }
    fn write_at(
        &mut self,
        offset: u64,
        data: &[u8],
        append: bool,
        max_end: u64,
    ) -> Result<(usize, u64), Errno> {
        self.inner.write_at(offset, data, append, max_end)
    }
}

struct GatedOpenFs {
    gate: Arc<Gate>,
}

impl HostFs for GatedOpenFs {
    fn canonicalize(&self, p: &Path) -> Result<PathBuf, Errno> { StdHostFs.canonicalize(p) }
    fn symlink_metadata(&self, p: &Path) -> Result<HostMetadata, Errno> { StdHostFs.symlink_metadata(p) }
    fn read_all(&self, p: &Path, m: u64) -> Result<Vec<u8>, Errno> { StdHostFs.read_all(p, m) }
    fn read_at(&self, p: &Path, o: u64, m: usize) -> Result<Vec<u8>, Errno> { StdHostFs.read_at(p, o, m) }
    fn create_empty(&self, p: &Path) -> Result<(), Errno> { StdHostFs.create_empty(p) }
    fn write_at(&self, p: &Path, o: u64, d: &[u8], a: bool, m: u64) -> Result<(usize, u64), Errno> {
        StdHostFs.write_at(p, o, d, a, m)
    }
    fn truncate(&self, p: &Path, l: u64) -> Result<(), Errno> { StdHostFs.truncate(p, l) }
    fn mkdir(&self, p: &Path, m: u32) -> Result<(), Errno> { StdHostFs.mkdir(p, m) }
    fn create_file(&self, p: &Path, m: u32) -> Result<(), Errno> { StdHostFs.create_file(p, m) }
    fn set_mode(&self, p: &Path, m: u32) -> Result<(), Errno> { StdHostFs.set_mode(p, m) }
    fn unlink(&self, p: &Path, r: bool) -> Result<(), Errno> { StdHostFs.unlink(p, r) }
    fn rename(&self, f: &Path, t: &Path) -> Result<(), Errno> { StdHostFs.rename(f, t) }
    fn hard_link(&self, s: &Path, d: &Path) -> Result<(), Errno> { StdHostFs.hard_link(s, d) }
    fn symlink(&self, t: &str, l: &Path) -> Result<(), Errno> { StdHostFs.symlink(t, l) }
    fn readlink(&self, p: &Path) -> Result<PathBuf, Errno> { StdHostFs.readlink(p) }
    fn readdir(&self, p: &Path) -> Result<Vec<(String, HostEntryKind)>, Errno> { StdHostFs.readdir(p) }
    fn open_read(&self, p: &Path) -> Result<Option<Box<dyn HostFile>>, Errno> {
        Ok(StdHostFs
            .open_read(p)?
            .map(|inner| Box::new(GatedHostFile { inner, gate: Arc::clone(&self.gate) }) as Box<dyn HostFile>))
    }
    fn open_write(&self, p: &Path, a: bool) -> Result<Option<Box<dyn HostFile>>, Errno> {
        StdHostFs.open_write(p, a)
    }
}

#[test]
fn same_mount_ns_lock_dropped_before_blocking_host_file_read() {
    let dir = std::env::temp_dir().join(format!("wasmos-r8-nsdrop-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(std::fs::create_dir_all(&dir).is_ok());
    assert!(std::fs::write(dir.join("slow.txt"), b"SLOW_DATA").is_ok());
    assert!(std::fs::write(dir.join("other.txt"), b"OTHER").is_ok());

    let gate = Gate::new();
    let mut vfs = Vfs::with_host_fs(
        &BaseImage::new(),
        MemoryBudget::new(8 << 20),
        Arc::new(GatedOpenFs { gate: Arc::clone(&gate) }),
    );
    vfs.add_bind_mount("/mnt", dir.clone(), false);
    let Some(binds) = vfs.bind_snapshot() else {
        panic!("expected bind snapshot");
    };
    let binds_r = binds.clone();
    let reader = std::thread::spawn(move || binds_r.read_path_at_budgeted("/mnt/slow.txt", 0, 16));
    while !gate.entered.load(Ordering::Acquire) {
        std::thread::sleep(Duration::from_millis(1));
    }
    // Same-mount mutation must NOT stall behind a blocked `HostFile::read_at`!
    assert_eq!(binds.unlink_path("/mnt/other.txt", false), Ok(()));
    assert_eq!(binds.mkdir_path("/mnt/sub", 0o755), Ok(()));
    gate.release();
    let r_out = reader.join().ok().and_then(Result::ok).map(|(b, _)| b);
    assert_eq!(r_out.as_deref(), Some(b"SLOW_DATA".as_slice()));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn zero_byte_append_write_preserves_eof_and_readdir_page_caps_byte_budget() {
    let dir = std::env::temp_dir().join(format!("wasmos-r8-append-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(std::fs::create_dir_all(&dir).is_ok());
    let log_path = dir.join("log.txt");
    assert!(std::fs::write(&log_path, b"hello").is_ok());
    for i in 0..4_u32 {
        let long_name = format!("{}_{i:02}.txt", "a".repeat(96));
        assert!(std::fs::write(dir.join(long_name), b"x").is_ok());
    }

    // R8-M2 direct check: 0-byte O_APPEND write must report EOF (5), not 0.
    assert_eq!(StdHostFs.write_at(&log_path, 0, &[], true, 1 << 20), Ok((0, 5)));

    // R8-M2 syscall check: `write(fd, buf, 0)` on O_APPEND preserves `ofd.offset == 5`.
    let mut h = SyscallHarness::new();
    let budget = Arc::clone(&h.kernel.budget);
    h.kernel.vfs = Vfs::from_base_image(&BaseImage::new(), budget);
    h.kernel.vfs.add_bind_mount("/mnt", dir.clone(), false);
    let p_log = h.alloc_cstr("/mnt/log.txt");
    let SyscallOutcome::Done(fd) =
        run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, p_log, O_RDWR | O_APPEND, 0)).await
    else {
        panic!("open /mnt/log.txt");
    };
    let fd_i = i32::try_from(fd).unwrap_or(-1);
    let buf = h.alloc(16);
    assert_eq!(run_async_tid(&mut h, 1, 1, |c| sys_write(c, fd_i, buf, 0)).await, SyscallOutcome::ok(0));
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| sys_lseek(c, fd_i, 0, i32::from(SEEK_CUR))).await,
        SyscallOutcome::ok(5)
    );

    // R8-L2 check: `StdHostFs::readdir_page` enforces `max_budget_bytes` before buffering huge pages.
    let (page, truncated) = StdHostFs
        .readdir_page(&dir, &BTreeSet::new(), 0, 64, 180, 32)
        .unwrap_or_else(|e| panic!("readdir_page failed: {e:?}"));
    assert!(truncated, "expected readdir_page to stop on byte budget");
    assert!(page.len() <= 2, "expected small page under 180-byte budget, got {}", page.len());
    let _ = std::fs::remove_dir_all(&dir);
}

//! Regression tests for Round 5 VFS bind security, mount boundaries, ancestors, and `readdir`:
//! - R5-H1: `symlinkat` escape containment (`EACCES`) + `BindTable` `ns_lock` TOCTOU serialization
//!   of a path walk against a change of names.
//! - R5-H2: Post-plan `BindTable` ops enforce nested `:ro` mounts (`EROFS`) & `/proc`/`/dev` (`EACCES`).
//! - R5-M1: Missing intermediate nested-mount ancestors synthesize dirs, populate `readdir`, block `rmdir`.
//! - R5-M5: `sys_getdents64` enforces `MemoryBudget` (`ENOMEM` at 0 free, paged streaming under tight cap).
//! - R8: the `ns_lock` is per mount and is not held across a read of an open host file; a
//!   0-byte `O_APPEND` write reports the end of the file; a listing page stops at the budget.

#![forbid(unsafe_code)]
#![allow(clippy::panic)]

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    AT_FDCWD, AT_REMOVEDIR, O_APPEND, O_DIRECTORY, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY, S_IFDIR,
    S_IFMT, SEEK_CUR,
};

use super::async_round2_tests::{mount, round_host, run_async_tid};
use super::{BaseImage, BindTable, HostAccess, HostDir, HostOp, HostProbe, MemHostFs, Vfs};
use crate::budget::MemoryBudget;
use crate::charge::{FD_BYTES, OPEN_FILE_BYTES, str_bytes};
use crate::mem::GuestMem;
use crate::syscall::SyscallHarness;
use crate::syscall::fs::{
    sys_getdents64, sys_mkdirat, sys_openat, sys_symlinkat, sys_unlinkat,
};
use crate::syscall::io::{sys_lseek, sys_read, sys_write};
use crate::syscall::seam::SyscallOutcome;

/// The directory `path` of `probe`, probed, to mount.
fn probed(probe: &Arc<HostProbe>, path: &str) -> Arc<dyn HostDir> {
    probe.dir(path).unwrap_or_else(|e| panic!("no host directory {path}: {e:?}"))
}

#[tokio::test]
async fn bind_toctou_symlink_swap_blocked_by_ns_lock_and_symlinks_never_followed_out() {
    let mock = round_host();
    assert_eq!(mock.fs().write("host/ok.txt", b"SAFE_DATA"), Ok(()));
    assert_eq!(mock.fs().mkdir_all("host/sub"), Ok(()));

    let mut h = SyscallHarness::new();
    mount(&mut h, &mock, "/mnt", "host", false);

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
    assert_eq!(mock.fs().read_link("host/abs_sym").as_deref(), Some("/etc/passwd"));
    assert_eq!(mock.fs().read_link("host/sub/rel_bad").as_deref(), Some("../../etc/passwd"));
    assert_eq!(mock.fs().read_link("host/sub/rel_ok").as_deref(), Some("../ok.txt"));
    // An absolute host symlink resolves as a guest path (`/etc/passwd` does not exist -> `ENOENT`),
    // while a relative escape above the mount root fails `EACCES`.
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, l_abs, O_RDONLY, 0)).await,
        SyscallOutcome::err(Errno::Enoent)
    );
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, l_rel_bad, O_RDONLY, 0)).await,
        SyscallOutcome::err(Errno::Eacces)
    );

    // R5-H1 TOCTOU test: while `read_path_at_budgeted("/mnt/ok.txt")` is between walking the
    // path and opening what the walk found, a racing namespace mutation (`unlink_path` /
    // `rename_paths`) blocks on `ns_lock.write()`!
    let gate = mock.hold(|op, path| matches!(op, HostOp::OpenFile(_)) && path == "host/ok.txt");
    let Some(binds) = h.kernel.vfs.bind_snapshot() else {
        panic!("expected bind snapshot");
    };
    let binds_r = binds.clone();
    let reader = std::thread::spawn(move || binds_r.read_path_at_budgeted("/mnt/ok.txt", 0, 16));
    while !gate.entered() {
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
        "namespace mutation must wait on ns_lock while the walk of read_path_at_budgeted is in flight"
    );
    assert!(mock.fs().exists("host/ok.txt"));
    gate.release();
    // The reader opened the file the walk found; the unlink that waited takes only its name.
    let r_out = reader.join().ok().and_then(Result::ok).map(|(b, _)| b);
    assert_eq!(r_out.as_deref(), Some(b"SAFE_DATA".as_slice()));
    assert_eq!(writer.join().ok(), Some(Ok(())));
    assert!(!mock.fs().exists("host/ok.txt"));
    assert_eq!(binds.write_path_at("/mnt/abs_sym", 0, b"X", false, 4096), Err(Errno::Eacces));
}

#[test]
fn bind_post_plan_ops_enforce_nested_ro_and_proc_dev_boundaries() {
    let mock = round_host();
    assert_eq!(mock.fs().write("host/outer/ro/shadowed", b"OUTER_SHADOW"), Ok(()));
    assert_eq!(mock.fs().write("host/inner/shadowed", b"INNER_RO"), Ok(()));
    assert_eq!(mock.fs().write("host/root/proc/version", b"FAKE_HOST_PROC"), Ok(()));
    assert_eq!(mock.fs().symlink("ro/shadowed", "host/outer/work"), Ok(()));
    assert_eq!(mock.fs().symlink("proc/version", "host/root/evil_proc"), Ok(()));
    assert_eq!(mock.fs().symlink("dev/null", "host/root/evil_dev"), Ok(()));

    let mut vfs = Vfs::from_base_image(&BaseImage::new(), MemoryBudget::new(4 << 20));
    vfs.add_bind_dir("/mnt", probed(&mock, "host/outer"), false);
    vfs.add_bind_dir("/mnt/ro", probed(&mock, "host/inner"), true);
    let Some(binds) = vfs.bind_snapshot() else {
        panic!("expected binds");
    };
    assert_eq!(binds.write_path_at("/mnt/work", 0, b"PWN", false, 1 << 20), Err(Errno::Erofs));
    assert_eq!(
        binds.open_resolved("/mnt/work".to_string(), O_WRONLY | O_TRUNC, 0o644).err(),
        Some(Errno::Erofs)
    );
    assert_eq!(binds.truncate_path("/mnt/work", 0), Err(Errno::Erofs));
    assert_eq!(mock.fs().read("host/outer/ro/shadowed").as_deref(), Some(b"OUTER_SHADOW".as_slice()));
    assert_eq!(mock.fs().read("host/inner/shadowed").as_deref(), Some(b"INNER_RO".as_slice()));
    assert_eq!(mock.count(|op, _| op.is_write() || matches!(op, HostOp::SetLen(_))), 0);

    let mut root_vfs = Vfs::from_base_image(&BaseImage::new(), MemoryBudget::new(4 << 20));
    root_vfs.add_bind_dir("/", probed(&mock, "host/root"), false);
    let Some(root_binds) = root_vfs.bind_snapshot() else {
        panic!("expected root binds");
    };
    assert_eq!(root_binds.write_path_at("/evil_proc", 0, b"X", false, 1 << 20), Err(Errno::Eacces));
    assert_eq!(root_binds.write_path_at("/evil_dev", 0, b"X", false, 1 << 20), Err(Errno::Eacces));
    assert_eq!(mock.fs().read("host/root/proc/version").as_deref(), Some(b"FAKE_HOST_PROC".as_slice()));
    assert_eq!(mock.count(|op, _| op.is_write()), 0);
}

#[tokio::test]
async fn missing_nested_mount_ancestors_synthesize_dirs_readdir_and_block_rmdir() {
    let mock = round_host();
    assert_eq!(mock.fs().write("host/inner/leaf.txt", b"NESTED_OK"), Ok(()));
    assert_eq!(mock.fs().mkdir_all("host/outer"), Ok(()));

    let mut h = SyscallHarness::new();
    mount(&mut h, &mock, "/mnt", "host/outer", false);
    mount(&mut h, &mock, "/mnt/a/b", "host/inner", true);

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
    assert!(!mock.fs().exists("host/outer/a"), "the made-up ancestor is not created on the host");
}

#[tokio::test]
async fn bind_getdents64_enforces_memory_budget_and_streams_under_tight_cap() {
    let host = MemHostFs::new();
    for i in 0..60_u32 {
        assert_eq!(host.write(&format!("entry_{i:03}.txt"), b"x"), Ok(()));
    }

    // Room for the open directory's description and 512 bytes more.
    let dir = OPEN_FILE_BYTES + FD_BYTES + str_bytes("/mnt");
    let tight_budget = MemoryBudget::new(dir + 512);
    let mut h = SyscallHarness::new();
    h.kernel.budget = Arc::clone(&tight_budget);
    h.kernel.vfs = Vfs::from_base_image(&BaseImage::new(), Arc::clone(&tight_budget));
    h.kernel.vfs.add_bind_dir("/mnt", host.root(), true);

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
        assert_eq!(tight_budget.used(), dir, "a page read leaves nothing charged");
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
}

#[test]
fn per_mount_ns_lock_isolates_unrelated_mounts_and_self_rename_checks_exists_and_ro() {
    let mock = HostProbe::new();
    assert_eq!(mock.fs().write("host1/slow.txt", b"SLOW_M1"), Ok(()));
    assert_eq!(mock.fs().write("host2/other.txt", b"FAST_M2"), Ok(()));
    assert_eq!(mock.fs().write("host_ro/fixed.txt", b"RO_DATA"), Ok(()));

    let mut vfs = Vfs::from_base_image(&BaseImage::new(), MemoryBudget::new(8 << 20));
    vfs.add_bind_dir("/mnt1", probed(&mock, "host1"), false);
    vfs.add_bind_dir("/mnt2", probed(&mock, "host2"), false);
    vfs.add_bind_dir("/mnt_ro", probed(&mock, "host_ro"), true);
    let Some(binds) = vfs.bind_snapshot() else {
        panic!("expected bind snapshot");
    };

    // Finding 5: `rename_paths` on `old_norm == new_norm` enforces ENOENT and EROFS.
    assert_eq!(binds.rename_paths("/mnt1/missing", "/mnt1/missing"), Err(Errno::Enoent));
    assert_eq!(binds.rename_paths("/mnt_ro/fixed.txt", "/mnt_ro/fixed.txt"), Err(Errno::Erofs));
    assert_eq!(binds.rename_paths("/mnt1/slow.txt", "/mnt1/slow.txt"), Ok(()));

    // Finding 4: a slow host under `/mnt1`, held up while the walk has `/mnt1`'s `ns_lock`, must
    // NOT block mutations on unrelated `/mnt2`.
    let gate = mock.hold(|_, path| path == "host1/slow.txt");
    let binds_r = binds.clone();
    let reader = std::thread::spawn(move || binds_r.read_path_at_budgeted("/mnt1/slow.txt", 0, 16));
    while !gate.entered() {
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
    assert!(!mock.fs().exists("host2/other.txt"));
    gate.release();
    let r_out = reader.join().ok().and_then(Result::ok).map(|(b, _)| b);
    assert_eq!(r_out.as_deref(), Some(b"SLOW_M1".as_slice()));
}

#[test]
fn same_mount_ns_lock_dropped_before_blocking_host_file_read() {
    let mock = HostProbe::new();
    assert_eq!(mock.fs().write("slow.txt", b"SLOW_DATA"), Ok(()));
    assert_eq!(mock.fs().write("other.txt", b"OTHER"), Ok(()));

    let gate = mock.hold(|op, _| op.is_read());
    let mut vfs = Vfs::from_base_image(&BaseImage::new(), MemoryBudget::new(8 << 20));
    vfs.add_bind_dir("/mnt", mock.root(), false);
    let Some(binds) = vfs.bind_snapshot() else {
        panic!("expected bind snapshot");
    };
    let binds_r = binds.clone();
    let reader = std::thread::spawn(move || binds_r.read_path_at_budgeted("/mnt/slow.txt", 0, 16));
    while !gate.entered() {
        std::thread::sleep(Duration::from_millis(1));
    }
    // Same-mount mutation must NOT stall behind a blocked `HostFile::read_at`!
    assert_eq!(binds.unlink_path("/mnt/other.txt", false), Ok(()));
    assert_eq!(binds.mkdir_path("/mnt/sub", 0o755), Ok(()));
    assert_eq!(mock.fs().list(""), ["slow.txt", "sub"]);
    gate.release();
    let r_out = reader.join().ok().and_then(Result::ok).map(|(b, _)| b);
    assert_eq!(r_out.as_deref(), Some(b"SLOW_DATA".as_slice()));
}

#[tokio::test]
async fn zero_byte_append_write_preserves_eof_and_readdir_page_caps_byte_budget() {
    let host = MemHostFs::new();
    assert_eq!(host.write("log.txt", b"hello"), Ok(()));
    let long_names: Vec<String> =
        (0..4_u32).map(|i| format!("{}_{i:02}.txt", "a".repeat(96))).collect();
    for name in &long_names {
        assert_eq!(host.write(name, b"x"), Ok(()));
    }

    // R8-M2 direct check: 0-byte O_APPEND write must report EOF (5), not 0.
    let Ok(log) = host.root().open_file("log.txt", HostAccess::WRITE) else {
        panic!("open log.txt on the host");
    };
    assert_eq!(BindTable::write_file_at(&*log, 0, &[], true, 1 << 20), Ok((0, 5)));

    // R8-M2 syscall check: `write(fd, buf, 0)` on O_APPEND preserves `ofd.offset == 5`.
    let mut h = SyscallHarness::new();
    h.kernel.vfs.add_bind_dir("/mnt", host.root(), false);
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
    assert_eq!(host.read("log.txt").as_deref(), Some(b"hello".as_slice()));

    // R8-L2 check: a listing page stops at the byte budget before buffering the directory.
    // An entry costs its name and 32 bytes: one long name fits 180 bytes, two do not.
    let tight = MemoryBudget::new(180);
    let mut vfs = Vfs::from_base_image(&BaseImage::new(), Arc::clone(&tight));
    vfs.add_bind_dir("/mnt", host.root(), true);
    let Some(binds) = vfs.bind_snapshot() else {
        panic!("expected bind snapshot");
    };
    // Index 2 is the first entry after `.` and `..`.
    let (page, guard) = binds
        .readdir_page_budgeted("/mnt", 2, 4096)
        .unwrap_or_else(|e| panic!("readdir_page_budgeted failed: {e:?}"));
    let names: Vec<&str> = page.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, long_names.iter().take(1).map(String::as_str).collect::<Vec<_>>());
    assert!(guard.bytes() <= 180, "page charged {} bytes", guard.bytes());
    drop(guard);
    assert_eq!(tight.used(), 0);
    // The page after it goes on from where the budget cut this one.
    let next = binds.readdir_page_budgeted("/mnt", 3, 4096).map(|(page, _)| page).unwrap_or_default();
    assert_eq!(next.first().map(|e| e.name.as_str()), long_names.get(1).map(String::as_str));
    assert_eq!(next.len(), 1);
    // The whole listing does not fit, and says so.
    assert_eq!(binds.readdir_path_budgeted("/mnt").err(), Some(Errno::Enomem));
}

#[tokio::test]
async fn absolute_host_symlink_resolves_as_guest_path_across_mounts_and_overlay() {
    let mock = round_host();
    let fs = mock.fs();
    assert_eq!(fs.write("work/f", b"hi\n"), Ok(()));
    assert_eq!(fs.write("other/g", b"from_other"), Ok(()));
    assert_eq!(fs.write("outside/secret", b"HOST_SECRET"), Ok(()));
    assert_eq!(fs.symlink("/work/f", "work/abs_same"), Ok(()));
    assert_eq!(fs.symlink("/other/g", "work/abs_other"), Ok(()));
    assert_eq!(fs.symlink("/etc/guest.txt", "work/abs_overlay"), Ok(()));
    assert_eq!(fs.symlink("/proc/self/comm", "work/abs_proc"), Ok(()));
    assert_eq!(fs.symlink("/outside/secret", "work/abs_outside"), Ok(()));
    assert_eq!(fs.symlink("/", "work/abs_root"), Ok(()));
    assert_eq!(fs.symlink("../outside/secret", "work/rel_escape"), Ok(()));

    let mut base = BaseImage::new();
    base.insert_file("/etc/guest.txt", 0o644, b"from_overlay".as_slice());

    let mut h = SyscallHarness::new();
    h.kernel.vfs = Vfs::from_base_image(&base, Arc::clone(&h.kernel.budget));
    mount(&mut h, &mock, "/work", "work", false);
    mount(&mut h, &mock, "/other", "other", true);

    let buf = h.alloc(64);
    for (path, want) in [
        ("/work/abs_same", b"hi\n".as_slice()),
        ("/work/abs_other", b"from_other".as_slice()),
        ("/work/abs_overlay", b"from_overlay".as_slice()),
        ("/work/abs_root/work/f", b"hi\n".as_slice()),
    ] {
        let p = h.alloc_cstr(path);
        let SyscallOutcome::Done(fd) =
            run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, p, O_RDONLY, 0)).await
        else {
            panic!("expected openat({path}) to succeed");
        };
        let fd_i = i32::try_from(fd).unwrap_or(-1);
        let SyscallOutcome::Done(n) =
            run_async_tid(&mut h, 1, 1, |c| sys_read(c, fd_i, buf, 64)).await
        else {
            panic!("expected read({path}) to succeed");
        };
        assert_eq!(h.mem.read_bytes(buf, u64::try_from(n).unwrap_or(0)), Ok(want.to_vec()), "{path}");
    }

    // Into `/proc`.
    let p_proc = h.alloc_cstr("/work/abs_proc");
    let SyscallOutcome::Done(pfd) =
        run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, p_proc, O_RDONLY, 0)).await
    else {
        panic!("expected openat(/work/abs_proc) to succeed");
    };
    assert!(matches!(
        run_async_tid(&mut h, 1, 1, |c| sys_read(c, i32::try_from(pfd).unwrap_or(-1), buf, 64)).await,
        SyscallOutcome::Done(n) if n > 0
    ));

    // Host `outside/secret` does not exist in guest namespace -> ENOENT, never host bytes.
    let p_out = h.alloc_cstr("/work/abs_outside");
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, p_out, O_RDONLY, 0)).await,
        SyscallOutcome::err(Errno::Enoent)
    );
    // Relative climb above mount root stays EACCES.
    let p_rel = h.alloc_cstr("/work/rel_escape");
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, p_rel, O_RDONLY, 0)).await,
        SyscallOutcome::err(Errno::Eacces)
    );
}

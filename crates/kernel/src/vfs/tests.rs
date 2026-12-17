//! The VFS as a whole: host mounts that keep the guest inside the mounted directory, the
//! memory budget on file sizes, copy-up from the base image, `/dev` and `/proc`, and the
//! binary layouts of `stat`, `statx` and directory entries.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use wasmos_abi::Errno;

use super::{
    BaseImage, CharDevice, DT_DIR, DT_REG, DirEntry, HostAccess, HostOp, KStat, MemHostFs,
    ProcEntrySnapshot, ProcView, ResolvedTarget, S_IFCHR, S_IFMT, Vfs, encode_dirent64, hooked,
};
use crate::budget::MemoryBudget;

fn empty_proc_view() -> ProcView {
    ProcView::idle(1, 64 << 20, crate::state::DEFAULT_PIDS_MAX)
}

#[test]
fn bind_mount_blocks_host_symlink_escapes_and_root_removal() {
    // The host has `mount/`, which is mounted, and `outside/` next to it, which is not.
    let host = MemHostFs::new();
    for (path, data) in [
        ("outside/secret.txt", b"TOP_SECRET".as_slice()),
        ("outside/subdir/nested.txt", b"NESTED_SECRET"),
        ("mount/inside.txt", b"INSIDE_OK"),
        ("mount/sub/child.txt", b"CHILD_OK"),
    ] {
        assert_eq!(host.write(path, data), Ok(()));
    }
    for (target, link) in [
        // Out of the mount: relative, to a directory, dangling, chained, from a
        // subdirectory, and out only to come back in by the mounted directory's host name.
        ("../outside/secret.txt", "mount/rel_escape"),
        ("../outside", "mount/dir_escape"),
        ("../outside/should_not_exist.txt", "mount/dangling_escape"),
        ("chain_hop", "mount/chain_escape"),
        ("../outside/secret.txt", "mount/chain_hop"),
        ("../../outside/secret.txt", "mount/sub/deep_escape"),
        ("../mount/inside.txt", "mount/out_and_back"),
        // Absolute targets: resolved as guest paths from `/`, never reaching host `outside/`.
        ("/outside/secret.txt", "mount/abs_escape"),
        ("/outside", "mount/abs_dir_escape"),
        ("/mnt/inside.txt", "mount/abs_in_mount"),
        ("../abs_in_mount", "mount/sub/rel_to_abs"),
        ("/mnt/abs_loop_b", "mount/abs_loop_a"),
        ("/mnt/abs_loop_a", "mount/abs_loop_b"),
        ("loop_b", "mount/loop_a"),
        ("loop_a", "mount/loop_b"),
        // Inside the mount.
        ("../inside.txt", "mount/sub/good_link"),
        ("sub", "mount/good_dir_link"),
    ] {
        assert_eq!(host.symlink(target, link), Ok(()));
    }
    let outside_untouched = || {
        host.read("outside/secret.txt").as_deref() == Some(b"TOP_SECRET".as_slice())
            && host.list("outside") == ["secret.txt", "subdir"]
            && host.list("outside/subdir") == ["nested.txt"]
    };

    // The guest has an `/outside/secret.txt` of its own: relative escapes must fail `EACCES`
    // and never reach it, while absolute host symlinks resolve as guest paths to it (never
    // to the host's `outside/secret.txt`).
    let mut base = BaseImage::new();
    base.insert_file("/outside/secret.txt", 0o644, b"GUEST_FILE".as_slice());
    let mut vfs = Vfs::from_base_image(&base, MemoryBudget::new(64 << 20));
    let mount = host.dir("mount");
    assert!(mount.is_ok(), "no host directory to mount: {mount:?}");
    let Ok(mount) = mount else { return };
    vfs.add_bind_dir("/mnt", mount, false);
    let view = empty_proc_view();

    // 1. Reading through any relative escaping symlink must fail.
    for bad in [
        "/mnt/rel_escape",
        "/mnt/dir_escape/secret.txt",
        "/mnt/dir_escape/subdir/nested.txt",
        "/mnt/chain_escape",
        "/mnt/sub/deep_escape",
        "/mnt/out_and_back",
    ] {
        let resolved = vfs.resolve_path("/", bad, true, &view).and_then(|p| vfs.read_all(&p, &view));
        assert_eq!(resolved, Err(Errno::Eacces), "read of {bad} after resolving it");
        assert_eq!(vfs.read_all(bad, &view), Err(Errno::Eacces), "read_all({bad})");
        assert_eq!(vfs.read_at(bad, 0, 64, &view), Err(Errno::Eacces), "read_at({bad})");
    }

    // 1b. Absolute host symlinks resolve as guest paths (overlay or bind mount), never host.
    for (link, want_path, want_data) in [
        ("/mnt/abs_escape", "/outside/secret.txt", b"GUEST_FILE".as_slice()),
        ("/mnt/abs_dir_escape/secret.txt", "/outside/secret.txt", b"GUEST_FILE".as_slice()),
        ("/mnt/abs_in_mount", "/mnt/inside.txt", b"INSIDE_OK".as_slice()),
        ("/mnt/sub/rel_to_abs", "/mnt/inside.txt", b"INSIDE_OK".as_slice()),
    ] {
        let resolved = vfs.resolve_path("/", link, true, &view);
        assert_eq!(resolved.as_deref(), Ok(want_path), "resolve({link})");
        assert_eq!(vfs.read_all(want_path, &view).ok().as_deref(), Some(want_data));
    }
    assert_eq!(vfs.resolve_path("/", "/mnt/abs_loop_a", true, &view), Err(Errno::Eloop));
    assert!(outside_untouched());

    // 2. Writing, creating and truncating through any escaping symlink must fail and leave
    //    what is outside untouched.
    for bad in [
        "/mnt/rel_escape",
        "/mnt/abs_escape",
        "/mnt/dir_escape/secret.txt",
        "/mnt/dir_escape/new_outside.txt",
        "/mnt/abs_dir_escape/new_outside.txt",
        "/mnt/dangling_escape",
        "/mnt/chain_escape",
        "/mnt/sub/deep_escape",
    ] {
        assert_eq!(vfs.ensure_file(bad, 0o644, true, false), Err(Errno::Eacces), "create {bad}");
        assert_eq!(vfs.write_at(bad, 0, b"PWNED", false), Err(Errno::Eacces), "write {bad}");
        assert_eq!(vfs.truncate_file(bad, 0), Err(Errno::Eacces), "truncate {bad}");
    }
    assert!(outside_untouched(), "a write got out of the mount");

    // 3. Listing, mkdir, unlink, rename, stat and readlink through an escaping directory
    //    symlink must fail.
    assert_eq!(vfs.readdir("/mnt/dir_escape", &view).err(), Some(Errno::Eacces));
    assert_eq!(vfs.readdir("/mnt/abs_dir_escape", &view).err(), Some(Errno::Eacces));
    assert_eq!(vfs.mkdir("/mnt/dir_escape/newdir", 0o755), Err(Errno::Eacces));
    assert_eq!(vfs.unlink("/mnt/dir_escape/secret.txt", false), Err(Errno::Eacces));
    assert_eq!(vfs.rename("/mnt/dir_escape/secret.txt", "/mnt/stolen.txt"), Err(Errno::Eacces));
    assert_eq!(vfs.rename("/mnt/inside.txt", "/mnt/dir_escape/escaped.txt"), Err(Errno::Eacces));
    assert_eq!(vfs.link("/mnt/inside.txt", "/mnt/dir_escape/linked.txt"), Err(Errno::Eacces));
    assert_eq!(vfs.symlink("x", "/mnt/dir_escape/sym"), Err(Errno::Eacces));
    assert_eq!(vfs.stat("/mnt/dir_escape/secret.txt", &view).err(), Some(Errno::Eacces));
    assert_eq!(vfs.readlink("/mnt/dir_escape/secret.txt", &view), Err(Errno::Eacces));
    assert!(outside_untouched(), "a change of names got out of the mount");
    assert!(!host.exists("mount/stolen.txt") && host.exists("mount/inside.txt"));

    // 4. Symlink loop returns ELOOP.
    assert_eq!(vfs.resolve_path("/", "/mnt/loop_a", true, &view), Err(Errno::Eloop));
    assert_eq!(vfs.read_all("/mnt/loop_a", &view), Err(Errno::Eloop));

    // 5. Removing or renaming the mount root itself must be refused.
    assert!(vfs.unlink("/mnt", true).is_err(), "rmdir on mount root must fail");
    assert!(vfs.unlink("/mnt", false).is_err(), "unlink on mount root must fail");
    assert!(vfs.rename("/mnt", "/mnt_moved").is_err(), "renaming mount root must fail");
    assert!(vfs.rename("/tmp", "/mnt").is_err(), "renaming onto mount root must fail");
    assert!(host.exists("mount/inside.txt"), "host mount root directory must still exist");

    // 6. Reads, writes and symlinks inside the mount work, and `..` in a guest path leaves
    //    the mount for the guest's own tree, never for the host directory above the mount.
    assert_eq!(vfs.resolve_path("/", "/mnt/sub/good_link", true, &view).as_deref(), Ok("/mnt/inside.txt"));
    assert_eq!(vfs.read_all("/mnt/sub/good_link", &view).ok().as_deref(), Some(b"INSIDE_OK".as_slice()));
    assert_eq!(vfs.read_all("/mnt/good_dir_link/child.txt", &view).ok().as_deref(), Some(b"CHILD_OK".as_slice()));
    assert_eq!(vfs.resolve_path("/mnt", "..", true, &view).as_deref(), Ok("/"));
    let up = vfs.resolve_path("/mnt/sub", "../../outside/secret.txt", true, &view);
    assert_eq!(up.as_deref(), Ok("/outside/secret.txt"));
    assert_eq!(vfs.read_all("/outside/secret.txt", &view), Ok(b"GUEST_FILE".to_vec()));
    assert!(vfs.ensure_file("/mnt/created.txt", 0o644, false, true).is_ok());
    assert!(vfs.write_at("/mnt/created.txt", 0, b"HELLO", false).is_ok());
    assert_eq!(host.read("mount/created.txt").as_deref(), Some(b"HELLO".as_slice()));

    // 7. Unlinking the escaping symlink itself removes the link and not what it points to.
    assert!(vfs.unlink("/mnt/rel_escape", false).is_ok());
    assert!(!host.exists("mount/rel_escape"));
    assert!(outside_untouched());
}

#[test]
fn truncate_and_sparse_write_enforce_budget_before_allocating() {
    let host = MemHostFs::new();
    let budget = MemoryBudget::new(1 << 20); // 1 MiB budget
    let mut vfs = Vfs::from_base_image(&BaseImage::new(), Arc::clone(&budget));
    vfs.add_bind_dir("/mnt", host.root(), false);

    // 1. Bind-mount truncate and sparse write above the OS budget must be rejected outright.
    assert!(vfs.ensure_file("/mnt/bind.bin", 0o644, false, false).is_ok());
    assert_eq!(vfs.truncate_file("/mnt/bind.bin", 3_u64 << 30), Err(Errno::Enospc));
    assert_eq!(vfs.write_at("/mnt/bind.bin", 2_u64 << 20, b"x", false), Err(Errno::Enospc));
    assert_eq!(host.metadata("bind.bin").map(|m| m.len), Some(0));
    assert_eq!(budget.used(), 0);

    // 2. Tmpfs truncate and sparse write above limit (including 3 GiB) must fail without allocating.
    assert!(vfs.ensure_file("/tmp/sparse.bin", 0o644, false, false).is_ok());
    // The file's inode and name are charged; `content` is what its bytes are.
    let meta = vfs.tmpfs_metadata_bytes();
    assert!(meta > 0);
    let content = || budget.used().saturating_sub(meta);
    assert_eq!(vfs.truncate_file("/tmp/sparse.bin", 3_u64 << 30), Err(Errno::Enospc));
    assert_eq!(content(), 0);
    assert_eq!(vfs.write_at("/tmp/sparse.bin", 3_u64 << 30, b"x", false), Err(Errno::Enospc));
    assert_eq!(content(), 0);

    // 3. In-place tmpfs growth and shrink must charge only the delta and release on shrink.
    assert!(vfs.truncate_file("/tmp/sparse.bin", 600_000).is_ok());
    assert_eq!(content(), 600_000);
    assert!(vfs.truncate_file("/tmp/sparse.bin", 800_000).is_ok());
    assert_eq!(content(), 800_000);
    assert!(vfs.write_at("/tmp/sparse.bin", 900_000, b"tail", false).is_ok());
    assert_eq!(content(), 900_004);
    assert!(vfs.truncate_file("/tmp/sparse.bin", 100_000).is_ok());
    assert_eq!(content(), 100_000);
}

#[test]
fn cow_copy_up_on_write_and_truncate_leaves_base_image_intact() {
    let mut base = BaseImage::new();
    base.insert_file("/etc/config.txt", 0o644, b"original-content".as_slice());
    base.insert_file("/etc/banner.txt", 0o644, b"welcome-to-wasmos".as_slice());

    let budget1 = MemoryBudget::new(1 << 20);
    let mut vfs1 = Vfs::from_base_image(&base, Arc::clone(&budget1));
    let view = empty_proc_view();

    // Shared base-image files consume 0 per-VM memory budget before CoW copy-up.
    assert_eq!(budget1.used(), 0);
    assert_eq!(vfs1.read_all("/etc/config.txt", &view), Ok(b"original-content".to_vec()));

    // Modifying a base-image file performs CoW copy-up into budgeted VM memory.
    assert_eq!(vfs1.write_at("/etc/config.txt", 9, b"UPDATED", false), Ok((7, 16)));
    assert_eq!(vfs1.read_all("/etc/config.txt", &view), Ok(b"original-UPDATED".to_vec()));
    assert_eq!(budget1.used(), 16);

    // Truncating a shared base-image file copies up only the truncated prefix.
    assert_eq!(vfs1.truncate_file("/etc/banner.txt", 7), Ok(()));
    assert_eq!(vfs1.read_all("/etc/banner.txt", &view), Ok(b"welcome".to_vec()));
    assert_eq!(budget1.used(), 23);

    // O_TRUNC via ensure_file clears the file in vfs1 and releases its owned bytes.
    assert_eq!(vfs1.ensure_file("/etc/config.txt", 0o644, true, false), Ok(()));
    assert_eq!(vfs1.read_all("/etc/config.txt", &view), Ok(Vec::new()));
    assert_eq!(budget1.used(), 7);

    // Fresh VFS created from the same BaseImage still sees untouched original files.
    let vfs2 = Vfs::from_base_image(&base, MemoryBudget::new(1 << 20));
    assert_eq!(vfs2.read_all("/etc/config.txt", &view), Ok(b"original-content".to_vec()));
    assert_eq!(vfs2.read_all("/etc/banner.txt", &view), Ok(b"welcome-to-wasmos".to_vec()));
}

#[test]
fn synthetic_dev_and_proc_reads_and_symlinks() {
    let mut base = BaseImage::new();
    base.insert_file("/usr/bin/app", 0o755, b"\0asm\x01\0\0\0".as_slice());
    let vfs = Vfs::from_base_image(&base, MemoryBudget::new(4 << 20));

    let mut procs = BTreeMap::new();
    procs.insert(
        42,
        ProcEntrySnapshot {
            pid: 42,
            ppid: 1,
            pgid: 42,
            sid: 42,
            state: 'R',
            comm: "app".to_string(),
            exe: "/usr/bin/app".to_string(),
            cwd: "/root".to_string(),
            argv: vec!["/usr/bin/app".to_string(), "--serve".to_string()],
            env: vec!["RUST_LOG=info".to_string()],
            vm_size_bytes: 131_072,
            vm_rss_bytes: 131_072,
            num_threads: 2,
            fds: vec![(0, "/dev/pts/0".into()), (1, "pipe:[3]".into()), (5, "/usr/bin/app".into())],
            fdinfo: Vec::new(),
            task_fds: BTreeMap::new(),
            dyncall: crate::dyncall_counts::DyncallCounts { entries: 3, instructions: 1000, callouts: 2, ecalls: 1, ..Default::default() },
            utime_ticks: 0,
            stime_ticks: 0,
            cutime_ticks: 0,
            cstime_ticks: 0,
            start_ticks: 4321,
            oom_score_adj: 0,
            rlimits: crate::rlimit::Rlimits::DEFAULT,
            tasks: vec![(42, 'R'), (43, 'S')],
            children: vec![50, 51],
        },
    );
    let view = ProcView {
        current_pid: 42,
        current_tid: 42,
        mem_used_bytes: 16 << 20, // 16384 kB of 65536 kB -> 49152 kB free
        uptime_ticks: 123_456,
        procs,
        ..ProcView::idle(1, 64 << 20, crate::state::DEFAULT_PIDS_MAX)
    };

    assert!(matches!(vfs.lookup("/dev/null", &view), Ok(ResolvedTarget::CharDev(CharDevice::Null))));
    assert!(matches!(vfs.lookup("/dev/zero", &view), Ok(ResolvedTarget::CharDev(CharDevice::Zero))));

    let null_st = vfs.stat("/dev/null", &view);
    assert!(null_st.is_ok());
    if let Ok(st) = null_st {
        assert_eq!(st.mode & S_IFMT, S_IFCHR);
        assert_eq!(st.rdev, CharDevice::Null.rdev());
    }
    let zero_st = vfs.stat("/dev/zero", &view);
    assert!(zero_st.is_ok());
    if let Ok(st) = zero_st {
        assert_eq!(st.mode & S_IFMT, S_IFCHR);
        assert_eq!(st.rdev, CharDevice::Zero.rdev());
    }
    assert_eq!(vfs.read_all("/dev/null", &view), Ok(Vec::new()));
    assert_eq!(vfs.read_all("/dev/zero", &view), Ok(Vec::new()));

    // /proc/self/exe symlink resolution and target read
    assert_eq!(vfs.readlink("/proc/self", &view), Ok("42".to_string()));
    assert_eq!(vfs.resolve_path("/", "/proc/self/exe", false, &view), Ok("/proc/42/exe".to_string()));
    assert_eq!(vfs.readlink("/proc/42/exe", &view), Ok("/usr/bin/app".to_string()));
    let exe_resolved = vfs.resolve_path("/", "/proc/self/exe", true, &view);
    assert_eq!(exe_resolved.as_deref(), Ok("/usr/bin/app"));
    if let Ok(exe_path) = exe_resolved {
        assert_eq!(vfs.read_all(&exe_path, &view), Ok(b"\0asm\x01\0\0\0".to_vec()));
    }

    // /proc/<pid>/fd links name the open file; a file's link leads to it
    assert_eq!(vfs.readlink("/proc/42/fd/1", &view), Ok("pipe:[3]".to_string()));
    assert_eq!(vfs.readlink("/proc/42/fd/5", &view), Ok("/usr/bin/app".to_string()));
    assert_eq!(vfs.resolve_path("/", "/proc/self/fd/5", true, &view).as_deref(), Ok("/usr/bin/app"));
    assert_eq!(vfs.readlink("/proc/42/fd/2", &view), Err(Errno::Enoent));

    // /proc/meminfo and /proc/uptime
    let meminfo_res = vfs.read_all("/proc/meminfo", &view);
    assert!(meminfo_res.is_ok());
    if let Ok(meminfo_bytes) = meminfo_res {
        let meminfo = String::from_utf8_lossy(&meminfo_bytes);
        assert!(meminfo.contains("MemTotal:          65536 kB\n"));
        assert!(meminfo.contains("MemFree:           49152 kB\n"));
        assert!(meminfo.contains("MemAvailable:      49152 kB\n"));
    }
    assert_eq!(vfs.read_at("/proc/meminfo", 0, 9, &view), Ok(b"MemTotal:".to_vec()));
    assert_eq!(vfs.read_all("/proc/uptime", &view), Ok(b"1234.56 1234.56\n".to_vec()));
    assert_eq!(vfs.read_all("/proc/sys/net/ipv4/ip_local_port_range", &view), Ok(b"49152\t65530\n".to_vec()));
    // /proc/<pid>/stat field 22: when the process started, in clock ticks since boot
    let stat = vfs.read_all("/proc/42/stat", &view).map(|b| String::from_utf8_lossy(&b).into_owned());
    assert_eq!(stat.as_deref().ok().and_then(|s| s.split(' ').nth(21)), Some("4321"));

    // /proc/<pid>/dyncall: what the process did in RV64 code
    assert_eq!(
        vfs.read_all("/proc/42/dyncall", &view),
        Ok(b"entries 3\ninstructions 1000\ncallouts 2\necalls 1\ntranslated 0\nregions 0\nregion_calls 0\ntranslate_us 0\n".to_vec())
    );
}

#[test]
fn kstat_encode_statx_and_dirent64_binary_layouts() {
    let read_u16 = |b: &[u8], off: usize| {
        b.get(off..off.saturating_add(2))?.try_into().ok().map(u16::from_le_bytes)
    };
    let read_u32 = |b: &[u8], off: usize| {
        b.get(off..off.saturating_add(4))?.try_into().ok().map(u32::from_le_bytes)
    };
    let read_i32 = |b: &[u8], off: usize| {
        b.get(off..off.saturating_add(4))?.try_into().ok().map(i32::from_le_bytes)
    };
    let read_u64 = |b: &[u8], off: usize| {
        b.get(off..off.saturating_add(8))?.try_into().ok().map(u64::from_le_bytes)
    };
    let read_i64 = |b: &[u8], off: usize| {
        b.get(off..off.saturating_add(8))?.try_into().ok().map(i64::from_le_bytes)
    };

    let st = KStat {
        dev: 7,
        ino: 0x0102_0304_0506_0708,
        mode: S_IFCHR | 0o660,
        nlink: 3,
        uid: 1000,
        gid: 1001,
        rdev: (1 << 8) | 5,
        size: 8192,
        blksize: 4096,
        blocks: 16,
        atime_sec: 1_700_000_123,
        atime_nsec: 456_789,
        mtime_sec: 1_700_000_123,
        mtime_nsec: 456_789,
    };

    let raw_stat = st.encode();
    assert_eq!(raw_stat.len(), 128);
    assert_eq!(read_u64(&raw_stat, 0), Some(7));
    assert_eq!(read_u64(&raw_stat, 8), Some(0x0102_0304_0506_0708));
    assert_eq!(read_u32(&raw_stat, 16), Some(S_IFCHR | 0o660));
    assert_eq!(read_u32(&raw_stat, 20), Some(3));
    assert_eq!(read_u32(&raw_stat, 24), Some(1000));
    assert_eq!(read_u32(&raw_stat, 28), Some(1001));
    assert_eq!(read_u64(&raw_stat, 32), Some((1 << 8) | 5));
    assert_eq!(read_i64(&raw_stat, 48), Some(8192));
    assert_eq!(read_i32(&raw_stat, 56), Some(4096));
    assert_eq!(read_i64(&raw_stat, 64), Some(16));
    assert_eq!(read_i64(&raw_stat, 72), Some(1_700_000_123));
    assert_eq!(read_i64(&raw_stat, 80), Some(456_789));
    assert_eq!(read_i64(&raw_stat, 88), Some(1_700_000_123));
    assert_eq!(read_i64(&raw_stat, 96), Some(456_789));
    assert_eq!(read_i64(&raw_stat, 104), Some(1_700_000_123));
    assert_eq!(read_i64(&raw_stat, 112), Some(456_789));

    let raw_statx = st.encode_statx();
    assert_eq!(raw_statx.len(), 256);
    assert_eq!(read_u32(&raw_statx, 0), Some(0x07ff));
    assert_eq!(read_u32(&raw_statx, 4), Some(4096));
    assert_eq!(read_u32(&raw_statx, 16), Some(3));
    assert_eq!(read_u32(&raw_statx, 20), Some(1000));
    assert_eq!(read_u32(&raw_statx, 24), Some(1001));
    assert_eq!(read_u16(&raw_statx, 28), u16::try_from((S_IFCHR | 0o660) & 0xffff).ok());
    assert_eq!(read_u64(&raw_statx, 32), Some(0x0102_0304_0506_0708));
    assert_eq!(read_u64(&raw_statx, 40), Some(8192));
    assert_eq!(read_u64(&raw_statx, 48), Some(16));
    assert_eq!(read_i64(&raw_statx, 64), Some(1_700_000_123));
    assert_eq!(read_i64(&raw_statx, 80), Some(1_700_000_123));
    assert_eq!(read_i64(&raw_statx, 96), Some(1_700_000_123));
    assert_eq!(read_i64(&raw_statx, 112), Some(1_700_000_123));
    assert_eq!(read_u32(&raw_statx, 128), Some(1));
    assert_eq!(read_u32(&raw_statx, 132), Some(5));
    assert_eq!(read_u32(&raw_statx, 136), Some(0));
    assert_eq!(read_u32(&raw_statx, 140), Some(7));

    let entries = vec![
        DirEntry { ino: 10, dtype: DT_DIR, name: ".".to_string() },
        DirEntry { ino: 42, dtype: DT_REG, name: "hello".to_string() },
    ];
    let (page1, next1) = encode_dirent64(&entries, 0, 30);
    assert_eq!(next1, 1);
    assert_eq!(page1.len(), 24);
    assert_eq!(read_u64(&page1, 0), Some(10));
    assert_eq!(read_i64(&page1, 8), Some(1));
    assert_eq!(read_u16(&page1, 16), Some(24));
    assert_eq!(page1.get(18).copied(), Some(DT_DIR));
    assert_eq!(page1.get(19..24), Some(b".\0\0\0\0".as_slice()));

    let (page2, next2) = encode_dirent64(&entries, next1, 64);
    assert_eq!(next2, 2);
    assert_eq!(page2.len(), 32);
    assert_eq!(read_u64(&page2, 0), Some(42));
    assert_eq!(read_i64(&page2, 8), Some(2));
    assert_eq!(read_u16(&page2, 16), Some(32));
    assert_eq!(page2.get(18).copied(), Some(DT_REG));
    assert_eq!(page2.get(19..25), Some(b"hello\0".as_slice()));
    assert_eq!(page2.get(25..32), Some([0_u8; 7].as_slice()));
}

#[test]
fn any_host_dir_implementation_can_be_mounted() {
    let host = MemHostFs::new();
    assert_eq!(host.write("hello.txt", b"world"), Ok(()));
    assert_eq!(host.write("refused.txt", b"never read"), Ok(()));
    // A directory of the embedder's own: it notes what it is asked and refuses one file.
    let asked = Arc::new(Mutex::new(Vec::new()));
    let notes = Arc::clone(&asked);
    let backend = hooked(
        host.root(),
        Arc::new(move |op, path: &str| {
            notes.lock().unwrap_or_else(PoisonError::into_inner).push((op, path.to_string()));
            let refused = path == "refused.txt" && matches!(op, HostOp::OpenFile(_));
            if refused { Err(Errno::Eio) } else { Ok(()) }
        }),
    );

    let mut vfs = Vfs::from_base_image(&BaseImage::new(), MemoryBudget::new(1 << 20));
    vfs.add_bind_dir("/host", backend, true);
    let view = empty_proc_view();
    assert_eq!(vfs.read_all("/host/hello.txt", &view), Ok(b"world".to_vec()));
    assert_eq!(vfs.read_at("/host/hello.txt", 2, 2, &view), Ok(b"rl".to_vec()));
    // What the directory answers is what the guest gets.
    assert_eq!(vfs.read_all("/host/refused.txt", &view), Err(Errno::Eio));
    assert_eq!(vfs.write_at("/host/hello.txt", 0, b"x", false), Err(Errno::Erofs));

    let asked = asked.lock().unwrap_or_else(PoisonError::into_inner).clone();
    let on_hello = |op: HostOp| asked.contains(&(op, "hello.txt".to_string()));
    assert!(on_hello(HostOp::OpenFile(HostAccess::READ)), "{asked:?}");
    assert!(on_hello(HostOp::ReadAll { max: 5 }), "{asked:?}");
    assert!(on_hello(HostOp::ReadAt { offset: 2, len: 2 }), "{asked:?}");
    // A read-only mount asks the host for nothing that writes.
    assert!(!on_hello(HostOp::OpenFile(HostAccess::WRITE)), "{asked:?}");
    assert!(!asked.iter().any(|(op, _)| op.is_write()), "{asked:?}");
}

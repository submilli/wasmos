use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use wasmos_abi::Errno;

use super::{
    BaseImage, CharDevice, DT_DIR, DT_REG, DirEntry, HostEntryKind, HostFs, HostMetadata, KStat,
    ProcEntrySnapshot, ProcView, ResolvedTarget, S_IFCHR, S_IFMT, Vfs, encode_dirent64,
};
use crate::budget::MemoryBudget;

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Option<Self> {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "wasmos-vfs-{label}-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).ok()?;
        Some(Self(dir))
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn empty_proc_view() -> ProcView {
    ProcView {
        current_pid: 1,
        current_tid: 1,
        mounts: Default::default(),
        vcpu_count: 1,
        mem_total_bytes: 64 << 20,
        mem_used_bytes: 0,
        mem_oom_count: 0,
        mem_oom_kill_count: 0,
        pids_max: crate::state::DEFAULT_PIDS_MAX,
        pids_current: 1,
        pids_max_events: 0,
        uptime_ticks: 0,
        boot_time_secs: 0,
        procs: BTreeMap::new(),
    }
}

#[cfg(unix)]
#[test]
fn bind_mount_blocks_host_symlink_escapes_and_root_removal() {
    use std::os::unix::fs::symlink;

    let root = TempDirGuard::new("x02");
    assert!(root.is_some(), "failed to create temp test dir");
    let Some(root) = root else { return };
    let outside = root.0.join("outside");
    let outside_sub = outside.join("subdir");
    let mount = root.0.join("mount");
    let mount_sub = mount.join("sub");
    assert!(fs::create_dir_all(&outside_sub).is_ok());
    assert!(fs::create_dir_all(&mount_sub).is_ok());

    let secret = outside.join("secret.txt");
    let nested_secret = outside_sub.join("nested.txt");
    let dangling_target = outside.join("should_not_exist.txt");
    let inside = mount.join("inside.txt");
    let child = mount_sub.join("child.txt");
    assert!(fs::write(&secret, b"TOP_SECRET").is_ok());
    assert!(fs::write(&nested_secret, b"NESTED_SECRET").is_ok());
    assert!(fs::write(&inside, b"INSIDE_OK").is_ok());
    assert!(fs::write(&child, b"CHILD_OK").is_ok());

    // Escaping symlinks (relative, absolute, directory, dangling, chained, loop)
    assert!(symlink("../outside/secret.txt", mount.join("rel_escape")).is_ok());
    assert!(symlink(&secret, mount.join("abs_escape")).is_ok());
    assert!(symlink("../outside", mount.join("dir_escape")).is_ok());
    assert!(symlink(&outside, mount.join("abs_dir_escape")).is_ok());
    assert!(symlink("../outside/should_not_exist.txt", mount.join("dangling_escape")).is_ok());
    assert!(symlink("chain_hop", mount.join("chain_escape")).is_ok());
    assert!(symlink("../outside/secret.txt", mount.join("chain_hop")).is_ok());
    assert!(symlink("loop_b", mount.join("loop_a")).is_ok());
    assert!(symlink("loop_a", mount.join("loop_b")).is_ok());

    // Valid in-mount relative symlinks
    assert!(symlink("../inside.txt", mount_sub.join("good_link")).is_ok());
    assert!(symlink("sub", mount.join("good_dir_link")).is_ok());

    let base = BaseImage::new();
    let mut vfs = Vfs::from_base_image(&base, MemoryBudget::new(64 << 20));
    vfs.add_bind_mount("/mnt", mount.clone(), false);
    let view = empty_proc_view();

    // 1. Reading through any escaping symlink must fail.
    for bad in [
        "/mnt/rel_escape",
        "/mnt/abs_escape",
        "/mnt/dir_escape/secret.txt",
        "/mnt/abs_dir_escape/secret.txt",
        "/mnt/dir_escape/subdir/nested.txt",
        "/mnt/chain_escape",
    ] {
        let resolved_ok = vfs
            .resolve_path("/", bad, true, &view)
            .and_then(|p| vfs.read_all(&p, &view));
        assert!(resolved_ok.is_err(), "expected escape read of {bad} to fail, got {resolved_ok:?}");
        assert!(vfs.read_all(bad, &view).is_err(), "expected direct read_all({bad}) to fail");
        assert!(vfs.read_at(bad, 0, 64, &view).is_err(), "expected direct read_at({bad}) to fail");
    }

    // 2. Writing / creating / truncating through any escaping symlink must fail
    //    and leave outside files completely untouched.
    for bad in [
        "/mnt/rel_escape",
        "/mnt/abs_escape",
        "/mnt/dir_escape/secret.txt",
        "/mnt/dir_escape/new_outside.txt",
        "/mnt/dangling_escape",
        "/mnt/chain_escape",
    ] {
        assert!(vfs.ensure_file(bad, 0o644, true, false).is_err());
        assert!(vfs.write_at(bad, 0, b"PWNED", false).is_err());
        assert!(vfs.truncate_file(bad, 0).is_err());
    }
    assert_eq!(fs::read(&secret).ok().as_deref(), Some(b"TOP_SECRET".as_slice()));
    assert!(!dangling_target.exists(), "dangling escape created outside file");
    assert!(!outside.join("new_outside.txt").exists(), "dir escape created outside file");

    // 3. Directory listing, mkdir, unlink, rename, stat, readlink through escaping dir symlinks must fail.
    assert!(vfs.readdir("/mnt/dir_escape", &view).is_err());
    assert!(vfs.readdir("/mnt/abs_dir_escape", &view).is_err());
    assert!(vfs.mkdir("/mnt/dir_escape/newdir", 0o755).is_err());
    assert!(!outside.join("newdir").exists());
    assert!(vfs.unlink("/mnt/dir_escape/secret.txt", false).is_err());
    assert!(secret.exists());
    assert!(vfs.rename("/mnt/dir_escape/secret.txt", "/mnt/stolen.txt").is_err());
    assert!(vfs.rename("/mnt/inside.txt", "/mnt/dir_escape/escaped.txt").is_err());
    assert!(vfs.stat("/mnt/dir_escape/secret.txt", &view).is_err());
    assert!(vfs.readlink("/mnt/dir_escape/secret.txt", &view).is_err());

    // 4. Symlink loop returns ELOOP.
    assert_eq!(vfs.resolve_path("/", "/mnt/loop_a", true, &view), Err(Errno::Eloop));

    // 5. Removing or renaming the mount root itself must be refused.
    assert!(vfs.unlink("/mnt", true).is_err(), "rmdir on mount root must fail");
    assert!(vfs.unlink("/mnt", false).is_err(), "unlink on mount root must fail");
    assert!(vfs.move_to_unlinked("/mnt").is_err(), "move_to_unlinked on mount root must fail");
    assert!(vfs.rename("/mnt", "/mnt_moved").is_err(), "renaming mount root must fail");
    assert!(vfs.rename("/tmp", "/mnt").is_err(), "renaming onto mount root must fail");
    assert!(mount.exists(), "host mount root directory must still exist");

    // 6. Valid in-mount reads, writes, internal symlinks, and escaping mount via guest `..` still work.
    assert_eq!(vfs.resolve_path("/", "/mnt/sub/good_link", true, &view).as_deref(), Ok("/mnt/inside.txt"));
    assert_eq!(vfs.read_all("/mnt/sub/good_link", &view).ok().as_deref(), Some(b"INSIDE_OK".as_slice()));
    assert_eq!(vfs.read_all("/mnt/good_dir_link/child.txt", &view).ok().as_deref(), Some(b"CHILD_OK".as_slice()));
    assert_eq!(vfs.resolve_path("/mnt", "..", true, &view).as_deref(), Ok("/"));
    assert!(vfs.ensure_file("/mnt/created.txt", 0o644, false, true).is_ok());
    assert!(vfs.write_at("/mnt/created.txt", 0, b"HELLO", false).is_ok());
    assert_eq!(fs::read(mount.join("created.txt")).ok().as_deref(), Some(b"HELLO".as_slice()));

    // 7. Unlinking the escaping symlink itself inside `/mnt` succeeds without touching outside target.
    assert!(vfs.unlink("/mnt/rel_escape", false).is_ok());
    assert!(!mount.join("rel_escape").exists());
    assert_eq!(fs::read(&secret).ok().as_deref(), Some(b"TOP_SECRET".as_slice()));
}

#[test]
fn truncate_and_sparse_write_enforce_budget_before_allocating() {
    let root = TempDirGuard::new("x03");
    assert!(root.is_some(), "failed to create temp test dir");
    let Some(root) = root else { return };
    let mount = root.0.join("mount");
    assert!(fs::create_dir_all(&mount).is_ok());

    let budget = MemoryBudget::new(1 << 20); // 1 MiB budget
    let mut vfs = Vfs::from_base_image(&BaseImage::new(), Arc::clone(&budget));
    vfs.add_bind_mount("/mnt", mount.clone(), false);

    // 1. Bind-mount truncate and sparse write above the OS budget must be rejected outright.
    assert!(vfs.ensure_file("/mnt/bind.bin", 0o644, false, false).is_ok());
    assert_eq!(vfs.truncate_file("/mnt/bind.bin", 3_u64 << 30), Err(Errno::Enospc));
    assert_eq!(vfs.write_at("/mnt/bind.bin", 2_u64 << 20, b"x", false), Err(Errno::Enospc));
    assert_eq!(fs::metadata(mount.join("bind.bin")).map(|m| m.len()).ok(), Some(0));
    assert_eq!(budget.used(), 0);

    // 2. Tmpfs truncate and sparse write above limit (including 3 GiB) must fail without allocating.
    assert!(vfs.ensure_file("/tmp/sparse.bin", 0o644, false, false).is_ok());
    assert_eq!(vfs.truncate_file("/tmp/sparse.bin", 3_u64 << 30), Err(Errno::Enospc));
    assert_eq!(budget.used(), 0);
    assert_eq!(vfs.write_at("/tmp/sparse.bin", 3_u64 << 30, b"x", false), Err(Errno::Enospc));
    assert_eq!(budget.used(), 0);

    // 3. In-place tmpfs growth and shrink must charge only the delta and release on shrink.
    assert!(vfs.truncate_file("/tmp/sparse.bin", 600_000).is_ok());
    assert_eq!(budget.used(), 600_000);
    assert!(vfs.truncate_file("/tmp/sparse.bin", 800_000).is_ok());
    assert_eq!(budget.used(), 800_000);
    assert!(vfs.write_at("/tmp/sparse.bin", 900_000, b"tail", false).is_ok());
    assert_eq!(budget.used(), 900_004);
    assert!(vfs.truncate_file("/tmp/sparse.bin", 100_000).is_ok());
    assert_eq!(budget.used(), 100_000);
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
            dyncall: crate::dyncall_counts::DyncallCounts { entries: 3, instructions: 1000, callouts: 2, ecalls: 1 },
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
        mounts: Default::default(),
        vcpu_count: 1,
        mem_total_bytes: 64 << 20, // 65536 kB
        mem_used_bytes: 16 << 20,  // 16384 kB -> 49152 kB free
        mem_oom_count: 0,
        mem_oom_kill_count: 0,
        pids_max: crate::state::DEFAULT_PIDS_MAX,
        pids_current: 1,
        pids_max_events: 0,
        uptime_ticks: 123_456,
        boot_time_secs: 0,
        procs,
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
        Ok(b"entries 3\ninstructions 1000\ncallouts 2\necalls 1\n".to_vec())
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
fn with_host_fs_supports_custom_host_backend() {
    struct MockHostFs;
    impl HostFs for MockHostFs {
        fn canonicalize(&self, path: &Path) -> Result<PathBuf, Errno> {
            Ok(path.to_path_buf())
        }
        fn symlink_metadata(&self, path: &Path) -> Result<HostMetadata, Errno> {
            match path.to_str() {
                Some("/mock") => Ok(HostMetadata { kind: HostEntryKind::Dir, len: 0, mtime_sec: 1_700_000_000, mtime_nsec: 0, dev: 0, ino: 0, nlink: 0, mode: 0o755 }),
                Some("/mock/hello.txt") => Ok(HostMetadata { kind: HostEntryKind::File, len: 5, mtime_sec: 1_700_000_000, mtime_nsec: 0, dev: 0, ino: 0, nlink: 0, mode: 0o755 }),
                _ => Err(Errno::Enoent),
            }
        }
        fn read_all(&self, path: &Path, _max_bytes: u64) -> Result<Vec<u8>, Errno> {
            (path == Path::new("/mock/hello.txt")).then(|| b"world".to_vec()).ok_or(Errno::Enoent)
        }
        fn read_at(&self, path: &Path, off: u64, max: usize) -> Result<Vec<u8>, Errno> {
            let b = self.read_all(path, u64::MAX)?;
            let s = usize::try_from(off).unwrap_or(b.len());
            let a = b.get(s..).unwrap_or(&[]);
            Ok(a.get(..a.len().min(max)).unwrap_or(&[]).to_vec())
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
        fn readlink(&self, _: &Path) -> Result<PathBuf, Errno> { Err(Errno::Einval) }
        fn readdir(&self, path: &Path) -> Result<Vec<(String, HostEntryKind)>, Errno> {
            (path == Path::new("/mock"))
                .then(|| vec![("hello.txt".to_string(), HostEntryKind::File)])
                .ok_or(Errno::Enoent)
        }
    }

    let mut vfs = Vfs::with_host_fs(&BaseImage::new(), MemoryBudget::new(1 << 20), Arc::new(MockHostFs));
    vfs.add_bind_mount("/host", PathBuf::from("/mock"), true);
    let view = empty_proc_view();
    assert_eq!(vfs.read_all("/host/hello.txt", &view), Ok(b"world".to_vec()));
    assert_eq!(vfs.read_at("/host/hello.txt", 2, 2, &view), Ok(b"rl".to_vec()));
}

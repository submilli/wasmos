use std::collections::BTreeMap;
use std::fs;
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use wasmos_abi::Errno;
use wasmos_abi::linux::{MAP_PRIVATE, O_RDONLY, PROT_READ};

use super::{BaseImage, HostEntryKind, HostFs, HostMetadata, ProcView, StdHostFs, Vfs};
use crate::budget::MemoryBudget;
use crate::fd::{FdEntry, OpenFileKind, alloc_lowest_fd};
use crate::mem::GuestMemory;
use crate::syscall::{SyscallHarness, SyscallOutcome};
use crate::syscall::io::{sys_pread64, sys_read};
use crate::syscall::mm::sys_mmap;
use crate::syscall::process::resolve_executable_or_shebang;

static READ_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Option<Self> {
        let seq = READ_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "wasmos-x06-{label}-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).ok()?;
        Some(Self(dir))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn empty_view() -> ProcView {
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

struct CountingHostFs {
    file_len: u64,
    read_all_calls: AtomicUsize,
    read_at_calls: AtomicUsize,
    last_read_at_len: AtomicUsize,
    last_read_all_max: AtomicU64,
}

impl CountingHostFs {
    fn new(file_len: u64) -> Self {
        Self {
            file_len,
            read_all_calls: AtomicUsize::new(0),
            read_at_calls: AtomicUsize::new(0),
            last_read_at_len: AtomicUsize::new(0),
            last_read_all_max: AtomicU64::new(0),
        }
    }
}

impl HostFs for CountingHostFs {
    fn canonicalize(&self, path: &Path) -> Result<PathBuf, Errno> {
        Ok(path.to_path_buf())
    }

    fn symlink_metadata(&self, path: &Path) -> Result<HostMetadata, Errno> {
        match path.to_str() {
            Some("/mock") => Ok(HostMetadata { kind: HostEntryKind::Dir, len: 0, mtime_sec: 1_700_000_000, mtime_nsec: 0, dev: 0, ino: 0, nlink: 0, mode: 0o755 }),
            Some("/mock/huge.bin") => {
                Ok(HostMetadata { kind: HostEntryKind::File, len: self.file_len, mtime_sec: 1_700_000_000, mtime_nsec: 0, dev: 0, ino: 0, nlink: 0, mode: 0o755 })
            }
            Some("/mock/small.bin") => Ok(HostMetadata { kind: HostEntryKind::File, len: 64, mtime_sec: 1_700_000_000, mtime_nsec: 0, dev: 0, ino: 0, nlink: 0, mode: 0o755 }),
            _ => Err(Errno::Enoent),
        }
    }

    fn read_all(&self, path: &Path, max_bytes: u64) -> Result<Vec<u8>, Errno> {
        self.read_all_calls.fetch_add(1, Ordering::SeqCst);
        self.last_read_all_max.store(max_bytes, Ordering::SeqCst);
        if path == Path::new("/mock") {
            return Err(Errno::Eisdir);
        }
        if path == Path::new("/mock/small.bin") {
            return Ok(vec![0x55; 64]);
        }
        Ok(b"\0asm\x01\0\0\0".to_vec())
    }

    fn read_at(&self, path: &Path, offset: u64, max_len: usize) -> Result<Vec<u8>, Errno> {
        self.read_at_calls.fetch_add(1, Ordering::SeqCst);
        self.last_read_at_len.store(max_len, Ordering::SeqCst);
        if path != Path::new("/mock/huge.bin") {
            return Err(Errno::Enoent);
        }
        let rem = self.file_len.saturating_sub(offset);
        let n = usize::try_from(rem).unwrap_or(usize::MAX).min(max_len);
        Ok(vec![0xAB; n])
    }

    fn create_empty(&self, _: &Path) -> Result<(), Errno> {
        Err(Errno::Erofs)
    }
    fn write_at(&self, _: &Path, _: u64, _: &[u8], _: bool, _: u64) -> Result<(usize, u64), Errno> {
        Err(Errno::Erofs)
    }
    fn truncate(&self, _: &Path, _: u64) -> Result<(), Errno> {
        Err(Errno::Erofs)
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
fn bind_mount_read_all_checks_budget_before_reading_for_execve() {
    let host = Arc::new(CountingHostFs::new(2_u64 << 30)); // 2 GiB virtual host file
    let budget = MemoryBudget::new(1 << 20); // 1 MiB budget
    let mut vfs = Vfs::with_host_fs(&BaseImage::new(), Arc::clone(&budget), host.clone());
    vfs.add_bind_mount("/mnt", PathBuf::from("/mock"), true);
    let view = empty_view();

    // Direct Vfs::read_all must fail with ENOMEM before touching HostFs::read_all.
    assert_eq!(vfs.read_all("/mnt/huge.bin", &view).err(), Some(Errno::Enomem));
    assert_eq!(host.read_all_calls.load(Ordering::SeqCst), 0);
    assert_eq!(budget.used(), 0);

    // execve / SYS_spawn resolution must likewise reject before loading.
    assert_eq!(
        resolve_executable_or_shebang(&vfs, "/", "/mnt/huge.bin", &[], &[], &view).err(),
        Some(Errno::Enomem)
    );
    assert_eq!(host.read_all_calls.load(Ordering::SeqCst), 0);
    assert_eq!(budget.used(), 0);

    // Partial budget exhaustion also rejects a smaller file that no longer fits.
    let held = budget.try_reserve((1 << 20) - 32);
    assert!(held.is_ok());
    assert_eq!(vfs.read_all("/mnt/small.bin", &view).err(), Some(Errno::Enomem));
    assert_eq!(host.read_all_calls.load(Ordering::SeqCst), 0);

    drop(held);
    assert_eq!(vfs.read_all("/mnt/small.bin", &view), Ok(vec![0x55; 64]));
    assert_eq!(host.read_all_calls.load(Ordering::SeqCst), 1);
    assert_eq!(host.last_read_all_max.load(Ordering::SeqCst), 64);
    assert_eq!(budget.used(), 0);

    // Directory read_all still returns EISDIR.
    assert_eq!(vfs.read_all("/mnt", &view).err(), Some(Errno::Eisdir));
}

#[test]
fn bind_mount_read_at_checks_budget_and_reads_only_requested_range() {
    let host = Arc::new(CountingHostFs::new(2_u64 << 30)); // 2 GiB virtual host file
    let budget = MemoryBudget::new(1 << 20); // 1 MiB budget
    let mut vfs = Vfs::with_host_fs(&BaseImage::new(), Arc::clone(&budget), host.clone());
    vfs.add_bind_mount("/mnt", PathBuf::from("/mock"), true);
    let view = empty_view();

    // A small positioned read well past the 1 MiB OS budget succeeds without calling read_all.
    let chunk = vfs.read_at("/mnt/huge.bin", 1_u64 << 30, 4096, &view);
    assert_eq!(chunk, Ok(vec![0xAB; 4096]));
    assert_eq!(host.read_all_calls.load(Ordering::SeqCst), 0);
    assert_eq!(host.read_at_calls.load(Ordering::SeqCst), 1);
    assert_eq!(host.last_read_at_len.load(Ordering::SeqCst), 4096);
    assert_eq!(budget.used(), 0);

    // Requesting a single read larger than the OS memory budget fails before allocating.
    assert_eq!(vfs.read_at("/mnt/huge.bin", 0, 2 << 20, &view).err(), Some(Errno::Enomem));
    assert_eq!(host.read_at_calls.load(Ordering::SeqCst), 1);
    assert_eq!(budget.used(), 0);
}

#[test]
fn std_host_fs_positioned_reads_stream_file_larger_than_budget_and_reject_oversized_read_all() {
    let root = TempDir::new("std-read");
    assert!(root.is_some());
    let Some(root) = root else { return };
    let mount = root.0.join("mnt");
    assert!(fs::create_dir_all(&mount).is_ok());

    // Create a 4 MiB host file (4x the 1 MiB OS budget) with distinct markers at start, mid, end.
    let file_size: u64 = 4 << 20;
    let file_path = mount.join("four_mb.bin");
    {
        let created = fs::File::create(&file_path);
        assert!(created.is_ok(), "failed to create test file");
        let Ok(mut f) = created else { return };
        assert!(f.set_len(file_size).is_ok());
        assert!(f.seek(SeekFrom::Start(0)).is_ok());
        assert!(f.write_all(b"HEAD-MARKER!").is_ok());
        assert!(f.seek(SeekFrom::Start(2 << 20)).is_ok());
        assert!(f.write_all(b"MID-MARKER!!").is_ok());
        assert!(f.seek(SeekFrom::Start(file_size.saturating_sub(12))).is_ok());
        assert!(f.write_all(b"TAIL-MARKER!").is_ok());
    }

    // Direct StdHostFs::read_all hard cap rejects oversized file before allocating.
    assert_eq!(StdHostFs.read_all(&file_path, 1 << 20).err(), Some(Errno::Enomem));

    let budget = MemoryBudget::new(1 << 20); // 1 MiB budget
    let mut vfs = Vfs::from_base_image(&BaseImage::new(), Arc::clone(&budget));
    vfs.add_bind_mount("/mnt", mount, true);
    let view = empty_view();

    // Positioned reads at start, middle, tail, and past EOF all succeed with 0 residual budget.
    assert_eq!(vfs.read_at("/mnt/four_mb.bin", 0, 12, &view), Ok(b"HEAD-MARKER!".to_vec()));
    assert_eq!(vfs.read_at("/mnt/four_mb.bin", 2 << 20, 12, &view), Ok(b"MID-MARKER!!".to_vec()));
    assert_eq!(
        vfs.read_at("/mnt/four_mb.bin", file_size.saturating_sub(12), 64, &view),
        Ok(b"TAIL-MARKER!".to_vec())
    );
    assert_eq!(vfs.read_at("/mnt/four_mb.bin", file_size, 64, &view), Ok(Vec::new()));
    assert_eq!(
        vfs.read_at("/mnt/four_mb.bin", file_size.saturating_add(4096), 64, &view),
        Ok(Vec::new())
    );
    assert_eq!(vfs.read_at("/mnt/four_mb.bin", 0, 0, &view), Ok(Vec::new()));
    assert_eq!(vfs.read_at("/mnt", 0, 64, &view).err(), Some(Errno::Eisdir));
    assert_eq!(budget.used(), 0);

    // Streaming the entire 4 MiB file in 64 KiB chunks succeeds under a 1 MiB budget.
    let mut off = 0_u64;
    let mut total = 0_u64;
    loop {
        let res = vfs.read_at("/mnt/four_mb.bin", off, 65_536, &view);
        assert!(res.is_ok(), "chunked read failed at offset {off}: {res:?}");
        let Ok(chunk) = res else { return };
        if chunk.is_empty() {
            break;
        }
        let n = u64::try_from(chunk.len()).unwrap_or(0);
        off = off.saturating_add(n);
        total = total.saturating_add(n);
    }
    assert_eq!(total, file_size);
    assert_eq!(budget.used(), 0);

    // read_all on the 4 MiB file must fail with ENOMEM under the 1 MiB budget.
    assert_eq!(vfs.read_all("/mnt/four_mb.bin", &view).err(), Some(Errno::Enomem));
    assert_eq!(budget.used(), 0);
}

#[test]
fn sys_mmap_rejects_and_sys_read_caps_under_tight_budget() {
    let host = Arc::new(CountingHostFs::new(2_u64 << 30));
    let mut h = SyscallHarness::new();
    let budget = Arc::clone(&h.kernel.budget);
    h.kernel.vfs = Vfs::with_host_fs(&BaseImage::new(), Arc::clone(&budget), host.clone());
    h.kernel.vfs.add_bind_mount("/mnt", PathBuf::from("/mock"), true);

    let kind = OpenFileKind::VfsFile {
        path: "/mnt/huge.bin".to_string(),
        offset: 0,
        dir_index: 0,
        dir_snapshot: None,
    };
    let ofd_id = h.kernel.alloc_ofd(kind, O_RDONLY);
    let fd = if let Ok(p) = h.kernel.active_proc_mut() {
        let fd = alloc_lowest_fd(&p.fds, 3).unwrap_or(3);
        p.fds.insert(fd, FdEntry { ofd_id, cloexec: false });
        fd
    } else {
        return;
    };

    // Requesting an mmap larger than the OS memory budget must fail before reading from host.
    let huge_len = budget.limit().saturating_add(65_536);
    assert_eq!(
        h.call(|c| sys_mmap(c, 0, huge_len, PROT_READ, MAP_PRIVATE, fd, 0)),
        SyscallOutcome::err(Errno::Enomem)
    );
    assert_eq!(host.read_at_calls.load(Ordering::SeqCst), 0);
    assert_eq!(host.read_all_calls.load(Ordering::SeqCst), 0);

    // Under a tight remaining budget (128 bytes left), read/pread64 perform a valid short read
    // capped to the remaining budget rather than failing with ENOMEM.
    let reserve_len = budget.limit().saturating_sub(128);
    let held = budget.try_reserve(reserve_len);
    assert!(held.is_ok());
    let b1 = h.alloc(256);
    let b2 = h.alloc(256);
    assert_eq!(h.call(|c| sys_read(c, fd, b1, 4096)), SyscallOutcome::ok(128));
    assert_eq!(h.mem.read_bytes(b1, 128), Ok(vec![0xAB; 128]));
    assert_eq!(h.call(|c| sys_pread64(c, fd, b2, 4096, 1_u64 << 30)), SyscallOutcome::ok(128));
    assert_eq!(h.mem.read_bytes(b2, 128), Ok(vec![0xAB; 128]));
    drop(held);
}

#[test]
fn read_shared_and_exec_resolve_return_zero_copy_arc_for_base_image_files() {
    let mut base = BaseImage::new();
    let payload: Arc<[u8]> = Arc::from(b"\0asm\x01\0\0\0zero-copy-binary".as_slice());
    base.insert_file("/bin/app", 0o755, Arc::clone(&payload));
    let vfs = Vfs::from_base_image(&base, MemoryBudget::new(4 << 20));
    let view = empty_view();

    let read = vfs.read_shared("/bin/app", &view);
    assert!(read.as_ref().is_ok_and(|a| Arc::ptr_eq(a, &payload)));

    let resolved = resolve_executable_or_shebang(
        &vfs,
        "/",
        "/bin/app",
        &["/bin/app".to_string()],
        &[],
        &view,
    );
    assert!(
        resolved
            .as_ref()
            .is_ok_and(|(_, _, bytes)| Arc::ptr_eq(bytes, &payload)),
        "resolve_executable_or_shebang must preserve zero-copy BaseImage Arc"
    );
}

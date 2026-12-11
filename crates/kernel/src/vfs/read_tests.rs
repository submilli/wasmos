//! Reads of host files under the memory budget: a whole-file read that does not fit is
//! refused before the host is asked for a byte, a positioned read asks for its range alone,
//! and `mmap` and `read` of an open host file keep to what the budget has left. Base-image
//! files are handed out shared, not copied.

use std::collections::BTreeMap;
use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_abi::linux::{AT_FDCWD, MAP_PRIVATE, O_RDONLY, PROT_READ};

use super::{BaseImage, HostAccess, HostOp, HostProbe, MemHostFs, ProcView, Vfs};
use crate::budget::{DEFAULT_MAX_VMAS_PER_OS, MemoryBudget, OomPolicy};
use crate::mem::GuestMemory;
use crate::syscall::fs::sys_openat;
use crate::syscall::io::{sys_pread64, sys_read};
use crate::syscall::mm::sys_mmap;
use crate::syscall::process::resolve_executable_or_shebang;
use crate::syscall::{SyscallHarness, SyscallOutcome};

/// The memory budget of every test here, and the length of `huge.bin`: four times that.
const BUDGET: u64 = 1 << 20;
const HUGE_LEN: u64 = 4 << 20;
/// An offset in `huge.bin` that is itself past the budget.
const FAR: u64 = 2 << 20;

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

/// A probed host directory with `huge.bin` ([`HUGE_LEN`] bytes of `0xAB`) and the 64-byte
/// `small.bin`.
fn host() -> Arc<HostProbe> {
    let probe = HostProbe::new();
    let huge = vec![0xAB_u8; usize::try_from(HUGE_LEN).unwrap_or(0)];
    assert_eq!(probe.fs().write("huge.bin", &huge), Ok(()));
    assert_eq!(probe.fs().write("small.bin", &[0x55; 64]), Ok(()));
    probe
}

/// How often the host was asked for file content.
fn content_reads(probe: &HostProbe) -> usize {
    probe.count(|op, _| op.is_read())
}

#[test]
fn bind_mount_read_all_checks_budget_before_reading_for_execve() {
    let probe = host();
    let budget = MemoryBudget::new(BUDGET);
    let mut vfs = Vfs::from_base_image(&BaseImage::new(), Arc::clone(&budget));
    vfs.add_bind_dir("/mnt", probe.root(), true);
    let view = empty_view();

    // Vfs::read_all fails with ENOMEM before the host reads anything.
    assert_eq!(vfs.read_all("/mnt/huge.bin", &view).err(), Some(Errno::Enomem));
    assert_eq!(content_reads(&probe), 0);
    assert_eq!(budget.used(), 0);

    // execve / SYS_spawn resolution must likewise reject before loading.
    assert_eq!(
        resolve_executable_or_shebang(&vfs, "/", "/mnt/huge.bin", &[], &[], &view).err(),
        Some(Errno::Enomem)
    );
    assert_eq!(content_reads(&probe), 0);
    assert_eq!(budget.used(), 0);

    // Partial budget exhaustion also rejects a smaller file that no longer fits.
    let held = budget.try_reserve(BUDGET.saturating_sub(32));
    assert!(held.is_ok());
    assert_eq!(vfs.read_all("/mnt/small.bin", &view).err(), Some(Errno::Enomem));
    assert_eq!(content_reads(&probe), 0);

    // With room again it is read once, whole, with the file's length as the cap.
    drop(held);
    assert_eq!(vfs.read_all("/mnt/small.bin", &view), Ok(vec![0x55; 64]));
    assert_eq!(probe.count(|op, path| op == HostOp::ReadAll { max: 64 } && path == "small.bin"), 1);
    assert_eq!(content_reads(&probe), 1);
    assert_eq!(budget.used(), 0);

    // Directory read_all still returns EISDIR.
    assert_eq!(vfs.read_all("/mnt", &view).err(), Some(Errno::Eisdir));
}

#[test]
fn bind_mount_read_at_checks_budget_and_reads_only_requested_range() {
    let probe = host();
    let budget = MemoryBudget::new(BUDGET);
    let mut vfs = Vfs::from_base_image(&BaseImage::new(), Arc::clone(&budget));
    vfs.add_bind_dir("/mnt", probe.root(), true);
    let view = empty_view();

    // A small positioned read far into a file four times the budget succeeds, and the host
    // is asked for those bytes alone.
    let chunk = vfs.read_at("/mnt/huge.bin", FAR, 4096, &view);
    assert_eq!(chunk, Ok(vec![0xAB; 4096]));
    let the_range = HostOp::ReadAt { offset: FAR, len: 4096 };
    assert_eq!(probe.count(|op, path| op == the_range && path == "huge.bin"), 1);
    assert_eq!(content_reads(&probe), 1);
    assert_eq!(budget.used(), 0);

    // Requesting a single read larger than the OS memory budget fails before allocating.
    assert_eq!(vfs.read_at("/mnt/huge.bin", 0, 2 << 20, &view).err(), Some(Errno::Enomem));
    assert_eq!(content_reads(&probe), 1);
    assert_eq!(budget.used(), 0);
}

#[test]
fn positioned_reads_stream_file_larger_than_budget_and_read_all_of_it_is_refused() {
    // A host file four times the budget, with markers at its start, middle and end.
    let file_size = HUGE_LEN;
    let mut content = vec![0_u8; usize::try_from(file_size).unwrap_or(0)];
    for (at, marker) in [
        (0, b"HEAD-MARKER!"),
        (FAR, b"MID-MARKER!!"),
        (file_size.saturating_sub(12), b"TAIL-MARKER!"),
    ] {
        let at = usize::try_from(at).unwrap_or(usize::MAX);
        let slot = content.get_mut(at..at.saturating_add(marker.len()));
        assert!(slot.is_some());
        if let Some(slot) = slot {
            slot.copy_from_slice(marker);
        }
    }
    let host = MemHostFs::new();
    assert_eq!(host.write("mnt/four_mb.bin", &content), Ok(()));
    drop(content);
    let mount = host.dir("mnt");
    assert!(mount.is_ok());
    let Ok(mount) = mount else { return };

    // The host file itself refuses a whole read past the cap it is given.
    let file = mount.open_file("four_mb.bin", HostAccess::READ);
    assert_eq!(file.and_then(|f| f.read_all(BUDGET)).err(), Some(Errno::Enomem));

    let budget = MemoryBudget::new(BUDGET);
    let mut vfs = Vfs::from_base_image(&BaseImage::new(), Arc::clone(&budget));
    vfs.add_bind_dir("/mnt", mount, true);
    let view = empty_view();

    // Positioned reads at start, middle, tail, and past EOF all succeed with 0 residual budget.
    assert_eq!(vfs.read_at("/mnt/four_mb.bin", 0, 12, &view), Ok(b"HEAD-MARKER!".to_vec()));
    assert_eq!(vfs.read_at("/mnt/four_mb.bin", FAR, 12, &view), Ok(b"MID-MARKER!!".to_vec()));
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
    let probe = host();
    let mut h =
        SyscallHarness::with_budget_config(BUDGET, OomPolicy::KillOs, DEFAULT_MAX_VMAS_PER_OS, false);
    let budget = Arc::clone(&h.kernel.budget);
    h.kernel.vfs.add_bind_dir("/mnt", probe.root(), true);

    let path = h.alloc_cstr("/mnt/huge.bin");
    let opened = h.call(|c| sys_openat(c, AT_FDCWD, path, O_RDONLY, 0));
    assert!(matches!(opened, SyscallOutcome::Done(fd) if fd >= 3), "open: {opened:?}");
    let SyscallOutcome::Done(fd) = opened else { return };
    let fd = i32::try_from(fd).unwrap_or(-1);

    // Requesting an mmap larger than the OS memory budget must fail before reading from host.
    let huge_len = budget.limit().saturating_add(65_536);
    assert!(huge_len < HUGE_LEN, "the file has that many bytes to map");
    assert_eq!(
        h.call(|c| sys_mmap(c, 0, huge_len, PROT_READ, MAP_PRIVATE, fd, 0)),
        SyscallOutcome::err(Errno::Enomem)
    );
    assert_eq!(content_reads(&probe), 0);

    // Under a tight remaining budget (128 bytes left), read/pread64 perform a valid short read
    // capped to the remaining budget rather than failing with ENOMEM.
    let reserve_len = budget.limit().saturating_sub(budget.used()).saturating_sub(128);
    let held = budget.try_reserve(reserve_len);
    assert!(held.is_ok());
    let b1 = h.alloc(256);
    let b2 = h.alloc(256);
    assert_eq!(h.call(|c| sys_read(c, fd, b1, 4096)), SyscallOutcome::ok(128));
    assert_eq!(h.mem.read_bytes(b1, 128), Ok(vec![0xAB; 128]));
    assert_eq!(h.call(|c| sys_pread64(c, fd, b2, 4096, FAR)), SyscallOutcome::ok(128));
    assert_eq!(h.mem.read_bytes(b2, 128), Ok(vec![0xAB; 128]));
    drop(held);
    // Both reads asked the file the descriptor holds, opened once, for what fits and no more.
    assert_eq!(probe.count(|op, _| matches!(op, HostOp::ReadAt { len: 128, .. })), 2);
    assert_eq!(content_reads(&probe), 2);
    assert_eq!(probe.count(|op, _| matches!(op, HostOp::OpenFile(_))), 1);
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

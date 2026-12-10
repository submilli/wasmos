//! Regression tests for Round 2 zero-headroom `MAP_SHARED` `munmap`/`msync` writeback,
//! overlapping partial `munmap` + `MAP_FIXED` VMA interval safety, and root bind mount
//! (`guest_prefix == "/"`) synthetic `/proc` & `/dev` preservation.

#![forbid(unsafe_code)]
#![allow(clippy::panic)]

use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    AT_FDCWD, MAP_ANONYMOUS, MAP_FIXED, MAP_PRIVATE, MAP_SHARED, MS_SYNC, O_RDONLY, O_RDWR,
    PROT_READ, PROT_WRITE,
};

use super::HostProbe;
use crate::mem::GuestMem;
use crate::state::tests::insert_test_proc_and_thread;
use crate::syscall::fs::{sys_openat, sys_unlinkat};
use crate::syscall::io::{sys_read, sys_write};
use crate::syscall::mm::{sys_mmap, sys_msync, sys_munmap};
use crate::syscall::seam::{SyscallCtx, SyscallOutcome, begin_syscall, run_handler_step};
use crate::syscall::SyscallHarness;

/// A probed host filesystem with the directories `host/` and `ro/`, which the tests of
/// these rounds mount.
pub(super) fn round_host() -> Arc<HostProbe> {
    let probe = HostProbe::new();
    assert_eq!(probe.fs().mkdir_all("host"), Ok(()));
    assert_eq!(probe.fs().mkdir_all("ro"), Ok(()));
    probe
}

/// Mounts the directory `host_dir` of `probe` at `guest`.
pub(super) fn mount(h: &mut SyscallHarness, probe: &Arc<HostProbe>, guest: &str, host_dir: &str, ro: bool) {
    let dir = probe.dir(host_dir).unwrap_or_else(|e| panic!("no host directory {host_dir}: {e:?}"));
    h.kernel.vfs.add_bind_dir(guest, dir, ro);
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
    let mock = round_host();
    let len = 131_072_u64;
    assert_eq!(mock.fs().write("host/shared.bin", &vec![0x11; 131_072]), Ok(()));

    let mut h = SyscallHarness::new();
    let budget = Arc::clone(&h.kernel.budget);
    mount(&mut h, &mock, "/mnt", "host", false);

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
    assert_eq!(mock.fs().read("host/shared.bin"), Some(vec![0xAA; 131_072]));

    assert_eq!(h.mem.write_bytes(addr, &vec![0xBB; 131_072]), Ok(()));
    assert_eq!(h.call(|c| sys_munmap(c, addr, len)), SyscallOutcome::ok(0));
    assert_eq!(mock.fs().read("host/shared.bin"), Some(vec![0xBB; 131_072]));
    drop(held);
}

#[tokio::test]
async fn overlapping_partial_munmap_and_map_fixed_never_double_free_or_corrupt_vmas() {
    let mock = round_host();
    assert_eq!(mock.fs().write("host/vma.bin", &vec![0x22; 196_608]), Ok(()));

    let mut h = SyscallHarness::new();
    add_sibling_thread(&mut h, 2);
    mount(&mut h, &mock, "/mnt", "host", false);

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
    let disk = mock.fs().read("host/vma.bin").unwrap_or_default();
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
    let gate = mock.hold(|op, _| op.is_write());

    begin_syscall(&mut h.kernel, 1);
    assert_eq!(step_tid(&mut h, 1, 1, |c| sys_munmap(c, base, 131_072)), SyscallOutcome::Block);
    while !gate.entered() {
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

    mock.reset();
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
    let mock = round_host();
    assert_eq!(mock.fs().write("host/hello.txt", b"ROOT_BIND_OK"), Ok(()));
    assert_eq!(mock.fs().mkdir_all("host/sub"), Ok(()));

    let mut h = SyscallHarness::new();
    mount(&mut h, &mock, "/", "host", false);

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

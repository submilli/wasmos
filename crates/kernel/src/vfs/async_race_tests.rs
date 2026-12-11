//! Regression tests for multi-threaded races with a host mount operation in flight:
//! `iovec`/`symlinkat`/`utimensat` TOCTOU snapshots, `1 MiB` budgeted write chunking,
//! `f_pos_lock` serialization, `MAP_SHARED` `munmap`/`msync` safety, atomic `O_APPEND`,
//! read-only `openat`, and `ExecRequest` budget guards.

#![allow(clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    AT_FDCWD, MAP_SHARED, O_APPEND, O_CREAT, O_RDWR, O_WRONLY, PROT_READ, PROT_WRITE,
};
use wasmos_abi::wire::{IoVec, KStat, Timespec};

use super::async_round2_tests::{finish_tid, mount, run_async_tid, step_tid};
use super::{HostOp, HostProbe};
use crate::mem::{GuestMem, GuestMemExt};
use crate::state::tests::insert_test_proc_and_thread;
use crate::syscall::fs::{sys_newfstatat, sys_openat, sys_symlinkat, sys_utimensat};
use crate::syscall::io::{
    sys_close, sys_dup, sys_preadv, sys_pwritev, sys_read, sys_write,
};
use crate::syscall::mm::{sys_mmap, sys_msync, sys_munmap};
use crate::syscall::seam::{SyscallControl, SyscallOutcome, begin_syscall, run_handler_step};
use crate::syscall::spawn_async::sys_execve_async;
use crate::syscall::SyscallHarness;

/// A probed host filesystem with the trees these tests mount: `mock1/`, `mock2/` and `ro/`.
fn race_host() -> Arc<HostProbe> {
    let probe = HostProbe::new();
    let fs = probe.fs();
    assert_eq!(fs.write("mock1/ten.bin", b"0123456789"), Ok(()));
    assert_eq!(fs.write("mock1/app.wasm", b"\0asm\x01\0\0\0pad-bytes!"), Ok(()));
    assert_eq!(fs.mkdir_all("mock1/sub"), Ok(()));
    assert_eq!(fs.mkdir_all("mock2"), Ok(()));
    assert_eq!(fs.write("ro/hello.txt", b"hello"), Ok(()));
    probe
}

/// What a path walk asks of the host: each directory on the way and the last name.
fn is_walk(op: HostOp, _: &str) -> bool {
    matches!(op, HostOp::OpenDir | HostOp::Lookup)
}

#[tokio::test]
async fn iovec_toctou_short_transfer_chunked_budget_write_and_shared_ofd_pos_serialization() {
    let mut h = SyscallHarness::new();
    // Grow VecGuestMem to 4 MiB for multi-MiB chunked write test.
    assert!(h.grow_scratch(64).is_ok());
    let host = race_host();
    mount(&mut h, &host, "/mnt", "mock1", false);
    mount(&mut h, &host, "/ro", "ro", true);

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
    assert_eq!(host.count(|op, _| matches!(op, HostOp::OpenFile(_) | HostOp::CreateFile)), 0);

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

    let rgate = host.hold(|op, _| op.is_read());
    begin_syscall(&mut h.kernel, 1);
    assert_eq!(
        h.call(|c| run_handler_step(c, |ctx| sys_preadv(ctx, fd, iov_arr, 2, 0))),
        SyscallOutcome::Block
    );
    while !rgate.entered() { tokio::task::yield_now().await; }
    // Sibling thread overwrites iov[0].iov_len = 0 while read #0 is blocked!
    assert_eq!(h.mem.write_struct(iov_arr, &IoVec { iov_base: buf0, iov_len: 0 }), Ok(()));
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
    let rgate2 = host.hold(|op, _| op.is_read());
    let rbuf_a = h.alloc(16);
    let rbuf_b = h.alloc(16);
    begin_syscall(&mut h.kernel, 1);
    assert_eq!(step_tid(&mut h, 1, 1, |c| sys_read(c, fd, rbuf_a, 5)), SyscallOutcome::Block);
    begin_syscall(&mut h.kernel, 2);
    assert_eq!(step_tid(&mut h, 1, 2, |c| sys_read(c, dup_fd, rbuf_b, 5)), SyscallOutcome::Block);
    assert!(!h.kernel.fs_async.has_pending(2), "thread 2 must wait on pos_wq before issuing its host read");
    rgate2.release();
    assert_eq!(finish_tid(&mut h, 1, 1, |c| sys_read(c, fd, rbuf_a, 5)).await, SyscallOutcome::ok(5));
    assert!(h.kernel.is_thread_runnable(2));
    assert_eq!(finish_tid(&mut h, 1, 2, |c| sys_read(c, dup_fd, rbuf_b, 5)).await, SyscallOutcome::ok(5));
    assert_eq!(h.mem.read_bytes(rbuf_a, 5), Ok(b"HELLO".to_vec()));
    assert_eq!(h.mem.read_bytes(rbuf_b, 5), Ok(b"56789".to_vec()));

    // H2: 2.25 MiB bind write chunks at `<= 1 MiB` and charges `MemoryBudget` during each host write.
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
    // What the budget holds when each chunk reaches the host.
    let peak = Arc::new(AtomicU64::new(0));
    let (budget, seen) = (Arc::clone(&h.kernel.budget), Arc::clone(&peak));
    host.before(
        |op, _| op.is_write(),
        move |_, _| {
            seen.fetch_max(budget.used(), Ordering::Relaxed);
        },
    );
    let chunk_of = |op: HostOp, path: &str| match op {
        HostOp::WriteAt { len, .. } if path == "mock1/big.bin" => Some(len),
        _ => None,
    };
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| sys_write(c, big_fd, big_buf, big_len)).await,
        SyscallOutcome::ok(i64::try_from(big_len).unwrap_or(0))
    );
    host.reset();
    let chunks: Vec<usize> = host.log().iter().filter_map(|(op, path)| chunk_of(*op, path)).collect();
    assert_eq!(chunks.iter().max(), Some(&(1 << 20)));
    assert_eq!(host.fs().metadata("mock1/big.bin").map(|m| m.len), Some(big_len));
    let peak_used = peak.load(Ordering::Relaxed);
    assert!(peak_used >= base_used + (1 << 20) && peak_used <= base_used + (1 << 20) + 4096);
    assert_eq!(h.call(|c| sys_close(c, big_fd)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_close(c, dup_fd)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_close(c, fd)), SyscallOutcome::ok(0));
}

#[tokio::test]
async fn munmap_vma_race_msync_error_symlinkat_utimensat_escapes_and_exec_budget_guard() {
    let mut h = SyscallHarness::new();
    let host = race_host();
    assert_eq!(h.kernel.vfs.mkdir("/parent", 0o755), Ok(()));
    assert_eq!(h.kernel.vfs.mkdir("/parent/mnt1", 0o755), Ok(()));
    assert_eq!(h.kernel.vfs.mkdir("/mnt2", 0o755), Ok(()));
    assert_eq!(h.kernel.vfs.ensure_file("/local_ts.txt", 0o644, true, false), Ok(()));
    mount(&mut h, &host, "/parent/mnt1", "mock1", false);
    mount(&mut h, &host, "/mnt2", "mock2", false);

    // M2: `symlinkat` across `Bind -> Escaped -> Bind` preserves snapshotted `target` despite guest mutation.
    let tgt_p = h.alloc_cstr("/real/target");
    let lnk_p = h.alloc_cstr("/parent/mnt1/sub/../../../mnt2/escaped_link");
    let mgate = host.hold(is_walk);
    begin_syscall(&mut h.kernel, 1);
    assert_eq!(
        h.call(|c| run_handler_step(c, |ctx| sys_symlinkat(ctx, tgt_p, AT_FDCWD, lnk_p))),
        SyscallOutcome::Block
    );
    while !mgate.entered() { tokio::task::yield_now().await; }
    assert_eq!(h.mem.put_cstr(tgt_p, "/CORRUPTED"), Ok(()));
    mgate.release();
    assert_eq!(
        finish_tid(&mut h, 1, 1, |ctx| sys_symlinkat(ctx, tgt_p, AT_FDCWD, lnk_p)).await,
        SyscallOutcome::ok(0)
    );
    assert_eq!(
        host.fs().read_link("mock2/escaped_link"),
        Some("/real/target".to_string())
    );

    // M7: `utimensat` escaping bind mount to `OverlayTmpFs` preserves step-0 timestamps despite mutation.
    let ts_ptr = h.alloc(32);
    assert_eq!(h.mem.write_struct(ts_ptr, &Timespec { secs: 123_456, nsecs: 789 }), Ok(()));
    assert_eq!(h.mem.write_struct(ts_ptr.saturating_add(16), &Timespec { secs: 654_321, nsecs: 987 }), Ok(()));
    let esc_ts_p = h.alloc_cstr("/parent/mnt1/sub/../../../local_ts.txt");
    let mgate2 = host.hold(is_walk);
    begin_syscall(&mut h.kernel, 1);
    assert_eq!(step_tid(&mut h, 1, 1, |ctx| sys_utimensat(ctx, AT_FDCWD, esc_ts_p, ts_ptr, 0)), SyscallOutcome::Block);
    while !mgate2.entered() { tokio::task::yield_now().await; }
    assert_eq!(h.mem.write_struct(ts_ptr.saturating_add(16), &Timespec { secs: 999_999, nsecs: 0 }), Ok(()));
    mgate2.release();
    assert_eq!(
        finish_tid(&mut h, 1, 1, |ctx| sys_utimensat(ctx, AT_FDCWD, esc_ts_p, ts_ptr, 0)).await,
        SyscallOutcome::ok(0)
    );
    let st_buf = h.alloc(128);
    let local_p = h.alloc_cstr("/local_ts.txt");
    assert_eq!(h.call(|c| sys_newfstatat(c, AT_FDCWD, local_p, st_buf, 0)), SyscallOutcome::ok(0));
    assert_eq!(h.mem.read_struct::<KStat>(st_buf).map(|s| s.mtime_sec), Ok(654_321));

    // M5 + H3: `msync` propagates host write errors, and concurrent `munmap` + `mmap` never aliases!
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
    assert_eq!(h.mem.write_bytes(maddr, b"MAPPED"), Ok(()));
    host.fail(|op, _| op.is_write(), Errno::Eio);
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| sys_msync(c, maddr, 4096, wasmos_abi::linux::MS_SYNC)).await,
        SyscallOutcome::err(Errno::Eio)
    );
    host.reset();
    assert_eq!(host.fs().read("mock1/ten.bin"), Some(b"0123456789".to_vec()));

    // Gate `munmap` writeback on tid 1; verify sibling tid 2 calling `munmap` + `mmap` gets a distinct VMA!
    insert_test_proc_and_thread(&mut h.kernel, 1, 2, SyscallHarness::KB_ADDR);
    let wgate = host.hold(|op, _| op.is_write());
    begin_syscall(&mut h.kernel, 1);
    assert_eq!(
        h.call(|c| run_handler_step(c, |ctx| sys_munmap(ctx, maddr, 4096))),
        SyscallOutcome::Block
    );
    while !wgate.entered() { tokio::task::yield_now().await; }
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
    // The held flush has its file open: the name going to another file now does not move the
    // bytes.
    assert_eq!(host.fs().rename("mock1/ten.bin", "mock1/ten.moved"), Ok(()));
    assert_eq!(host.fs().write("mock1/ten.bin", b"new-file"), Ok(()));
    wgate.release();
    assert_eq!(finish_tid(&mut h, 1, 1, |ctx| sys_munmap(ctx, maddr, 4096)).await, SyscallOutcome::ok(0));
    assert!(host.fs().read("mock1/ten.moved").is_some_and(|d| d.starts_with(b"MAPPED6789")));
    assert_eq!(host.fs().read("mock1/ten.bin"), Some(b"new-file".to_vec()));

    // M6: `sys_execve_async` on bind-mounted Wasm binary retains `wasm_budget` until dropped.
    let base_b = h.kernel.budget.used();
    let app_p = h.alloc_cstr("/parent/mnt1/app.wasm");
    let exec_out = run_async_tid(&mut h, 1, 1, |c| sys_execve_async(c, app_p, 0, 0)).await;
    let SyscallOutcome::Control(SyscallControl::Exec(req)) = exec_out else {
        panic!("expected Exec control");
    };
    assert!(req.wasm_budget.is_some());
    // The request holds the image's bytes and what the process it becomes will be charged.
    let entry = req.charge.as_ref().map_or(0, |g| g.0.bytes());
    assert!(entry >= crate::charge::PROCESS_BYTES);
    assert_eq!(
        h.kernel.budget.used(),
        base_b + u64::try_from(req.wasm_bytes.len()).unwrap_or(0) + entry
    );
    drop(req);
    assert_eq!(h.kernel.budget.used(), base_b);
}

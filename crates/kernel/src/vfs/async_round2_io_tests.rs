//! Regression tests for Round 2 `SYS_spawn` (`RLIMIT_NOFILE` + FIFO), `O_CREAT | O_DIRECTORY`,
//! read-only `O_CREAT`, growing-file budget caps, `pos_wq` `iovec` snapshots, coalesced `O_APPEND`
//! `writev`, `mmap`/`pread64` FD mode checks, and blocking-task panic recovery.

#![forbid(unsafe_code)]
#![allow(clippy::panic)]

use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    AT_FDCWD, MAP_PRIVATE, MAP_SHARED, O_APPEND, O_CREAT, O_DIRECTORY, O_EXCL, O_NONBLOCK,
    O_RDONLY, O_RDWR, O_WRONLY, PROT_READ, PROT_WRITE, S_IFIFO,
};
use wasmos_abi::spawn::{SPAWN_ACTION_DUP2, SPAWN_ACTION_OPEN, SpawnAction, SpawnArgs};
use wasmos_abi::wire::IoVec;

use super::HostOp;
use super::async_round2_tests::{
    add_sibling_thread, finish_tid, mount, round_host, run_async_tid, step_tid,
};
use crate::fd::OpenFileKind;
use crate::mem::{GuestMem, GuestMemExt};
use crate::syscall::fs::{sys_mknodat, sys_openat};
use crate::syscall::fs_async::{AsyncFsStep, run_host_fs_op};
use crate::syscall::io::{sys_pread64, sys_pwrite64, sys_write, sys_writev};
use crate::syscall::mm::sys_mmap;
use crate::syscall::seam::{SyscallControl, SyscallOutcome, begin_syscall};
use crate::syscall::spawn_async::sys_spawn_async;
use crate::syscall::SyscallHarness;

#[test]
fn sys_spawn_enforces_rlimit_nofile_and_opens_fifos() {
    let mut h = SyscallHarness::new();
    let _ = h.kernel.vfs.mkdir("/bin", 0o755);
    let _ = h.kernel.vfs.ensure_file("/bin/child", 0o755, true, false);
    let _ = h.kernel.vfs.write_at("/bin/child", 0, b"\0asm\x01\0\0\0", false);
    if let Ok(p) = h.kernel.active_proc_mut() {
        p.rlimits = p.rlimits.with(wasmos_abi::linux::RLIMIT_NOFILE, (5, 5));
    }

    let exe_p = h.alloc_cstr("/bin/child");
    let fifo_p = h.alloc_cstr("/tmp/spawn.fifo");
    let fifo_mode = i32::try_from(S_IFIFO | 0o600).unwrap_or(0);
    assert_eq!(h.call(|c| sys_mknodat(c, AT_FDCWD, fifo_p, fifo_mode, 0)), SyscallOutcome::ok(0));
    let SyscallOutcome::Done(rfd) =
        h.call(|c| sys_openat(c, AT_FDCWD, fifo_p, O_RDONLY | O_NONBLOCK, 0))
    else {
        panic!("open fifo read");
    };
    assert!(rfd >= 0);

    // DUP2 to fd=5 (>= RLIMIT_NOFILE=5) must fail with EBADF.
    let bad_act = SpawnAction { op: SPAWN_ACTION_DUP2, fd: 1, newfd: 5, oflag: 0, mode: 0, path: 0 };
    let act_ptr = h.alloc(64);
    let sargs_ptr = h.alloc(64);
    assert_eq!(h.mem.write_struct(act_ptr, &bad_act), Ok(()));
    assert_eq!(
        h.mem.write_bytes(
            sargs_ptr,
            &SpawnArgs { actions: act_ptr, actions_len: 1, ..SpawnArgs::default() }.encode(),
        ),
        Ok(())
    );
    assert_eq!(
        h.call(|c| sys_spawn_async(c, exe_p, 0, 0, sargs_ptr)),
        SyscallOutcome::err(Errno::Ebadf)
    );

    // SPAWN_ACTION_OPEN on FIFO at fd=4 (< RLIMIT_NOFILE=5) must attach PipeWrite to child fd 4!
    let ok_act =
        SpawnAction { op: SPAWN_ACTION_OPEN, fd: 4, newfd: 0, oflag: O_WRONLY, mode: 0, path: fifo_p };
    assert_eq!(h.mem.write_struct(act_ptr, &ok_act), Ok(()));
    let SyscallOutcome::Control(SyscallControl::Spawn(mut req)) =
        h.call(|c| sys_spawn_async(c, exe_p, 0, 0, sargs_ptr))
    else {
        panic!("expected Spawn control");
    };
    let child_ofd = req.fds.get(&4).map(|e| e.ofd_id).unwrap_or(0);
    assert!(matches!(
        h.kernel.open_files.get(&child_ofd).map(|o| &o.kind),
        Some(OpenFileKind::PipeWrite(_))
    ));
    h.kernel.release_fd_table(std::mem::take(&mut req.fds));
}

#[test]
fn openat_o_creat_o_directory_and_readonly_existing_and_growing_file_budget() {
    let mock = round_host();
    assert_eq!(mock.fs().write("ro/existing.txt", b"RO_DATA"), Ok(()));
    assert_eq!(mock.fs().write("host/growing.bin", b""), Ok(()));

    let mut h = SyscallHarness::new();
    let budget = Arc::clone(&h.kernel.budget);
    mount(&mut h, &mock, "/rw", "host", false);
    mount(&mut h, &mock, "/ro", "ro", true);

    // O_CREAT | O_DIRECTORY on a missing path must NOT create a regular file on the host.
    let miss_dir = h.alloc_cstr("/rw/never_created");
    assert_eq!(
        h.call(|c| sys_openat(c, AT_FDCWD, miss_dir, O_CREAT | O_DIRECTORY | O_RDONLY, 0o644)),
        SyscallOutcome::err(Errno::Enoent)
    );
    assert!(!mock.fs().exists("host/never_created"));
    assert_eq!(mock.count(|op, _| matches!(op, HostOp::CreateFile)), 0);

    // Read-only mount: O_CREAT | O_RDONLY on existing succeeds; O_CREAT | O_EXCL -> EEXIST; missing -> EROFS.
    let ro_exist = h.alloc_cstr("/ro/existing.txt");
    let ro_miss = h.alloc_cstr("/ro/missing.txt");
    assert!(matches!(
        h.call(|c| sys_openat(c, AT_FDCWD, ro_exist, O_CREAT | O_RDONLY, 0o644)),
        SyscallOutcome::Done(fd) if fd >= 0
    ));
    assert_eq!(
        h.call(|c| sys_openat(c, AT_FDCWD, ro_exist, O_CREAT | O_EXCL | O_RDONLY, 0o644)),
        SyscallOutcome::err(Errno::Eexist)
    );
    assert_eq!(
        h.call(|c| sys_openat(c, AT_FDCWD, ro_miss, O_CREAT | O_RDONLY, 0o644)),
        SyscallOutcome::err(Errno::Erofs)
    );

    // A file that grows past the budget between its `metadata` and its `read_all` is read with
    // the cap that was reserved (0 first) and fails ENOMEM.
    let over = usize::try_from(budget.limit().saturating_add(4096)).unwrap_or(usize::MAX);
    mock.before(
        |op, _| matches!(op, HostOp::ReadAll { .. }),
        move |fs, path| {
            let _ = fs.write(path, &vec![0x5A; over]);
        },
    );
    let binds = h.kernel.vfs.bind_snapshot().unwrap_or_else(|| panic!("binds"));
    assert_eq!(binds.read_path_all_budgeted("/rw/growing.bin").err(), Some(Errno::Enomem));
    mock.reset();
    let caps: Vec<u64> = mock
        .log()
        .into_iter()
        .filter_map(|(op, path)| match op {
            HostOp::ReadAll { max } if path == "host/growing.bin" => Some(max),
            _ => None,
        })
        .collect();
    assert_eq!(caps, [0]);
}

#[tokio::test]
async fn writev_pos_wq_snapshot_append_coalescing_mmap_pread_checks_and_panic_recovery() {
    let mock = round_host();
    assert_eq!(mock.fs().write("host/io.txt", b""), Ok(()));

    let mut h = SyscallHarness::new();
    add_sibling_thread(&mut h, 2);
    mount(&mut h, &mock, "/mnt", "host", false);

    let p = h.alloc_cstr("/mnt/io.txt");
    let SyscallOutcome::Done(rw_i64) =
        run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, p, O_RDWR, 0)).await
    else {
        panic!("rw");
    };
    let SyscallOutcome::Done(ro_i64) =
        run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, p, O_RDONLY, 0)).await
    else {
        panic!("ro");
    };
    let SyscallOutcome::Done(wo_i64) =
        run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, p, O_WRONLY | O_APPEND, 0)).await
    else {
        panic!("wo");
    };
    let (rw_fd, ro_fd, wo_fd) = (
        i32::try_from(rw_i64).unwrap_or(-1),
        i32::try_from(ro_i64).unwrap_or(-1),
        i32::try_from(wo_i64).unwrap_or(-1),
    );

    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| sys_mmap(c, 0, 4096, PROT_READ, MAP_PRIVATE, wo_fd, 0)).await,
        SyscallOutcome::err(Errno::Eacces)
    );
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| {
            sys_mmap(c, 0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, ro_fd, 0)
        })
        .await,
        SyscallOutcome::err(Errno::Eacces)
    );
    assert!(matches!(
        run_async_tid(&mut h, 1, 1, |c| {
            sys_mmap(c, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, ro_fd, 0)
        })
        .await,
        SyscallOutcome::Done(a) if a > 0
    ));
    let scratch = h.alloc(32);
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| sys_pread64(c, wo_fd, scratch, 4, 0)).await,
        SyscallOutcome::err(Errno::Ebadf)
    );
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| sys_pread64(c, rw_fd, scratch, 4, u64::MAX)).await,
        SyscallOutcome::err(Errno::Einval)
    );
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| sys_pwrite64(c, rw_fd, scratch, 4, u64::MAX)).await,
        SyscallOutcome::err(Errno::Einval)
    );

    // Multi-segment O_APPEND writev must coalesce into a single host write, an append!
    let s1 = h.alloc(8);
    let s2 = h.alloc(8);
    assert_eq!(h.mem.write_bytes(s1, b"ONE-"), Ok(()));
    assert_eq!(h.mem.write_bytes(s2, b"TWO"), Ok(()));
    let app_iov = h.alloc(32);
    assert_eq!(h.mem.write_struct(app_iov, &IoVec { iov_base: s1, iov_len: 4 }), Ok(()));
    assert_eq!(
        h.mem.write_struct(app_iov.saturating_add(16), &IoVec { iov_base: s2, iov_len: 3 }),
        Ok(())
    );
    assert_eq!(mock.count(|op, _| op.is_write()), 0);
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| sys_writev(c, wo_fd, app_iov, 2)).await,
        SyscallOutcome::ok(7)
    );
    let writes: Vec<_> = mock.log().into_iter().filter(|(op, _)| op.is_write()).collect();
    assert!(
        matches!(
            writes.as_slice(),
            [(HostOp::WriteAt { len: 7, append: true, .. }, path)] if path == "host/io.txt"
        ),
        "{writes:?}"
    );
    assert_eq!(mock.fs().read("host/io.txt"), Some(b"ONE-TWO".to_vec()));

    // Block tid=2 on pos_wq (held by tid=1), mutate tid=2's iov_ptr, verify snapshot protects tid=2!
    let gate = mock.hold(|op, _| op.is_write());
    begin_syscall(&mut h.kernel, 1);
    assert_eq!(step_tid(&mut h, 1, 1, |c| sys_write(c, rw_fd, s1, 4)), SyscallOutcome::Block);
    while !gate.entered() {
        tokio::task::yield_now().await;
    }
    let t2_iov = h.alloc(16);
    assert_eq!(h.mem.write_struct(t2_iov, &IoVec { iov_base: s2, iov_len: 3 }), Ok(()));
    begin_syscall(&mut h.kernel, 2);
    assert_eq!(
        step_tid(&mut h, 1, 2, |c| sys_writev(c, rw_fd, t2_iov, 1)),
        SyscallOutcome::Block
    );
    assert_eq!(
        h.mem.write_struct(t2_iov, &IoVec { iov_base: u64::MAX.saturating_sub(8), iov_len: 99 }),
        Ok(())
    );

    gate.release();
    assert_eq!(finish_tid(&mut h, 1, 1, |c| sys_write(c, rw_fd, s1, 4)).await, SyscallOutcome::ok(4));
    assert_eq!(
        finish_tid(&mut h, 1, 2, |c| sys_writev(c, rw_fd, t2_iov, 1)).await,
        SyscallOutcome::ok(3)
    );

    // tid=2's write is the 3 bytes its iovec named when it was called, after tid=1's 4.
    let last_write = mock.log().into_iter().rfind(|(op, _)| op.is_write());
    assert_eq!(
        last_write.map(|(op, _)| op),
        Some(HostOp::WriteAt { offset: 4, len: 3, append: false })
    );

    // A panic in the blocking closure wakes the thread with `EIO` and is the OS's fault.
    assert!(!h.kernel.fault().is_faulted());
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| {
            match run_host_fs_op(c, || -> Result<_, Errno> { panic!("simulated host_fs panic") }) {
                AsyncFsStep::Blocked => SyscallOutcome::Block,
                AsyncFsStep::Ready(Ok(_)) => SyscallOutcome::ok(0),
                AsyncFsStep::Ready(Err(e)) => SyscallOutcome::err(e),
            }
        })
        .await,
        SyscallOutcome::err(Errno::Eio)
    );
    assert_eq!(
        h.kernel.fault().reason().as_deref(),
        Some("kernel panic in a host filesystem operation: simulated host_fs panic")
    );
}

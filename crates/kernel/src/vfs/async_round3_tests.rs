//! Regression tests for Round 3 findings:
//! 1. `openat` FD reservation (`EMFILE` / `dup3` `EBUSY`) and `O_DIRECTORY` / `EISDIR` checks before `O_TRUNC`.
//! 2. `sys_read`, `sys_pread64`, `sys_readv`, and `sys_preadv` budget-capped read completion without 1-byte clamping or premature EOF.
//! 3. `SIGSTOP` during in-flight `fs_async` disk I/O releasing `ofd.pos_owner` before stopping (preventing cross-process deadlock).
//! 4. In-mount host symlinks crossing into `/proc`, `/dev`, or nested bind mounts while blocking sandbox escapes.
//! 5. `SYS_spawn` action path snapshots, `fcntl(SEEK_END)` `Flock` snapshots, and `sys_getdents64` cleanup.

#![forbid(unsafe_code)]
#![allow(clippy::panic)]

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    AT_FDCWD, AT_SYMLINK_NOFOLLOW, F_SETLK, F_WRLCK, O_DIRECTORY, O_RDONLY, O_RDWR, O_TRUNC,
    O_WRONLY, SEEK_END, SEEK_SET, S_IFDIR, S_IFLNK, S_IFMT,
};
use wasmos_abi::spawn::{SPAWN_ACTION_OPEN, SpawnAction, SpawnArgs};
use wasmos_abi::wire::{Flock, IoVec, KStat};

use super::async_round2_tests::{Gate, Round2MockFs, add_sibling_thread, finish_tid, run_async_tid, step_tid};
use super::{BaseImage, Vfs};
use crate::fd::FdEntry;
use crate::mem::{GuestMem, GuestMemExt};
use crate::sched::ThreadState;
use crate::signal::{SIGCONT, SIGSTOP};
use crate::state::tests::insert_test_proc_and_thread;
use crate::syscall::fs::{sys_getdents64, sys_newfstatat, sys_openat};
use crate::syscall::io::{
    sys_dup, sys_dup3, sys_fcntl, sys_pread64, sys_preadv, sys_read, sys_readv,
};
use crate::syscall::seam::{SyscallControl, SyscallOutcome, begin_syscall};
use crate::syscall::spawn_async::sys_spawn_async;
use crate::syscall::SyscallHarness;

#[tokio::test]
async fn openat_never_truncates_on_enotdir_eisdir_or_emfile_and_reserves_fd_against_dup3() {
    let mock = Round2MockFs::new();
    mock.put_file("/host/important.db", b"CRITICAL_PAYLOAD");
    if let Ok(mut d) = mock.dirs.lock() {
        d.insert(PathBuf::from("/host/subdir"));
        d.insert(PathBuf::from("/ro/subdir"));
    }

    let mut h = SyscallHarness::new();
    add_sibling_thread(&mut h, 2);
    let budget = Arc::clone(&h.kernel.budget);
    h.kernel.vfs = Vfs::with_host_fs(&BaseImage::new(), budget, mock.clone());
    h.kernel.vfs.add_bind_mount("/mnt", PathBuf::from("/host"), false);
    h.kernel.vfs.add_bind_mount("/ro", PathBuf::from("/ro"), true);

    let db_p = h.alloc_cstr("/mnt/important.db");
    let rw_dir = h.alloc_cstr("/mnt/subdir");
    let ro_dir = h.alloc_cstr("/ro/subdir");

    // 1. O_RDWR | O_TRUNC | O_DIRECTORY on a regular file fails ENOTDIR WITHOUT truncating!
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| {
            sys_openat(c, AT_FDCWD, db_p, O_RDWR | O_TRUNC | O_DIRECTORY, 0)
        })
        .await,
        SyscallOutcome::err(Errno::Enotdir)
    );
    assert_eq!(mock.get_file("/host/important.db"), Some(b"CRITICAL_PAYLOAD".to_vec()));

    // 2. O_RDONLY | O_TRUNC on directories returns EISDIR on both rw and ro mounts.
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, rw_dir, O_RDONLY | O_TRUNC, 0)).await,
        SyscallOutcome::err(Errno::Eisdir)
    );
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, ro_dir, O_RDONLY | O_TRUNC, 0)).await,
        SyscallOutcome::err(Errno::Eisdir)
    );

    // 3. At RLIMIT_NOFILE (3 open fds: 0, 1, 2), O_WRONLY | O_TRUNC fails EMFILE BEFORE truncating!
    if let Ok(p) = h.kernel.active_proc_mut() {
        p.rlimits = p.rlimits.with(wasmos_abi::linux::RLIMIT_NOFILE, (3, 3));
    }
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, db_p, O_WRONLY | O_TRUNC, 0)).await,
        SyscallOutcome::err(Errno::Emfile)
    );
    assert_eq!(mock.get_file("/host/important.db"), Some(b"CRITICAL_PAYLOAD".to_vec()));

    // 4. Raise limit to 5: while tid=1 is mid-openat (reserving fd=3), sibling dup3(0, 3, 0) gets EBUSY and dup(0) gets 4!
    if let Ok(p) = h.kernel.active_proc_mut() {
        p.rlimits = p.rlimits.with(wasmos_abi::linux::RLIMIT_NOFILE, (5, 5));
    }
    begin_syscall(&mut h.kernel, 1);
    assert_eq!(step_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, db_p, O_RDONLY, 0)), SyscallOutcome::Block);
    assert_eq!(step_tid(&mut h, 1, 2, |c| sys_dup3(c, 0, 3, 0)), SyscallOutcome::err(Errno::Ebusy));
    assert_eq!(step_tid(&mut h, 1, 2, |c| sys_dup(c, 0, 0, false)), SyscallOutcome::ok(4));
    assert_eq!(finish_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, db_p, O_RDONLY, 0)).await, SyscallOutcome::ok(3));
}

#[tokio::test]
async fn tight_budget_async_reads_and_preadv_return_full_chunks_without_one_byte_clamping() {
    let mock = Round2MockFs::new();
    let payload: Vec<u8> = (0..196_608_u32).map(|i| u8::try_from(i & 0xFF).unwrap_or(0)).collect();
    mock.put_file("/host/stream.bin", &payload);

    let mut h = SyscallHarness::new();
    assert!(h.mem.grow_pages(8).is_ok());
    let budget = Arc::clone(&h.kernel.budget);
    h.kernel.vfs = Vfs::with_host_fs(&BaseImage::new(), Arc::clone(&budget), mock);
    h.kernel.vfs.add_bind_mount("/mnt", PathBuf::from("/host"), true);

    let p = h.alloc_cstr("/mnt/stream.bin");
    let SyscallOutcome::Done(fd_i64) =
        run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, p, O_RDONLY, 0)).await
    else {
        panic!("open stream.bin");
    };
    let fd = i32::try_from(fd_i64).unwrap_or(-1);
    let dst = h.alloc(196_608);

    // Leave exactly 64 KiB of MemoryBudget slack (`avail == 65_536`).
    let slack = 65_536_u64;
    let held = budget
        .try_reserve(budget.limit().saturating_sub(budget.used()).saturating_sub(slack))
        .unwrap_or_else(|_| panic!("reserve slack"));

    // sys_read(64 KiB) and sys_pread64(64 KiB) must return all 65_536 bytes (not 1 byte!).
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| sys_read(c, fd, dst, 65_536)).await,
        SyscallOutcome::ok(65_536)
    );
    assert_eq!(h.mem.read_bytes(dst, 65_536).ok().as_deref(), payload.get(..65_536));
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| sys_pread64(c, fd, dst, 65_536, 65_536)).await,
        SyscallOutcome::ok(65_536)
    );
    assert_eq!(h.mem.read_bytes(dst, 65_536).ok().as_deref(), payload.get(65_536..131_072));

    // sys_readv(64 KiB) must also transfer all 65_536 bytes.
    let iov_ptr = h.alloc(32);
    assert_eq!(h.mem.write_struct(iov_ptr, &IoVec { iov_base: dst, iov_len: 65_536 }), Ok(()));
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| sys_readv(c, fd, iov_ptr, 1)).await,
        SyscallOutcome::ok(65_536)
    );

    // sys_preadv(192 KiB across 2 iovecs) with only 64 KiB budget slack must stream all 196_608 bytes!
    assert_eq!(h.mem.write_struct(iov_ptr, &IoVec { iov_base: dst, iov_len: 131_072 }), Ok(()));
    assert_eq!(
        h.mem.write_struct(
            iov_ptr.saturating_add(16),
            &IoVec { iov_base: dst.saturating_add(131_072), iov_len: 65_536 },
        ),
        Ok(())
    );
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| sys_preadv(c, fd, iov_ptr, 2, 0)).await,
        SyscallOutcome::ok(196_608)
    );
    assert_eq!(h.mem.read_bytes(dst, 196_608), Ok(payload));
    drop(held);
}

#[tokio::test]
async fn sigstop_during_inflight_fs_op_releases_ofd_pos_owner_before_stopping_child() {
    let mock = Round2MockFs::new();
    mock.put_file("/host/shared_ofd.txt", b"CHILD_PARENT");

    let mut h = SyscallHarness::new();
    insert_test_proc_and_thread(&mut h.kernel, 2, 20, SyscallHarness::KB_ADDR);
    let budget = Arc::clone(&h.kernel.budget);
    h.kernel.vfs = Vfs::with_host_fs(&BaseImage::new(), budget, mock.clone());
    h.kernel.vfs.add_bind_mount("/mnt", PathBuf::from("/host"), true);

    let p = h.alloc_cstr("/mnt/shared_ofd.txt");
    let SyscallOutcome::Done(fd_i64) =
        run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, p, O_RDONLY, 0)).await
    else {
        panic!("open");
    };
    let fd = i32::try_from(fd_i64).unwrap_or(-1);
    let ofd_id = h.kernel.processes.get(&1).and_then(|pr| pr.fds.get(&fd)).map(|e| e.ofd_id).unwrap_or(0);
    h.kernel.retain_ofd(ofd_id);
    if let Some(child) = h.kernel.processes.get_mut(&2) {
        child.fds.insert(fd, FdEntry { ofd_id, cloexec: false });
    }

    let c_buf = h.alloc(16);
    let p_buf = h.alloc(16);
    let gate = Gate::new();
    if let Ok(mut g) = mock.read_gate.lock() {
        *g = Some(Arc::clone(&gate));
    }

    // Child (pid=2, tid=20) enters read, acquires pos_owner, and blocks on HostFs.
    begin_syscall(&mut h.kernel, 20);
    assert_eq!(step_tid(&mut h, 2, 20, |c| sys_read(c, fd, c_buf, 6)), SyscallOutcome::Block);
    while !gate.entered.load(Ordering::Acquire) {
        tokio::task::yield_now().await;
    }

    // Parent (pid=1, tid=1) sends SIGSTOP to Child, then calls read() on the shared OFD!
    h.kernel.send_signal_to_pid(2, SIGSTOP);
    // Even if Child steps before HostFs finishes, SIGSTOP is deferred while pos_owner/PendingFsOp is held.
    assert_eq!(step_tid(&mut h, 2, 20, |c| sys_read(c, fd, c_buf, 6)), SyscallOutcome::Block);
    assert_eq!(h.kernel.processes.get(&2).map(|pr| pr.stopped), Some(false));

    begin_syscall(&mut h.kernel, 1);
    assert_eq!(step_tid(&mut h, 1, 1, |c| sys_read(c, fd, p_buf, 6)), SyscallOutcome::Block);

    // Release HostFs gate: Child completes read, releases pos_owner (waking Parent!), and stops with Completed(6)!
    if let Ok(mut g) = mock.read_gate.lock() {
        *g = None;
    }
    gate.release();
    let n = Arc::clone(h.kernel.fs_async.wake_queue().notify_handle());
    while !h.kernel.is_thread_runnable(20) {
        h.kernel.flush_net_wakes();
        if !h.kernel.is_thread_runnable(20) {
            n.notified().await;
            h.kernel.flush_net_wakes();
        }
    }
    assert_eq!(step_tid(&mut h, 2, 20, |c| sys_read(c, fd, c_buf, 6)), SyscallOutcome::Block);
    h.kernel.finish_process_step(2, 20);
    assert_eq!(h.kernel.processes.get(&2).map(|pr| pr.stopped), Some(true));
    assert_eq!(h.kernel.threads.get(&20).map(|t| t.state), Some(ThreadState::Stopped));
    assert!(h.kernel.is_thread_runnable(1), "Parent must be woken from pos_wq before Child stops!");

    // Parent completes its read of bytes [6..12) WITHOUT waiting for SIGCONT on Child!
    assert_eq!(finish_tid(&mut h, 1, 1, |c| sys_read(c, fd, p_buf, 6)).await, SyscallOutcome::ok(6));
    assert_eq!(h.mem.read_bytes(p_buf, 6), Ok(b"PARENT".to_vec()));

    // SIGCONT resumes Child, which delivers its stashed Completed(6) return value!
    h.kernel.send_signal_to_pid(2, SIGCONT);
    assert_eq!(step_tid(&mut h, 2, 20, |c| sys_read(c, fd, c_buf, 6)), SyscallOutcome::ok(6));
    assert_eq!(h.mem.read_bytes(c_buf, 6), Ok(b"CHILD_".to_vec()));
}

#[tokio::test]
async fn bind_symlinks_to_dev_proc_and_nested_mounts_escape_cleanly_and_snapshots_hold() {
    let mock = Round2MockFs::new();
    if let Ok(mut d) = mock.dirs.lock() {
        d.insert(PathBuf::from("/host/etc"));
        d.insert(PathBuf::from("/sub"));
    }
    mock.put_file("/sub/nested.txt", b"NESTED_OK");
    mock.put_file("/host/bin.wasm", b"\0asm\x01\0\0\0");
    if let Ok(mut s) = mock.symlinks.lock() {
        s.insert(PathBuf::from("/host/dev_link"), PathBuf::from("dev"));
        s.insert(PathBuf::from("/host/etc/mtab"), PathBuf::from("../proc/self/stat"));
        s.insert(PathBuf::from("/host/to_sub"), PathBuf::from("sub_mnt/nested.txt"));
        s.insert(PathBuf::from("/sub/bad_escape"), PathBuf::from("../outside"));
    }

    let mut h = SyscallHarness::new();
    let budget = Arc::clone(&h.kernel.budget);
    h.kernel.vfs = Vfs::with_host_fs(&BaseImage::new(), budget, mock.clone());
    h.kernel.vfs.add_bind_mount("/", PathBuf::from("/host"), false);
    h.kernel.vfs.add_bind_mount("/sub_mnt", PathBuf::from("/sub"), true);

    let dev_link = h.alloc_cstr("/dev_link");
    let mtab = h.alloc_cstr("/etc/mtab");
    let to_sub = h.alloc_cstr("/to_sub");
    let bad_esc = h.alloc_cstr("/sub_mnt/bad_escape");
    let st_ptr = h.alloc(128);
    let buf = h.alloc(128);

    // stat("/dev_link") follows into DevFs (S_IFDIR), while lstat returns S_IFLNK!
    assert_eq!(run_async_tid(&mut h, 1, 1, |c| sys_newfstatat(c, AT_FDCWD, dev_link, st_ptr, 0)).await, SyscallOutcome::ok(0));
    assert_eq!(h.mem.read_struct::<KStat>(st_ptr).unwrap_or_default().mode & S_IFMT, S_IFDIR);
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| sys_newfstatat(c, AT_FDCWD, dev_link, st_ptr, AT_SYMLINK_NOFOLLOW)).await,
        SyscallOutcome::ok(0)
    );
    assert_eq!(h.mem.read_struct::<KStat>(st_ptr).unwrap_or_default().mode & S_IFMT, S_IFLNK);

    // /etc/mtab -> ../proc/self/stat escapes into ProcFs!
    let SyscallOutcome::Done(mfd) = run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, mtab, O_RDONLY, 0)).await else { panic!("mtab") };
    assert!(matches!(run_async_tid(&mut h, 1, 1, |c| sys_read(c, i32::try_from(mfd).unwrap_or(-1), buf, 64)).await, SyscallOutcome::Done(n) if n > 0));

    // /to_sub -> sub_mnt/nested.txt crosses into nested mount /sub_mnt, while /sub_mnt/bad_escape -> ../outside fails EACCES!
    let SyscallOutcome::Done(sfd) = run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, to_sub, O_RDONLY, 0)).await else { panic!("to_sub") };
    assert_eq!(run_async_tid(&mut h, 1, 1, |c| sys_read(c, i32::try_from(sfd).unwrap_or(-1), buf, 32)).await, SyscallOutcome::ok(9));
    assert_eq!(h.mem.read_bytes(buf, 9), Ok(b"NESTED_OK".to_vec()));
    assert_eq!(run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, bad_esc, O_RDONLY, 0)).await, SyscallOutcome::err(Errno::Eacces));

    // fcntl(SEEK_END) Flock snapshot + SYS_spawn action path snapshot + getdents64 cleanup!
    let fl_ptr = h.alloc(32);
    assert_eq!(h.mem.write_struct(fl_ptr, &Flock { l_type: F_WRLCK, l_whence: SEEK_END, l_start: 0, l_len: 4, l_pid: 0 }), Ok(()));
    let bin_p = h.alloc_cstr("/bin.wasm");
    let SyscallOutcome::Done(rwfd_i64) = run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, bin_p, O_RDWR, 0)).await else { panic!("bin") };
    let rwfd = i32::try_from(rwfd_i64).unwrap_or(-1);
    begin_syscall(&mut h.kernel, 1);
    assert_eq!(step_tid(&mut h, 1, 1, |c| sys_fcntl(c, rwfd, F_SETLK, fl_ptr)), SyscallOutcome::Block);
    assert_eq!(h.mem.write_struct(fl_ptr, &Flock { l_type: F_WRLCK, l_whence: SEEK_SET, l_start: -999, l_len: 1, l_pid: 0 }), Ok(()));
    assert_eq!(finish_tid(&mut h, 1, 1, |c| sys_fcntl(c, rwfd, F_SETLK, fl_ptr)).await, SyscallOutcome::ok(0));

    // SYS_spawn action[1].path mutated while action[0] is blocked off-lock must still open original path!
    let p0 = h.alloc_cstr("/to_sub");
    let p1 = h.alloc(32);
    assert_eq!(h.mem.write_bytes(p1, b"/to_sub\0"), Ok(()));
    let acts_ptr = h.alloc(128);
    assert_eq!(h.mem.write_struct(acts_ptr, &SpawnAction { op: SPAWN_ACTION_OPEN, fd: 5, newfd: 0, oflag: O_RDONLY, mode: 0, path: p0 }), Ok(()));
    assert_eq!(h.mem.write_struct(acts_ptr.saturating_add(u64::try_from(SpawnAction::BYTES).unwrap_or(32)), &SpawnAction { op: SPAWN_ACTION_OPEN, fd: 6, newfd: 0, oflag: O_RDONLY, mode: 0, path: p1 }), Ok(()));
    let sargs_ptr = h.alloc(64);
    assert_eq!(h.mem.write_bytes(sargs_ptr, &SpawnArgs { actions: acts_ptr, actions_len: 2, ..SpawnArgs::default() }.encode()), Ok(()));
    begin_syscall(&mut h.kernel, 1);
    assert_eq!(step_tid(&mut h, 1, 1, |c| sys_spawn_async(c, bin_p, 0, 0, sargs_ptr)), SyscallOutcome::Block);
    assert_eq!(h.mem.write_bytes(p1, b"/nonexistent\0"), Ok(()));
    let SyscallOutcome::Control(SyscallControl::Spawn(mut req)) =
        finish_tid(&mut h, 1, 1, |c| sys_spawn_async(c, bin_p, 0, 0, sargs_ptr)).await
    else {
        panic!("spawn failed after action path mutation");
    };
    assert!(req.fds.contains_key(&6));
    h.kernel.release_fd_table(std::mem::take(&mut req.fds));

    // sys_getdents64 small-buffer EINVAL cleans up pinned_ofd and pos_owner on direct h.call!
    let SyscallOutcome::Done(dfd_i64) = run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, dev_link, O_RDONLY | O_DIRECTORY, 0)).await else { panic!("dir") };
    let dfd = i32::try_from(dfd_i64).unwrap_or(-1);
    assert_eq!(h.call(|c| sys_getdents64(c, dfd, buf, 1)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.kernel.fs_async.pinned_ofd(1), None);
}

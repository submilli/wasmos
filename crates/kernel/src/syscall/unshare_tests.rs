//! Unit tests for per-thread descriptor tables (`CLONE_THREAD` without `CLONE_FILES`) and
//! `unshare(CLONE_FILES)`.

#![allow(clippy::panic)]

use wasmos_abi::Errno;
use wasmos_abi::kernel_block;
use wasmos_abi::linux::{
    AT_FDCWD, CLONE_FILES, CLONE_FS, CLONE_SIGHAND, CLONE_THREAD, CLONE_VM, F_GETFD, F_GETFL,
    F_GETLK, F_SETFD, F_SETFL, F_SETLK, F_WRLCK, FD_CLOEXEC, O_APPEND, O_CREAT, O_RDONLY, O_RDWR,
    SEEK_SET,
};
use wasmos_abi::syscalls::nr;
use wasmos_abi::wire::{Flock, KStat};

use crate::mem::{GuestMem, GuestMemExt};
use crate::state::{ThreadEntry, ThreadState};
use crate::syscall::fs::{sys_newfstatat, sys_openat, sys_readlinkat};
use crate::syscall::io::{sys_close, sys_dup3, sys_fcntl, sys_pipe2, sys_read, sys_write};
use crate::syscall::process::sys_thread_clone;
use crate::syscall::{SyscallControl, SyscallHarness, SyscallOutcome};

const REQ_THREAD_FLAGS: u64 = CLONE_VM | CLONE_FS | CLONE_SIGHAND | CLONE_THREAD;

fn arg(v: i32) -> u64 {
    u64::from_ne_bytes(i64::from(v).to_ne_bytes())
}

fn ok_fd(out: SyscallOutcome) -> i32 {
    match out {
        SyscallOutcome::Done(v) if v >= 0 => {
            i32::try_from(v).unwrap_or_else(|_| panic!("bad fd {v}"))
        }
        other => panic!("expected fd, got {other:?}"),
    }
}

/// Inserts a sibling thread `tid` of `h.pid`, sharing or copying `creator_tid`'s descriptor table.
fn add_thread(h: &mut SyscallHarness, creator_tid: i32, tid: i32, share_files: bool) {
    let kb = h.alloc(128);
    let _ = h.mem.write_u32(kb.saturating_add(kernel_block::STATE_OFFSET), kernel_block::STATE_RUNNING);
    let fd_table = if share_files {
        h.kernel
            .share_thread_fd_table(creator_tid)
            .unwrap_or_else(|e| panic!("share_thread_fd_table: {e:?}"))
    } else {
        h.kernel
            .clone_thread_fd_table(creator_tid)
            .unwrap_or_else(|e| panic!("clone_thread_fd_table: {e:?}"))
    };
    let mut entry = ThreadEntry::new(tid, h.pid, kb);
    entry.fd_table = fd_table;
    entry.state = ThreadState::Runnable;
    h.kernel.threads.insert(tid, entry);
    if let Some(p) = h.kernel.processes.get_mut(&h.pid) {
        p.threads.push(tid);
    }
}

#[test]
fn sys_thread_clone_allows_omitting_clone_files_and_still_requires_vm_fs_sighand() {
    let mut h = SyscallHarness::new();
    let (sp, boot) = (0x3_0000, 0x4_0000);

    // Without CLONE_FILES: accepted with `share_files == false`.
    match h.call(|c| sys_thread_clone(c, REQ_THREAD_FLAGS, sp, 0, boot, 0)) {
        SyscallOutcome::Control(SyscallControl::CloneThread(req)) => {
            assert!(!req.share_files);
        }
        other => panic!("expected CloneThread, got {other:?}"),
    }

    // With CLONE_FILES: accepted with `share_files == true`.
    match h.call(|c| sys_thread_clone(c, REQ_THREAD_FLAGS | CLONE_FILES, sp, 0, boot, 0)) {
        SyscallOutcome::Control(SyscallControl::CloneThread(req)) => {
            assert!(req.share_files);
        }
        other => panic!("expected CloneThread, got {other:?}"),
    }

    // Missing any of CLONE_VM, CLONE_FS, CLONE_SIGHAND, or CLONE_THREAD stays EINVAL.
    for missing in [CLONE_VM, CLONE_FS, CLONE_SIGHAND, CLONE_THREAD] {
        assert_eq!(
            h.call(|c| sys_thread_clone(c, (REQ_THREAD_FLAGS | CLONE_FILES) & !missing, sp, 0, boot, 0)),
            SyscallOutcome::err(Errno::Einval),
            "missing {missing:#x}"
        );
    }
}

#[test]
fn thread_without_clone_files_gets_independent_table_sharing_descriptions_until_exit() {
    let mut h = SyscallHarness::new();
    let pair = h.alloc(8);
    assert_eq!(h.call(|c| sys_pipe2(c, pair, 0)), SyscallOutcome::ok(0));
    let rfd = h.mem.read_i32(pair).unwrap_or(-1);
    let wfd = h.mem.read_i32(pair.saturating_add(4)).unwrap_or(-1);

    let file_p = h.alloc_cstr("/tmp/shared_ofd");
    let ffd = ok_fd(h.call(|c| sys_openat(c, AT_FDCWD, file_p, O_CREAT | O_RDWR, 0o644)));

    // Thread 2 is cloned WITHOUT CLONE_FILES.
    add_thread(&mut h, 1, 2, false);

    // Thread 1 closes its write end of the pipe; Thread 2 still holds its copy of `wfd`, so
    // `rfd` in Thread 1 must NOT observe EOF yet.
    assert_eq!(h.call(|c| sys_close(c, wfd)), SyscallOutcome::ok(0));

    // Thread 2 closes `rfd`, flips `FD_CLOEXEC` on `ffd` (per-descriptor) and `O_APPEND` on `ffd`
    // (per-open-file-description), opens a brand-new file into slot `rfd`, and writes to `wfd`.
    h.tid = 2;
    assert_eq!(h.call(|c| sys_close(c, rfd)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_fcntl(c, ffd, F_SETFD, u64::try_from(FD_CLOEXEC).unwrap_or(1))), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_fcntl(c, ffd, F_SETFL, u64::try_from(O_APPEND).unwrap_or(0))), SyscallOutcome::ok(0));

    let other_p = h.alloc_cstr("/tmp/thread2_only");
    let t2_fd = ok_fd(h.call(|c| sys_openat(c, AT_FDCWD, other_p, O_CREAT | O_RDWR, 0o644)));
    assert_eq!(t2_fd, rfd, "Thread 2 reuses closed slot rfd in its own table");

    let msg = h.alloc(8);
    assert_eq!(h.mem.write_bytes(msg, b"ping"), Ok(()));
    assert_eq!(h.call(|c| sys_write(c, wfd, msg, 4)), SyscallOutcome::ok(4));

    // If Thread 2 spawns Thread 3 WITH CLONE_FILES, Thread 3 shares Thread 2's table (not Thread 1's).
    add_thread(&mut h, 2, 3, true);
    h.tid = 3;
    assert_eq!(h.call(|c| sys_fcntl(c, ffd, F_GETFD, 0)), SyscallOutcome::ok(i64::from(FD_CLOEXEC)));

    // Thread 1 still has the original pipe reader at `rfd`, `FD_CLOEXEC` unset on `ffd`, and
    // sees `O_APPEND` on the shared open file description.
    h.tid = 1;
    assert_eq!(h.call(|c| sys_fcntl(c, ffd, F_GETFD, 0)), SyscallOutcome::ok(0));
    let fl = match h.call(|c| sys_fcntl(c, ffd, F_GETFL, 0)) {
        SyscallOutcome::Done(v) => i32::try_from(v).unwrap_or(0),
        other => panic!("F_GETFL: {other:?}"),
    };
    assert_ne!(fl & O_APPEND, 0);

    let rbuf = h.alloc(8);
    assert_eq!(h.call(|c| sys_read(c, rfd, rbuf, 4)), SyscallOutcome::ok(4));
    assert_eq!(h.mem.read_bytes(rbuf, 4), Ok(b"ping".to_vec()));

    // Exiting Thread 2 alone leaves `wfd` alive because Thread 3 shares Thread 2's table;
    // exiting Thread 3 drops the last reference to that table and closes `wfd`, giving EOF on `rfd`.
    assert!(h.kernel.mark_thread_dead(2).is_some());
    assert!(h.kernel.pipes.get(&1).is_some_and(|p| p.writers == 1));
    assert!(h.kernel.mark_thread_dead(3).is_some());
    assert_eq!(h.call(|c| sys_read(c, rfd, rbuf, 4)), SyscallOutcome::ok(0));
}

#[test]
fn unshare_clone_files_detaches_shared_table_and_rejects_unsupported_flags() {
    let mut h = SyscallHarness::new();
    let p_a = h.alloc_cstr("/tmp/a");
    let fd_a = ok_fd(h.call(|c| sys_openat(c, AT_FDCWD, p_a, O_CREAT | O_RDWR, 0o644)));

    // Invalid flags fail with EINVAL; 0 and unsharing a sole table are no-ops.
    let initial_table = h.kernel.thread_fd_table(1);
    assert_eq!(h.step_nr(nr::UNSHARE, &[0]), SyscallOutcome::ok(0));
    assert_eq!(h.step_nr(nr::UNSHARE, &[CLONE_FILES]), SyscallOutcome::ok(0));
    assert_eq!(h.kernel.thread_fd_table(1), initial_table, "sole owner is not copied");
    for bad in [CLONE_FS, CLONE_VM, CLONE_SIGHAND, CLONE_THREAD, 0x0002_0000, 0xffff_ffff_8000_0000] {
        assert_eq!(h.step_nr(nr::UNSHARE, &[bad]), SyscallOutcome::err(Errno::Einval));
        assert_eq!(h.step_nr(nr::UNSHARE, &[CLONE_FILES | bad]), SyscallOutcome::err(Errno::Einval));
    }

    // Add Thread 2 sharing Thread 1's table (`CLONE_FILES`), then have Thread 2 unshare it.
    add_thread(&mut h, 1, 2, true);
    assert_eq!(h.kernel.thread_fd_table(2), initial_table);

    h.tid = 2;
    assert_eq!(h.step_nr(nr::UNSHARE, &[CLONE_FILES]), SyscallOutcome::ok(0));
    assert_ne!(h.kernel.thread_fd_table(2), initial_table);

    // Closing `fd_a` in Thread 2 leaves it open in Thread 1.
    assert_eq!(h.call(|c| sys_close(c, fd_a)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_fcntl(c, fd_a, F_GETFD, 0)), SyscallOutcome::err(Errno::Ebadf));
    h.tid = 1;
    assert_eq!(h.call(|c| sys_fcntl(c, fd_a, F_GETFD, 0)), SyscallOutcome::ok(0));

    // Also test the main thread calling `unshare(CLONE_FILES)` while sharing with Thread 3.
    add_thread(&mut h, 1, 3, true);
    assert_eq!(h.step_nr(nr::UNSHARE, &[CLONE_FILES]), SyscallOutcome::ok(0));
    assert_ne!(h.kernel.thread_fd_table(1), h.kernel.thread_fd_table(3));
    assert_eq!(h.call(|c| sys_close(c, fd_a)), SyscallOutcome::ok(0));
    h.tid = 3;
    assert_eq!(h.call(|c| sys_fcntl(c, fd_a, F_GETFD, 0)), SyscallOutcome::ok(0));
}

#[test]
fn posix_record_locks_and_proc_thread_self_fd_follow_each_threads_table() {
    let mut h = SyscallHarness::new();
    let p1 = h.alloc_cstr("/tmp/lock1");
    let p2 = h.alloc_cstr("/tmp/lock2");
    let fd1 = ok_fd(h.call(|c| sys_openat(c, AT_FDCWD, p1, O_CREAT | O_RDWR, 0o644)));
    let fd2 = ok_fd(h.call(|c| sys_openat(c, AT_FDCWD, p2, O_CREAT | O_RDWR, 0o644)));

    // Thread 1 takes a write lock on `fd1`.
    let fl_ptr = h.alloc(32);
    let wr = Flock { l_type: F_WRLCK, l_whence: SEEK_SET, l_start: 0, l_len: 16, l_pid: 0 };
    assert_eq!(h.mem.write_struct(fl_ptr, &wr), Ok(()));
    assert_eq!(h.step_nr(nr::FCNTL, &[arg(fd1), arg(F_SETLK), fl_ptr]), SyscallOutcome::ok(0));

    // Thread 2 gets its own descriptor table (`!CLONE_FILES`).
    add_thread(&mut h, 1, 2, false);
    h.tid = 2;

    // Different `files_struct` -> Thread 2 conflicts with Thread 1's POSIX lock, and closing
    // Thread 2's copy of `fd1` does NOT release Thread 1's lock!
    assert_eq!(h.step_nr(nr::FCNTL, &[arg(fd1), arg(F_SETLK), fl_ptr]), SyscallOutcome::err(Errno::Eagain));
    assert_eq!(h.call(|c| sys_close(c, fd1)), SyscallOutcome::ok(0));

    // Thread 2 takes a write lock on `fd2` and opens a private file `/tmp/only_t2` at slot `fd1`.
    assert_eq!(h.mem.write_struct(fl_ptr, &wr), Ok(()));
    assert_eq!(h.step_nr(nr::FCNTL, &[arg(fd2), arg(F_SETLK), fl_ptr]), SyscallOutcome::ok(0));
    let p_t2 = h.alloc_cstr("/tmp/only_t2");
    let t2_slot = ok_fd(h.call(|c| sys_openat(c, AT_FDCWD, p_t2, O_CREAT | O_RDWR, 0o644)));
    assert_eq!(t2_slot, fd1);

    // `/proc/self/fd/<fd1>` still points to Thread 1's `/tmp/lock1`, while
    // `/proc/thread-self/fd/<fd1>` and `/proc/1/task/2/fd/<fd1>` point to `/tmp/only_t2`!
    let self_link = h.alloc_cstr(&format!("/proc/self/fd/{fd1}"));
    let tself_link = h.alloc_cstr(&format!("/proc/thread-self/fd/{fd1}"));
    let task_link = h.alloc_cstr(&format!("/proc/1/task/2/fd/{fd1}"));
    let lbuf = h.alloc(64);
    let st_buf = h.alloc(128);

    assert_eq!(h.call(|c| sys_readlinkat(c, AT_FDCWD, self_link, lbuf, 64)), SyscallOutcome::ok(10));
    assert_eq!(h.mem.read_bytes(lbuf, 10), Ok(b"/tmp/lock1".to_vec()));
    assert_eq!(h.call(|c| sys_readlinkat(c, AT_FDCWD, tself_link, lbuf, 64)), SyscallOutcome::ok(12));
    assert_eq!(h.mem.read_bytes(lbuf, 12), Ok(b"/tmp/only_t2".to_vec()));
    assert_eq!(h.call(|c| sys_newfstatat(c, AT_FDCWD, task_link, st_buf, 0)), SyscallOutcome::ok(0));
    let t2_ino = h.mem.read_struct::<KStat>(st_buf).map(|s| s.ino);
    let reopened = ok_fd(h.call(|c| sys_openat(c, AT_FDCWD, tself_link, O_RDONLY, 0)));
    assert_eq!(crate::fd::fstat_fd(&h.kernel, reopened).map(|s| s.ino), t2_ino);

    // Reserved async fd in Thread 1's table does not block `dup3` into that slot in Thread 2's table.
    let t1_table = h.kernel.thread_fd_table(1).unwrap_or_default();
    h.kernel.fs_async.set_reserved_fd(1, t1_table, 9);
    assert_eq!(h.call(|c| sys_dup3(c, fd2, 9, 0)), SyscallOutcome::ok(9));
    let _ = h.kernel.fs_async.take_reserved_fd(1);

    // Thread 1's lock on `fd1` is still held, while Thread 2 conflicts with Thread 1 on `fd2`.
    h.tid = 1;
    assert_eq!(h.mem.write_struct(fl_ptr, &wr), Ok(()));
    assert_eq!(h.step_nr(nr::FCNTL, &[arg(fd2), arg(F_SETLK), fl_ptr]), SyscallOutcome::err(Errno::Eagain));
    assert_eq!(h.step_nr(nr::FCNTL, &[arg(fd2), arg(F_GETLK), fl_ptr]), SyscallOutcome::ok(0));
    assert_eq!(h.mem.read_struct::<Flock>(fl_ptr).map(|f| (f.l_type, f.l_pid)), Ok((F_WRLCK, 1)));

    // When Thread 2 exits, its table is destroyed and its lock on `fd2` is released immediately,
    // while Thread 1's lock on `fd1` remains held!
    assert!(h.kernel.mark_thread_dead(2).is_some());
    assert_eq!(h.mem.write_struct(fl_ptr, &wr), Ok(()));
    assert_eq!(h.step_nr(nr::FCNTL, &[arg(fd2), arg(F_SETLK), fl_ptr]), SyscallOutcome::ok(0));
    let key1 = h
        .kernel
        .active_fds()
        .ok()
        .and_then(|fds| fds.get(&fd1))
        .and_then(|e| crate::fd::locks::resolve_ofd_lock_key(&h.kernel, e.ofd_id))
        .map(|(k, _)| k)
        .unwrap_or_else(|| panic!("key1"));
    assert!(h.kernel.vfs.get_lock_conflict(key1, 999, F_WRLCK, 0, 16).is_some());
}

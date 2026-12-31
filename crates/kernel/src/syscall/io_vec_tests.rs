//! Unit tests for positioned and scatter-gather I/O (`pread64`, `pwrite64`, `readv`, `writev`,
//! `preadv`, `pwritev`, `preadv2`, `pwritev2`).

#![forbid(unsafe_code)]
#![allow(clippy::panic)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    F_DUPFD_CLOEXEC, F_GETFD, F_GETFL, F_SETFL, O_APPEND, O_CLOEXEC, O_NONBLOCK, O_RDONLY, O_RDWR,
    O_WRONLY, RWF_APPEND, RWF_NOWAIT,
};
use wasmos_abi::wire::IoVec;

use super::*;
use crate::fd::{FdEntry, OpenFileKind};
use crate::mem::{GuestMem, GuestMemExt};
use crate::signal::{KSigAction, SIGCHLD, SIGPIPE, sig_bit};
use crate::syscall::io::{
    sys_close, sys_close_range, sys_dup3, sys_fcntl, sys_lseek, sys_pipe2, sys_pread64,
    sys_pwrite64, sys_read, sys_readv, sys_write, sys_writev,
};
use crate::syscall::{SyscallHarness, SyscallOutcome};

fn open_vfs_fd(h: &mut SyscallHarness, fd: i32, path: &str, flags: i32) {
    let kind = if h.kernel.vfs.is_overlay_path(path) {
        match h.kernel.vfs.open_overlay(path, flags, 0o644) {
            Ok(crate::vfs::OverlayOpen::Inode { ino, dentry, .. }) => {
                OpenFileKind::vfs_inode(ino, dentry)
            }
            _ => OpenFileKind::vfs_path(path.to_string()),
        }
    } else {
        OpenFileKind::vfs_path(path.to_string())
    };
    let ofd = h.kernel.alloc_ofd(kind, flags).unwrap_or_default();
    if let Ok(fds) = h.kernel.active_fds_mut() {
        fds.insert(fd, FdEntry { ofd_id: ofd, cloexec: false });
    }
}

#[test]
fn blocking_pipe_read_wakes_on_block_and_tracks_epipe_sigpipe() {
    let mut h = SyscallHarness::new();
    let pair_ptr = h.alloc(16);
    assert_eq!(h.call(|c| sys_pipe2(c, pair_ptr, 0)), SyscallOutcome::ok(0));
    let rfd = h.mem.read_i32(pair_ptr).unwrap_or(-1);
    let wfd = h.mem.read_i32(pair_ptr.saturating_add(4)).unwrap_or(-1);

    let read_buf = h.alloc(64);
    let out = h.run_fn_with_wakeup(
        |c| sys_read(c, rfd, read_buf, 64),
        |kernel, _mem| {
            if let Some(pipe) = kernel.pipes.values_mut().next() {
                assert_eq!(pipe.buf.write(b"hello-pipe"), 10);
            }
        },
    );
    assert_eq!(out, SyscallOutcome::ok(10));
    assert_eq!(h.mem.read_bytes(read_buf, 10), Ok(b"hello-pipe".to_vec()));

    assert_eq!(h.call(|c| sys_close(c, rfd)), SyscallOutcome::ok(0));
    let byte_ptr = h.alloc(16);
    assert_eq!(h.mem.write_bytes(byte_ptr, b"x"), Ok(()));
    assert_eq!(h.call(|c| sys_write(c, wfd, byte_ptr, 1)), SyscallOutcome::err(Errno::Epipe));
    let pending = h.kernel.active_thread().map(|t| t.sig_pending.mask()).unwrap_or(0);
    assert_ne!(pending & sig_bit(SIGPIPE), 0);
}

#[test]
fn dup3_fcntl_scatter_gather_iov_and_append_pwrite_work() {
    let mut h = SyscallHarness::new();
    let pair_ptr = h.alloc(16);
    assert_eq!(h.call(|c| sys_pipe2(c, pair_ptr, O_NONBLOCK)), SyscallOutcome::ok(0));
    let rfd = h.mem.read_i32(pair_ptr).unwrap_or(-1);
    let wfd = h.mem.read_i32(pair_ptr.saturating_add(4)).unwrap_or(-1);

    let tmp = h.alloc(16);
    assert_eq!(h.call(|c| sys_read(c, rfd, tmp, 8)), SyscallOutcome::err(Errno::Eagain));
    assert_eq!(h.call(|c| sys_dup3(c, rfd, rfd, 0)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_dup3(c, rfd, 20, O_CLOEXEC)), SyscallOutcome::ok(20));
    assert_eq!(h.call(|c| sys_fcntl(c, 20, F_GETFD, 0)), SyscallOutcome::ok(1));
    assert_eq!(h.call(|c| sys_fcntl(c, 20, F_DUPFD_CLOEXEC, 25)), SyscallOutcome::ok(25));
    assert_eq!(h.call(|c| sys_fcntl(c, 20, F_SETFL, 0)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_fcntl(c, rfd, F_GETFL, 0)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_close_range(c, 20, 25, 0)), SyscallOutcome::ok(0));

    let b1 = h.alloc(16);
    let b2 = h.alloc(16);
    assert_eq!(h.mem.write_bytes(b1, b"wasm"), Ok(()));
    assert_eq!(h.mem.write_bytes(b2, b"-os!"), Ok(()));
    let wiov = h.alloc(32);
    assert_eq!(h.mem.write_struct(wiov, &IoVec { iov_base: b1, iov_len: 4 }), Ok(()));
    assert_eq!(h.mem.write_struct(wiov.saturating_add(16), &IoVec { iov_base: b2, iov_len: 4 }), Ok(()));
    assert_eq!(h.call(|c| sys_writev(c, wfd, wiov, 2)), SyscallOutcome::ok(8));

    let r1 = h.alloc(16);
    let r2 = h.alloc(16);
    let riov = h.alloc(32);
    assert_eq!(h.mem.write_struct(riov, &IoVec { iov_base: r1, iov_len: 3 }), Ok(()));
    assert_eq!(h.mem.write_struct(riov.saturating_add(16), &IoVec { iov_base: r2, iov_len: 5 }), Ok(()));
    assert_eq!(h.call(|c| sys_readv(c, rfd, riov, 2)), SyscallOutcome::ok(8));
    assert_eq!(h.mem.read_bytes(r1, 3), Ok(b"was".to_vec()));
    assert_eq!(h.mem.read_bytes(r2, 5), Ok(b"m-os!".to_vec()));

    assert_eq!(h.kernel.vfs.ensure_file("/log", 0o644, true, false), Ok(()));
    open_vfs_fd(&mut h, 30, "/log", O_RDWR | O_APPEND);
    let ab = h.alloc(16);
    let cd = h.alloc(16);
    let out = h.alloc(16);
    assert_eq!(h.mem.write_bytes(ab, b"AB"), Ok(()));
    assert_eq!(h.call(|c| sys_write(c, 30, ab, 2)), SyscallOutcome::ok(2));
    assert_eq!(h.call(|c| sys_lseek(c, 30, 0, 0)), SyscallOutcome::ok(0));
    assert_eq!(h.mem.write_bytes(cd, b"CD"), Ok(()));
    assert_eq!(h.call(|c| sys_write(c, 30, cd, 2)), SyscallOutcome::ok(2));
    assert_eq!(h.call(|c| sys_pwrite64(c, 30, b1, 1, 1)), SyscallOutcome::ok(1));
    assert_eq!(h.call(|c| sys_pread64(c, 30, out, 4, 0)), SyscallOutcome::ok(4));
    assert_eq!(h.mem.read_bytes(out, 4), Ok(b"AwCD".to_vec()));
}

#[test]
fn dev_full_and_dev_zero_read_write_semantics() {
    use wasmos_abi::linux::AT_FDCWD;
    use crate::syscall::fs::sys_openat;

    let mut h = SyscallHarness::new();
    let full_p = h.alloc_cstr("/dev/full");
    let zero_p = h.alloc_cstr("/dev/zero");

    let SyscallOutcome::Done(full_wfd) = h.call(|c| sys_openat(c, AT_FDCWD, full_p, O_WRONLY, 0))
    else {
        panic!("expected /dev/full write fd");
    };
    let SyscallOutcome::Done(full_rfd) = h.call(|c| sys_openat(c, AT_FDCWD, full_p, O_RDONLY, 0))
    else {
        panic!("expected /dev/full read fd");
    };
    let SyscallOutcome::Done(zero_rfd) = h.call(|c| sys_openat(c, AT_FDCWD, zero_p, O_RDONLY, 0))
    else {
        panic!("expected /dev/zero read fd");
    };

    let payload = h.alloc(16);
    assert_eq!(h.mem.write_bytes(payload, b"hello"), Ok(()));
    assert_eq!(
        h.call(|c| sys_write(c, i32::try_from(full_wfd).unwrap_or(-1), payload, 5)),
        SyscallOutcome::err(Errno::Enospc)
    );

    let full_buf = h.alloc(16);
    assert_eq!(h.mem.write_bytes(full_buf, &[0xff; 8]), Ok(()));
    assert_eq!(
        h.call(|c| sys_read(c, i32::try_from(full_rfd).unwrap_or(-1), full_buf, 8)),
        SyscallOutcome::ok(8)
    );
    assert_eq!(h.mem.read_bytes(full_buf, 8), Ok(vec![0_u8; 8]));

    let big_len: u64 = 256 << 10;
    let big_buf = h.alloc(big_len);
    assert_eq!(h.mem.write_bytes(big_buf, &[0xaa; 16]), Ok(()));
    assert_eq!(
        h.call(|c| sys_read(c, i32::try_from(zero_rfd).unwrap_or(-1), big_buf, big_len)),
        SyscallOutcome::ok(256 << 10)
    );
    assert_eq!(h.mem.read_bytes(big_buf, 16), Ok(vec![0_u8; 16]));
}

#[test]
fn fcntl_record_locks_detect_conflicts_across_processes_and_release_on_close() {
    use wasmos_abi::linux::{
        AT_FDCWD, F_GETLK, F_RDLCK, F_SETLK, F_UNLCK, F_WRLCK, O_CREAT, SEEK_SET,
    };
    use wasmos_abi::wire::Flock;
    use crate::state::tests::insert_test_proc_and_thread;
    use crate::syscall::fs::sys_openat;

    let mut h = SyscallHarness::new();
    let path = h.alloc_cstr("/lockfile");
    let fl_ptr = h.alloc(32);

    assert_eq!(h.call(|c| sys_openat(c, AT_FDCWD, path, O_CREAT | O_RDWR, 0o644)), SyscallOutcome::ok(3));
    assert_eq!(
        h.mem.write_struct(fl_ptr, &Flock { l_type: F_WRLCK, l_whence: SEEK_SET, l_start: 0, l_len: 100, l_pid: 0 }),
        Ok(())
    );
    assert_eq!(h.call(|c| sys_fcntl(c, 3, F_SETLK, fl_ptr)), SyscallOutcome::ok(0));

    insert_test_proc_and_thread(&mut h.kernel, 2, 2, SyscallHarness::KB_ADDR);
    h.pid = 2;
    h.tid = 2;
    assert_eq!(h.call(|c| sys_openat(c, AT_FDCWD, path, O_RDWR, 0)), SyscallOutcome::ok(0));
    assert_eq!(
        h.mem.write_struct(fl_ptr, &Flock { l_type: F_RDLCK, l_whence: SEEK_SET, l_start: 50, l_len: 20, l_pid: 0 }),
        Ok(())
    );
    assert_eq!(h.call(|c| sys_fcntl(c, 0, F_SETLK, fl_ptr)), SyscallOutcome::err(Errno::Eagain));
    assert_eq!(h.call(|c| sys_fcntl(c, 0, F_GETLK, fl_ptr)), SyscallOutcome::ok(0));
    assert_eq!(
        h.mem.read_struct::<Flock>(fl_ptr),
        Ok(Flock { l_type: F_WRLCK, l_whence: SEEK_SET, l_start: 0, l_len: 100, l_pid: 1 })
    );

    h.pid = 1;
    h.tid = 1;
    assert_eq!(h.call(|c| sys_close(c, 3)), SyscallOutcome::ok(0));
    h.pid = 2;
    h.tid = 2;
    assert_eq!(
        h.mem.write_struct(fl_ptr, &Flock { l_type: F_WRLCK, l_whence: SEEK_SET, l_start: 50, l_len: 20, l_pid: 0 }),
        Ok(())
    );
    assert_eq!(h.call(|c| sys_fcntl(c, 0, F_GETLK, fl_ptr)), SyscallOutcome::ok(0));
    assert_eq!(h.mem.read_struct::<Flock>(fl_ptr).map(|f| f.l_type), Ok(F_UNLCK));
    assert_eq!(
        h.mem.write_struct(fl_ptr, &Flock { l_type: F_WRLCK, l_whence: SEEK_SET, l_start: 50, l_len: 20, l_pid: 0 }),
        Ok(())
    );
    assert_eq!(h.call(|c| sys_fcntl(c, 0, F_SETLK, fl_ptr)), SyscallOutcome::ok(0));
}

#[test]
fn preadv_pwritev_preserve_offset_and_handle_errors() {
    let mut h = SyscallHarness::new();
    assert_eq!(h.kernel.vfs.ensure_file("/pvec.bin", 0o644, true, false), Ok(()));
    open_vfs_fd(&mut h, 10, "/pvec.bin", O_RDWR);
    open_vfs_fd(&mut h, 11, "/pvec.bin", O_RDONLY);
    open_vfs_fd(&mut h, 12, "/pvec.bin", O_WRONLY);

    let a = h.alloc(16);
    let b = h.alloc(16);
    assert_eq!(h.mem.write_bytes(a, b"hello"), Ok(()));
    assert_eq!(h.mem.write_bytes(b, b"-wasmos"), Ok(()));
    let wiov = h.alloc(48);
    assert_eq!(h.mem.write_struct(wiov, &IoVec { iov_base: a, iov_len: 5 }), Ok(()));
    assert_eq!(h.mem.write_struct(wiov.saturating_add(16), &IoVec { iov_base: 0, iov_len: 0 }), Ok(()));
    assert_eq!(h.mem.write_struct(wiov.saturating_add(32), &IoVec { iov_base: b, iov_len: 7 }), Ok(()));

    assert_eq!(h.call(|c| sys_pwritev(c, 10, wiov, 3, 4)), SyscallOutcome::ok(12));
    assert_eq!(h.call(|c| sys_lseek(c, 10, 0, 1)), SyscallOutcome::ok(0));

    let r1 = h.alloc(16);
    let r2 = h.alloc(16);
    let riov = h.alloc(32);
    assert_eq!(h.mem.write_struct(riov, &IoVec { iov_base: r1, iov_len: 5 }), Ok(()));
    assert_eq!(h.mem.write_struct(riov.saturating_add(16), &IoVec { iov_base: r2, iov_len: 10 }), Ok(()));
    assert_eq!(h.call(|c| sys_preadv(c, 10, riov, 2, 4)), SyscallOutcome::ok(12));
    assert_eq!(h.mem.read_bytes(r1, 5), Ok(b"hello".to_vec()));
    assert_eq!(h.mem.read_bytes(r2, 7), Ok(b"-wasmos".to_vec()));
    assert_eq!(h.call(|c| sys_lseek(c, 10, 0, 1)), SyscallOutcome::ok(0));

    assert_eq!(h.call(|c| sys_pwritev(c, 11, wiov, 1, 0)), SyscallOutcome::err(Errno::Ebadf));
    assert_eq!(h.call(|c| sys_preadv(c, 12, riov, 1, 0)), SyscallOutcome::err(Errno::Ebadf));
    assert_eq!(h.call(|c| sys_preadv(c, 10, riov, 1, -1)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_pwritev(c, 10, wiov, -1, 0)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_preadv(c, 10, riov, 0, 0)), SyscallOutcome::ok(0));

    let pair = h.alloc(16);
    assert_eq!(h.call(|c| sys_pipe2(c, pair, 0)), SyscallOutcome::ok(0));
    let rfd = h.mem.read_i32(pair).unwrap_or(-1);
    assert_eq!(h.call(|c| sys_preadv(c, rfd, riov, 1, 0)), SyscallOutcome::err(Errno::Espipe));
}

#[test]
fn preadv2_pwritev2_support_minus_one_offset_rwf_append_nowait_and_reject_unknown_flags() {
    let mut h = SyscallHarness::new();
    assert_eq!(h.kernel.vfs.ensure_file("/pvec2.bin", 0o644, true, false), Ok(()));
    open_vfs_fd(&mut h, 20, "/pvec2.bin", O_RDWR);

    let ab = h.alloc(16);
    let cd = h.alloc(16);
    let ef = h.alloc(16);
    assert_eq!(h.mem.write_bytes(ab, b"AB"), Ok(()));
    assert_eq!(h.mem.write_bytes(cd, b"CD"), Ok(()));
    assert_eq!(h.mem.write_bytes(ef, b"EF"), Ok(()));

    let iov1 = h.alloc(16);
    assert_eq!(h.mem.write_struct(iov1, &IoVec { iov_base: ab, iov_len: 2 }), Ok(()));
    assert_eq!(h.call(|c| sys_pwritev2(c, 20, iov1, 1, -1, 0)), SyscallOutcome::ok(2));
    assert_eq!(h.call(|c| sys_lseek(c, 20, 0, 1)), SyscallOutcome::ok(2));

    let iov2 = h.alloc(16);
    assert_eq!(h.mem.write_struct(iov2, &IoVec { iov_base: cd, iov_len: 2 }), Ok(()));
    assert_eq!(h.call(|c| sys_pwritev2(c, 20, iov2, 1, 0, RWF_APPEND)), SyscallOutcome::ok(2));
    assert_eq!(h.call(|c| sys_lseek(c, 20, 0, 1)), SyscallOutcome::ok(2));

    let iov3 = h.alloc(16);
    assert_eq!(h.mem.write_struct(iov3, &IoVec { iov_base: ef, iov_len: 2 }), Ok(()));
    assert_eq!(h.call(|c| sys_pwritev2(c, 20, iov3, 1, -1, RWF_APPEND)), SyscallOutcome::ok(2));
    assert_eq!(h.call(|c| sys_lseek(c, 20, 0, 1)), SyscallOutcome::ok(6));

    assert_eq!(h.call(|c| sys_lseek(c, 20, 0, 0)), SyscallOutcome::ok(0));
    let out = h.alloc(16);
    let riov = h.alloc(16);
    assert_eq!(h.mem.write_struct(riov, &IoVec { iov_base: out, iov_len: 6 }), Ok(()));
    assert_eq!(h.call(|c| sys_preadv2(c, 20, riov, 1, -1, 0)), SyscallOutcome::ok(6));
    assert_eq!(h.mem.read_bytes(out, 6), Ok(b"ABCDEF".to_vec()));
    assert_eq!(h.call(|c| sys_lseek(c, 20, 0, 1)), SyscallOutcome::ok(6));

    assert_eq!(h.call(|c| sys_preadv2(c, 20, riov, 1, 0, 0x1000)), SyscallOutcome::err(Errno::Eopnotsupp));
    assert_eq!(h.call(|c| sys_pwritev2(c, 20, iov1, 1, -2, 0)), SyscallOutcome::err(Errno::Einval));

    let pair = h.alloc(16);
    assert_eq!(h.call(|c| sys_pipe2(c, pair, 0)), SyscallOutcome::ok(0));
    let rfd = h.mem.read_i32(pair).unwrap_or(-1);
    let wfd = h.mem.read_i32(pair.saturating_add(4)).unwrap_or(-1);
    assert_eq!(h.call(|c| sys_preadv2(c, rfd, riov, 1, -1, RWF_NOWAIT)), SyscallOutcome::err(Errno::Eagain));
    assert_eq!(h.call(|c| sys_pwritev2(c, wfd, iov1, 1, -1, 0)), SyscallOutcome::ok(2));
    assert_eq!(h.call(|c| sys_preadv2(c, rfd, riov, 1, -1, RWF_NOWAIT)), SyscallOutcome::ok(2));
    assert_eq!(h.mem.read_bytes(out, 2), Ok(b"AB".to_vec()));
}

#[test]
fn read_on_regular_file_or_ready_pipe_is_not_interrupted_by_caught_signal() {
    let mut h = SyscallHarness::new();
    assert_eq!(h.kernel.vfs.ensure_file("/num", 0o644, true, false), Ok(()));
    open_vfs_fd(&mut h, 25, "/num", O_RDWR);
    let data = h.alloc(16);
    assert_eq!(h.mem.write_bytes(data, b"8\n"), Ok(()));
    assert_eq!(h.call(|c| sys_write(c, 25, data, 2)), SyscallOutcome::ok(2));
    assert_eq!(h.call(|c| sys_lseek(c, 25, 0, 0)), SyscallOutcome::ok(0));

    // Install a non-SA_RESTART SIGCHLD handler and queue a pending SIGCHLD.
    let act = KSigAction { handler: 0x1000, flags: 0, restorer: 0, mask: 0 };
    assert_eq!(h.kernel.set_sigaction(1, SIGCHLD, act), Ok(()));
    h.kernel.send_signal_to_pid(1, SIGCHLD);

    // Regular file reads never block and must return data rather than EINTR.
    let buf = h.alloc(16);
    assert_eq!(h.call(|c| sys_read(c, 25, buf, 16)), SyscallOutcome::ok(2));
    assert_eq!(h.mem.read_bytes(buf, 2), Ok(b"8\n".to_vec()));

    // A pipe with buffered bytes also completes without EINTR; an empty blocking pipe does return EINTR.
    let pair = h.alloc(16);
    assert_eq!(h.call(|c| sys_pipe2(c, pair, 0)), SyscallOutcome::ok(0));
    let rfd = h.mem.read_i32(pair).unwrap_or(-1);
    let wfd = h.mem.read_i32(pair.saturating_add(4)).unwrap_or(-1);
    let src = h.alloc(16);
    assert_eq!(h.mem.write_bytes(src, b"hi"), Ok(()));
    assert_eq!(h.call(|c| sys_write(c, wfd, src, 2)), SyscallOutcome::ok(2));
    h.kernel.send_signal_to_pid(1, SIGCHLD);
    assert_eq!(h.call(|c| sys_read(c, rfd, buf, 16)), SyscallOutcome::ok(2));
    assert_eq!(h.mem.read_bytes(buf, 2), Ok(b"hi".to_vec()));

    h.kernel.send_signal_to_pid(1, SIGCHLD);
    assert_eq!(h.call(|c| sys_read(c, rfd, buf, 16)), SyscallOutcome::err(Errno::Eintr));
}

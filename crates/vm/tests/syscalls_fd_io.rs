//! File descriptor, scatter-gather I/O, `lseek`, `dup`/`fcntl`, `close_range`, and `pipe2` tests.

#![allow(clippy::panic)]

mod support;

use support::{decode_i64s, linux, run_wasm, Arg, Errno, WasmProg};
use wasmos_abi::signal::{SIGPIPE, SIG_IGN};

const SEEK_SET: i32 = 0;
const SEEK_CUR: i32 = 1;
const SEEK_END: i32 = 2;

fn load_fd_pair(p: &mut WasmProg, pair_addr: i64) -> (u32, u32) {
    let rfd = p.local_i64();
    p.load_i32_sext_at(pair_addr);
    p.local_set(rfd);
    let wfd = p.local_i64();
    p.load_i32_sext_at(pair_addr.saturating_add(4));
    p.local_set(wfd);
    (rfd, wfd)
}

fn record_mem_i32(p: &mut WasmProg, addr: i64) {
    let loc = p.local_i64();
    p.load_i32_sext_at(addr);
    p.local_set(loc);
    p.record_local_i64(loc);
}

fn store_iovec(p: &mut WasmProg, iov_addr: i64, idx: i64, base: i64, len: i64) {
    let entry = iov_addr.saturating_add(idx.saturating_mul(16));
    p.store_i64_at(entry, base);
    p.store_i64_at(entry.saturating_add(8), len);
}

fn open_cwd(p: &mut WasmProg, path: i64, flags: i32, mode: i32) -> u32 {
    p.record_sys(
        "SYS_openat",
        &[Arg::I32(linux::AT_FDCWD), Arg::I64(path), Arg::I32(flags), Arg::I32(mode)],
    )
}

fn fcntl_fd(p: &mut WasmProg, fd: u32, cmd: i32, arg: i64) -> u32 {
    p.record_sys("SYS_fcntl", &[Arg::WrapLocalI64(fd), Arg::I32(cmd), Arg::I64(arg)])
}

#[test]
fn read_write_o_append_and_lseek_semantics() {
    let mut p = WasmProg::new();
    let path = p.cstr("/io_file.txt");
    let w1 = p.data(b"hello");
    let w2 = p.data(b"LO!");
    let w_tail = p.data(b"-tail");
    let rbuf1 = p.scratch(16);
    let rbuf2 = p.scratch(16);
    let pipe_fds = p.scratch(8);

    // 1. Create /io_file.txt, write "hello", test SEEK_CUR / SEEK_END / overwrite / SEEK_SET / EOF
    let fd = open_cwd(&mut p, path, linux::O_CREAT | linux::O_RDWR | linux::O_TRUNC, 0o644);
    let _ = p.record_sys("SYS_write", &[Arg::WrapLocalI64(fd), Arg::I64(w1), Arg::I64(5)]);
    let _ = p.record_sys("SYS_lseek", &[Arg::WrapLocalI64(fd), Arg::I64(0), Arg::I32(SEEK_CUR)]);
    let _ = p.record_sys("SYS_lseek", &[Arg::WrapLocalI64(fd), Arg::I64(-2), Arg::I32(SEEK_END)]);
    let _ = p.record_sys("SYS_write", &[Arg::WrapLocalI64(fd), Arg::I64(w2), Arg::I64(3)]);
    let _ = p.record_sys("SYS_lseek", &[Arg::WrapLocalI64(fd), Arg::I64(0), Arg::I32(SEEK_SET)]);
    let _ = p.record_sys("SYS_read", &[Arg::WrapLocalI64(fd), Arg::I64(rbuf1), Arg::I64(6)]);
    let _ = p.record_sys("SYS_read", &[Arg::WrapLocalI64(fd), Arg::I64(rbuf1), Arg::I64(4)]);

    // 2. Negative target offset and invalid whence -> -EINVAL
    let _ = p.record_sys("SYS_lseek", &[Arg::WrapLocalI64(fd), Arg::I64(-1), Arg::I32(SEEK_SET)]);
    let _ = p.record_sys("SYS_lseek", &[Arg::WrapLocalI64(fd), Arg::I64(-10), Arg::I32(SEEK_CUR)]);
    let _ = p.record_sys("SYS_lseek", &[Arg::WrapLocalI64(fd), Arg::I64(0), Arg::I32(99)]);

    // 3. O_APPEND always writes at end regardless of lseek(0); access-mode enforcement -> -EBADF
    let afd = open_cwd(&mut p, path, linux::O_WRONLY | linux::O_APPEND, 0);
    let _ = p.record_sys("SYS_lseek", &[Arg::WrapLocalI64(afd), Arg::I64(0), Arg::I32(SEEK_SET)]);
    let _ = p.record_sys("SYS_write", &[Arg::WrapLocalI64(afd), Arg::I64(w_tail), Arg::I64(5)]);
    let _ = p.record_sys("SYS_lseek", &[Arg::WrapLocalI64(afd), Arg::I64(0), Arg::I32(SEEK_CUR)]);
    let _ = p.record_sys("SYS_read", &[Arg::WrapLocalI64(afd), Arg::I64(rbuf1), Arg::I64(4)]);

    let ro_fd = open_cwd(&mut p, path, linux::O_RDONLY, 0);
    let _ = p.record_sys("SYS_write", &[Arg::WrapLocalI64(ro_fd), Arg::I64(w1), Arg::I64(1)]);
    let _ = p.record_sys("SYS_read", &[Arg::WrapLocalI64(ro_fd), Arg::I64(rbuf2), Arg::I64(16)]);

    // 4. lseek on pipe returns -ESPIPE
    let _ = p.record_sys("SYS_pipe2", &[Arg::I64(pipe_fds), Arg::I32(0)]);
    let (rfd, wfd) = load_fd_pair(&mut p, pipe_fds);
    let _ = p.record_sys("SYS_lseek", &[Arg::WrapLocalI64(rfd), Arg::I64(0), Arg::I32(SEEK_SET)]);
    let _ = p.record_sys("SYS_lseek", &[Arg::WrapLocalI64(wfd), Arg::I64(0), Arg::I32(SEEK_CUR)]);

    for cfd in [fd, afd, ro_fd, rfd, wfd] {
        let _ = p.record_sys("SYS_close", &[Arg::WrapLocalI64(cfd)]);
    }
    p.write_stdout(rbuf2, 11);

    let out = run_wasm(&p.finish(), &["/bin/fd_rw_seek"], &[], b"");
    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout.len(), 227);
    let (einval, ebadf, espipe) = (
        Errno::Einval.to_syscall_ret(),
        Errno::Ebadf.to_syscall_ret(),
        Errno::Espipe.to_syscall_ret(),
    );
    assert_eq!(
        decode_i64s(out.stdout.get(..216).unwrap_or(&[])),
        vec![
            3, 5, 5, 3, 3, 0, 6, 0, einval, einval, einval,
            4, 0, 5, 11, ebadf, 5, ebadf, 11,
            0, espipe, espipe, 0, 0, 0, 0, 0,
        ]
    );
    assert_eq!(out.stdout.get(216..227), Some(b"helLO!-tail".as_slice()));
}

#[test]
fn pread64_pwrite64_preserve_offset_and_readv_writev_scatter_gather() {
    let mut p = WasmProg::new();
    let pfile = p.cstr("/pvec.txt");
    let vfile = p.cstr("/vec.txt");
    let init_ten = p.data(b"0123456789");
    let patch = p.data(b"ABCD");
    let pbuf = p.scratch(8);
    let cur_buf = p.scratch(8);
    let pipe_fds = p.scratch(8);

    // 1. pread64 & pwrite64 leave the open file description's offset untouched
    let fd = open_cwd(&mut p, pfile, linux::O_CREAT | linux::O_RDWR | linux::O_TRUNC, 0o644);
    let _ = p.record_sys("SYS_write", &[Arg::WrapLocalI64(fd), Arg::I64(init_ten), Arg::I64(10)]);
    let _ = p.record_sys("SYS_lseek", &[Arg::WrapLocalI64(fd), Arg::I64(4), Arg::I32(SEEK_SET)]);
    let _ = p.record_sys("SYS_pwrite64", &[Arg::WrapLocalI64(fd), Arg::I64(patch), Arg::I64(4), Arg::I64(2)]);
    let _ = p.record_sys("SYS_lseek", &[Arg::WrapLocalI64(fd), Arg::I64(0), Arg::I32(SEEK_CUR)]);
    let _ = p.record_sys("SYS_pread64", &[Arg::WrapLocalI64(fd), Arg::I64(pbuf), Arg::I64(6), Arg::I64(1)]);
    let _ = p.record_sys("SYS_lseek", &[Arg::WrapLocalI64(fd), Arg::I64(0), Arg::I32(SEEK_CUR)]);
    let _ = p.record_sys("SYS_read", &[Arg::WrapLocalI64(fd), Arg::I64(cur_buf), Arg::I64(3)]);
    let _ = p.record_sys("SYS_lseek", &[Arg::WrapLocalI64(fd), Arg::I64(0), Arg::I32(SEEK_CUR)]);

    // pread64 / pwrite64 error cases: O_RDONLY pwrite64 -> -EBADF, pipe -> -ESPIPE
    let ro_fd = open_cwd(&mut p, pfile, linux::O_RDONLY, 0);
    let _ = p.record_sys("SYS_pwrite64", &[Arg::WrapLocalI64(ro_fd), Arg::I64(patch), Arg::I64(1), Arg::I64(0)]);
    let _ = p.record_sys("SYS_pipe2", &[Arg::I64(pipe_fds), Arg::I32(0)]);
    let (rfd, wfd) = load_fd_pair(&mut p, pipe_fds);
    let _ = p.record_sys("SYS_pread64", &[Arg::WrapLocalI64(rfd), Arg::I64(pbuf), Arg::I64(2), Arg::I64(0)]);
    let _ = p.record_sys("SYS_pwrite64", &[Arg::WrapLocalI64(wfd), Arg::I64(patch), Arg::I64(2), Arg::I64(0)]);
    for cfd in [fd, ro_fd, rfd, wfd] {
        let _ = p.record_sys("SYS_close", &[Arg::WrapLocalI64(cfd)]);
    }

    // 2. writev / readv scatter-gather across 4 iovecs (including 0-len iovec and short tail)
    let (c1, c2, c3) = (p.data(b"alpha-"), p.data(b"beta-"), p.data(b"gamma"));
    let w_iov = p.scratch(64);
    for (idx, base, len) in [(0, c1, 6), (1, c1, 0), (2, c2, 5), (3, c3, 5)] {
        store_iovec(&mut p, w_iov, idx, base, len);
    }

    let (s1, s2, s3) = (p.scratch(4), p.scratch(7), p.scratch(8));
    let r_iov = p.scratch(64);
    for (idx, base, len) in [(0, s1, 4), (1, s1, 0), (2, s2, 7), (3, s3, 8)] {
        store_iovec(&mut p, r_iov, idx, base, len);
    }

    let vfd = open_cwd(&mut p, vfile, linux::O_CREAT | linux::O_RDWR | linux::O_TRUNC, 0o644);
    let _ = p.record_sys("SYS_writev", &[Arg::WrapLocalI64(vfd), Arg::I64(w_iov), Arg::I32(4)]);
    let _ = p.record_sys("SYS_writev", &[Arg::WrapLocalI64(vfd), Arg::I64(w_iov), Arg::I32(-1)]);
    let _ = p.record_sys("SYS_readv", &[Arg::WrapLocalI64(vfd), Arg::I64(r_iov), Arg::I32(1025)]);
    let _ = p.record_sys("SYS_lseek", &[Arg::WrapLocalI64(vfd), Arg::I64(0), Arg::I32(SEEK_SET)]);
    let _ = p.record_sys("SYS_readv", &[Arg::WrapLocalI64(vfd), Arg::I64(r_iov), Arg::I32(4)]);
    let _ = p.record_sys("SYS_close", &[Arg::WrapLocalI64(vfd)]);

    for (addr, len) in [(pbuf, 6), (cur_buf, 3), (s1, 4), (s2, 7), (s3, 5)] {
        p.write_stdout(addr, len);
    }

    let out = run_wasm(&p.finish(), &["/bin/fd_pread_iov"], &[], b"");
    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout.len(), 225);
    let (ebadf, espipe, einval) = (
        Errno::Ebadf.to_syscall_ret(),
        Errno::Espipe.to_syscall_ret(),
        Errno::Einval.to_syscall_ret(),
    );
    assert_eq!(
        decode_i64s(out.stdout.get(..200).unwrap_or(&[])),
        vec![
            3, 10, 4, 4, 4, 6, 4, 3, 7,
            4, ebadf, 0, espipe, espipe, 0, 0, 0, 0,
            3, 16, einval, einval, 0, 16, 0,
        ]
    );
    assert_eq!(out.stdout.get(200..206), Some(b"1ABCD6".as_slice()));
    assert_eq!(out.stdout.get(206..209), Some(b"CD6".as_slice()));
    assert_eq!(out.stdout.get(209..213), Some(b"alph".as_slice()));
    assert_eq!(out.stdout.get(213..220), Some(b"a-beta-".as_slice()));
    assert_eq!(out.stdout.get(220..225), Some(b"gamma".as_slice()));
}

#[test]
fn dup_dup3_fcntl_close_and_close_range() {
    let mut p = WasmProg::new();
    let path = p.cstr("/dup.txt");
    let payload = p.data(b"shared");

    let fd = open_cwd(&mut p, path, linux::O_CREAT | linux::O_RDWR | linux::O_TRUNC, 0o644);
    // 1. dup error + shared offset
    let _ = p.record_sys("SYS_dup", &[Arg::I32(99)]);
    let d1 = p.record_sys("SYS_dup", &[Arg::WrapLocalI64(fd)]);
    let _ = fcntl_fd(&mut p, d1, linux::F_GETFD, 0);
    let _ = p.record_sys("SYS_write", &[Arg::WrapLocalI64(fd), Arg::I64(payload), Arg::I64(6)]);
    let _ = p.record_sys("SYS_lseek", &[Arg::WrapLocalI64(d1), Arg::I64(0), Arg::I32(SEEK_CUR)]);

    // 2. dup3: oldfd == newfd -> -EINVAL, out-of-range -> -EBADF, O_CLOEXEC sets per-fd flag
    let _ = p.record_sys("SYS_dup3", &[Arg::WrapLocalI64(fd), Arg::WrapLocalI64(fd), Arg::I32(0)]);
    let _ = p.record_sys("SYS_dup3", &[Arg::WrapLocalI64(fd), Arg::I32(1024), Arg::I32(0)]);
    let d10 = p.record_sys("SYS_dup3", &[Arg::WrapLocalI64(fd), Arg::I32(10), Arg::I32(linux::O_CLOEXEC)]);
    let _ = fcntl_fd(&mut p, d10, linux::F_GETFD, 0);
    let _ = fcntl_fd(&mut p, fd, linux::F_GETFD, 0);

    // 3. fcntl F_SETFD, F_DUPFD, F_DUPFD_CLOEXEC, F_GETFL, F_SETFL
    let _ = fcntl_fd(&mut p, d10, linux::F_SETFD, 0);
    let _ = fcntl_fd(&mut p, d10, linux::F_GETFD, 0);
    let _ = fcntl_fd(&mut p, d10, linux::F_SETFD, i64::from(linux::FD_CLOEXEC));
    let _ = fcntl_fd(&mut p, d10, linux::F_GETFD, 0);
    let _ = fcntl_fd(&mut p, fd, linux::F_DUPFD, -1);
    let d20 = fcntl_fd(&mut p, fd, linux::F_DUPFD, 20);
    let d21 = fcntl_fd(&mut p, fd, linux::F_DUPFD_CLOEXEC, 20);
    let _ = fcntl_fd(&mut p, d20, linux::F_GETFD, 0);
    let _ = fcntl_fd(&mut p, d21, linux::F_GETFD, 0);

    let _ = fcntl_fd(&mut p, fd, linux::F_GETFL, 0);
    let _ = fcntl_fd(&mut p, fd, linux::F_SETFL, i64::from(linux::O_NONBLOCK | linux::O_APPEND));
    let _ = fcntl_fd(&mut p, d1, linux::F_GETFL, 0);

    // 4. close + double-close EBADF + close_range (CLOSE_RANGE_CLOEXEC and actual close)
    let _ = p.record_sys("SYS_close", &[Arg::WrapLocalI64(d1)]);
    let _ = p.record_sys("SYS_close", &[Arg::WrapLocalI64(d1)]);
    let _ = p.record_sys("SYS_close_range", &[Arg::I32(10), Arg::I32(5), Arg::I32(0)]);
    let _ = p.record_sys("SYS_close_range", &[Arg::I32(20), Arg::I32(21), Arg::I32(linux::CLOSE_RANGE_CLOEXEC)]);
    let _ = fcntl_fd(&mut p, d20, linux::F_GETFD, 0);
    let _ = p.record_sys("SYS_close_range", &[Arg::I32(10), Arg::I32(25), Arg::I32(0)]);
    for cfd in [d10, d20, d21, fd] {
        let _ = p.record_sys("SYS_close", &[Arg::WrapLocalI64(cfd)]);
    }

    let out = run_wasm(&p.finish(), &["/bin/fd_dup_fcntl"], &[], b"");
    assert_eq!(out.exit_code, 0);
    let (ebadf, einval) = (Errno::Ebadf.to_syscall_ret(), Errno::Einval.to_syscall_ret());
    let init_fl = i64::from(linux::O_CREAT | linux::O_RDWR | linux::O_TRUNC);
    let next_fl = i64::from(linux::O_RDWR | linux::O_NONBLOCK | linux::O_APPEND);
    assert_eq!(
        decode_i64s(&out.stdout),
        vec![
            3, ebadf, 4, 0, 6, 6,
            einval, ebadf, 10, 1, 0,
            0, 0, 0, 1, einval, 20, 21, 0, 1,
            init_fl, 0, next_fl,
            0, ebadf, einval, 0, 1, 0, ebadf, ebadf, ebadf, 0,
        ]
    );
}

#[test]
fn pipe2_nonblock_eagain_epipe_and_ioctl_fionread_fionbio() {
    let mut p = WasmProg::new();
    let sigact = p.scratch(32);
    let pipe_fds = p.scratch(8);
    let pipe2_fds = p.scratch(8);
    let payload = p.data(b"pipe-io");
    let rbuf = p.scratch(16);
    let rbuf2 = p.scratch(8);
    let avail = p.scratch(4);
    let nb_arg = p.scratch(4);

    // Ignore SIGPIPE so writing to a pipe with no readers returns -EPIPE instead of terminating
    p.u64_const(SIG_IGN);
    let ign_loc = p.local_i64();
    p.local_set(ign_loc);
    p.store_local_i64_at(sigact, ign_loc);
    let _ = p.record_sys(
        "SYS_rt_sigaction",
        &[Arg::I32(i32::from(SIGPIPE)), Arg::I64(sigact), Arg::I64(0), Arg::I64(8)],
    );

    // 1. pipe2(O_NONBLOCK | O_CLOEXEC): empty read -> -EAGAIN, FIONREAD tracks unread bytes
    let _ = p.record_sys("SYS_pipe2", &[Arg::I64(pipe_fds), Arg::I32(linux::O_NONBLOCK | linux::O_CLOEXEC)]);
    let (rfd, wfd) = load_fd_pair(&mut p, pipe_fds);
    let _ = fcntl_fd(&mut p, rfd, linux::F_GETFD, 0);
    let _ = p.record_sys("SYS_read", &[Arg::WrapLocalI64(rfd), Arg::I64(rbuf), Arg::I64(16)]);
    let _ = p.record_sys("SYS_ioctl", &[Arg::WrapLocalI64(rfd), Arg::U64(linux::FIONREAD), Arg::I64(avail)]);
    record_mem_i32(&mut p, avail);

    let _ = p.record_sys("SYS_write", &[Arg::WrapLocalI64(wfd), Arg::I64(payload), Arg::I64(7)]);
    let _ = p.record_sys("SYS_ioctl", &[Arg::WrapLocalI64(rfd), Arg::U64(linux::FIONREAD), Arg::I64(avail)]);
    record_mem_i32(&mut p, avail);

    let _ = p.record_sys("SYS_read", &[Arg::WrapLocalI64(rfd), Arg::I64(rbuf), Arg::I64(4)]);
    let _ = p.record_sys("SYS_ioctl", &[Arg::WrapLocalI64(rfd), Arg::U64(linux::FIONREAD), Arg::I64(avail)]);
    record_mem_i32(&mut p, avail);

    let _ = p.record_sys("SYS_read", &[Arg::WrapLocalI64(rfd), Arg::I64(rbuf.saturating_add(4)), Arg::I64(8)]);
    let _ = p.record_sys("SYS_read", &[Arg::WrapLocalI64(rfd), Arg::I64(rbuf), Arg::I64(4)]);

    // 2. ioctl(FIONBIO) clears and re-enables O_NONBLOCK
    p.store_i32_at(nb_arg, 0);
    let _ = p.record_sys("SYS_ioctl", &[Arg::WrapLocalI64(rfd), Arg::U64(linux::FIONBIO), Arg::I64(nb_arg)]);
    let _ = fcntl_fd(&mut p, rfd, linux::F_GETFL, 0);
    p.store_i32_at(nb_arg, 1);
    let _ = p.record_sys("SYS_ioctl", &[Arg::WrapLocalI64(rfd), Arg::U64(linux::FIONBIO), Arg::I64(nb_arg)]);
    let _ = fcntl_fd(&mut p, rfd, linux::F_GETFL, 0);

    // 3. Close reader -> writer gets -EPIPE (both non-empty and 0-byte writes)
    let _ = p.record_sys("SYS_close", &[Arg::WrapLocalI64(rfd)]);
    let _ = p.record_sys("SYS_write", &[Arg::WrapLocalI64(wfd), Arg::I64(payload), Arg::I64(7)]);
    let _ = p.record_sys("SYS_write", &[Arg::WrapLocalI64(wfd), Arg::I64(payload), Arg::I64(0)]);
    let _ = p.record_sys("SYS_close", &[Arg::WrapLocalI64(wfd)]);

    // 4. Close writer -> reader drains remaining bytes then observes 0-byte EOF
    let _ = p.record_sys("SYS_pipe2", &[Arg::I64(pipe2_fds), Arg::I32(0)]);
    let (rfd2, wfd2) = load_fd_pair(&mut p, pipe2_fds);
    let _ = p.record_sys("SYS_write", &[Arg::WrapLocalI64(wfd2), Arg::I64(payload), Arg::I64(4)]);
    let _ = p.record_sys("SYS_close", &[Arg::WrapLocalI64(wfd2)]);
    let _ = p.record_sys("SYS_read", &[Arg::WrapLocalI64(rfd2), Arg::I64(rbuf2), Arg::I64(8)]);
    let _ = p.record_sys("SYS_read", &[Arg::WrapLocalI64(rfd2), Arg::I64(rbuf2), Arg::I64(8)]);
    let _ = p.record_sys("SYS_close", &[Arg::WrapLocalI64(rfd2)]);

    p.write_stdout(rbuf, 7);

    let out = run_wasm(&p.finish(), &["/bin/fd_pipe2"], &[], b"");
    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout.len(), 231);
    let (eagain, epipe) = (Errno::Eagain.to_syscall_ret(), Errno::Epipe.to_syscall_ret());
    assert_eq!(
        decode_i64s(out.stdout.get(..224).unwrap_or(&[])),
        vec![
            0, 0, 1, eagain, 0, 0, 7, 0, 7, 4, 0, 3, 3, eagain,
            0, 0, 0, i64::from(linux::O_NONBLOCK),
            0, epipe, epipe, 0,
            0, 4, 0, 4, 0, 0,
        ]
    );
    assert_eq!(out.stdout.get(224..231), Some(b"pipe-io".as_slice()));
}

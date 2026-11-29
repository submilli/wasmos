//! `eventfd2`, `ppoll`, `pselect6`, and `epoll` (`LT`, `EPOLLET`, `EPOLLONESHOT`, OFD close) tests.

#![allow(clippy::panic)]

mod support;

use support::{decode_i64s, linux, run_wasm, Arg, Errno, WasmProg};

fn load_fd_pair(p: &mut WasmProg, pair_addr: i64) -> (u32, u32) {
    let rfd = p.local_i64();
    p.load_i32_sext_at(pair_addr);
    p.local_set(rfd);
    let wfd = p.local_i64();
    p.load_i32_sext_at(pair_addr.saturating_add(4));
    p.local_set(wfd);
    (rfd, wfd)
}

fn record_mem_i64(p: &mut WasmProg, addr: i64) {
    let loc = p.local_i64();
    p.load_i64_at(addr);
    p.local_set(loc);
    p.record_local_i64(loc);
}

fn record_mem_u32(p: &mut WasmProg, addr: i64) {
    let loc = p.local_i64();
    p.i64_const(addr);
    p.raw(&[0x35, 0x02, 0x00]); // i64.load32_u align=2 off=0
    p.local_set(loc);
    p.record_local_i64(loc);
}

fn store_epoll_event(p: &mut WasmProg, addr: i64, events: u32, data: u64) {
    p.store_i32_at(addr, i32::from_ne_bytes(events.to_ne_bytes()));
    p.store_i32_at(addr.saturating_add(4), 0);
    p.store_i64_at(addr.saturating_add(8), i64::from_ne_bytes(data.to_ne_bytes()));
}

fn ep_ctl(p: &mut WasmProg, epfd: Arg, op: i32, fd: Arg, ev: i64) {
    let _ = p.record_sys("SYS_epoll_ctl", &[epfd, Arg::I32(op), fd, Arg::I64(ev)]);
}

fn ep_pwait(p: &mut WasmProg, epfd: u32, out_ev: i64, maxevents: i32, timeout_ms: i32) {
    let _ = p.record_sys(
        "SYS_epoll_pwait",
        &[
            Arg::WrapLocalI64(epfd),
            Arg::I64(out_ev),
            Arg::I32(maxevents),
            Arg::I32(timeout_ms),
            Arg::I64(0),
            Arg::I64(8),
        ],
    );
}

fn ep_pwait2(p: &mut WasmProg, epfd: u32, out_ev: i64, maxevents: i32, ts_ptr: i64) {
    let _ = p.record_sys(
        "SYS_epoll_pwait2",
        &[
            Arg::WrapLocalI64(epfd),
            Arg::I64(out_ev),
            Arg::I32(maxevents),
            Arg::I64(ts_ptr),
            Arg::I64(0),
            Arg::I64(8),
        ],
    );
}

#[test]
fn eventfd2_normal_and_semaphore_modes_and_error_paths() {
    let mut p = WasmProg::new();
    let wbuf = p.scratch(8);
    let rbuf = p.scratch(8);

    // 1. Normal eventfd: initval=2, O_NONBLOCK | O_CLOEXEC, counter accumulation + reset on read
    let efd = p.record_sys("SYS_eventfd2", &[Arg::I32(2), Arg::I32(linux::EFD_NONBLOCK | linux::EFD_CLOEXEC)]);
    let _ = p.record_sys("SYS_fcntl", &[Arg::WrapLocalI64(efd), Arg::I32(linux::F_GETFD), Arg::I64(0)]);
    // Short write (<8), short read (<8), and writing u64::MAX -> -EINVAL
    let _ = p.record_sys("SYS_write", &[Arg::WrapLocalI64(efd), Arg::I64(wbuf), Arg::I64(4)]);
    let _ = p.record_sys("SYS_read", &[Arg::WrapLocalI64(efd), Arg::I64(rbuf), Arg::I64(4)]);
    p.store_i64_at(wbuf, -1);
    let _ = p.record_sys("SYS_write", &[Arg::WrapLocalI64(efd), Arg::I64(wbuf), Arg::I64(8)]);

    for add_v in [5_i64, 4] {
        p.store_i64_at(wbuf, add_v);
        let _ = p.record_sys("SYS_write", &[Arg::WrapLocalI64(efd), Arg::I64(wbuf), Arg::I64(8)]);
    }
    let _ = p.record_sys("SYS_read", &[Arg::WrapLocalI64(efd), Arg::I64(rbuf), Arg::I64(8)]);
    record_mem_i64(&mut p, rbuf); // 2 + 5 + 4 = 11
    let _ = p.record_sys("SYS_read", &[Arg::WrapLocalI64(efd), Arg::I64(rbuf), Arg::I64(8)]);

    // 2. EFD_SEMAPHORE: each read returns 1 and decrements counter by 1 until 0 -> -EAGAIN
    let sfd = p.record_sys("SYS_eventfd2", &[Arg::I32(0), Arg::I32(linux::EFD_NONBLOCK | linux::EFD_SEMAPHORE)]);
    let _ = p.record_sys("SYS_read", &[Arg::WrapLocalI64(sfd), Arg::I64(rbuf), Arg::I64(8)]);
    p.store_i64_at(wbuf, 3);
    let _ = p.record_sys("SYS_write", &[Arg::WrapLocalI64(sfd), Arg::I64(wbuf), Arg::I64(8)]);
    for _ in 0..3 {
        let _ = p.record_sys("SYS_read", &[Arg::WrapLocalI64(sfd), Arg::I64(rbuf), Arg::I64(8)]);
        record_mem_i64(&mut p, rbuf);
    }
    let _ = p.record_sys("SYS_read", &[Arg::WrapLocalI64(sfd), Arg::I64(rbuf), Arg::I64(8)]);
    for cfd in [efd, sfd] {
        let _ = p.record_sys("SYS_close", &[Arg::WrapLocalI64(cfd)]);
    }

    let out = run_wasm(&p.finish(), &["/bin/efd_test"], &[], b"");
    assert_eq!(out.exit_code, 0);
    let (einval, eagain) = (Errno::Einval.to_syscall_ret(), Errno::Eagain.to_syscall_ret());
    assert_eq!(
        decode_i64s(&out.stdout),
        vec![
            3, 1, einval, einval, einval, 8, 8, 8, 11, eagain,
            4, eagain, 8, 8, 1, 8, 1, 8, 1, eagain, 0, 0,
        ]
    );
}

#[test]
fn ppoll_and_pselect6_readiness_masks_and_zero_timeout() {
    let mut p = WasmProg::new();
    let pipe_fds = p.scratch(8);
    let zero_ts = p.scratch(16);
    let bad_ts = p.scratch(16);
    let pfds = p.scratch(40);
    let (readfds, writefds, exceptfds) = (p.scratch(8), p.scratch(8), p.scratch(8));
    let tmp8 = p.scratch(8);
    let msg = p.data(b"ok");

    // rfd=3, wfd=4, efd=5
    let _ = p.record_sys("SYS_pipe2", &[Arg::I64(pipe_fds), Arg::I32(linux::O_NONBLOCK)]);
    let (rfd, wfd) = load_fd_pair(&mut p, pipe_fds);
    p.record_local_i64(rfd);
    p.record_local_i64(wfd);
    let efd = p.record_sys("SYS_eventfd2", &[Arg::I32(5), Arg::I32(linux::EFD_NONBLOCK)]);

    // 1. ppoll validation + immediate {0, 0} timeout when nothing ready
    p.store_i64_at(bad_ts, -1);
    let _ = p.record_sys("SYS_ppoll", &[Arg::I64(pfds), Arg::I64(1025), Arg::I64(zero_ts), Arg::I64(0), Arg::I64(8)]);
    let _ = p.record_sys("SYS_ppoll", &[Arg::I64(pfds), Arg::I64(1), Arg::I64(bad_ts), Arg::I64(0), Arg::I64(8)]);
    p.store_local_i32_at(pfds, rfd);
    p.store_i32_at(pfds.saturating_add(4), 0x0001);
    let _ = p.record_sys("SYS_ppoll", &[Arg::I64(pfds), Arg::I64(1), Arg::I64(zero_ts), Arg::I64(0), Arg::I64(8)]);

    // 2. ppoll across [rfd(POLLIN), wfd(POLLOUT), efd(POLLIN|POLLOUT), 99(POLLIN), -1(POLLIN|POLLOUT)]
    p.store_local_i32_at(pfds, rfd);
    p.store_i32_at(pfds.saturating_add(4), 0x0001);
    p.store_local_i32_at(pfds.saturating_add(8), wfd);
    p.store_i32_at(pfds.saturating_add(12), 0x0004);
    p.store_local_i32_at(pfds.saturating_add(16), efd);
    p.store_i32_at(pfds.saturating_add(20), 0x0005);
    p.store_i32_at(pfds.saturating_add(24), 99);
    p.store_i32_at(pfds.saturating_add(28), 0x0001);
    p.store_i32_at(pfds.saturating_add(32), -1);
    p.store_i32_at(pfds.saturating_add(36), 0x0005);
    let _ = p.record_sys("SYS_ppoll", &[Arg::I64(pfds), Arg::I64(5), Arg::I64(zero_ts), Arg::I64(0), Arg::I64(8)]);

    // 3. pselect6 validation + readfds/writefds/exceptfds with {0, 0} timeout
    let _ = p.record_sys("SYS_pselect6", &[Arg::I32(-1), Arg::I64(0), Arg::I64(0), Arg::I64(0), Arg::I64(zero_ts), Arg::I64(0)]);
    p.store_i64_at(readfds, 0x28); // (1 << 3) | (1 << 5)
    p.store_i64_at(writefds, 0x30); // (1 << 4) | (1 << 5)
    p.store_i64_at(exceptfds, 0x38);
    let _ = p.record_sys(
        "SYS_pselect6",
        &[Arg::I32(6), Arg::I64(readfds), Arg::I64(writefds), Arg::I64(exceptfds), Arg::I64(zero_ts), Arg::I64(0)],
    );
    for set_addr in [readfds, writefds, exceptfds] {
        record_mem_i64(&mut p, set_addr);
    }

    // Drain efd -> 0 ready on pselect6; write to pipe -> rfd (bit 3 = 0x08) ready!
    let _ = p.record_sys("SYS_read", &[Arg::WrapLocalI64(efd), Arg::I64(tmp8), Arg::I64(8)]);
    p.store_i64_at(readfds, 0x28);
    let _ = p.record_sys("SYS_pselect6", &[Arg::I32(6), Arg::I64(readfds), Arg::I64(0), Arg::I64(0), Arg::I64(zero_ts), Arg::I64(0)]);
    record_mem_i64(&mut p, readfds);

    let _ = p.record_sys("SYS_write", &[Arg::WrapLocalI64(wfd), Arg::I64(msg), Arg::I64(2)]);
    p.store_i64_at(readfds, 0x28);
    let _ = p.record_sys("SYS_pselect6", &[Arg::I32(6), Arg::I64(readfds), Arg::I64(0), Arg::I64(0), Arg::I64(zero_ts), Arg::I64(0)]);
    record_mem_i64(&mut p, readfds);

    for cfd in [rfd, wfd, efd] {
        let _ = p.record_sys("SYS_close", &[Arg::WrapLocalI64(cfd)]);
    }
    p.write_stdout(pfds, 40);

    let out = run_wasm(&p.finish(), &["/bin/poll_select"], &[], b"");
    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout.len(), 216);
    let einval = Errno::Einval.to_syscall_ret();
    assert_eq!(
        decode_i64s(out.stdout.get(..176).unwrap_or(&[])),
        vec![
            0, 3, 4, 5,
            einval, einval, 0, 3,
            einval, 3, 0x20, 0x30, 0,
            8, 0, 0,
            2, 1, 0x08,
            0, 0, 0,
        ]
    );
    let pfds_out = out.stdout.get(176..216).unwrap_or(&[]);
    let revents = |idx: usize| -> Option<u16> {
        let off = idx.saturating_mul(8).saturating_add(6);
        pfds_out.get(off..off.saturating_add(2)).and_then(|s| <[u8; 2]>::try_from(s).ok()).map(u16::from_le_bytes)
    };
    assert_eq!([revents(0), revents(1), revents(2), revents(3), revents(4)], [Some(0), Some(0x0004), Some(0x0005), Some(0x0020), Some(0)]);
}

#[test]
fn epoll_create1_ctl_errors_and_level_et_oneshot_modes() {
    let mut p = WasmProg::new();
    let reg_path = p.cstr("/reg_file.txt");
    let pipe_fds = p.scratch(8);
    let ev = p.scratch(16);
    let out_ev = p.scratch(64);
    let zero_ts = p.scratch(16);
    let rbuf = p.scratch(16);
    let four_b = p.data(b"abcd");

    // 1. epoll_create1 & epoll_ctl error validation
    let _ = p.record_sys("SYS_epoll_create1", &[Arg::I32(1)]);
    let epfd = p.record_sys("SYS_epoll_create1", &[Arg::I32(linux::O_CLOEXEC)]);
    let _ = p.record_sys("SYS_fcntl", &[Arg::WrapLocalI64(epfd), Arg::I32(linux::F_GETFD), Arg::I64(0)]);
    let _ = p.record_sys("SYS_pipe2", &[Arg::I64(pipe_fds), Arg::I32(linux::O_NONBLOCK)]);
    let (rfd, wfd) = load_fd_pair(&mut p, pipe_fds);
    let reg_fd = p.record_sys(
        "SYS_openat",
        &[Arg::I32(linux::AT_FDCWD), Arg::I64(reg_path), Arg::I32(linux::O_CREAT | linux::O_RDWR), Arg::I32(0o644)],
    );

    store_epoll_event(&mut p, ev, linux::POLLIN, 0x1111_2222_3333_4444);
    ep_ctl(&mut p, Arg::WrapLocalI64(epfd), linux::EPOLL_CTL_ADD, Arg::WrapLocalI64(epfd), ev);
    ep_ctl(&mut p, Arg::WrapLocalI64(rfd), linux::EPOLL_CTL_ADD, Arg::WrapLocalI64(wfd), ev);
    ep_ctl(&mut p, Arg::WrapLocalI64(epfd), 99, Arg::WrapLocalI64(rfd), ev);
    ep_ctl(&mut p, Arg::WrapLocalI64(epfd), linux::EPOLL_CTL_ADD, Arg::I32(99), ev);
    ep_ctl(&mut p, Arg::WrapLocalI64(epfd), linux::EPOLL_CTL_ADD, Arg::WrapLocalI64(reg_fd), ev);
    ep_ctl(&mut p, Arg::WrapLocalI64(epfd), linux::EPOLL_CTL_MOD, Arg::WrapLocalI64(rfd), ev);
    ep_ctl(&mut p, Arg::WrapLocalI64(epfd), linux::EPOLL_CTL_DEL, Arg::WrapLocalI64(rfd), 0);
    ep_pwait(&mut p, epfd, out_ev, 0, 0);
    let _ = p.record_sys("SYS_close", &[Arg::WrapLocalI64(reg_fd)]);

    // 2. ADD, duplicate EEXIST, DEL, duplicate DEL ENOENT
    ep_ctl(&mut p, Arg::WrapLocalI64(epfd), linux::EPOLL_CTL_ADD, Arg::WrapLocalI64(rfd), ev);
    ep_ctl(&mut p, Arg::WrapLocalI64(epfd), linux::EPOLL_CTL_ADD, Arg::WrapLocalI64(rfd), ev);
    ep_ctl(&mut p, Arg::WrapLocalI64(epfd), linux::EPOLL_CTL_DEL, Arg::WrapLocalI64(rfd), 0);
    ep_ctl(&mut p, Arg::WrapLocalI64(epfd), linux::EPOLL_CTL_DEL, Arg::WrapLocalI64(rfd), 0);

    // 3. Level-triggered: fires on epoll_pwait, partial read leaves bytes -> re-fires on epoll_pwait2!
    ep_ctl(&mut p, Arg::WrapLocalI64(epfd), linux::EPOLL_CTL_ADD, Arg::WrapLocalI64(rfd), ev);
    ep_pwait(&mut p, epfd, out_ev, 4, 0);
    let _ = p.record_sys("SYS_write", &[Arg::WrapLocalI64(wfd), Arg::I64(four_b), Arg::I64(4)]);
    ep_pwait(&mut p, epfd, out_ev, 4, 0);
    record_mem_u32(&mut p, out_ev);
    record_mem_i64(&mut p, out_ev.saturating_add(8));
    let _ = p.record_sys("SYS_read", &[Arg::WrapLocalI64(rfd), Arg::I64(rbuf), Arg::I64(2)]);
    ep_pwait2(&mut p, epfd, out_ev, 4, zero_ts);
    let _ = p.record_sys("SYS_read", &[Arg::WrapLocalI64(rfd), Arg::I64(rbuf), Arg::I64(2)]);
    ep_pwait(&mut p, epfd, out_ev, 4, 0);

    // 4. EPOLLET edge-triggered: fires once, stays silent across partial read, re-fires on new write
    store_epoll_event(&mut p, ev, linux::POLLIN | linux::EPOLLET, 0x2222_3333_4444_5555);
    ep_ctl(&mut p, Arg::WrapLocalI64(epfd), linux::EPOLL_CTL_MOD, Arg::WrapLocalI64(rfd), ev);
    let _ = p.record_sys("SYS_write", &[Arg::WrapLocalI64(wfd), Arg::I64(four_b), Arg::I64(4)]);
    ep_pwait(&mut p, epfd, out_ev, 4, 0);
    record_mem_i64(&mut p, out_ev.saturating_add(8));
    let _ = p.record_sys("SYS_read", &[Arg::WrapLocalI64(rfd), Arg::I64(rbuf), Arg::I64(2)]);
    ep_pwait(&mut p, epfd, out_ev, 4, 0);
    let _ = p.record_sys("SYS_write", &[Arg::WrapLocalI64(wfd), Arg::I64(four_b), Arg::I64(1)]);
    ep_pwait2(&mut p, epfd, out_ev, 4, zero_ts);
    let _ = p.record_sys("SYS_read", &[Arg::WrapLocalI64(rfd), Arg::I64(rbuf), Arg::I64(3)]);

    // 5. EPOLLONESHOT: disarms after 1 event (even after new write) until EPOLL_CTL_MOD re-arms it
    store_epoll_event(&mut p, ev, linux::POLLIN | linux::EPOLLONESHOT, 0x3333_4444_5555_6666);
    ep_ctl(&mut p, Arg::WrapLocalI64(epfd), linux::EPOLL_CTL_MOD, Arg::WrapLocalI64(rfd), ev);
    let _ = p.record_sys("SYS_write", &[Arg::WrapLocalI64(wfd), Arg::I64(four_b), Arg::I64(2)]);
    ep_pwait(&mut p, epfd, out_ev, 4, 0);
    record_mem_i64(&mut p, out_ev.saturating_add(8));
    let _ = p.record_sys("SYS_write", &[Arg::WrapLocalI64(wfd), Arg::I64(four_b), Arg::I64(2)]);
    ep_pwait(&mut p, epfd, out_ev, 4, 0);
    store_epoll_event(&mut p, ev, linux::POLLIN | linux::EPOLLONESHOT, 0x4444_5555_6666_7777);
    ep_ctl(&mut p, Arg::WrapLocalI64(epfd), linux::EPOLL_CTL_MOD, Arg::WrapLocalI64(rfd), ev);
    ep_pwait2(&mut p, epfd, out_ev, 4, zero_ts);
    record_mem_i64(&mut p, out_ev.saturating_add(8));

    for cfd in [rfd, wfd, epfd] {
        let _ = p.record_sys("SYS_close", &[Arg::WrapLocalI64(cfd)]);
    }

    let out = run_wasm(&p.finish(), &["/bin/epoll_modes"], &[], b"");
    assert_eq!(out.exit_code, 0);
    let (einval, ebadf, eperm, enoent, eexist) = (
        Errno::Einval.to_syscall_ret(),
        Errno::Ebadf.to_syscall_ret(),
        Errno::Eperm.to_syscall_ret(),
        Errno::Enoent.to_syscall_ret(),
        Errno::Eexist.to_syscall_ret(),
    );
    assert_eq!(
        decode_i64s(&out.stdout),
        vec![
            einval, 3, 1, 0, 6,
            einval, einval, einval, ebadf, eperm, enoent, enoent, einval, 0,
            0, eexist, 0, enoent,
            0, 0, 4, 1, i64::from(linux::POLLIN), 0x1111_2222_3333_4444, 2, 1, 2, 0,
            0, 4, 1, 0x2222_3333_4444_5555, 2, 0, 1, 1, 3,
            0, 2, 1, 0x3333_4444_5555_6666, 2, 0, 0, 1, 0x4444_5555_6666_7777,
            0, 0, 0,
        ]
    );
}

#[test]
fn epoll_auto_removes_closed_open_file_desc_even_when_fd_number_reused() {
    let mut p = WasmProg::new();
    let ev = p.scratch(16);
    let out_ev = p.scratch(32);
    let zero_ts = p.scratch(16);

    let epfd = p.record_sys("SYS_epoll_create1", &[Arg::I32(0)]);
    let efd1 = p.record_sys("SYS_eventfd2", &[Arg::I32(9), Arg::I32(linux::EFD_NONBLOCK)]);
    store_epoll_event(&mut p, ev, linux::POLLIN, 0x0000_DEAD_BEEF_0001);
    ep_ctl(&mut p, Arg::WrapLocalI64(epfd), linux::EPOLL_CTL_ADD, Arg::WrapLocalI64(efd1), ev);
    ep_pwait(&mut p, epfd, out_ev, 4, 0);

    // Closing efd1 drops OpenFileDesc ref_count to 0 and auto-removes it from epoll!
    let _ = p.record_sys("SYS_close", &[Arg::WrapLocalI64(efd1)]);
    ep_pwait(&mut p, epfd, out_ev, 4, 0);
    ep_pwait2(&mut p, epfd, out_ev, 4, zero_ts);
    ep_ctl(&mut p, Arg::WrapLocalI64(epfd), linux::EPOLL_CTL_DEL, Arg::WrapLocalI64(efd1), 0);

    // Allocate a new eventfd (reuses fd 4 with a fresh OpenFileDesc): not watched until ADDed!
    let efd2 = p.record_sys("SYS_eventfd2", &[Arg::I32(5), Arg::I32(linux::EFD_NONBLOCK)]);
    ep_pwait(&mut p, epfd, out_ev, 4, 0);
    ep_ctl(&mut p, Arg::WrapLocalI64(epfd), linux::EPOLL_CTL_MOD, Arg::WrapLocalI64(efd2), ev);
    store_epoll_event(&mut p, ev, linux::POLLIN, 0x0000_CAFE_F00D_0002);
    ep_ctl(&mut p, Arg::WrapLocalI64(epfd), linux::EPOLL_CTL_ADD, Arg::WrapLocalI64(efd2), ev);
    ep_pwait(&mut p, epfd, out_ev, 4, 0);
    record_mem_i64(&mut p, out_ev.saturating_add(8));

    for cfd in [efd2, epfd] {
        let _ = p.record_sys("SYS_close", &[Arg::WrapLocalI64(cfd)]);
    }

    let out = run_wasm(&p.finish(), &["/bin/epoll_ofd_close"], &[], b"");
    assert_eq!(out.exit_code, 0);
    let (ebadf, enoent) = (Errno::Ebadf.to_syscall_ret(), Errno::Enoent.to_syscall_ret());
    assert_eq!(
        decode_i64s(&out.stdout),
        vec![3, 4, 0, 1, 0, 0, 0, ebadf, 4, 0, enoent, 0, 1, 0x0000_CAFE_F00D_0002, 0, 0]
    );
}

use std::time::Duration;

use wasmos_abi::wire::Timespec;

use super::*;
use crate::mem::{GuestMem, GuestMemExt};
use crate::syscall::SyscallHarness;
use crate::syscall::io::{sys_close, sys_dup, sys_pipe2, sys_read, sys_write};

#[test]
fn eventfd2_counter_and_semaphore_modes_work() {
    let mut h = SyscallHarness::new();
    let SyscallOutcome::Done(efd_i64) = h.call(|c| sys_eventfd2(c, 2, O_NONBLOCK)) else {
        panic!("eventfd2 failed");
    };
    let efd = i32::try_from(efd_i64).unwrap_or(-1);
    assert!(efd >= 3);

    let wbuf = h.alloc(16);
    let rbuf = h.alloc(16);
    assert_eq!(h.mem.write_u64(wbuf, 5), Ok(()));
    assert_eq!(h.call(|c| sys_write(c, efd, wbuf, 8)), SyscallOutcome::ok(8));
    assert_eq!(h.call(|c| sys_read(c, efd, rbuf, 8)), SyscallOutcome::ok(8));
    assert_eq!(h.mem.read_u64(rbuf), Ok(7));
    assert_eq!(
        h.call(|c| sys_read(c, efd, rbuf, 8)),
        SyscallOutcome::err(Errno::Eagain)
    );

    let SyscallOutcome::Done(sem_i64) =
        h.call(|c| sys_eventfd2(c, 2, O_NONBLOCK | EFD_SEMAPHORE))
    else {
        panic!("eventfd2 semaphore failed");
    };
    let sem = i32::try_from(sem_i64).unwrap_or(-1);
    assert_eq!(h.call(|c| sys_read(c, sem, rbuf, 8)), SyscallOutcome::ok(8));
    assert_eq!(h.mem.read_u64(rbuf), Ok(1));
    assert_eq!(h.call(|c| sys_read(c, sem, rbuf, 8)), SyscallOutcome::ok(8));
    assert_eq!(h.mem.read_u64(rbuf), Ok(1));
    assert_eq!(
        h.call(|c| sys_read(c, sem, rbuf, 8)),
        SyscallOutcome::err(Errno::Eagain)
    );
}

#[test]
fn epoll_supports_level_epollet_and_epolloneshot() {
    let mut h = SyscallHarness::new();
    let SyscallOutcome::Done(epfd_i64) = h.call(|c| sys_epoll_create1(c, O_CLOEXEC)) else {
        panic!("epoll_create1 failed");
    };
    let epfd = i32::try_from(epfd_i64).unwrap_or(-1);
    let pair_ptr = h.alloc(16);
    assert_eq!(
        h.call(|c| sys_pipe2(c, pair_ptr, O_NONBLOCK)),
        SyscallOutcome::ok(0)
    );
    let rfd = h.mem.read_i32(pair_ptr).unwrap_or(-1);
    let wfd = h.mem.read_i32(pair_ptr.saturating_add(4)).unwrap_or(-1);

    let data_ptr = h.alloc(16);
    let ev_in = h.alloc(16);
    let ev_out = h.alloc(64);
    assert_eq!(h.mem.write_bytes(data_ptr, b"ping"), Ok(()));
    assert_eq!(
        h.call(|c| sys_write(c, wfd, data_ptr, 4)),
        SyscallOutcome::ok(4)
    );
    assert_eq!(
        h.mem.write_struct(
            ev_in,
            &EpollEvent {
                events: POLLIN | EPOLLET,
                data: 0xaa,
            },
        ),
        Ok(())
    );
    assert_eq!(
        h.call(|c| sys_epoll_ctl(c, epfd, EPOLL_CTL_ADD, rfd, ev_in)),
        SyscallOutcome::ok(0)
    );

    assert_eq!(
        h.call(|c| sys_epoll_pwait(c, epfd, ev_out, 4, EpollTimeout::Millis(0), 0, 0)),
        SyscallOutcome::ok(1)
    );
    assert_eq!(
        h.mem.read_struct::<EpollEvent>(ev_out).map(|e| e.data),
        Ok(0xaa)
    );
    h.begin();
    assert_eq!(
        h.call(|c| sys_epoll_pwait(c, epfd, ev_out, 4, EpollTimeout::Millis(0), 0, 0)),
        SyscallOutcome::ok(0)
    );
    assert_eq!(
        h.call(|c| sys_write(c, wfd, data_ptr, 4)),
        SyscallOutcome::ok(4)
    );
    h.begin();
    assert_eq!(
        h.call(|c| sys_epoll_pwait(c, epfd, ev_out, 4, EpollTimeout::Millis(0), 0, 0)),
        SyscallOutcome::ok(1)
    );

    assert_eq!(
        h.mem.write_struct(
            ev_in,
            &EpollEvent {
                events: POLLIN | EPOLLONESHOT,
                data: 0xbb,
            },
        ),
        Ok(())
    );
    assert_eq!(
        h.call(|c| sys_epoll_ctl(c, epfd, EPOLL_CTL_MOD, rfd, ev_in)),
        SyscallOutcome::ok(0)
    );
    h.begin();
    assert_eq!(
        h.call(|c| sys_epoll_pwait(c, epfd, ev_out, 4, EpollTimeout::Millis(0), 0, 0)),
        SyscallOutcome::ok(1)
    );
    assert_eq!(
        h.call(|c| sys_write(c, wfd, data_ptr, 4)),
        SyscallOutcome::ok(4)
    );
    h.begin();
    assert_eq!(
        h.call(|c| sys_epoll_pwait(c, epfd, ev_out, 4, EpollTimeout::Millis(0), 0, 0)),
        SyscallOutcome::ok(0)
    );
    assert_eq!(
        h.call(|c| sys_epoll_ctl(c, epfd, EPOLL_CTL_MOD, rfd, ev_in)),
        SyscallOutcome::ok(0)
    );
    h.begin();
    assert_eq!(
        h.call(|c| sys_epoll_pwait(c, epfd, ev_out, 4, EpollTimeout::Millis(0), 0, 0)),
        SyscallOutcome::ok(1)
    );
    assert_eq!(
        h.call(|c| sys_epoll_ctl(c, epfd, EPOLL_CTL_DEL, rfd, 0)),
        SyscallOutcome::ok(0)
    );
}

#[test]
fn ppoll_and_pselect6_honor_fake_clock_deadlines_and_readiness() {
    let mut h = SyscallHarness::new();
    let pair_ptr = h.alloc(16);
    assert_eq!(
        h.call(|c| sys_pipe2(c, pair_ptr, O_NONBLOCK)),
        SyscallOutcome::ok(0)
    );
    let rfd = h.mem.read_i32(pair_ptr).unwrap_or(-1);
    let wfd = h.mem.read_i32(pair_ptr.saturating_add(4)).unwrap_or(-1);

    let pfd_ptr = h.alloc(16);
    let ts_ptr = h.alloc(16);
    assert_eq!(
        h.mem.write_struct(
            pfd_ptr,
            &PollFd {
                fd: rfd,
                events: 1,
                revents: 0,
            },
        ),
        Ok(())
    );
    assert_eq!(
        h.mem.write_struct(
            ts_ptr,
            &Timespec {
                secs: 0,
                nsecs: 25_000_000,
            },
        ),
        Ok(())
    );

    let clk = Arc::clone(&h.fake_clock);
    let out = h.run_fn_with_wakeup(
        |c| sys_ppoll(c, pfd_ptr, 1, ts_ptr, 0, 0),
        move |_k, _m| clk.advance(Duration::from_millis(30)),
    );
    assert_eq!(out, SyscallOutcome::ok(0));

    let byte_ptr = h.alloc(16);
    assert_eq!(h.mem.write_bytes(byte_ptr, b"!"), Ok(()));
    assert_eq!(
        h.call(|c| sys_write(c, wfd, byte_ptr, 1)),
        SyscallOutcome::ok(1)
    );
    let r_mask = 1_u64.wrapping_shl(u32::try_from(rfd).unwrap_or(0));
    let w_mask = 1_u64.wrapping_shl(u32::try_from(wfd).unwrap_or(0));
    let rset_ptr = h.alloc(16);
    let wset_ptr = h.alloc(16);
    assert_eq!(h.mem.write_u64(rset_ptr, r_mask), Ok(()));
    assert_eq!(h.mem.write_u64(wset_ptr, w_mask), Ok(()));
    h.begin();
    assert_eq!(
        h.call(|c| sys_pselect6(c, 8, rset_ptr, wset_ptr, 0, 0, 0)),
        SyscallOutcome::ok(2)
    );
    assert_eq!(h.mem.read_u64(rset_ptr), Ok(r_mask));
    assert_eq!(h.mem.read_u64(wset_ptr), Ok(w_mask));
}

#[test]
fn an_epoll_registration_outlives_a_closed_copy_of_its_descriptor() {
    // As on Linux, the entry belongs to the open file description: closing a `dup` of the
    // descriptor (or a `fork` child's copy, when the child exits) keeps it.
    let mut h = SyscallHarness::new();
    let SyscallOutcome::Done(epfd_i64) = h.call(|c| sys_epoll_create1(c, O_CLOEXEC)) else {
        panic!("epoll_create1 failed");
    };
    let epfd = i32::try_from(epfd_i64).unwrap_or(-1);
    let pair_ptr = h.alloc(16);
    assert_eq!(h.call(|c| sys_pipe2(c, pair_ptr, O_NONBLOCK)), SyscallOutcome::ok(0));
    let rfd = h.mem.read_i32(pair_ptr).unwrap_or(-1);
    let wfd = h.mem.read_i32(pair_ptr.saturating_add(4)).unwrap_or(-1);
    let ev_in = h.alloc(16);
    let ev_out = h.alloc(64);
    assert_eq!(h.mem.write_struct(ev_in, &EpollEvent { events: POLLIN, data: 7 }), Ok(()));
    assert_eq!(h.call(|c| sys_epoll_ctl(c, epfd, EPOLL_CTL_ADD, rfd, ev_in)), SyscallOutcome::ok(0));

    let SyscallOutcome::Done(copy) = h.call(|c| sys_dup(c, rfd, 0, false)) else {
        panic!("dup failed");
    };
    let copy = i32::try_from(copy).unwrap_or(-1);
    assert_eq!(h.call(|c| sys_close(c, copy)), SyscallOutcome::ok(0));

    let byte_ptr = h.alloc(8);
    assert_eq!(h.call(|c| sys_write(c, wfd, byte_ptr, 1)), SyscallOutcome::ok(1));
    h.begin();
    assert_eq!(
        h.call(|c| sys_epoll_pwait(c, epfd, ev_out, 4, EpollTimeout::Millis(0), 0, 0)),
        SyscallOutcome::ok(1)
    );
    assert_eq!(h.mem.read_struct::<EpollEvent>(ev_out).map(|e| e.data), Ok(7));
}

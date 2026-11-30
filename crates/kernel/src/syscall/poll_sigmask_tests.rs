use std::sync::Arc;
use std::time::Duration;

use wasmos_abi::Errno;
use wasmos_abi::linux::{O_CLOEXEC, O_NONBLOCK, POLLIN};
use wasmos_abi::signal::SigFrame;
use wasmos_abi::syscalls::nr;
use wasmos_abi::wire::{EpollEvent, PollFd, Timespec};

use super::*;
use crate::mem::{GuestMem, GuestMemExt};
use crate::signal::{
    KSigAction, SA_RESTART, SIGCHLD, SIGKILL, SIGSTOP, SIGTERM, SIGUSR1, SIGUSR2, sig_bit,
};
use crate::syscall::io::{sys_pipe2, sys_write};
use crate::syscall::seam::SyscallControl;
use crate::syscall::signal::{sys_rt_sigaction, sys_rt_sigreturn, sys_sigdeliver};
use crate::syscall::SyscallHarness;

fn setup_sigchld_handler(h: &mut SyscallHarness) {
    let act_ptr = h.alloc(32);
    let act = KSigAction {
        handler: 19,
        flags: SA_RESTART,
        restorer: 0,
        mask: 0,
    };
    assert_eq!(h.mem.write_struct(act_ptr, &act), Ok(()));
    assert_eq!(
        h.call(|c| sys_rt_sigaction(c, i32::from(SIGCHLD), act_ptr, 0, 8)),
        SyscallOutcome::ok(0)
    );
}

fn setup_pipe_and_epoll(h: &mut SyscallHarness) -> (i32, i32, i32) {
    let pair_ptr = h.alloc(16);
    assert_eq!(h.call(|c| sys_pipe2(c, pair_ptr, O_NONBLOCK)), SyscallOutcome::ok(0));
    let rfd = h.mem.read_i32(pair_ptr).unwrap_or(-1);
    let wfd = h.mem.read_i32(pair_ptr.saturating_add(4)).unwrap_or(-1);
    let SyscallOutcome::Done(epfd_i64) = h.call(|c| sys_epoll_create1(c, O_CLOEXEC)) else {
        panic!("epoll_create1 failed");
    };
    let epfd = i32::try_from(epfd_i64).unwrap_or(-1);
    let ev_in = h.alloc(16);
    assert_eq!(
        h.mem.write_struct(ev_in, &EpollEvent { events: POLLIN, data: 0x42 }),
        Ok(())
    );
    assert_eq!(
        h.call(|c| sys_epoll_ctl(c, epfd, EPOLL_CTL_ADD, rfd, ev_in)),
        SyscallOutcome::ok(0)
    );
    (rfd, wfd, epfd)
}

fn set_blocked(h: &mut SyscallHarness, mask: u64) {
    if let Some(t) = h.kernel.threads.get_mut(&h.tid) {
        t.sig_blocked = mask;
    }
}

fn get_blocked(h: &SyscallHarness) -> u64 {
    h.kernel.threads.get(&h.tid).map_or(u64::MAX, |t| t.sig_blocked)
}

fn assert_sigdeliver_restores_saved_mask(h: &mut SyscallHarness, expected_saved: u64) {
    let SyscallOutcome::Done(frame_i64) = h.call(|c| sys_sigdeliver(c, 0x3_0000)) else {
        panic!("expected sigdeliver frame");
    };
    let frame_addr = u64::from_ne_bytes(frame_i64.to_ne_bytes());
    let mask_off = frame_addr
        .saturating_add(u64::try_from(SigFrame::UC_SIGMASK_OFFSET).unwrap_or(0));
    assert_eq!(h.mem.read_u64(mask_off), Ok(expected_saved));
    assert_eq!(h.call(|c| sys_rt_sigreturn(c, frame_addr)), SyscallOutcome::ok(0));
    assert_eq!(get_blocked(h), expected_saved);
}

#[test]
fn all_four_poll_syscalls_unblock_sigchld_wake_with_eintr_and_stash_saved_mask() {
    let saved = sig_bit(SIGCHLD) | sig_bit(SIGUSR1);
    let temp = sig_bit(SIGUSR2);

    // 1. pselect6
    {
        let mut h = SyscallHarness::new();
        setup_sigchld_handler(&mut h);
        let (rfd, _wfd, _epfd) = setup_pipe_and_epoll(&mut h);
        let rset = h.alloc(16);
        let mask_ptr = h.alloc(16);
        let pack_ptr = h.alloc(16);
        assert_eq!(h.mem.write_u64(rset, 1_u64.wrapping_shl(u32::try_from(rfd).unwrap_or(0))), Ok(()));
        assert_eq!(h.mem.write_u64(mask_ptr, temp), Ok(()));
        assert_eq!(h.mem.write_u64(pack_ptr, mask_ptr), Ok(()));
        assert_eq!(h.mem.write_u64(pack_ptr.saturating_add(8), 8), Ok(()));
        set_blocked(&mut h, saved);

        let nfds = u64::try_from(rfd.saturating_add(1)).unwrap_or(8);
        let out = h.run_nr_with_wakeup(
            nr::PSELECT6,
            &[nfds, rset, 0, 0, 0, pack_ptr],
            |k, _m| {
                assert_eq!(k.threads.get(&1).map(|t| t.sig_blocked), Some(temp));
                k.send_signal_to_pid(1, SIGCHLD);
            },
        );
        assert_eq!(out, SyscallOutcome::err(Errno::Eintr));
        assert_eq!(get_blocked(&h), temp);
        assert_sigdeliver_restores_saved_mask(&mut h, saved);
    }

    // 2. ppoll
    {
        let mut h = SyscallHarness::new();
        setup_sigchld_handler(&mut h);
        let (rfd, _wfd, _epfd) = setup_pipe_and_epoll(&mut h);
        let pfd_ptr = h.alloc(16);
        let mask_ptr = h.alloc(16);
        assert_eq!(h.mem.write_struct(pfd_ptr, &PollFd { fd: rfd, events: 1, revents: 0 }), Ok(()));
        assert_eq!(h.mem.write_u64(mask_ptr, temp), Ok(()));
        set_blocked(&mut h, saved);

        let out = h.run_nr_with_wakeup(
            nr::PPOLL,
            &[pfd_ptr, 1, 0, mask_ptr, 8],
            |k, _m| {
                assert_eq!(k.threads.get(&1).map(|t| t.sig_blocked), Some(temp));
                k.send_signal_to_pid(1, SIGCHLD);
            },
        );
        assert_eq!(out, SyscallOutcome::err(Errno::Eintr));
        assert_eq!(get_blocked(&h), temp);
        assert_sigdeliver_restores_saved_mask(&mut h, saved);
    }

    // 3. epoll_pwait
    {
        let mut h = SyscallHarness::new();
        setup_sigchld_handler(&mut h);
        let (_rfd, _wfd, epfd) = setup_pipe_and_epoll(&mut h);
        let ev_out = h.alloc(32);
        let mask_ptr = h.alloc(16);
        assert_eq!(h.mem.write_u64(mask_ptr, temp), Ok(()));
        set_blocked(&mut h, saved);

        let epfd_u64 = u64::try_from(epfd).unwrap_or(0);
        let neg_one = u64::from_ne_bytes((-1_i64).to_ne_bytes());
        let out = h.run_nr_with_wakeup(
            nr::EPOLL_PWAIT,
            &[epfd_u64, ev_out, 4, neg_one, mask_ptr, 8],
            |k, _m| {
                assert_eq!(k.threads.get(&1).map(|t| t.sig_blocked), Some(temp));
                k.send_signal_to_pid(1, SIGCHLD);
            },
        );
        assert_eq!(out, SyscallOutcome::err(Errno::Eintr));
        assert_eq!(get_blocked(&h), temp);
        assert_sigdeliver_restores_saved_mask(&mut h, saved);
    }

    // 4. epoll_pwait2
    {
        let mut h = SyscallHarness::new();
        setup_sigchld_handler(&mut h);
        let (_rfd, _wfd, epfd) = setup_pipe_and_epoll(&mut h);
        let ev_out = h.alloc(32);
        let mask_ptr = h.alloc(16);
        assert_eq!(h.mem.write_u64(mask_ptr, temp), Ok(()));
        set_blocked(&mut h, saved);

        let epfd_u64 = u64::try_from(epfd).unwrap_or(0);
        let out = h.run_nr_with_wakeup(
            nr::EPOLL_PWAIT2,
            &[epfd_u64, ev_out, 4, 0, mask_ptr, 8],
            |k, _m| {
                assert_eq!(k.threads.get(&1).map(|t| t.sig_blocked), Some(temp));
                k.send_signal_to_pid(1, SIGCHLD);
            },
        );
        assert_eq!(out, SyscallOutcome::err(Errno::Eintr));
        assert_eq!(get_blocked(&h), temp);
        assert_sigdeliver_restores_saved_mask(&mut h, saved);
    }
}

#[test]
fn ready_fd_timeout_efault_and_fatal_signal_restore_saved_mask() {
    let saved = sig_bit(SIGCHLD) | sig_bit(SIGUSR1);
    let mut h = SyscallHarness::new();
    let (rfd, wfd, epfd) = setup_pipe_and_epoll(&mut h);
    let mask_ptr = h.alloc(16);
    let pack_ptr = h.alloc(16);
    let ts_ptr = h.alloc(16);
    let pfd_ptr = h.alloc(16);
    let rset_ptr = h.alloc(16);
    let ev_out = h.alloc(32);
    let byte_ptr = h.alloc(16);

    assert_eq!(h.mem.write_u64(mask_ptr, sig_bit(SIGUSR2)), Ok(()));
    assert_eq!(h.mem.write_u64(pack_ptr, mask_ptr), Ok(()));
    assert_eq!(h.mem.write_u64(pack_ptr.saturating_add(8), 8), Ok(()));
    assert_eq!(h.mem.write_struct(ts_ptr, &Timespec { secs: 0, nsecs: 20_000_000 }), Ok(()));
    assert_eq!(h.mem.write_struct(pfd_ptr, &PollFd { fd: rfd, events: 1, revents: 0 }), Ok(()));
    let rbit = 1_u64.wrapping_shl(u32::try_from(rfd).unwrap_or(0));
    assert_eq!(h.mem.write_u64(rset_ptr, rbit), Ok(()));
    assert_eq!(h.mem.write_bytes(byte_ptr, b"x"), Ok(()));

    // 1. Timeout returns 0 and restores saved_mask (ppoll, pselect6, epoll_pwait, epoll_pwait2).
    let clk = Arc::clone(&h.fake_clock);
    set_blocked(&mut h, saved);
    assert_eq!(
        h.run_nr_with_wakeup(nr::PPOLL, &[pfd_ptr, 1, ts_ptr, mask_ptr, 8], move |_, _| {
            clk.advance(Duration::from_millis(25));
        }),
        SyscallOutcome::ok(0)
    );
    assert_eq!(get_blocked(&h), saved);

    let clk = Arc::clone(&h.fake_clock);
    let nfds = u64::try_from(rfd.saturating_add(1)).unwrap_or(8);
    assert_eq!(
        h.run_nr_with_wakeup(nr::PSELECT6, &[nfds, rset_ptr, 0, 0, ts_ptr, pack_ptr], move |_, _| {
            clk.advance(Duration::from_millis(25));
        }),
        SyscallOutcome::ok(0)
    );
    assert_eq!(get_blocked(&h), saved);

    let epfd_u64 = u64::try_from(epfd).unwrap_or(0);
    let clk = Arc::clone(&h.fake_clock);
    assert_eq!(
        h.run_nr_with_wakeup(nr::EPOLL_PWAIT, &[epfd_u64, ev_out, 4, 20, mask_ptr, 8], move |_, _| {
            clk.advance(Duration::from_millis(25));
        }),
        SyscallOutcome::ok(0)
    );
    assert_eq!(get_blocked(&h), saved);

    let clk = Arc::clone(&h.fake_clock);
    assert_eq!(
        h.run_nr_with_wakeup(nr::EPOLL_PWAIT2, &[epfd_u64, ev_out, 4, ts_ptr, mask_ptr, 8], move |_, _| {
            clk.advance(Duration::from_millis(25));
        }),
        SyscallOutcome::ok(0)
    );
    assert_eq!(get_blocked(&h), saved);

    // 2. Post-swap EFAULT on fds_ptr / readfds_ptr restores saved_mask.
    h.begin();
    assert_eq!(h.step_nr(nr::PPOLL, &[0x100, 1, 0, mask_ptr, 8]), SyscallOutcome::err(Errno::Efault));
    assert_eq!(get_blocked(&h), saved);
    h.begin();
    assert_eq!(
        h.step_nr(nr::PSELECT6, &[nfds, 0x100, 0, 0, 0, pack_ptr]),
        SyscallOutcome::err(Errno::Efault)
    );
    assert_eq!(get_blocked(&h), saved);

    // 3. Ready FD return restores saved_mask across all four syscalls.
    assert_eq!(h.call(|c| sys_write(c, wfd, byte_ptr, 1)), SyscallOutcome::ok(1));
    assert_eq!(h.mem.write_u64(rset_ptr, rbit), Ok(()));
    h.begin();
    assert_eq!(h.step_nr(nr::PPOLL, &[pfd_ptr, 1, 0, mask_ptr, 8]), SyscallOutcome::ok(1));
    assert_eq!(get_blocked(&h), saved);
    h.begin();
    assert_eq!(h.step_nr(nr::PSELECT6, &[nfds, rset_ptr, 0, 0, 0, pack_ptr]), SyscallOutcome::ok(1));
    assert_eq!(get_blocked(&h), saved);
    h.begin();
    assert_eq!(h.step_nr(nr::EPOLL_PWAIT, &[epfd_u64, ev_out, 4, 0, mask_ptr, 8]), SyscallOutcome::ok(1));
    assert_eq!(get_blocked(&h), saved);
    h.begin();
    assert_eq!(h.step_nr(nr::EPOLL_PWAIT2, &[epfd_u64, ev_out, 4, 0, mask_ptr, 8]), SyscallOutcome::ok(1));
    assert_eq!(get_blocked(&h), saved);

    // 4. Fatal default signal (Control) while blocked restores saved_mask in run_handler_step.
    let mut h_fatal = SyscallHarness::new();
    let (rfd2, _wfd2, _epfd2) = setup_pipe_and_epoll(&mut h_fatal);
    let pfd2 = h_fatal.alloc(16);
    let mask2 = h_fatal.alloc(16);
    assert_eq!(h_fatal.mem.write_struct(pfd2, &PollFd { fd: rfd2, events: 1, revents: 0 }), Ok(()));
    assert_eq!(h_fatal.mem.write_u64(mask2, 0), Ok(()));
    set_blocked(&mut h_fatal, saved | sig_bit(SIGTERM));
    let out = h_fatal.run_nr_with_wakeup(nr::PPOLL, &[pfd2, 1, 0, mask2, 8], |k, _| {
        k.send_signal_to_pid(1, SIGTERM);
    });
    assert_eq!(out, SyscallOutcome::Control(SyscallControl::TerminateSignal { sig: SIGTERM }));
    assert_eq!(get_blocked(&h_fatal), saved | sig_bit(SIGTERM));
}

#[test]
fn sigmask_sanitizes_unblockable_validates_size_and_handles_null_pointers() {
    let saved = sig_bit(SIGUSR1);
    let mut h = SyscallHarness::new();
    let (rfd, _wfd, epfd) = setup_pipe_and_epoll(&mut h);
    let epfd_u64 = u64::try_from(epfd).unwrap_or(0);
    let nfds = u64::try_from(rfd.saturating_add(1)).unwrap_or(8);

    let pfd_ptr = h.alloc(16);
    let rset_ptr = h.alloc(16);
    let ev_out = h.alloc(32);
    let ts_ptr = h.alloc(16);
    let zero_ts = h.alloc(16);
    let mask_ptr = h.alloc(16);
    let pack_ptr = h.alloc(16);

    assert_eq!(h.mem.write_struct(pfd_ptr, &PollFd { fd: rfd, events: 1, revents: 0 }), Ok(()));
    assert_eq!(h.mem.write_u64(rset_ptr, 1_u64.wrapping_shl(u32::try_from(rfd).unwrap_or(0))), Ok(()));
    assert_eq!(h.mem.write_struct(ts_ptr, &Timespec { secs: 0, nsecs: 10_000_000 }), Ok(()));
    assert_eq!(h.mem.write_struct(zero_ts, &Timespec { secs: 0, nsecs: 0 }), Ok(()));
    set_blocked(&mut h, saved);

    // 1. SIGKILL | SIGSTOP bits in sigmask are sanitized out while waiting.
    let dirty_mask = sig_bit(SIGUSR2) | sig_bit(SIGKILL) | sig_bit(SIGSTOP);
    assert_eq!(h.mem.write_u64(mask_ptr, dirty_mask), Ok(()));
    let clk = Arc::clone(&h.fake_clock);
    assert_eq!(
        h.run_nr_with_wakeup(nr::PPOLL, &[pfd_ptr, 1, ts_ptr, mask_ptr, 8], move |k, _| {
            assert_eq!(k.threads.get(&1).map(|t| t.sig_blocked), Some(sig_bit(SIGUSR2)));
            clk.advance(Duration::from_millis(20));
        }),
        SyscallOutcome::ok(0)
    );
    assert_eq!(get_blocked(&h), saved);

    // 2. Invalid sigsetsize != 8 returns EINVAL without mutating sig_blocked.
    h.begin();
    assert_eq!(h.step_nr(nr::PPOLL, &[pfd_ptr, 1, zero_ts, mask_ptr, 4]), SyscallOutcome::err(Errno::Einval));
    assert_eq!(get_blocked(&h), saved);
    h.begin();
    assert_eq!(h.step_nr(nr::EPOLL_PWAIT, &[epfd_u64, ev_out, 4, 0, mask_ptr, 16]), SyscallOutcome::err(Errno::Einval));
    assert_eq!(get_blocked(&h), saved);
    h.begin();
    assert_eq!(h.step_nr(nr::EPOLL_PWAIT2, &[epfd_u64, ev_out, 4, zero_ts, mask_ptr, 0]), SyscallOutcome::err(Errno::Einval));
    assert_eq!(get_blocked(&h), saved);

    assert_eq!(h.mem.write_u64(pack_ptr, mask_ptr), Ok(()));
    assert_eq!(h.mem.write_u64(pack_ptr.saturating_add(8), 4), Ok(()));
    h.begin();
    assert_eq!(
        h.step_nr(nr::PSELECT6, &[nfds, rset_ptr, 0, 0, zero_ts, pack_ptr]),
        SyscallOutcome::err(Errno::Einval)
    );
    assert_eq!(get_blocked(&h), saved);

    // 3. Null sigmask and pselect6 with non-null struct whose ss == 0 leave sig_blocked untouched.
    h.begin();
    assert_eq!(h.step_nr(nr::PPOLL, &[pfd_ptr, 1, zero_ts, 0, 0]), SyscallOutcome::ok(0));
    assert_eq!(get_blocked(&h), saved);
    h.begin();
    assert_eq!(h.step_nr(nr::EPOLL_PWAIT, &[epfd_u64, ev_out, 4, 0, 0, 0]), SyscallOutcome::ok(0));
    assert_eq!(get_blocked(&h), saved);
    h.begin();
    assert_eq!(h.step_nr(nr::EPOLL_PWAIT2, &[epfd_u64, ev_out, 4, zero_ts, 0, 0]), SyscallOutcome::ok(0));
    assert_eq!(get_blocked(&h), saved);
    h.begin();
    assert_eq!(h.step_nr(nr::PSELECT6, &[nfds, rset_ptr, 0, 0, zero_ts, 0]), SyscallOutcome::ok(0));
    assert_eq!(get_blocked(&h), saved);

    assert_eq!(h.mem.write_u64(pack_ptr, 0), Ok(()));
    assert_eq!(h.mem.write_u64(pack_ptr.saturating_add(8), 0), Ok(()));
    h.begin();
    assert_eq!(
        h.step_nr(nr::PSELECT6, &[nfds, rset_ptr, 0, 0, zero_ts, pack_ptr]),
        SyscallOutcome::ok(0)
    );
    assert_eq!(get_blocked(&h), saved);
}

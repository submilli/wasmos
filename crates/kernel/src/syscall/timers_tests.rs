//! Engine-free unit tests for M5-04 (`setitimer`/`getitimer`/`alarm`, POSIX timers, and `timerfd`).

#![forbid(unsafe_code)]
#![allow(clippy::panic)]

use std::time::Duration;

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    CLOCK_BOOTTIME, CLOCK_MONOTONIC, CLOCK_MONOTONIC_RAW, CLOCK_PROCESS_CPUTIME_ID,
    CLOCK_REALTIME, CLOCK_REALTIME_COARSE, CLOCK_THREAD_CPUTIME_ID, EPOLL_CTL_ADD, FIONREAD,
    ITIMER_PROF, ITIMER_REAL, ITIMER_VIRTUAL, O_CLOEXEC, O_NONBLOCK, POLLIN, SEEK_SET, SIGEV_NONE,
    SIGEV_SIGNAL, SIGEV_THREAD, SIGEV_THREAD_ID, TFD_CLOEXEC, TFD_NONBLOCK, TFD_TIMER_ABSTIME,
    TIMER_ABSTIME,
};
use wasmos_abi::signal::{
    SI_KERNEL, SI_TIMER, SIGALRM, SIGCONT, SIGPROF, SIGRTMIN, SIGSTOP, SIGUSR1, SIGVTALRM,
};
use wasmos_abi::syscalls::nr;
use wasmos_abi::wire::{EpollEvent, ITimerSpec, ITimerVal, SigEvent, Timespec, Timeval};

use super::SyscallHarness;
use super::seam::SyscallOutcome;
use crate::clock::Clock;
use crate::fd::poll_fd_revents;
use crate::mem::{GuestMem, GuestMemExt, PagePerm};
use crate::signal::KSigAction;
use crate::state::tests::insert_test_proc_and_thread;

fn u64_i32(v: i32) -> u64 {
    u64::from(u32::from_ne_bytes(v.to_ne_bytes()))
}

fn u64_i64(v: i64) -> u64 {
    u64::from_ne_bytes(v.to_ne_bytes())
}

fn install_handler(h: &mut SyscallHarness, pid: i32, sig: u8) {
    if let Some(p) = h.kernel.processes.get_mut(&pid) {
        let _ = p.sig_actions.set(
            sig,
            KSigAction {
                handler: 8,
                flags: 0,
                restorer: 0,
                mask: 0,
            },
        );
    }
}

#[test]
fn itimer_alarm_oneshot_periodic_getitimer_and_validation() {
    let mut h = SyscallHarness::new();
    install_handler(&mut h, 1, SIGALRM);
    install_handler(&mut h, 1, SIGVTALRM);
    install_handler(&mut h, 1, SIGPROF);

    let new_ptr = h.alloc(32);
    let old_ptr = h.alloc(32);
    let cur_ptr = h.alloc(32);

    // Invalid `which`, bad pointers, and invalid Timeval fields fail cleanly without mutating state.
    assert_eq!(h.step_nr(nr::GETITIMER, &[u64_i32(-1), cur_ptr]), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.step_nr(nr::GETITIMER, &[3, cur_ptr]), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.step_nr(nr::GETITIMER, &[u64_i32(ITIMER_REAL), 0]), SyscallOutcome::err(Errno::Efault));
    assert_eq!(h.step_nr(nr::SETITIMER, &[3, new_ptr, 0]), SyscallOutcome::err(Errno::Einval));

    let bad_tv = ITimerVal {
        it_interval: Timeval { secs: 0, usecs: 1_000_000 },
        it_value: Timeval { secs: 0, usecs: 0 },
    };
    assert_eq!(h.mem.write_struct(new_ptr, &bad_tv), Ok(()));
    assert_eq!(
        h.step_nr(nr::SETITIMER, &[u64_i32(ITIMER_REAL), new_ptr, 0]),
        SyscallOutcome::err(Errno::Einval)
    );
    let neg_tv = ITimerVal {
        it_interval: Timeval::default(),
        it_value: Timeval { secs: -1, usecs: 0 },
    };
    assert_eq!(h.mem.write_struct(new_ptr, &neg_tv), Ok(()));
    assert_eq!(
        h.step_nr(nr::SETITIMER, &[u64_i32(ITIMER_REAL), new_ptr, 0]),
        SyscallOutcome::err(Errno::Einval)
    );

    // `alarm(1)` shape: one-shot `ITIMER_REAL` for 1s.
    let alarm1 = ITimerVal {
        it_interval: Timeval::default(),
        it_value: Timeval { secs: 1, usecs: 0 },
    };
    assert_eq!(h.mem.write_struct(new_ptr, &alarm1), Ok(()));
    assert_eq!(
        h.step_nr(nr::SETITIMER, &[u64_i32(ITIMER_REAL), new_ptr, old_ptr]),
        SyscallOutcome::ok(0)
    );
    assert_eq!(h.mem.read_struct::<ITimerVal>(old_ptr), Ok(ITimerVal::default()));
    assert_eq!(h.kernel.timers.len(), 1);

    // Unwritable `old_value` must fail with `EFAULT` without disarming the live timer.
    h.mem.set_page_perm(4, PagePerm::RO);
    assert_eq!(
        h.step_nr(nr::SETITIMER, &[u64_i32(ITIMER_REAL), 0, 0x4_0000]),
        SyscallOutcome::err(Errno::Efault)
    );
    assert_eq!(h.kernel.timers.len(), 1);

    // Advance 999_999_500ns (500ns remaining): `getitimer` rounds `<1us` up to `1us`.
    h.fake_clock.advance(Duration::new(0, 999_999_500));
    assert_eq!(h.step_nr(nr::GETITIMER, &[u64_i32(ITIMER_REAL), cur_ptr]), SyscallOutcome::ok(0));
    assert_eq!(
        h.mem.read_struct::<ITimerVal>(cur_ptr),
        Ok(ITimerVal {
            it_interval: Timeval::default(),
            it_value: Timeval { secs: 0, usecs: 1 },
        })
    );

    // Advance remaining 500ns and fire timers: delivers `SIGALRM` with `SI_KERNEL` and disarms.
    h.fake_clock.advance(Duration::from_nanos(500));
    let _ = h.kernel.wake_expired_timers(h.fake_clock.now_instant());
    assert!(h.kernel.timers.is_empty());
    let sig_info = h
        .kernel
        .processes
        .get_mut(&1)
        .and_then(|p| p.sig_pending.take_sig(SIGALRM));
    assert_eq!(sig_info.map(|s| (s.si_signo, s.si_code)), Some((i32::from(SIGALRM), SI_KERNEL)));
    assert_eq!(h.step_nr(nr::GETITIMER, &[u64_i32(ITIMER_REAL), cur_ptr]), SyscallOutcome::ok(0));
    assert_eq!(h.mem.read_struct::<ITimerVal>(cur_ptr), Ok(ITimerVal::default()));

    // Periodic `ITIMER_VIRTUAL` (20ms / 10ms) and `ITIMER_PROF` (30ms / 0).
    let virt = ITimerVal {
        it_interval: Timeval { secs: 0, usecs: 10_000 },
        it_value: Timeval { secs: 0, usecs: 20_000 },
    };
    let prof = ITimerVal {
        it_interval: Timeval::default(),
        it_value: Timeval { secs: 0, usecs: 30_000 },
    };
    assert_eq!(h.mem.write_struct(new_ptr, &virt), Ok(()));
    assert_eq!(h.step_nr(nr::SETITIMER, &[u64_i32(ITIMER_VIRTUAL), new_ptr, 0]), SyscallOutcome::ok(0));
    assert_eq!(h.mem.write_struct(new_ptr, &prof), Ok(()));
    assert_eq!(h.step_nr(nr::SETITIMER, &[u64_i32(ITIMER_PROF), new_ptr, 0]), SyscallOutcome::ok(0));
    assert_eq!(h.kernel.timers.len(), 2);

    // `clear_posix_timers_for_exec` must preserve interval timers!
    h.kernel.clear_posix_timers_for_exec(1);
    assert_eq!(h.kernel.timers.len(), 2);

    h.fake_clock.advance(Duration::from_millis(25));
    let _ = h.kernel.wake_expired_timers(h.fake_clock.now_instant());
    assert!(h.kernel.processes.get(&1).is_some_and(|p| p.sig_pending.has(SIGVTALRM)));
    assert!(!h.kernel.processes.get(&1).is_some_and(|p| p.sig_pending.has(SIGPROF)));
    // Next `ITIMER_VIRTUAL` tick is at +30ms (5ms remaining from +25ms).
    assert_eq!(h.step_nr(nr::GETITIMER, &[u64_i32(ITIMER_VIRTUAL), cur_ptr]), SyscallOutcome::ok(0));
    assert_eq!(
        h.mem.read_struct::<ITimerVal>(cur_ptr),
        Ok(ITimerVal {
            it_interval: Timeval { secs: 0, usecs: 10_000 },
            it_value: Timeval { secs: 0, usecs: 5_000 },
        })
    );

    h.fake_clock.advance(Duration::from_millis(5));
    let _ = h.kernel.wake_expired_timers(h.fake_clock.now_instant());
    assert!(h.kernel.processes.get(&1).is_some_and(|p| p.sig_pending.has(SIGPROF)));

    // `forget_process_timers` disarms all remaining interval timers cleanly.
    h.kernel.forget_process_timers(1);
    assert!(h.kernel.timers.is_empty());
}

#[test]
fn posix_timers_sigev_modes_overruns_abstime_and_lifecycle() {
    let mut h = SyscallHarness::new();
    let base_budget = h.kernel.budget.used();
    install_handler(&mut h, 1, SIGALRM);
    install_handler(&mut h, 1, SIGRTMIN);
    install_handler(&mut h, 1, SIGUSR1);

    // Sibling thread 11 in process 1, plus process 2 with thread 20.
    insert_test_proc_and_thread(&mut h.kernel, 2, 20, 0x2_0000);
    let mut t11 = crate::state::ThreadEntry::new(11, 1, 0x1_4000);
    t11.fd_table = h.kernel.share_thread_fd_table(1).unwrap_or_default();
    h.kernel.threads.insert(11, t11);
    if let Some(p) = h.kernel.processes.get_mut(&1) {
        p.threads.push(11);
    }

    let sev_ptr = h.alloc(64);
    let tid_slot = h.alloc(16);
    let new_ptr = h.alloc(32);
    let old_ptr = h.alloc(32);

    // Clock & sigevent validation.
    assert_eq!(h.step_nr(nr::TIMER_CREATE, &[u64_i32(-1), 0, tid_slot]), SyscallOutcome::err(Errno::Einval));
    assert_eq!(
        h.step_nr(nr::TIMER_CREATE, &[u64_i32(CLOCK_MONOTONIC_RAW), 0, tid_slot]),
        SyscallOutcome::err(Errno::Eopnotsupp)
    );
    assert_eq!(
        h.step_nr(nr::TIMER_CREATE, &[u64_i32(CLOCK_REALTIME_COARSE), 0, tid_slot]),
        SyscallOutcome::err(Errno::Eopnotsupp)
    );
    assert_eq!(h.step_nr(nr::TIMER_CREATE, &[u64_i32(CLOCK_MONOTONIC), 0, 0]), SyscallOutcome::err(Errno::Efault));

    let bad_sev = SigEvent { sigev_notify: SIGEV_THREAD, sigev_signo: i32::from(SIGUSR1), ..SigEvent::default() };
    assert_eq!(h.mem.write_struct(sev_ptr, &bad_sev), Ok(()));
    assert_eq!(
        h.step_nr(nr::TIMER_CREATE, &[u64_i32(CLOCK_MONOTONIC), sev_ptr, tid_slot]),
        SyscallOutcome::err(Errno::Einval)
    );
    // `SIGEV_THREAD_ID` targeting another process's thread (tid 20) fails with `EINVAL`.
    let cross_proc_sev = SigEvent {
        sigev_notify: SIGEV_THREAD_ID,
        sigev_signo: i32::from(SIGUSR1),
        sigev_notify_thread_id: 20,
        sigev_value: 0x55,
    };
    assert_eq!(h.mem.write_struct(sev_ptr, &cross_proc_sev), Ok(()));
    assert_eq!(
        h.step_nr(nr::TIMER_CREATE, &[u64_i32(CLOCK_MONOTONIC), sev_ptr, tid_slot]),
        SyscallOutcome::err(Errno::Einval)
    );

    // Default `sevp == NULL` writes a 4-byte `i32` timer ID without touching adjacent sentinel bytes.
    assert_eq!(h.mem.write_u32(tid_slot.saturating_add(4), 0xdead_beef), Ok(()));
    assert_eq!(
        h.step_nr(nr::TIMER_CREATE, &[u64_i32(CLOCK_REALTIME), 0, tid_slot]),
        SyscallOutcome::ok(0)
    );
    let id0 = i32::from_ne_bytes(h.mem.read_u32(tid_slot).unwrap_or(99).to_ne_bytes());
    assert_eq!(id0, 0);
    assert_eq!(h.mem.read_u32(tid_slot.saturating_add(4)), Ok(0xdead_beef));

    // Past `TIMER_ABSTIME` one-shot fires immediately with `SI_TIMER` and `si_value == id0`.
    let past_spec = ITimerSpec {
        it_interval: Timespec::default(),
        it_value: Timespec { secs: 1, nsecs: 0 }, // realtime starts at 1_700_000_000s
    };
    assert_eq!(h.mem.write_struct(new_ptr, &past_spec), Ok(()));
    assert_eq!(
        h.step_nr(
            nr::TIMER_SETTIME,
            &[u64_i64(i64::from(id0)), u64_i32(TIMER_ABSTIME), new_ptr, old_ptr]
        ),
        SyscallOutcome::ok(0)
    );
    let info0 = h.kernel.processes.get_mut(&1).and_then(|p| p.sig_pending.take_sig(SIGALRM));
    assert_eq!(
        info0.map(|i| (i.si_code, i.si_timerid(), i.si_overrun(), i.si_value)),
        Some((SI_TIMER, id0, 0, 0))
    );

    // Periodic `SIGEV_SIGNAL` with `SIGRTMIN` and custom `si_value`: test overrun coalescing.
    let rt_sev = SigEvent {
        sigev_notify: SIGEV_SIGNAL,
        sigev_signo: i32::from(SIGRTMIN),
        sigev_value: 0xcafe_babe,
        sigev_notify_thread_id: 0,
    };
    assert_eq!(h.mem.write_struct(sev_ptr, &rt_sev), Ok(()));
    assert_eq!(
        h.step_nr(nr::TIMER_CREATE, &[u64_i32(CLOCK_BOOTTIME), sev_ptr, tid_slot]),
        SyscallOutcome::ok(0)
    );
    let id1 = i32::from_ne_bytes(h.mem.read_u32(tid_slot).unwrap_or(99).to_ne_bytes());
    let periodic = ITimerSpec {
        it_interval: Timespec { secs: 0, nsecs: 10_000_000 },
        it_value: Timespec { secs: 0, nsecs: 10_000_000 },
    };
    assert_eq!(h.mem.write_struct(new_ptr, &periodic), Ok(()));
    assert_eq!(
        h.step_nr(nr::TIMER_SETTIME, &[u64_i64(i64::from(id1)), 0, new_ptr, 0]),
        SyscallOutcome::ok(0)
    );

    // Advance 10ms (1st tick -> queued), then 25ms (2 more ticks -> coalesced into same entry!).
    h.fake_clock.advance(Duration::from_millis(10));
    let _ = h.kernel.wake_expired_timers(h.fake_clock.now_instant());
    assert_eq!(h.step_nr(nr::TIMER_GETOVERRUN, &[u64_i64(i64::from(id1))]), SyscallOutcome::ok(0));
    h.fake_clock.advance(Duration::from_millis(25));
    let _ = h.kernel.wake_expired_timers(h.fake_clock.now_instant());
    assert_eq!(h.step_nr(nr::TIMER_GETOVERRUN, &[u64_i64(i64::from(id1))]), SyscallOutcome::ok(2));
    assert_eq!(h.kernel.processes.get(&1).map(|p| p.sig_pending.queued_len()), Some(1));
    let info1 = h.kernel.processes.get_mut(&1).and_then(|p| p.sig_pending.take_sig(SIGRTMIN));
    assert_eq!(
        info1.map(|i| (i.si_code, i.si_timerid(), i.si_overrun(), i.si_value)),
        Some((SI_TIMER, id1, 2, 0xcafe_babe))
    );

    // `SIGEV_THREAD_ID` delivers to sibling thread 11 only (not process-wide queue).
    let tid_sev = SigEvent {
        sigev_notify: SIGEV_THREAD_ID,
        sigev_signo: i32::from(SIGUSR1),
        sigev_value: 0x7777,
        sigev_notify_thread_id: 11,
    };
    assert_eq!(h.mem.write_struct(sev_ptr, &tid_sev), Ok(()));
    assert_eq!(
        h.step_nr(nr::TIMER_CREATE, &[u64_i32(CLOCK_THREAD_CPUTIME_ID), sev_ptr, tid_slot]),
        SyscallOutcome::ok(0)
    );
    let id2 = i32::from_ne_bytes(h.mem.read_u32(tid_slot).unwrap_or(99).to_ne_bytes());
    let oneshot5 = ITimerSpec {
        it_interval: Timespec::default(),
        it_value: Timespec { secs: 0, nsecs: 5_000_000 },
    };
    assert_eq!(h.mem.write_struct(new_ptr, &oneshot5), Ok(()));
    assert_eq!(
        h.step_nr(nr::TIMER_SETTIME, &[u64_i64(i64::from(id2)), 0, new_ptr, 0]),
        SyscallOutcome::ok(0)
    );
    h.fake_clock.advance(Duration::from_millis(5));
    let _ = h.kernel.wake_expired_timers(h.fake_clock.now_instant());
    assert!(!h.kernel.processes.get(&1).is_some_and(|p| p.sig_pending.has(SIGUSR1)));
    let t11_info = h.kernel.threads.get_mut(&11).and_then(|t| t.sig_pending.take_sig(SIGUSR1));
    assert_eq!(
        t11_info.map(|i| (i.si_code, i.si_timerid(), i.si_value)),
        Some((SI_TIMER, id2, 0x7777))
    );

    // `SIGEV_NONE` stays out of `TimerHeap` yet tracks remaining time & overruns lazily.
    assert_eq!(h.step_nr(nr::TIMER_DELETE, &[u64_i64(i64::from(id1))]), SyscallOutcome::ok(0));
    assert_eq!(h.step_nr(nr::TIMER_DELETE, &[u64_i64(i64::from(id1))]), SyscallOutcome::err(Errno::Einval));
    assert!(h.kernel.timers.is_empty());

    let none_sev = SigEvent { sigev_notify: SIGEV_NONE, ..SigEvent::default() };
    assert_eq!(h.mem.write_struct(sev_ptr, &none_sev), Ok(()));
    assert_eq!(
        h.step_nr(nr::TIMER_CREATE, &[u64_i32(CLOCK_PROCESS_CPUTIME_ID), sev_ptr, tid_slot]),
        SyscallOutcome::ok(0)
    );
    let id3 = i32::from_ne_bytes(h.mem.read_u32(tid_slot).unwrap_or(99).to_ne_bytes());
    assert_eq!(h.mem.write_struct(new_ptr, &periodic), Ok(()));
    assert_eq!(
        h.step_nr(nr::TIMER_SETTIME, &[u64_i64(i64::from(id3)), 0, new_ptr, 0]),
        SyscallOutcome::ok(0)
    );
    assert!(h.kernel.timers.is_empty());
    h.fake_clock.advance(Duration::from_millis(34));
    assert_eq!(h.step_nr(nr::TIMER_GETTIME, &[u64_i64(i64::from(id3)), old_ptr]), SyscallOutcome::ok(0));
    assert_eq!(
        h.mem.read_struct::<ITimerSpec>(old_ptr),
        Ok(ITimerSpec {
            it_interval: Timespec { secs: 0, nsecs: 10_000_000 },
            it_value: Timespec { secs: 0, nsecs: 6_000_000 },
        })
    );
    assert_eq!(h.step_nr(nr::TIMER_GETOVERRUN, &[u64_i64(i64::from(id3))]), SyscallOutcome::ok(2));

    // `clear_posix_timers_for_exec` deletes all POSIX timers and restores budget to baseline.
    h.kernel.clear_posix_timers_for_exec(1);
    assert_eq!(h.step_nr(nr::TIMER_GETTIME, &[u64_i64(i64::from(id0)), old_ptr]), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.step_nr(nr::TIMER_GETTIME, &[u64_i64(i64::from(id3)), old_ptr]), SyscallOutcome::err(Errno::Einval));
    if let Some(p) = h.kernel.processes.get_mut(&1) {
        p.sig_pending.clear();
    }
    assert_eq!(h.kernel.budget.used(), base_budget);
}

#[test]
fn timerfd_oneshot_periodic_abstime_blocking_epoll_and_close() {
    let mut h = SyscallHarness::new();
    let base_budget = h.kernel.budget.used();
    let new_ptr = h.alloc(32);
    let old_ptr = h.alloc(32);
    let buf_ptr = h.alloc(16);
    let ev_ptr = h.alloc(16);
    let fion_ptr = h.alloc(8);

    // Validation errors.
    assert_eq!(
        h.step_nr(nr::TIMERFD_CREATE, &[u64_i32(CLOCK_PROCESS_CPUTIME_ID), 0]),
        SyscallOutcome::err(Errno::Einval)
    );
    assert_eq!(
        h.step_nr(nr::TIMERFD_CREATE, &[u64_i32(CLOCK_MONOTONIC), 0x10]),
        SyscallOutcome::err(Errno::Einval)
    );
    assert_eq!(
        h.step_nr(nr::TIMERFD_GETTIME, &[0, old_ptr]),
        SyscallOutcome::err(Errno::Einval)
    );
    assert_eq!(
        h.step_nr(nr::TIMERFD_GETTIME, &[99, old_ptr]),
        SyscallOutcome::err(Errno::Ebadf)
    );

    // Create non-blocking `CLOEXEC` timerfd on `CLOCK_MONOTONIC`.
    let SyscallOutcome::Done(fd_raw) =
        h.step_nr(nr::TIMERFD_CREATE, &[u64_i32(CLOCK_MONOTONIC), u64_i32(TFD_CLOEXEC | TFD_NONBLOCK)])
    else {
        panic!("timerfd_create failed");
    };
    let fd = i32::try_from(fd_raw).unwrap_or(-1);
    assert!(fd >= 3);
    assert_eq!(h.kernel.proc_fds(1).and_then(|fds| fds.get(&fd)).map(|e| e.cloexec), Some(true));
    assert_ne!(
        h.kernel
            .proc_fds(1)
            .and_then(|fds| fds.get(&fd))
            .and_then(|e| h.kernel.open_files.get(&e.ofd_id))
            .map(|o| o.status_flags & O_NONBLOCK),
        Some(0)
    );

    // Invalid operations on `timerfd`: short read, write, lseek, bad flags.
    assert_eq!(h.step_nr(nr::READ, &[u64_i32(fd), buf_ptr, 4]), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.step_nr(nr::WRITE, &[u64_i32(fd), buf_ptr, 8]), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.step_nr(nr::LSEEK, &[u64_i32(fd), 0, u64_i32(i32::from(SEEK_SET))]), SyscallOutcome::err(Errno::Espipe));
    assert_eq!(
        h.step_nr(nr::TIMERFD_SETTIME, &[u64_i32(fd), 0x10, new_ptr, 0]),
        SyscallOutcome::err(Errno::Einval)
    );
    assert_eq!(h.step_nr(nr::READ, &[u64_i32(fd), buf_ptr, 8]), SyscallOutcome::err(Errno::Eagain));

    // Arm periodic (20ms initial, 10ms interval), register with `epoll`.
    let SyscallOutcome::Done(ep_raw) = h.step_nr(nr::EPOLL_CREATE1, &[u64_i32(O_CLOEXEC)]) else {
        panic!("epoll_create1 failed");
    };
    let epfd = i32::try_from(ep_raw).unwrap_or(-1);
    let ep_ev = EpollEvent { events: POLLIN, data: 0x4242 };
    assert_eq!(h.mem.write_struct(ev_ptr, &ep_ev), Ok(()));
    assert_eq!(
        h.step_nr(nr::EPOLL_CTL, &[u64_i32(epfd), u64_i32(EPOLL_CTL_ADD), u64_i32(fd), ev_ptr]),
        SyscallOutcome::ok(0)
    );

    let periodic = ITimerSpec {
        it_interval: Timespec { secs: 0, nsecs: 10_000_000 },
        it_value: Timespec { secs: 0, nsecs: 20_000_000 },
    };
    assert_eq!(h.mem.write_struct(new_ptr, &periodic), Ok(()));
    assert_eq!(
        h.step_nr(nr::TIMERFD_SETTIME, &[u64_i32(fd), 0, new_ptr, old_ptr]),
        SyscallOutcome::ok(0)
    );
    assert_eq!(poll_fd_revents(&h.kernel, fd, i16::try_from(POLLIN).unwrap_or(1)), 0);
    assert_eq!(h.step_nr(nr::IOCTL, &[u64_i32(fd), FIONREAD, fion_ptr]), SyscallOutcome::ok(0));
    assert_eq!(h.mem.read_u32(fion_ptr), Ok(0));

    // Advance 45ms -> 3 expirations (20ms, 30ms, 40ms), 5ms left to 50ms.
    h.fake_clock.advance(Duration::from_millis(45));
    let _ = h.kernel.wake_expired_timers(h.fake_clock.now_instant());
    assert_ne!(poll_fd_revents(&h.kernel, fd, i16::try_from(POLLIN).unwrap_or(1)), 0);
    assert_eq!(h.step_nr(nr::IOCTL, &[u64_i32(fd), FIONREAD, fion_ptr]), SyscallOutcome::ok(0));
    assert_eq!(h.mem.read_u32(fion_ptr), Ok(8));
    assert_eq!(h.step_nr(nr::TIMERFD_GETTIME, &[u64_i32(fd), old_ptr]), SyscallOutcome::ok(0));
    assert_eq!(
        h.mem.read_struct::<ITimerSpec>(old_ptr),
        Ok(ITimerSpec {
            it_interval: Timespec { secs: 0, nsecs: 10_000_000 },
            it_value: Timespec { secs: 0, nsecs: 5_000_000 },
        })
    );
    assert_eq!(h.step_nr(nr::READ, &[u64_i32(fd), buf_ptr, 8]), SyscallOutcome::ok(8));
    assert_eq!(h.mem.read_u64(buf_ptr), Ok(3));
    // Reading resets expirations and re-arms the 50ms tick in `TimerHeap`.
    assert_eq!(h.kernel.timers.len(), 1);
    assert_eq!(h.step_nr(nr::READ, &[u64_i32(fd), buf_ptr, 8]), SyscallOutcome::err(Errno::Eagain));

    // Past `TFD_TIMER_ABSTIME` fires immediately and resets prior state.
    let past = ITimerSpec {
        it_interval: Timespec::default(),
        it_value: Timespec { secs: 0, nsecs: 1_000_000 },
    };
    assert_eq!(h.mem.write_struct(new_ptr, &past), Ok(()));
    assert_eq!(
        h.step_nr(nr::TIMERFD_SETTIME, &[u64_i32(fd), u64_i32(TFD_TIMER_ABSTIME), new_ptr, 0]),
        SyscallOutcome::ok(0)
    );
    assert_eq!(h.step_nr(nr::READ, &[u64_i32(fd), buf_ptr, 8]), SyscallOutcome::ok(8));
    assert_eq!(h.mem.read_u64(buf_ptr), Ok(1));

    // Blocking `timerfd` wakes on `wake_expired_timers`.
    let SyscallOutcome::Done(bfd_raw) = h.step_nr(nr::TIMERFD_CREATE, &[u64_i32(CLOCK_BOOTTIME), 0]) else {
        panic!("blocking timerfd_create failed");
    };
    let bfd = i32::try_from(bfd_raw).unwrap_or(-1);
    let oneshot = ITimerSpec {
        it_interval: Timespec::default(),
        it_value: Timespec { secs: 0, nsecs: 15_000_000 },
    };
    assert_eq!(h.mem.write_struct(new_ptr, &oneshot), Ok(()));
    assert_eq!(h.step_nr(nr::TIMERFD_SETTIME, &[u64_i32(bfd), 0, new_ptr, 0]), SyscallOutcome::ok(0));
    h.begin();
    assert_eq!(h.step_nr(nr::READ, &[u64_i32(bfd), buf_ptr, 8]), SyscallOutcome::Block);
    h.fake_clock.advance(Duration::from_millis(15));
    assert_eq!(h.kernel.wake_expired_timers(h.fake_clock.now_instant()), 1);
    assert_eq!(h.step_nr(nr::READ, &[u64_i32(bfd), buf_ptr, 8]), SyscallOutcome::ok(8));
    assert_eq!(h.mem.read_u64(buf_ptr), Ok(1));

    // Stopped-process filtering: while PID 1 is `SIGSTOP`-stopped, `earliest_deadline()` is `None`,
    // and resumes on `SIGCONT`.
    assert_eq!(h.step_nr(nr::TIMERFD_SETTIME, &[u64_i32(bfd), 0, new_ptr, 0]), SyscallOutcome::ok(0));
    assert!(h.kernel.earliest_deadline().is_some());
    h.kernel.stop_process(1, SIGSTOP);
    assert!(h.kernel.earliest_deadline().is_none());
    h.kernel.send_signal_to_pid(1, SIGCONT);
    assert!(h.kernel.earliest_deadline().is_some());

    // Closing both timerfds + epoll frees all heap entries and returns budget to baseline.
    assert_eq!(h.step_nr(nr::CLOSE, &[u64_i32(fd)]), SyscallOutcome::ok(0));
    assert_eq!(h.step_nr(nr::CLOSE, &[u64_i32(bfd)]), SyscallOutcome::ok(0));
    assert_eq!(h.step_nr(nr::CLOSE, &[u64_i32(epfd)]), SyscallOutcome::ok(0));
    assert!(h.kernel.timers.is_empty());
    assert_eq!(h.kernel.budget.used(), base_budget);
}

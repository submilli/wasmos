//! Comprehensive engine-free tests for M5-03 (`Signals, complete`):
//! queued `SigInfo` and FIFO real-time signals, `RLIMIT_SIGPENDING` & `MemoryBudget` accounting,
//! thread-directed signals, `rt_sigtimedwait`, `rt_sigqueueinfo`, `rt_tgsigqueueinfo`,
//! `signalfd4`, `waitid`, mask-swapping edge cases, full `SA_*` matrix (`SA_NOCLDWAIT`,
//! `SA_NOCLDSTOP`, `SS_AUTODISARM`), and `SIGKILL` priority.

#![allow(clippy::panic)]

use std::time::Duration;

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    P_ALL, P_PID, POLLIN, RLIMIT_SIGPENDING, SFD_CLOEXEC, SFD_NONBLOCK, WCONTINUED, WEXITED,
    WNOHANG, WNOWAIT, WUNTRACED,
};
use wasmos_abi::signal::{
    CLD_CONTINUED, CLD_EXITED, MINSIGSTKSZ, SA_NOCLDSTOP, SA_NOCLDWAIT, SA_ONSTACK, SA_RESTART,
    SA_SIGINFO, SI_QUEUE, SI_TKILL, SI_USER, SIG_BLOCK, SIG_IGN, SIG_SETMASK, SIGCHLD, SIGCONT,
    SIGINT, SIGKILL, SIGPIPE, SIGRTMAX, SIGRTMIN, SIGSTOP, SIGTSTP, SIGUSR1, SIGUSR2,
    SS_AUTODISARM, SS_DISABLE, SigFrame, SigInfo, StackT,
};
use wasmos_abi::syscalls::nr;
use wasmos_abi::wire::{KSigAction, Rlimit64, Timespec};

use crate::fd::poll_fd_revents;
use crate::mem::{GuestMem, GuestMemExt};
use crate::sched::ThreadState;
use crate::signal::sig_bit;
use crate::state::tests::insert_test_proc_and_thread;
use crate::syscall::io::{sys_close, sys_pipe2, sys_read, sys_write};
use crate::syscall::process::sys_wait4;
use crate::syscall::seam::{SyscallControl, SyscallOutcome};
use crate::syscall::signal::{
    sys_kill, sys_rt_sigaction, sys_rt_sigpending, sys_rt_sigprocmask, sys_rt_sigreturn,
    sys_rt_sigsuspend, sys_sigaltstack, sys_sigdeliver,
};
use crate::syscall::signal_ext::{
    sys_rt_sigqueueinfo, sys_rt_sigtimedwait, sys_rt_tgsigqueueinfo, sys_signalfd4, sys_waitid,
};
use crate::syscall::time_sys::sys_prlimit64;
use crate::syscall::SyscallHarness;

fn queue_info(sig: u8, pid: i32, uid: u32, val: u64) -> SigInfo {
    SigInfo {
        si_signo: i32::from(sig),
        si_errno: 0,
        si_code: SI_QUEUE,
        si_pid: pid,
        si_uid: uid,
        si_status: 0,
        si_value: val,
        si_addr: 0,
    }
}

#[test]
fn realtime_fifo_priority_standard_coalescing_and_rlimit_sigpending_budget() {
    let mut h = SyscallHarness::new();
    let act_ptr = h.alloc(32);
    let info_ptr = h.alloc(128);
    let mask_ptr = h.alloc(16);
    let rlim_ptr = h.alloc(16);

    // Block SIGUSR1, SIGRTMIN, SIGRTMIN+3, and SIGRTMAX; install SA_SIGINFO handlers.
    let rt0 = SIGRTMIN;
    let rt3 = SIGRTMIN.saturating_add(3);
    let all_mask = sig_bit(SIGUSR1) | sig_bit(rt0) | sig_bit(rt3) | sig_bit(SIGRTMAX);
    assert_eq!(h.mem.write_u64(mask_ptr, all_mask), Ok(()));
    assert_eq!(
        h.call(|c| sys_rt_sigprocmask(c, SIG_BLOCK, mask_ptr, 0, 8)),
        SyscallOutcome::ok(0)
    );
    let act = KSigAction {
        handler: 0x20,
        flags: SA_SIGINFO,
        restorer: 0,
        mask: 0,
    };
    assert_eq!(h.mem.write_struct(act_ptr, &act), Ok(()));
    for s in [SIGUSR1, rt0, rt3, SIGRTMAX] {
        assert_eq!(
            h.call(|c| sys_rt_sigaction(c, i32::from(s), act_ptr, 0, 8)),
            SyscallOutcome::ok(0)
        );
    }

    // Queue mixed RT signals out of numerical order + duplicate standard SIGUSR1.
    let seq = [
        (rt3, 0x3333_0000_0000_0001_u64),
        (rt0, 0x1111_0000_0000_000a),
        (SIGRTMAX, 0x9999_cafe_babe_0001),
        (rt3, 0x3333_0000_0000_0002),
        (rt0, 0x1111_0000_0000_000b),
        (SIGUSR1, 0xaaaa_0000_0000_0001),
        (SIGUSR1, 0xaaaa_0000_0000_0002),
    ];
    for (s, val) in seq {
        assert_eq!(h.mem.write_struct(info_ptr, &queue_info(s, 1, 500, val)), Ok(()));
        assert_eq!(
            h.call(|c| sys_rt_sigqueueinfo(c, 1, i32::from(s), info_ptr)),
            SyscallOutcome::ok(0)
        );
    }
    // 6 distinct queued entries (2x rt0, 2x rt3, 1x SIGRTMAX, 1x coalesced SIGUSR1).
    assert_eq!(h.kernel.queued_signal_count(1), 6);
    assert!(h.kernel.budget.used() >= 6 * 256);

    // Unblock all and deliver via `SYS_sigdeliver`: must pop SIGUSR1 (first value!), then rt0 FIFO,
    // then rt3 FIFO, then SIGRTMAX!
    assert_eq!(h.mem.write_u64(mask_ptr, 0), Ok(()));
    assert_eq!(
        h.call(|c| sys_rt_sigprocmask(c, SIG_SETMASK, mask_ptr, 0, 8)),
        SyscallOutcome::ok(0)
    );
    let expected = [
        (SIGUSR1, 0xaaaa_0000_0000_0001_u64),
        (rt0, 0x1111_0000_0000_000a),
        (rt0, 0x1111_0000_0000_000b),
        (rt3, 0x3333_0000_0000_0001),
        (rt3, 0x3333_0000_0000_0002),
        (SIGRTMAX, 0x9999_cafe_babe_0001),
    ];
    for (exp_sig, exp_val) in expected {
        let SyscallOutcome::Done(f_i64) = h.call(|c| sys_sigdeliver(c, 0x4_0000)) else {
            panic!("expected sigdeliver frame");
        };
        let f_addr = u64::from_ne_bytes(f_i64.to_ne_bytes());
        assert_ne!(f_addr, 0);
        let frame = h.mem.read_struct::<SigFrame>(f_addr).unwrap_or_default();
        assert_eq!(frame.signo, i32::from(exp_sig));
        assert_eq!(frame.info.si_code, SI_QUEUE);
        assert_eq!(frame.info.si_pid, 1);
        assert_eq!(frame.info.si_uid, 500);
        assert_eq!(frame.info.si_value, exp_val);
        assert_eq!(h.call(|c| sys_rt_sigreturn(c, f_addr)), SyscallOutcome::ok(0));
    }
    assert_eq!(h.call(|c| sys_sigdeliver(c, 0x4_0000)), SyscallOutcome::ok(0));
    assert_eq!(h.kernel.queued_signal_count(1), 0);

    // Enforce RLIMIT_SIGPENDING = 2 via prlimit64: 3rd rt_sigqueueinfo fails with EAGAIN,
    // while standard `kill(SIGUSR2)` still sets the pending bit!
    assert_eq!(h.mem.write_u64(mask_ptr, sig_bit(rt0) | sig_bit(SIGUSR2)), Ok(()));
    assert_eq!(
        h.call(|c| sys_rt_sigprocmask(c, SIG_BLOCK, mask_ptr, 0, 8)),
        SyscallOutcome::ok(0)
    );
    assert_eq!(
        h.mem.write_struct(rlim_ptr, &Rlimit64 { cur: 2, max: 16 }),
        Ok(())
    );
    assert_eq!(
        h.call(|c| sys_prlimit64(c, 0, RLIMIT_SIGPENDING, rlim_ptr, 0)),
        SyscallOutcome::ok(0)
    );
    for v in [1_u64, 2] {
        assert_eq!(h.mem.write_struct(info_ptr, &queue_info(rt0, 1, 0, v)), Ok(()));
        assert_eq!(
            h.call(|c| sys_rt_sigqueueinfo(c, 1, i32::from(rt0), info_ptr)),
            SyscallOutcome::ok(0)
        );
    }
    assert_eq!(h.mem.write_struct(info_ptr, &queue_info(rt0, 1, 0, 3)), Ok(()));
    assert_eq!(
        h.call(|c| sys_rt_sigqueueinfo(c, 1, i32::from(rt0), info_ptr)),
        SyscallOutcome::err(Errno::Eagain)
    );
    assert_eq!(
        h.call(|c| sys_kill(c, 1, i32::from(SIGUSR2))),
        SyscallOutcome::ok(0)
    );
    let pend_ptr = h.alloc(16);
    assert_eq!(h.call(|c| sys_rt_sigpending(c, pend_ptr, 8)), SyscallOutcome::ok(0));
    assert_eq!(h.mem.read_u64(pend_ptr), Ok(sig_bit(rt0) | sig_bit(SIGUSR2)));

    // Spoofing check: `si_code >= 0` or `SI_TKILL` to another PID fails with EPERM.
    insert_test_proc_and_thread(&mut h.kernel, 2, 2, 0x2_0000);
    let spoof = SigInfo {
        si_signo: i32::from(rt0),
        si_code: SI_USER,
        si_pid: 999,
        ..SigInfo::default()
    };
    assert_eq!(h.mem.write_struct(info_ptr, &spoof), Ok(()));
    assert_eq!(
        h.call(|c| sys_rt_sigqueueinfo(c, 2, i32::from(rt0), info_ptr)),
        SyscallOutcome::err(Errno::Eperm)
    );
    let tkill_spoof = SigInfo { si_code: SI_TKILL, ..spoof };
    assert_eq!(h.mem.write_struct(info_ptr, &tkill_spoof), Ok(()));
    assert_eq!(
        h.call(|c| sys_rt_tgsigqueueinfo(c, 2, 2, i32::from(rt0), info_ptr)),
        SyscallOutcome::err(Errno::Eperm)
    );
}

#[test]
fn thread_directed_tgsigqueue_sigpipe_sigtimedwait_signalfd_and_waitid_work() {
    let mut h = SyscallHarness::new();
    // Add sibling thread tid=11 in process 1.
    let kb11 = h.alloc(0x100);
    let mut t11 = crate::state::ThreadEntry::new(11, 1, kb11);
    t11.fd_table = h.kernel.share_thread_fd_table(1).unwrap_or_default();
    h.kernel.threads.insert(11, t11);
    if let Some(p) = h.kernel.processes.get_mut(&1) {
        p.threads.push(11);
    }

    let mask_ptr = h.alloc(16);
    let info_in = h.alloc(128);
    let info_out = h.alloc(128);
    let ts_ptr = h.alloc(16);
    let pend_ptr = h.alloc(16);
    let rt1 = SIGRTMIN.saturating_add(1);

    // Block `rt1` and `SIGCHLD` on both threads.
    let blk = sig_bit(rt1) | sig_bit(SIGCHLD) | sig_bit(SIGUSR1);
    for tid in [1_i32, 11] {
        if let Some(t) = h.kernel.threads.get_mut(&tid) {
            t.sig_blocked = blk;
        }
    }

    // Queue `rt1` specifically to tid=11 via `rt_tgsigqueueinfo`: tid=1 must NOT see it!
    assert_eq!(h.mem.write_struct(info_in, &queue_info(rt1, 1, 0, 0x7777)), Ok(()));
    assert_eq!(
        h.call(|c| sys_rt_tgsigqueueinfo(c, 1, 11, i32::from(rt1), info_in)),
        SyscallOutcome::ok(0)
    );
    assert_eq!(h.call(|c| sys_rt_sigpending(c, pend_ptr, 8)), SyscallOutcome::ok(0));
    assert_eq!(h.mem.read_u64(pend_ptr), Ok(0));

    // Switch to tid=11: `rt_sigpending` sees `rt1`, and `rt_sigtimedwait` consumes it!
    h.tid = 11;
    assert_eq!(h.call(|c| sys_rt_sigpending(c, pend_ptr, 8)), SyscallOutcome::ok(0));
    assert_eq!(h.mem.read_u64(pend_ptr), Ok(sig_bit(rt1)));
    assert_eq!(h.mem.write_u64(mask_ptr, sig_bit(rt1)), Ok(()));
    assert_eq!(
        h.call(|c| sys_rt_sigtimedwait(c, mask_ptr, info_out, 0, 8)),
        SyscallOutcome::ok(i64::from(rt1))
    );
    assert_eq!(h.mem.read_struct::<SigInfo>(info_out).map(|i| i.si_value), Ok(0x7777));

    // Broken pipe on tid=11 sends thread-directed `SIGPIPE` to tid=11 only (not tid=1).
    let fds_ptr = h.alloc(16);
    assert_eq!(h.call(|c| sys_pipe2(c, fds_ptr, 0)), SyscallOutcome::ok(0));
    let rfd = h.mem.read_i32(fds_ptr).unwrap_or(-1);
    let wfd = h.mem.read_i32(fds_ptr.saturating_add(4)).unwrap_or(-1);
    assert_eq!(h.call(|c| sys_close(c, rfd)), SyscallOutcome::ok(0));
    assert_eq!(h.mem.write_bytes(mask_ptr, b"z"), Ok(()));
    assert_eq!(h.call(|c| sys_write(c, wfd, mask_ptr, 1)), SyscallOutcome::err(Errno::Epipe));
    assert!(h.kernel.threads.get(&11).is_some_and(|t| t.sig_pending.has(SIGPIPE)));
    assert!(!h.kernel.threads.get(&1).is_none_or(|t| t.sig_pending.has(SIGPIPE)));
    if let Some(t11) = h.kernel.threads.get_mut(&11) {
        t11.sig_pending.clear();
    }
    h.tid = 1;

    // Blocked SIGCHLD (at SIG_DFL!) is retained on child exit and dequeued via `rt_sigtimedwait`,
    // and `waitid(WNOWAIT)` + `waitid(WEXITED)` inspect and reap the zombie!
    insert_test_proc_and_thread(&mut h.kernel, 3, 3, 0x3_0000);
    if let Some(c3) = h.kernel.processes.get_mut(&3) {
        c3.ppid = 1;
    }
    // `waitid(WNOHANG)` while child 3 is alive writes zeroed `SigInfo` (`si_pid == 0`).
    assert_eq!(
        h.call(|c| sys_waitid(c, P_PID, 3, info_out, WEXITED | WNOHANG, 0)),
        SyscallOutcome::ok(0)
    );
    assert_eq!(h.mem.read_struct::<SigInfo>(info_out).map(|i| i.si_pid), Ok(0));

    h.kernel.processes.remove(&3);
    let _ = h.kernel.mark_thread_dead(3);
    h.kernel.record_child_exit(3, 1, 3, 19 << 8);

    assert_eq!(h.mem.write_u64(mask_ptr, sig_bit(SIGCHLD)), Ok(()));
    assert_eq!(
        h.call(|c| sys_rt_sigtimedwait(c, mask_ptr, info_out, 0, 8)),
        SyscallOutcome::ok(i64::from(SIGCHLD))
    );
    let chld_si = h.mem.read_struct::<SigInfo>(info_out).unwrap_or_default();
    assert_eq!((chld_si.si_code, chld_si.si_pid, chld_si.si_status), (CLD_EXITED, 3, 19));

    assert_eq!(
        h.call(|c| sys_waitid(c, P_PID, 3, info_out, WEXITED | WNOWAIT, 0)),
        SyscallOutcome::ok(0)
    );
    assert!(h.kernel.zombies.contains_key(&3));
    assert_eq!(
        h.call(|c| sys_waitid(c, P_ALL, 0, info_out, WEXITED, 0)),
        SyscallOutcome::ok(0)
    );
    assert!(!h.kernel.zombies.contains_key(&3));

    // `rt_sigtimedwait` timeout (`-EAGAIN`) and `EINTR` (never `RESTART_SYSCALL` even with `SA_RESTART`).
    assert_eq!(h.mem.write_struct(ts_ptr, &Timespec { secs: 0, nsecs: -1 }), Ok(()));
    assert_eq!(
        h.call(|c| sys_rt_sigtimedwait(c, mask_ptr, 0, ts_ptr, 8)),
        SyscallOutcome::err(Errno::Einval)
    );
    assert_eq!(h.mem.write_struct(ts_ptr, &Timespec { secs: 0, nsecs: 0 }), Ok(()));
    assert_eq!(
        h.call(|c| sys_rt_sigtimedwait(c, mask_ptr, 0, ts_ptr, 8)),
        SyscallOutcome::err(Errno::Eagain)
    );
    assert_eq!(h.mem.write_struct(ts_ptr, &Timespec { secs: 0, nsecs: 50_000_000 }), Ok(()));
    let clk = h.fake_clock.clone();
    let timed_out = h.run_nr_with_wakeup(
        nr::RT_SIGTIMEDWAIT,
        &[mask_ptr, 0, ts_ptr, 8],
        move |_k, _m| clk.advance(Duration::from_millis(60)),
    );
    assert_eq!(timed_out, SyscallOutcome::err(Errno::Eagain));

    if let Some(p) = h.kernel.processes.get_mut(&1) {
        let _ = p.sig_actions.set(
            SIGUSR2,
            KSigAction { handler: 9, flags: SA_RESTART, restorer: 0, mask: 0 },
        );
    }
    let intr_out = h.run_nr_with_wakeup(
        nr::RT_SIGTIMEDWAIT,
        &[mask_ptr, 0, 0, 8],
        |k, _m| k.send_signal_to_pid(1, SIGUSR2),
    );
    assert_eq!(intr_out, SyscallOutcome::err(Errno::Eintr));
    if let Some(p) = h.kernel.processes.get_mut(&1) {
        p.sig_pending.clear();
    }

    // `signalfd4` create, nonblocking EAGAIN, poll readiness, multi-record read, and close.
    assert_eq!(h.mem.write_u64(mask_ptr, sig_bit(rt1)), Ok(()));
    let SyscallOutcome::Done(sfd_i64) =
        h.call(|c| sys_signalfd4(c, -1, mask_ptr, 8, SFD_NONBLOCK | SFD_CLOEXEC))
    else {
        panic!("signalfd4 failed");
    };
    let sfd = i32::try_from(sfd_i64).unwrap_or(-1);
    let sfd_buf = h.alloc(256);
    assert_eq!(h.call(|c| sys_read(c, sfd, sfd_buf, 64)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_read(c, sfd, sfd_buf, 128)), SyscallOutcome::err(Errno::Eagain));
    for v in [0x10_u64, 0x20] {
        assert_eq!(h.mem.write_struct(info_in, &queue_info(rt1, 1, 7, v)), Ok(()));
        assert_eq!(
            h.call(|c| sys_rt_sigqueueinfo(c, 1, i32::from(rt1), info_in)),
            SyscallOutcome::ok(0)
        );
    }
    assert_ne!(poll_fd_revents(&h.kernel, sfd, POLLIN as i16), 0);
    assert_eq!(h.call(|c| sys_read(c, sfd, sfd_buf, 256)), SyscallOutcome::ok(256));
    assert_eq!(h.mem.read_u64(sfd_buf.saturating_add(48)), Ok(0x10));
    assert_eq!(h.mem.read_u64(sfd_buf.saturating_add(128 + 48)), Ok(0x20));
    assert_eq!(h.call(|c| sys_close(c, sfd)), SyscallOutcome::ok(0));
    assert!(h.kernel.sig2.signalfds.is_empty());
}

#[test]
fn sa_matrix_autodisarm_sigsuspend_race_and_sigkill_priority_hold() {
    let mut h = SyscallHarness::new();
    let act_ptr = h.alloc(32);
    let ss_in = h.alloc(32);
    let ss_out = h.alloc(32);
    let mask_ptr = h.alloc(16);
    let status_ptr = h.alloc(16);
    let info_out = h.alloc(128);

    // 1. `SS_AUTODISARM`: disarms on `SYS_sigdeliver` and re-arms on `SYS_rt_sigreturn`.
    let alt = StackT {
        ss_sp: 0x5_0000,
        ss_flags: SS_AUTODISARM,
        ss_size: MINSIGSTKSZ.saturating_add(4096),
    };
    assert_eq!(h.mem.write_struct(ss_in, &alt), Ok(()));
    assert_eq!(h.call(|c| sys_sigaltstack(c, ss_in, 0)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_sigaltstack(c, 0, ss_out)), SyscallOutcome::ok(0));
    assert_eq!(h.mem.read_struct::<StackT>(ss_out).map(|s| s.ss_flags), Ok(SS_AUTODISARM));

    let act_onstack = KSigAction { handler: 15, flags: SA_ONSTACK, restorer: 0, mask: 0 };
    assert_eq!(h.mem.write_struct(act_ptr, &act_onstack), Ok(()));
    assert_eq!(
        h.call(|c| sys_rt_sigaction(c, i32::from(SIGUSR1), act_ptr, 0, 8)),
        SyscallOutcome::ok(0)
    );
    h.kernel.send_signal_to_pid(1, SIGUSR1);
    let SyscallOutcome::Done(f_i64) = h.call(|c| sys_sigdeliver(c, 0x3_0000)) else {
        panic!("expected frame");
    };
    let f_addr = u64::from_ne_bytes(f_i64.to_ne_bytes());
    // Inside handler (`sp == f_addr`), altstack was autodisarmed -> `SS_DISABLE` (not `SS_ONSTACK`).
    h.sp = f_addr;
    assert_eq!(h.call(|c| sys_sigaltstack(c, 0, ss_out)), SyscallOutcome::ok(0));
    assert_eq!(h.mem.read_struct::<StackT>(ss_out).map(|s| s.ss_flags), Ok(SS_DISABLE));
    h.sp = 0x3_0000;
    assert_eq!(h.call(|c| sys_rt_sigreturn(c, f_addr)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_sigaltstack(c, 0, ss_out)), SyscallOutcome::ok(0));
    assert_eq!(h.mem.read_struct::<StackT>(ss_out).map(|s| s.ss_flags), Ok(SS_AUTODISARM));

    // 2. `rt_sigsuspend` + `SIG_IGN` race: setting `SIG_IGN` flushes pending SIGUSR1, and
    //    `SYS_sigdeliver` restores `suspend_saved` back to `sig_blocked` when queue is empty!
    if let Some(t) = h.kernel.threads.get_mut(&1) {
        t.sig_blocked = sig_bit(SIGUSR1) | sig_bit(SIGUSR2);
    }
    assert_eq!(h.mem.write_u64(mask_ptr, 0), Ok(()));
    let susp_out = h.run_fn_with_wakeup(
        |c| sys_rt_sigsuspend(c, mask_ptr, 8),
        |k, _m| k.send_signal_to_pid(1, SIGUSR1),
    );
    assert_eq!(susp_out, SyscallOutcome::err(Errno::Eintr));
    let ign = KSigAction { handler: SIG_IGN, flags: 0, restorer: 0, mask: 0 };
    assert_eq!(h.mem.write_struct(act_ptr, &ign), Ok(()));
    assert_eq!(
        h.call(|c| sys_rt_sigaction(c, i32::from(SIGUSR1), act_ptr, 0, 8)),
        SyscallOutcome::ok(0)
    );
    assert_eq!(h.call(|c| sys_sigdeliver(c, 0x3_0000)), SyscallOutcome::ok(0));
    assert_eq!(
        h.kernel.threads.get(&1).map(|t| t.sig_blocked),
        Some(sig_bit(SIGUSR1) | sig_bit(SIGUSR2))
    );
    assert!(!h.kernel.sig2.suspend_saved.contains_key(&1));
    if let Some(t) = h.kernel.threads.get_mut(&1) {
        t.sig_blocked = 0;
    }

    // 3. `SA_NOCLDSTOP` suppresses SIGCHLD on stop/continue, while `wait4(WUNTRACED)` and
    //    `waitid(WSTOPPED | WCONTINUED)` still report child stop/continue; `SIGCONT` on an
    //    already-running child does NOT set `continue_report`!
    let chld_act = KSigAction { handler: 21, flags: SA_NOCLDSTOP, restorer: 0, mask: 0 };
    assert_eq!(h.mem.write_struct(act_ptr, &chld_act), Ok(()));
    assert_eq!(
        h.call(|c| sys_rt_sigaction(c, i32::from(SIGCHLD), act_ptr, 0, 8)),
        SyscallOutcome::ok(0)
    );
    insert_test_proc_and_thread(&mut h.kernel, 4, 4, 0x4_0000);
    if let Some(c4) = h.kernel.processes.get_mut(&4) {
        c4.ppid = 1;
    }
    // Sending SIGCONT to running child 4 must NOT generate WCONTINUED.
    h.kernel.send_signal_to_pid(4, SIGCONT);
    assert_eq!(
        h.call(|c| sys_wait4(c, 4, status_ptr, WCONTINUED | WNOHANG, 0)),
        SyscallOutcome::ok(0)
    );
    // Sending SIGTSTP to non-running child 4 stops it immediately under lock without SIGCHLD.
    h.kernel.send_signal_to_pid(4, SIGTSTP);
    assert_eq!(h.kernel.threads.get(&4).map(|t| t.state), Some(ThreadState::Stopped));
    assert!(!h.kernel.processes.get(&1).is_some_and(|p| p.sig_pending.has(SIGCHLD)));
    assert_eq!(
        h.call(|c| sys_wait4(c, 4, status_ptr, WUNTRACED | WNOHANG, 0)),
        SyscallOutcome::ok(4)
    );
    assert_eq!(h.mem.read_i32(status_ptr), Ok((i32::from(SIGTSTP) << 8) | 0x7f));
    h.kernel.send_signal_to_pid(4, SIGCONT);
    assert_eq!(
        h.call(|c| sys_waitid(c, P_PID, 4, info_out, WCONTINUED | WNOHANG, 0)),
        SyscallOutcome::ok(0)
    );
    assert_eq!(
        h.mem.read_struct::<SigInfo>(info_out).map(|i| (i.si_code, i.si_pid)),
        Ok((CLD_CONTINUED, 4))
    );

    // 4. `SA_NOCLDWAIT` auto-reaps exiting children, still sends SIGCHLD when caught, and wakes
    //    `wait4` to return `-ECHILD` once the last child exits.
    let nocldwait = KSigAction { handler: 21, flags: SA_NOCLDWAIT, restorer: 0, mask: 0 };
    assert_eq!(h.mem.write_struct(act_ptr, &nocldwait), Ok(()));
    assert_eq!(
        h.call(|c| sys_rt_sigaction(c, i32::from(SIGCHLD), act_ptr, 0, 8)),
        SyscallOutcome::ok(0)
    );
    let wait_out = h.run_fn_with_wakeup(
        |c| sys_wait4(c, 4, status_ptr, 0, 0),
        |k, _m| {
            k.processes.remove(&4);
            let _ = k.mark_thread_dead(4);
            k.record_child_exit(4, 1, 4, 0);
        },
    );
    assert_eq!(wait_out, SyscallOutcome::err(Errno::Echild));
    assert!(h.kernel.zombies.is_empty());
    assert!(h.kernel.processes.get(&1).is_some_and(|p| p.sig_pending.has(SIGCHLD)));

    // 5. `SIGKILL` priority beats lower-numbered `SIGINT` (2) and thread-pending `SIGSTOP` (19).
    if let Some(t) = h.kernel.threads.get_mut(&1) {
        t.sig_pending.insert_bit(SIGSTOP);
    }
    h.kernel.send_signal_to_pid(1, SIGINT);
    h.kernel.send_signal_to_pid(1, SIGKILL);
    assert_eq!(
        h.step_nr(nr::GETPID, &[]),
        SyscallOutcome::Control(SyscallControl::TerminateSignal { sig: SIGKILL })
    );
}

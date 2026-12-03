//! Engine-free signal delivery, mask, disposition, `sigaltstack`, and `kill`/`tkill` syscalls.
//!
//! All handlers are synchronous functions over [`SyscallCtx`] returning [`SyscallOutcome`].

#![forbid(unsafe_code)]

use wasmos_abi::Errno;

use super::seam::{SyscallBlockState, SyscallControl, SyscallCtx, SyscallOutcome};
use crate::signal::delivery::{
    SignalFault, sys_rt_sigreturn_mem, sys_sigaltstack_mem, sys_sigdeliver_mem,
};
use crate::signal::{
    KSigAction, SIGBUS, SIGFPE, SIGILL, SIGKILL, SIGSEGV, SIGSTOP, SIGTRAP, apply_sigprocmask,
    sig_bit, user_siginfo,
};

/// `SYS_sigdeliver(sp)`: dequeues the lowest deliverable caught signal and writes its `SigFrame`.
pub fn sys_sigdeliver(ctx: &mut SyscallCtx<'_>, sp: u64) -> SyscallOutcome {
    match sys_sigdeliver_mem(ctx.kernel, ctx.mem, sp) {
        Ok(frame) => SyscallOutcome::ok(frame),
        Err(SignalFault) => SyscallOutcome::Control(SyscallControl::TerminateSignal { sig: SIGSEGV }),
    }
}

/// The signals a fault of the program's own raises.
const FAULT_SIGNALS: [u8; 5] = [SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP];

/// `SYS_sigfault(sig, code, addr)`: the calling thread faulted at `addr`, as `sig` with
/// `si_code` `code` (`docs/abi.md` §5.3). Returns 1 if a handler will take the signal: it is
/// then pending for the thread, and `SYS_sigdeliver` reports `code` and `addr`. Returns 0 if
/// its default action applies, which the caller carries out by letting the fault happen; a
/// blocked fault signal is not deferred on Linux either. `EINVAL` for any other signal.
pub fn sys_sigfault(ctx: &mut SyscallCtx<'_>, sig: i32, code: i32, addr: u64) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let sig = u8::try_from(sig)
            .ok()
            .filter(|sig| FAULT_SIGNALS.contains(sig))
            .ok_or(Errno::Einval)?;
        let caught = ctx.kernel.caught_mask(ctx.pid) & sig_bit(sig) != 0;
        let blocked = ctx
            .kernel
            .threads
            .get(&ctx.tid)
            .is_none_or(|t| t.sig_blocked & sig_bit(sig) != 0);
        if !caught || blocked {
            return Ok(0);
        }
        let budget = ctx.kernel.budget.clone();
        if let Some(t) = ctx.kernel.threads.get_mut(&ctx.tid) {
            t.sig_pending.push_fault(sig, code, addr, &budget);
        }
        let _ = ctx.kernel.wake_thread(ctx.tid);
        Ok(1)
    })();
    res.into()
}

/// `SYS_rt_sigreturn(frame)`: restores `uc_sigmask` from `frame`.
pub fn sys_rt_sigreturn(ctx: &mut SyscallCtx<'_>, frame: u64) -> SyscallOutcome {
    match sys_rt_sigreturn_mem(ctx.kernel, ctx.mem, frame) {
        Ok(v) => SyscallOutcome::ok(v),
        Err(SignalFault) => SyscallOutcome::Control(SyscallControl::TerminateSignal { sig: SIGSEGV }),
    }
}

/// `SYS_sigaltstack(new_ptr, old_ptr)`.
pub fn sys_sigaltstack(ctx: &mut SyscallCtx<'_>, new_ptr: u64, old_ptr: u64) -> SyscallOutcome {
    sys_sigaltstack_mem(ctx.kernel, ctx.mem, ctx.sp, new_ptr, old_ptr).into()
}

/// `SYS_kill(pid, sig)`.
pub fn sys_kill(ctx: &mut SyscallCtx<'_>, pid: i32, sig: i32) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        if !(0..=64).contains(&sig) {
            return Err(Errno::Einval);
        }
        let sig_u8 = u8::try_from(sig).unwrap_or(0);
        let cur_pid = ctx.pid;
        let cur_pgid = ctx.kernel.active_proc()?.pgid;

        let info = user_siginfo(sig_u8, cur_pid, false);
        if pid > 0 {
            if !ctx.kernel.processes.contains_key(&pid) && !ctx.kernel.zombies.contains_key(&pid) {
                return Err(Errno::Esrch);
            }
            if sig_u8 != 0 {
                ctx.kernel.send_signal_to_pid_info(pid, sig_u8, info);
            }
        } else if pid == 0 {
            if sig_u8 != 0 {
                ctx.kernel.send_signal_to_pgid_info(cur_pgid, sig_u8, info);
            }
        } else if pid == -1 {
            let targets: Vec<i32> = ctx
                .kernel
                .processes
                .keys()
                .copied()
                .filter(|&p| p > 1 && p != cur_pid)
                .collect();
            if targets.is_empty() {
                return Err(Errno::Esrch);
            }
            if sig_u8 != 0 {
                for t in targets {
                    ctx.kernel.send_signal_to_pid_info(t, sig_u8, info);
                }
            }
        } else {
            let pgid = pid.saturating_neg();
            if !ctx.kernel.processes.values().any(|p| p.pgid == pgid) {
                return Err(Errno::Esrch);
            }
            if sig_u8 != 0 {
                ctx.kernel.send_signal_to_pgid_info(pgid, sig_u8, info);
            }
        }
        Ok(0)
    })();
    res.into()
}

fn tkill_common(
    ctx: &mut SyscallCtx<'_>,
    tgid_opt: Option<i32>,
    tid: i32,
    sig: i32,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        if tid <= 0 || !(0..=64).contains(&sig) || tgid_opt.is_some_and(|tg| tg <= 0) {
            return Err(Errno::Einval);
        }
        let thread_pid = ctx
            .kernel
            .threads
            .get(&tid)
            .map(|t| t.pid)
            .ok_or(Errno::Esrch)?;
        if let Some(tgid) = tgid_opt {
            if thread_pid != tgid {
                return Err(Errno::Esrch);
            }
        }
        let sig_u8 = u8::try_from(sig).unwrap_or(0);
        if sig_u8 != 0 {
            let sender = ctx.pid;
            ctx.kernel
                .send_signal_to_tid_info(tid, sig_u8, user_siginfo(sig_u8, sender, true));
        }
        Ok(0)
    })();
    res.into()
}

/// `SYS_tkill(tid, sig)`.
pub fn sys_tkill(ctx: &mut SyscallCtx<'_>, tid: i32, sig: i32) -> SyscallOutcome {
    tkill_common(ctx, None, tid, sig)
}

/// `SYS_tgkill(tgid, tid, sig)`.
pub fn sys_tgkill(ctx: &mut SyscallCtx<'_>, tgid: i32, tid: i32, sig: i32) -> SyscallOutcome {
    tkill_common(ctx, Some(tgid), tid, sig)
}

/// `SYS_rt_sigaction(sig, act_ptr, oact_ptr, sigsetsize)`.
pub fn sys_rt_sigaction(
    ctx: &mut SyscallCtx<'_>,
    sig: i32,
    act_ptr: u64,
    oact_ptr: u64,
    sigsetsize: u64,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        if sigsetsize != 8 || !(1..=64).contains(&sig) {
            return Err(Errno::Einval);
        }
        let sig_u8 = u8::try_from(sig).map_err(|_| Errno::Einval)?;
        if oact_ptr != 0 {
            let old = ctx
                .kernel
                .active_proc()?
                .sig_actions
                .get(sig_u8)
                .ok_or(Errno::Einval)?;
            ctx.write_struct(oact_ptr, &old)?;
        }
        if act_ptr != 0 {
            let decoded = ctx.read_struct::<KSigAction>(act_ptr)?;
            ctx.kernel.set_sigaction(ctx.pid, sig_u8, decoded)?;
        }
        Ok(0)
    })();
    res.into()
}

/// `SYS_rt_sigprocmask(how, set_ptr, oset_ptr, sigsetsize)`.
pub fn sys_rt_sigprocmask(
    ctx: &mut SyscallCtx<'_>,
    how: i32,
    set_ptr: u64,
    oset_ptr: u64,
    sigsetsize: u64,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        if sigsetsize != 8 {
            return Err(Errno::Einval);
        }
        if oset_ptr != 0 {
            let cur = ctx.kernel.active_thread()?.sig_blocked;
            ctx.mem.write_u64(oset_ptr, cur)?;
        }
        if set_ptr != 0 {
            let set_val = ctx.mem.read_u64(set_ptr)?;
            let t = ctx.kernel.active_thread_mut()?;
            apply_sigprocmask(&mut t.sig_blocked, how, set_val)?;
        }
        Ok(0)
    })();
    res.into()
}

/// `SYS_rt_sigpending(set_ptr, sigsetsize)`.
pub fn sys_rt_sigpending(ctx: &mut SyscallCtx<'_>, set_ptr: u64, sigsetsize: u64) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        if sigsetsize != 8 {
            return Err(Errno::Einval);
        }
        let pending = {
            let p = ctx.kernel.active_proc()?;
            let t = ctx.kernel.active_thread()?;
            (p.sig_pending.mask() | t.sig_pending.mask()) & t.sig_blocked
        };
        ctx.mem.write_u64(set_ptr, pending)?;
        Ok(0)
    })();
    res.into()
}

/// `SYS_rt_sigsuspend(mask_ptr, sigsetsize)`.
pub fn sys_rt_sigsuspend(ctx: &mut SyscallCtx<'_>, mask_ptr: u64, sigsetsize: u64) -> SyscallOutcome {
    let saved_blocked = match ctx.block_state() {
        SyscallBlockState::SigSuspend { saved_mask } => saved_mask,
        _ => {
            if sigsetsize != 8 {
                return SyscallOutcome::err(Errno::Einval);
            }
            let new_mask = match ctx.mem.read_u64(mask_ptr) {
                Ok(m) => m,
                Err(e) => return SyscallOutcome::err(e),
            };
            let sanitized = new_mask & !(sig_bit(SIGKILL) | sig_bit(SIGSTOP));
            let old = match ctx.kernel.active_thread_mut() {
                Ok(t) => {
                    let prev = t.sig_blocked;
                    t.sig_blocked = sanitized;
                    prev
                }
                Err(e) => return SyscallOutcome::err(e),
            };
            ctx.set_block_state(SyscallBlockState::SigSuspend { saved_mask: old });
            old
        }
    };

    if let Some(sig_out) = ctx.check_signals_for_wait(false) {
        match sig_out {
            SyscallOutcome::Done(_) => {
                ctx.kernel.stash_suspend_mask(saved_blocked);
                return SyscallOutcome::err(Errno::Eintr);
            }
            SyscallOutcome::Control(ctrl) => {
                if let Ok(t) = ctx.kernel.active_thread_mut() {
                    t.sig_blocked = saved_blocked;
                }
                return SyscallOutcome::Control(ctrl);
            }
            SyscallOutcome::Block => return SyscallOutcome::Block,
        }
    }
    ctx.block_until_signal()
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use wasmos_abi::signal::{SA_ONSTACK, SI_TKILL, SigFrame, StackT};

    use super::*;
    use crate::mem::{GuestMem, GuestMemExt};
    use crate::signal::{SIG_BLOCK, SIG_SETMASK, SIGUSR1, SIGUSR2};
    use crate::syscall::SyscallHarness;

    #[test]
    fn sigaction_sigprocmask_sigdeliver_and_sigreturn_round_trip() {
        let mut h = SyscallHarness::new();
        let act_ptr = h.alloc(32);
        let oact_ptr = h.alloc(32);
        let alt_ptr = h.alloc(32);
        let mask_in = h.alloc(16);
        let mask_old = h.alloc(16);
        let pend_out = h.alloc(16);

        let act = KSigAction {
            handler: 12,
            flags: SA_ONSTACK,
            restorer: 0,
            mask: sig_bit(SIGUSR2),
        };
        assert_eq!(h.mem.write_struct(act_ptr, &act), Ok(()));
        assert_eq!(
            h.call(|c| sys_rt_sigaction(c, i32::from(SIGUSR1), act_ptr, oact_ptr, 8)),
            SyscallOutcome::ok(0)
        );

        let alt = StackT { ss_sp: 0x5_0000, ss_flags: 0, ss_size: 0x4000 };
        assert_eq!(h.mem.write_struct(alt_ptr, &alt), Ok(()));
        assert_eq!(h.call(|c| sys_sigaltstack(c, alt_ptr, 0)), SyscallOutcome::ok(0));

        assert_eq!(h.mem.write_u64(mask_in, sig_bit(SIGUSR1)), Ok(()));
        assert_eq!(h.call(|c| sys_rt_sigprocmask(c, SIG_BLOCK, mask_in, mask_old, 8)), SyscallOutcome::ok(0));
        assert_eq!(h.mem.read_u64(mask_old), Ok(0));

        assert_eq!(h.call(|c| sys_tgkill(c, 1, 1, i32::from(SIGUSR1))), SyscallOutcome::ok(0));
        assert_eq!(h.call(|c| sys_rt_sigpending(c, pend_out, 8)), SyscallOutcome::ok(0));
        assert_eq!(h.mem.read_u64(pend_out), Ok(sig_bit(SIGUSR1)));
        assert_eq!(h.call(|c| sys_sigdeliver(c, 0x3_0000)), SyscallOutcome::ok(0));

        assert_eq!(h.mem.write_u64(mask_in, 0), Ok(()));
        assert_eq!(h.call(|c| sys_rt_sigprocmask(c, SIG_SETMASK, mask_in, 0, 8)), SyscallOutcome::ok(0));

        let SyscallOutcome::Done(frame_i64) = h.call(|c| sys_sigdeliver(c, 0x3_0000)) else {
            panic!("expected sigdeliver frame");
        };
        let frame_addr = u64::from_ne_bytes(frame_i64.to_ne_bytes());
        assert!((0x5_0000..0x5_4000).contains(&frame_addr));
        assert_eq!(
            h.kernel.threads.get(&1).map(|t| t.sig_blocked),
            Some(sig_bit(SIGUSR1) | sig_bit(SIGUSR2))
        );

        let decoded = h.mem.read_struct::<SigFrame>(frame_addr);
        assert_eq!(
            decoded.map(|f| (f.handler, f.signo, f.info.si_code, f.info.si_pid)),
            Ok((12, i32::from(SIGUSR1), SI_TKILL, 1))
        );

        let mask_off = frame_addr.saturating_add(u64::try_from(SigFrame::UC_SIGMASK_OFFSET).unwrap_or(0));
        assert_eq!(h.mem.write_u64(mask_off, sig_bit(SIGUSR2) | sig_bit(SIGKILL)), Ok(()));
        assert_eq!(h.call(|c| sys_rt_sigreturn(c, frame_addr)), SyscallOutcome::ok(0));
        assert_eq!(h.kernel.threads.get(&1).map(|t| t.sig_blocked), Some(sig_bit(SIGUSR2)));
    }

    #[test]
    fn sigreturn_on_null_frame_terminates_with_sigsegv() {
        let mut h = SyscallHarness::new();
        assert_eq!(
            h.call(|c| sys_rt_sigreturn(c, 0x100)),
            SyscallOutcome::Control(SyscallControl::TerminateSignal { sig: SIGSEGV })
        );
        assert_eq!(
            h.kernel.processes.get(&1).and_then(|p| p.group_exit_status),
            Some(i32::from(SIGSEGV))
        );
    }

    #[test]
    fn rt_sigsuspend_stashes_original_mask_for_sigdeliver() {
        let mut h = SyscallHarness::new();
        let act_ptr = h.alloc(32);
        let mask_ptr = h.alloc(16);
        let act = KSigAction { handler: 7, flags: 0, restorer: 0, mask: 0 };
        assert_eq!(h.mem.write_struct(act_ptr, &act), Ok(()));
        assert_eq!(h.call(|c| sys_rt_sigaction(c, i32::from(SIGUSR1), act_ptr, 0, 8)), SyscallOutcome::ok(0));

        if let Some(t) = h.kernel.threads.get_mut(&1) {
            t.sig_blocked = sig_bit(SIGUSR1);
        }
        assert_eq!(h.mem.write_u64(mask_ptr, 0), Ok(()));
        let out = h.run_fn_with_wakeup(
            |c| sys_rt_sigsuspend(c, mask_ptr, 8),
            |k, _m| k.send_signal_to_pid(1, SIGUSR1),
        );
        assert_eq!(out, SyscallOutcome::err(Errno::Eintr));
        let SyscallOutcome::Done(frame_i64) = h.call(|c| sys_sigdeliver(c, 0x3_0000)) else {
            panic!("expected sigdeliver frame");
        };
        let frame_addr = u64::from_ne_bytes(frame_i64.to_ne_bytes());
        let saved_mask = h.mem.read_u64(
            frame_addr.saturating_add(u64::try_from(SigFrame::UC_SIGMASK_OFFSET).unwrap_or(0)),
        );
        assert_eq!(saved_mask, Ok(sig_bit(SIGUSR1)));
    }

    #[test]
    fn sigfault_queues_a_fault_only_for_a_handler_that_can_run() {
        let mut h = SyscallHarness::new();
        // No handler: the caller makes the access fault for real.
        assert_eq!(h.call(|c| sys_sigfault(c, i32::from(SIGSEGV), 1, 0x18)), SyscallOutcome::ok(0));
        assert_eq!(h.call(|c| sys_sigfault(c, i32::from(SIGUSR1), 1, 0x18)), SyscallOutcome::err(Errno::Einval));

        let act_ptr = h.alloc(32);
        let act = KSigAction { handler: 9, flags: 0, restorer: 0, mask: 0 };
        assert_eq!(h.mem.write_struct(act_ptr, &act), Ok(()));
        assert_eq!(h.call(|c| sys_rt_sigaction(c, i32::from(SIGSEGV), act_ptr, 0, 8)), SyscallOutcome::ok(0));
        // Blocked, it is not taken either.
        if let Some(t) = h.kernel.threads.get_mut(&1) {
            t.sig_blocked = sig_bit(SIGSEGV);
        }
        assert_eq!(h.call(|c| sys_sigfault(c, i32::from(SIGSEGV), 1, 0x18)), SyscallOutcome::ok(0));
        if let Some(t) = h.kernel.threads.get_mut(&1) {
            t.sig_blocked = 0;
        }

        assert_eq!(h.call(|c| sys_sigfault(c, i32::from(SIGSEGV), 1, 0x18)), SyscallOutcome::ok(1));
        let SyscallOutcome::Done(frame_i64) = h.call(|c| sys_sigdeliver(c, 0x3_0000)) else {
            panic!("expected sigdeliver frame");
        };
        let frame_addr = u64::from_ne_bytes(frame_i64.to_ne_bytes());
        let decoded = h.mem.read_struct::<SigFrame>(frame_addr);
        assert_eq!(
            decoded.map(|f| (f.handler, f.signo, f.info.si_code, f.info.si_addr)),
            Ok((9, i32::from(SIGSEGV), 1, 0x18))
        );
    }
}

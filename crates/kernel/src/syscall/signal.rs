//! Engine-free signal delivery, mask, disposition, `sigaltstack`, and `kill`/`tkill` syscalls.

use wasmos_abi::Errno;

use super::{SuspendError, SyscallEnv, check_and_deliver_signals};
use crate::signal::delivery::{
    SignalFault, publish_pending_mem, sys_rt_sigreturn_mem, sys_sigaltstack_mem,
    sys_sigdeliver_mem, syscall_exit_mem,
};
use crate::signal::{KSigAction, SIGKILL, SIGSTOP, SignalTarget, apply_sigprocmask, sig_bit};
use crate::state::WaitReason;

/// Publishes `signal_pending` in `tid`'s kernel block (`docs/abi.md` §10.2).
pub fn publish_pending(env: &mut dyn SyscallEnv, tid: i32) -> bool {
    let mut out = false;
    env.with_kernel_and_mem(&mut |kernel, mem| {
        out = publish_pending_mem(kernel, mem, tid);
    });
    out
}

/// Syscall epilogue: converts an interrupted `SA_RESTART` wait into `RESTART_SYSCALL`
/// and refreshes `signal_pending` in the active thread's kernel block.
pub fn syscall_exit(env: &mut dyn SyscallEnv, ret: i64) -> i64 {
    let mut out = ret;
    env.with_kernel_and_mem(&mut |kernel, mem| {
        out = syscall_exit_mem(kernel, mem, ret);
    });
    out
}

/// `SYS_sigdeliver(sp)`: dequeues the lowest deliverable caught signal and writes its `SigFrame`.
pub fn sys_sigdeliver(env: &mut dyn SyscallEnv, sp: u64) -> Result<i64, SuspendError> {
    let mut out = Ok(0);
    env.with_kernel_and_mem(&mut |kernel, mem| {
        out = sys_sigdeliver_mem(kernel, mem, sp);
    });
    out.map_err(|SignalFault| SuspendError::Terminated("process_signal_terminated"))
}

/// `SYS_rt_sigreturn(frame)`: restores `uc_sigmask` from `frame`.
pub fn sys_rt_sigreturn(env: &mut dyn SyscallEnv, frame: u64) -> Result<i64, SuspendError> {
    let mut out = Ok(0);
    env.with_kernel_and_mem(&mut |kernel, mem| {
        out = sys_rt_sigreturn_mem(kernel, mem, frame);
    });
    out.map_err(|SignalFault| SuspendError::Terminated("process_signal_terminated"))
}

/// `SYS_sigaltstack(new_ptr, old_ptr)`.
pub fn sys_sigaltstack(
    env: &mut dyn SyscallEnv,
    new_ptr: u64,
    old_ptr: u64,
) -> Result<i64, Errno> {
    let sp = env.current_stack_pointer()?;
    let mut out = Ok(0);
    env.with_kernel_and_mem(&mut |kernel, mem| {
        out = sys_sigaltstack_mem(kernel, mem, sp, new_ptr, old_ptr);
    });
    out
}

/// `SYS_kill(pid, sig)`.
pub fn sys_kill(env: &mut dyn SyscallEnv, pid: i32, sig: i32) -> Result<i64, Errno> {
    if !(0..=64).contains(&sig) {
        return Err(Errno::Einval);
    }
    let sig_u8 = u8::try_from(sig).unwrap_or(0);
    let cur_pid = env.kernel().current_pid;
    let cur_pgid = env.kernel().active_proc()?.pgid;

    if pid > 0 {
        if !env.kernel().processes.contains_key(&pid) && !env.kernel().zombies.contains_key(&pid) {
            return Err(Errno::Esrch);
        }
        if sig_u8 != 0 {
            let k = env.kernel_mut();
            k.send_signal_to_pid(pid, sig_u8);
            k.sig2
                .note_sent(SignalTarget::Process(pid), sig_u8, false, cur_pid);
        }
    } else if pid == 0 {
        if sig_u8 != 0 {
            env.kernel_mut().send_signal_to_pgid(cur_pgid, sig_u8);
        }
    } else if pid == -1 {
        let targets: Vec<i32> = env
            .kernel()
            .processes
            .keys()
            .copied()
            .filter(|&p| p > 1 && p != cur_pid)
            .collect();
        for t in targets {
            if sig_u8 != 0 {
                env.kernel_mut().send_signal_to_pid(t, sig_u8);
            }
        }
    } else {
        let pgid = pid.saturating_neg();
        let any = env.kernel().processes.values().any(|p| p.pgid == pgid);
        if !any {
            return Err(Errno::Esrch);
        }
        if sig_u8 != 0 {
            env.kernel_mut().send_signal_to_pgid(pgid, sig_u8);
        }
    }
    Ok(0)
}

fn tkill_common(
    env: &mut dyn SyscallEnv,
    tgid_opt: Option<i32>,
    tid: i32,
    sig: i32,
) -> Result<i64, Errno> {
    if tid <= 0 || !(0..=64).contains(&sig) || tgid_opt.is_some_and(|tg| tg <= 0) {
        return Err(Errno::Einval);
    }
    let thread_pid = env
        .kernel()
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
        let k = env.kernel_mut();
        let sender = k.current_pid;
        k.send_signal_to_tid(tid, sig_u8);
        k.sig2
            .note_sent(SignalTarget::Thread(tid), sig_u8, true, sender);
    }
    Ok(0)
}

/// `SYS_tkill(tid, sig)`.
pub fn sys_tkill(env: &mut dyn SyscallEnv, tid: i32, sig: i32) -> Result<i64, Errno> {
    tkill_common(env, None, tid, sig)
}

/// `SYS_tgkill(tgid, tid, sig)`.
pub fn sys_tgkill(env: &mut dyn SyscallEnv, tgid: i32, tid: i32, sig: i32) -> Result<i64, Errno> {
    tkill_common(env, Some(tgid), tid, sig)
}

/// `SYS_rt_sigaction(sig, act_ptr, oact_ptr, sigsetsize)`.
pub fn sys_rt_sigaction(
    env: &mut dyn SyscallEnv,
    sig: i32,
    act_ptr: u64,
    oact_ptr: u64,
    sigsetsize: u64,
) -> Result<i64, Errno> {
    if sigsetsize != 8 || !(1..=64).contains(&sig) {
        return Err(Errno::Einval);
    }
    let sig_u8 = u8::try_from(sig).map_err(|_| Errno::Einval)?;
    if oact_ptr != 0 {
        let old = env
            .kernel()
            .active_proc()?
            .sig_actions
            .get(sig_u8)
            .ok_or(Errno::Einval)?;
        env.write_bytes(oact_ptr, &old.encode())?;
    }
    if act_ptr != 0 {
        let raw = env.read_bytes(act_ptr, 32)?;
        let decoded = KSigAction::decode(&raw)?;
        env.kernel_mut()
            .active_proc_mut()?
            .sig_actions
            .set(sig_u8, decoded)?;
    }
    Ok(0)
}

/// `SYS_rt_sigprocmask(how, set_ptr, oset_ptr, sigsetsize)`.
pub fn sys_rt_sigprocmask(
    env: &mut dyn SyscallEnv,
    how: i32,
    set_ptr: u64,
    oset_ptr: u64,
    sigsetsize: u64,
) -> Result<i64, Errno> {
    if sigsetsize != 8 {
        return Err(Errno::Einval);
    }
    if oset_ptr != 0 {
        let cur = env.kernel().active_thread()?.sig_blocked;
        env.write_u64(oset_ptr, cur)?;
    }
    if set_ptr != 0 {
        let set_val = env.read_u64(set_ptr)?;
        let t = env.kernel_mut().active_thread_mut()?;
        apply_sigprocmask(&mut t.sig_blocked, how, set_val)?;
    }
    Ok(0)
}

/// `SYS_rt_sigpending(set_ptr, sigsetsize)`.
pub fn sys_rt_sigpending(
    env: &mut dyn SyscallEnv,
    set_ptr: u64,
    sigsetsize: u64,
) -> Result<i64, Errno> {
    if sigsetsize != 8 {
        return Err(Errno::Einval);
    }
    let pending = {
        let k = env.kernel();
        let p = k.active_proc()?;
        let t = k.active_thread()?;
        (p.sig_pending | t.sig_pending) & t.sig_blocked
    };
    env.write_u64(set_ptr, pending)?;
    Ok(0)
}

/// `SYS_rt_sigsuspend(mask_ptr, sigsetsize)`.
pub fn sys_rt_sigsuspend(
    env: &mut dyn SyscallEnv,
    mask_ptr: u64,
    sigsetsize: u64,
) -> Result<Result<i64, Errno>, SuspendError> {
    if sigsetsize != 8 {
        return Ok(Err(Errno::Einval));
    }
    let new_mask = match env.read_u64(mask_ptr) {
        Ok(m) => m,
        Err(e) => return Ok(Err(e)),
    };
    let sanitized = new_mask & !(sig_bit(SIGKILL) | sig_bit(SIGSTOP));
    let saved_blocked = match env.kernel_mut().active_thread_mut() {
        Ok(t) => {
            let old = t.sig_blocked;
            t.sig_blocked = sanitized;
            old
        }
        Err(e) => return Ok(Err(e)),
    };

    loop {
        if check_and_deliver_signals(env, true, true)? {
            env.kernel_mut().stash_suspend_mask(saved_blocked);
            return Ok(Err(Errno::Eintr));
        }
        env.kernel_mut().set_active_wait(WaitReason::WaitChild);
        if let Err(err) = env.suspend() {
            if let Ok(t) = env.kernel_mut().active_thread_mut() {
                t.sig_blocked = saved_blocked;
            }
            return Err(err);
        }
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use wasmos_abi::signal::{SA_ONSTACK, SI_TKILL, SigFrame, StackT};

    use super::*;
    use crate::mem::GuestMemory;
    use crate::signal::{SIG_BLOCK, SIG_SETMASK, SIGSEGV, SIGUSR1, SIGUSR2};
    use crate::syscall::TestSyscallEnv;

    #[test]
    fn sigaction_sigprocmask_sigdeliver_and_sigreturn_round_trip() {
        let mut env = TestSyscallEnv::new();
        let act = KSigAction {
            handler: 12,
            flags: SA_ONSTACK,
            restorer: 0,
            mask: sig_bit(SIGUSR2),
        };
        assert_eq!(env.mem.write_bytes(0x2000, &act.encode()), Ok(()));
        assert_eq!(
            sys_rt_sigaction(&mut env, i32::from(SIGUSR1), 0x2000, 0x2100, 8),
            Ok(0)
        );

        // Configure `sigaltstack` and block `SIGUSR1` initially.
        let alt = StackT { ss_sp: 0x5_0000, ss_flags: 0, ss_size: 0x4000 };
        assert_eq!(env.mem.write_bytes(0x2200, &alt.encode()), Ok(()));
        assert_eq!(sys_sigaltstack(&mut env, 0x2200, 0), Ok(0));

        assert_eq!(env.mem.write_u64(0x2300, sig_bit(SIGUSR1)), Ok(()));
        assert_eq!(sys_rt_sigprocmask(&mut env, SIG_BLOCK, 0x2300, 0x2308, 8), Ok(0));
        assert_eq!(env.mem.read_u64(0x2308), Ok(0));

        // Send via `tgkill`: while blocked, `rt_sigpending` reports it and `sigdeliver` returns 0.
        assert_eq!(sys_tgkill(&mut env, 1, 1, i32::from(SIGUSR1)), Ok(0));
        assert_eq!(sys_rt_sigpending(&mut env, 0x2310, 8), Ok(0));
        assert_eq!(env.mem.read_u64(0x2310), Ok(sig_bit(SIGUSR1)));
        assert_eq!(sys_sigdeliver(&mut env, 0x3_0000), Ok(0));

        // Unblock via `SIG_SETMASK` -> `sigdeliver` writes `SigFrame` onto alternate stack.
        assert_eq!(env.mem.write_u64(0x2300, 0), Ok(()));
        assert_eq!(sys_rt_sigprocmask(&mut env, SIG_SETMASK, 0x2300, 0, 8), Ok(0));

        let frame_i64 = sys_sigdeliver(&mut env, 0x3_0000);
        assert!(frame_i64.is_ok());
        let frame_addr = u64::from_ne_bytes(frame_i64.unwrap_or(0).to_ne_bytes());
        assert!((0x5_0000..0x5_4000).contains(&frame_addr));
        assert_eq!(
            env.kernel.threads.get(&1).map(|t| t.sig_blocked),
            Some(sig_bit(SIGUSR1) | sig_bit(SIGUSR2))
        );

        let raw_frame = env.mem.read_bytes(frame_addr, u64::try_from(SigFrame::BYTES).unwrap_or(0));
        let decoded = raw_frame.as_deref().map_err(|&e| e).and_then(SigFrame::decode);
        assert_eq!(decoded.map(|f| (f.handler, f.signo, f.info.si_code, f.info.si_pid)), Ok((12, i32::from(SIGUSR1), SI_TKILL, 1)));

        // Edit `uc_sigmask` inside frame and restore via `rt_sigreturn`.
        let mask_off = frame_addr.saturating_add(u64::try_from(SigFrame::UC_SIGMASK_OFFSET).unwrap_or(0));
        assert_eq!(env.mem.write_u64(mask_off, sig_bit(SIGUSR2) | sig_bit(SIGKILL)), Ok(()));
        assert_eq!(sys_rt_sigreturn(&mut env, frame_addr), Ok(0));
        assert_eq!(
            env.kernel.threads.get(&1).map(|t| t.sig_blocked),
            Some(sig_bit(SIGUSR2))
        );
    }

    #[test]
    fn sigreturn_on_null_frame_terminates_with_sigsegv() {
        let mut env = TestSyscallEnv::new();
        assert_eq!(
            sys_rt_sigreturn(&mut env, 0x100),
            Err(SuspendError::Terminated("process_signal_terminated"))
        );
        assert_eq!(
            env.kernel.processes.get(&1).and_then(|p| p.group_exit_status),
            Some(i32::from(SIGSEGV))
        );
    }

    #[test]
    fn rt_sigsuspend_stashes_original_mask_for_sigdeliver() {
        let mut env = TestSyscallEnv::new();
        let act = KSigAction { handler: 7, flags: 0, restorer: 0, mask: 0 };
        assert_eq!(env.mem.write_bytes(0x2000, &act.encode()), Ok(()));
        assert_eq!(sys_rt_sigaction(&mut env, i32::from(SIGUSR1), 0x2000, 0, 8), Ok(0));

        if let Some(t) = env.kernel.threads.get_mut(&1) {
            t.sig_blocked = sig_bit(SIGUSR1);
        }
        assert_eq!(env.mem.write_u64(0x2100, 0), Ok(()));
        env.set_on_suspend(|k, _mem| {
            k.send_signal_to_pid(1, SIGUSR1);
            Ok(())
        });
        assert_eq!(sys_rt_sigsuspend(&mut env, 0x2100, 8), Ok(Err(Errno::Eintr)));
        let frame_addr = u64::from_ne_bytes(sys_sigdeliver(&mut env, 0x3_0000).unwrap_or(0).to_ne_bytes());
        let saved_mask = env.mem.read_u64(
            frame_addr.saturating_add(u64::try_from(SigFrame::UC_SIGMASK_OFFSET).unwrap_or(0)),
        );
        assert_eq!(saved_mask, Ok(sig_bit(SIGUSR1)));
    }
}

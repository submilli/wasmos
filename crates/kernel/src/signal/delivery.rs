//! Engine-free ABI v2 signal frame delivery, `sigaltstack`, and `rt_sigreturn`
//! (`docs/abi.md` §10), parameterized over [`GuestMemory`].

use wasmos_abi::kernel_block;
use wasmos_abi::signal::{
    MContext, MINSIGSTKSZ, SA_ONSTACK, SS_AUTODISARM, SS_DISABLE, SS_ONSTACK, SigFrame, StackT,
    UContext,
};
use wasmos_abi::{Errno, PAGE_SIZE, RESTART_SYSCALL};

use super::{
    KSigAction, SA_NODEFER, SA_RESETHAND, SA_RESTART, SIG_IGN, SIGKILL, SIGSEGV, SIGSTOP,
    dequeue_from_pair, disabled_alt_stack, sig_bit,
};
use crate::mem::{GuestMem, GuestMemExt};
use crate::state::KernelState;

const UNBLOCKABLE: u64 = sig_bit(SIGKILL) | sig_bit(SIGSTOP);

/// Fatal signal-frame fault killing the active process with `SIGSEGV`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub struct SignalFault;

fn kill_with_sigsegv_mem(kernel: &mut KernelState) -> SignalFault {
    if let Ok(p) = kernel.active_proc_mut() {
        let _ = p.latch_group_exit(i32::from(SIGSEGV));
    }
    SignalFault
}

/// The alternate stack of `tid` as `sigaltstack` set it, flags included (Linux's
/// `sas_ss_sp`, `sas_ss_size` and `sas_ss_flags`). A thread that never set one has zeros.
fn alt_stack_of(kernel: &KernelState, tid: i32) -> StackT {
    kernel.sig2.alt_stacks.get(&tid).copied().unwrap_or_default()
}

/// Whether `sp` is on `alt` (Linux's `on_sig_stack`). A stack that disarms itself is never
/// one a thread is on: delivery disabled it.
fn on_alt_stack(alt: &StackT, sp: u64) -> bool {
    (alt.ss_flags & SS_AUTODISARM) == 0
        && sp > alt.ss_sp
        && sp.saturating_sub(alt.ss_sp) <= alt.ss_size
}

/// `SS_DISABLE` without a stack, `SS_ONSTACK` on it, else 0 (Linux's `sas_ss_flags`).
fn alt_stack_state(alt: &StackT, sp: u64) -> i32 {
    if alt.ss_size == 0 {
        SS_DISABLE
    } else if on_alt_stack(alt, sp) {
        SS_ONSTACK
    } else {
        0
    }
}

/// What `sigaltstack` reports as the old stack. A signal frame holds the stack as it was set
/// instead, as Linux's does.
fn report_alt_stack(alt: StackT, sp: u64) -> StackT {
    StackT { ss_flags: alt_stack_state(&alt, sp) | (alt.ss_flags & SS_AUTODISARM), ..alt }
}

/// Sets `tid`'s alternate stack to `new` for a thread at `sp` (Linux's `do_sigaltstack`), from
/// `sigaltstack` or from the `uc_stack` of the frame a handler returns through.
fn set_alt_stack(kernel: &mut KernelState, tid: i32, sp: u64, new: StackT) -> Result<(), Errno> {
    let current = alt_stack_of(kernel, tid);
    if on_alt_stack(&current, sp) {
        return Err(Errno::Eperm);
    }
    let mode = new.ss_flags & !SS_AUTODISARM;
    if mode != 0 && mode != SS_ONSTACK && mode != SS_DISABLE {
        return Err(Errno::Einval);
    }
    if new == current {
        return Ok(());
    }
    let new = if mode == SS_DISABLE {
        StackT { ss_sp: 0, ss_flags: new.ss_flags, ss_size: 0 }
    } else if new.ss_size < MINSIGSTKSZ {
        return Err(Errno::Enomem);
    } else {
        new
    };
    if new == StackT::default() {
        kernel.sig2.alt_stacks.remove(&tid);
    } else {
        kernel.sig2.alt_stacks.insert(tid, new);
    }
    Ok(())
}

/// Publishes `signal_pending` in `tid`'s kernel block (`docs/abi.md` §10.2).
#[allow(dead_code)]
pub fn publish_pending_mem(
    kernel: &KernelState,
    mem: &mut dyn GuestMem,
    tid: i32,
) -> bool {
    let Some((pid, kb, fork_pending)) = kernel
        .threads
        .get(&tid)
        .map(|t| (t.pid, t.kb_addr, t.fork_requested.is_some()))
    else {
        return false;
    };
    if kb == 0 {
        return false;
    }
    let pending = kernel.deliverable_signals(pid, tid) != 0;
    let (Some(state_at), Some(flag_at)) = (
        kb.checked_add(kernel_block::STATE_OFFSET),
        kb.checked_add(kernel_block::SIGNAL_PENDING_OFFSET),
    ) else {
        return false;
    };
    let Ok(state) = mem.read_u32(state_at) else {
        return false;
    };
    let want_poll = pending && !fork_pending && state == kernel_block::STATE_RUNNING;
    let _ = mem.write_u32(flag_at, u32::from(want_poll));
    want_poll
}

/// Syscall epilogue: converts an interrupted `SA_RESTART` wait into `RESTART_SYSCALL`
/// and refreshes `signal_pending` in the active thread's kernel block.
#[allow(dead_code)]
pub fn syscall_exit_mem(
    kernel: &mut KernelState,
    mem: &mut dyn GuestMem,
    ret: i64,
) -> i64 {
    let tid = kernel.current_tid;
    let restart = kernel.sig2.restart.remove(&tid);
    publish_pending_mem(kernel, mem, tid);
    if restart && ret == Errno::Eintr.to_syscall_ret() { RESTART_SYSCALL } else { ret }
}

/// Returns the calling thread's current signal-handler nesting depth (`sig_depth` in the kernel
/// block, `docs/abi.md` §6, §8.3), or `0` if unavailable.
#[must_use]
pub fn signal_handler_depth_mem(kernel: &KernelState, mem: &dyn GuestMem) -> u32 {
    let Some(kb) = kernel
        .threads
        .get(&kernel.current_tid)
        .map(|t| t.kb_addr)
        .filter(|&kb| kb != 0)
    else {
        return 0;
    };
    mem.read_u32(kb.saturating_add(kernel_block::SIG_DEPTH_OFFSET))
        .unwrap_or(0)
}

/// Returns `true` when `fork` must fail with `ENOSYS` because `sig_depth != 0` (`docs/abi.md` §8.3).
#[allow(dead_code)]
pub fn fork_refused_in_handler_mem(kernel: &KernelState, mem: &dyn GuestMem) -> bool {
    signal_handler_depth_mem(kernel, mem) != 0
}

/// `SYS_sigdeliver(sp)`: dequeues the lowest deliverable caught signal and writes its [`SigFrame`].
#[allow(dead_code)]
pub fn sys_sigdeliver_mem(
    kernel: &mut KernelState,
    mem: &mut dyn GuestMem,
    sp: u64,
) -> Result<i64, SignalFault> {
    let (pid, tid) = (kernel.current_pid, kernel.current_tid);
    let caught = kernel.caught_mask(pid);
    let blocked = kernel.threads.get(&tid).map_or(0, |t| t.sig_blocked);
    let not_ours = blocked | !caught;
    // A fault of dynamic code goes first, as Linux delivers a synchronous signal first (§12.8).
    let fault = kernel.sig2.faults.remove(&tid);
    let faulted = fault.filter(|f| not_ours & sig_bit(f.sig) == 0).and_then(|f| {
        let info = kernel.threads.get_mut(&tid)?.sig_pending.take_sig(f.sig)?;
        Some((f.sig, info, f))
    });
    let found = match (faulted, kernel.threads.get_mut(&tid), kernel.processes.get_mut(&pid)) {
        (Some((sig, info, _)), _, _) => Some((sig, info)),
        (None, Some(t), Some(p)) => dequeue_from_pair(&mut t.sig_pending, &mut p.sig_pending, not_ours),
        (None, Some(t), None) => t.sig_pending.dequeue_unmasked(not_ours),
        (None, None, Some(p)) => p.sig_pending.dequeue_unmasked(not_ours),
        (None, None, None) => None,
    };
    let (pc, a64_regs) = faulted.map_or((0, 0), |(_, _, f)| (f.pc, f.regs));
    let Some((sig, info)) = found else {
        if let Some(saved) = kernel.sig2.suspend_saved.remove(&tid) {
            if let Some(t) = kernel.threads.get_mut(&tid) {
                t.sig_blocked = saved & !UNBLOCKABLE;
            }
        }
        publish_pending_mem(kernel, mem, tid);
        return Ok(0);
    };
    let saved_mask = kernel.sig2.suspend_saved.remove(&tid).unwrap_or(blocked);
    let alt = alt_stack_of(kernel, tid);
    let act = kernel.signal_action(pid, sig);

    let use_alt = (act.flags & SA_ONSTACK) != 0 && alt_stack_state(&alt, sp) == 0;
    let top = if use_alt { alt.ss_sp.saturating_add(alt.ss_size) } else { sp };
    let frame_bytes = u64::try_from(SigFrame::BYTES).unwrap_or(u64::MAX);
    let Some(frame_addr) = top
        .checked_sub(frame_bytes)
        .map(|a| a & !(SigFrame::ALIGN.saturating_sub(1)))
        .filter(|&a| a >= PAGE_SIZE)
    else {
        return Err(kill_with_sigsegv_mem(kernel));
    };

    let frame = SigFrame {
        handler: act.handler,
        flags: u32::try_from(act.flags & 0xffff_ffff).unwrap_or(0),
        signo: i32::from(sig),
        info,
        uc: UContext {
            uc_flags: 0,
            uc_link: 0,
            uc_stack: alt,
            uc_sigmask: saved_mask,
            uc_mcontext: MContext { sp, pc, fault_address: info.si_addr, a64_regs },
        },
    };
    if mem.write_struct(frame_addr, &frame).is_err() {
        return Err(kill_with_sigsegv_mem(kernel));
    }
    // Disarmed by any signal, whatever stack its handler runs on; the return from the
    // handler sets it again from the frame.
    if (alt.ss_flags & SS_AUTODISARM) != 0 {
        kernel.sig2.alt_stacks.insert(tid, disabled_alt_stack());
    }

    if let Some(t) = kernel.threads.get_mut(&tid) {
        t.sig_blocked |= act.mask;
        if (act.flags & SA_NODEFER) == 0 {
            t.sig_blocked |= sig_bit(sig);
        }
        t.sig_blocked &= !UNBLOCKABLE;
    }
    if (act.flags & SA_RESETHAND) != 0 {
        if let Some(p) = kernel.processes.get_mut(&pid) {
            let _ = p.sig_actions.set(sig, KSigAction::default());
        }
    }
    Ok(i64::from_ne_bytes(frame_addr.to_ne_bytes()))
}

/// `SYS_rt_sigreturn(frame)`: restores `uc_sigmask` from `frame`.
#[allow(dead_code)]
pub fn sys_rt_sigreturn_mem(
    kernel: &mut KernelState,
    mem: &mut dyn GuestMem,
    frame: u64,
) -> Result<i64, SignalFault> {
    if frame < PAGE_SIZE {
        return Err(kill_with_sigsegv_mem(kernel));
    }
    let mask_at = frame.saturating_add(u64::try_from(SigFrame::UC_SIGMASK_OFFSET).unwrap_or(0));
    let Ok(mask) = mem.read_u64(mask_at) else {
        return Err(kill_with_sigsegv_mem(kernel));
    };
    let tid = kernel.current_tid;
    if let Ok(t) = kernel.active_thread_mut() {
        t.sig_blocked = mask & !UNBLOCKABLE;
    }
    // The return sets the alternate stack the frame holds, which the handler may have
    // changed, as Linux's `restore_altstack` does: for the stack pointer it returns to, after
    // the registers, so a handler on the alternate stack can change it for code that is not.
    // A refusal is ignored.
    let uc_at = frame.saturating_add(u64::try_from(SigFrame::UC_OFFSET).unwrap_or(0));
    if let Ok(uc) = mem.read_struct::<UContext>(uc_at) {
        let _ = set_alt_stack(kernel, tid, uc.uc_mcontext.sp, uc.uc_stack);
    }
    Ok(0)
}

/// `SYS_sigaltstack(ss, old_ss)` given the thread's current `sp`.
#[allow(dead_code)]
pub fn sys_sigaltstack_mem(
    kernel: &mut KernelState,
    mem: &mut dyn GuestMem,
    sp: u64,
    new_ptr: u64,
    old_ptr: u64,
) -> Result<i64, Errno> {
    let tid = kernel.current_tid;
    let new = if new_ptr == 0 { None } else { Some(mem.read_struct::<StackT>(new_ptr)?) };
    let old = report_alt_stack(alt_stack_of(kernel, tid), sp);
    if let Some(new) = new {
        set_alt_stack(kernel, tid, sp, new)?;
    }
    if old_ptr != 0 {
        mem.write_struct(old_ptr, &old)?;
    }
    Ok(0)
}

impl KernelState {
    pub fn caught_mask(&self, pid: i32) -> u64 {
        let Some(p) = self.processes.get(&pid) else {
            return 0;
        };
        (1..=64_u8).fold(0_u64, |acc, sig| {
            if p.sig_actions.get(sig).is_some_and(|act| act.handler > SIG_IGN) {
                acc | sig_bit(sig)
            } else {
                acc
            }
        })
    }

    pub fn deliverable_signals(&self, pid: i32, tid: i32) -> u64 {
        let caught = self.caught_mask(pid);
        if caught == 0 {
            return 0;
        }
        let (tp, blk) = self
            .threads
            .get(&tid)
            .map_or((0, 0), |t| (t.sig_pending.mask(), t.sig_blocked));
        let pp = self.processes.get(&pid).map_or(0, |p| p.sig_pending.mask());
        (tp | pp) & !blk & caught
    }

    pub fn signal_action(&self, pid: i32, sig: u8) -> KSigAction {
        self.processes.get(&pid).and_then(|p| p.sig_actions.get(sig)).unwrap_or_default()
    }

    pub fn interrupts_wait(&mut self, in_blocking_wait: bool, always_interrupt: bool) -> bool {
        let (pid, tid) = (self.current_pid, self.current_tid);
        let set = self.deliverable_signals(pid, tid);
        if set == 0 || !in_blocking_wait {
            return false;
        }
        let first = u8::try_from(set.trailing_zeros().saturating_add(1)).unwrap_or(0);
        if !always_interrupt && (self.signal_action(pid, first).flags & SA_RESTART) != 0 {
            self.sig2.restart.insert(tid);
        } else {
            self.sig2.restart.remove(&tid);
        }
        true
    }

    pub fn stash_suspend_mask(&mut self, original: u64) {
        self.sig2.suspend_saved.insert(self.current_tid, original);
    }
}

//! ABI v2 signal delivery, the kernel/VM boundary (`docs/abi.md` section 10).
//!
//! The kernel does not call signal handlers. It keeps default actions, tells the thread that a
//! handled signal is waiting by setting `signal_pending` in its kernel block, and hands out
//! one signal at a time through `SYS_sigdeliver`, building the frame the handler runs on.
//! libc does the rest.

use wasmos_abi::kernel_block;
use wasmos_abi::signal::{
    MContext, MINSIGSTKSZ, SA_ONSTACK, SI_USER, SS_DISABLE, SS_ONSTACK, SigFrame, SigInfo, StackT,
    UContext,
};
use wasmos_abi::{Errno, RESTART_SYSCALL};
use wasmtime::{AsContextMut, Caller};

use super::{guest_read, guest_write};
use crate::signal::{
    KSigAction, SA_NODEFER, SA_RESETHAND, SIGKILL, SIGSEGV, SIGSTOP, SignalTarget,
    dequeue_unmasked, disabled_alt_stack, sig_bit,
};
use crate::vm::StoreState;

const UNBLOCKABLE: u64 = sig_bit(SIGKILL) | sig_bit(SIGSTOP);

/// Publish `signal_pending` in `tid`'s kernel block (`docs/abi.md` section 10.2). The flag is
/// set only while the thread's fork state is running (and no fork unwind is pending), so no
/// handler runs during an unwind or a rewind. Returns whether a poll should be requested.
pub(super) fn publish_pending<C: AsContextMut<Data = StoreState>>(mut ctx: C, tid: i32) -> bool {
    let mut ctx = ctx.as_context_mut();
    let s = ctx.data_mut();
    let Some((pid, kb, fork_pending)) = s
        .kernel
        .threads
        .get(&tid)
        .map(|t| (t.pid, t.kb_addr, t.fork_requested.is_some()))
    else {
        return false;
    };
    if kb == 0 {
        return false;
    }
    let pending = s.kernel.deliverable_signals(pid, tid) != 0;
    let Some(mem) = s.vm.processes.get(&pid).map(|p| p.memory) else {
        return false;
    };
    let Ok(kb) = usize::try_from(kb) else {
        return false;
    };
    let field = |off: u64| usize::try_from(off).ok().and_then(|o| kb.checked_add(o));
    let (Some(state_at), Some(flag_at)) = (
        field(kernel_block::STATE_OFFSET),
        field(kernel_block::SIGNAL_PENDING_OFFSET),
    ) else {
        return false;
    };
    let mut state = [0_u8; 4];
    if mem.read(&ctx, state_at, &mut state).is_err() {
        return false;
    }
    let running = !fork_pending && u32::from_le_bytes(state) == kernel_block::STATE_RUNNING;
    let want_poll = pending && running;
    let flag = u32::from(want_poll);
    // The block is guest memory and only a hint; a failed write is the guest's problem.
    let _ = mem.write(&mut ctx, flag_at, &flag.to_le_bytes());
    want_poll
}

/// Publish `signal_pending` before stepping `tid`'s fiber and arm an engine-safepoint poll on
/// `store` when a handled signal is deliverable while `state == STATE_RUNNING` (`M0-20`).
pub(super) fn prepare_step(
    engine: &wasmtime::Engine,
    store: &mut wasmtime::Store<StoreState>,
    tid: i32,
) {
    if publish_pending(&mut *store, tid) {
        store.set_epoch_deadline(1);
        engine.increment_epoch();
        store.request_signal_poll();
    } else {
        store.clear_signal_poll();
        store.set_epoch_deadline(1);
    }
}

/// What every syscall does on its way out: turn an interrupted wait into the restart code
/// where that was decided, and publish `signal_pending`.
pub(super) fn syscall_exit(caller: &mut Caller<'_, StoreState>, ret: i64) -> i64 {
    let tid = caller.data().kernel.current_tid;
    let restart = caller.data_mut().kernel.sig2.restart.remove(&tid);
    publish_pending(&mut *caller, tid);
    if restart && ret == Errno::Eintr.to_syscall_ret() {
        RESTART_SYSCALL
    } else {
        ret
    }
}

fn kill_with_sigsegv(caller: &mut Caller<'_, StoreState>) -> wasmtime::Error {
    if let Ok(p) = caller.data_mut().kernel.active_proc_mut() {
        p.group_exit_status = Some(i32::from(SIGSEGV));
    }
    wasmtime::Error::msg("process_signal_terminated")
}

fn on_alt_stack(alt: &StackT, sp: u64) -> bool {
    (alt.ss_flags & SS_DISABLE) == 0
        && sp > alt.ss_sp
        && sp <= alt.ss_sp.saturating_add(alt.ss_size)
}

/// `SYS_sigdeliver(sp)`: take the next handled signal that is deliverable and build its frame
/// (`docs/abi.md` section 10.3). Returns the frame's address, or 0 when there is none.
pub(super) fn sys_sigdeliver(
    caller: &mut Caller<'_, StoreState>,
    sp: u64,
) -> wasmtime::Result<i64> {
    let (pid, tid) = (
        caller.data().kernel.current_pid,
        caller.data().kernel.current_tid,
    );

    // Thread-directed signals first, then process-directed ones: the order default actions use.
    let picked = {
        let k = &mut caller.data_mut().kernel;
        let caught = k.caught_mask(pid);
        let blocked = k.threads.get(&tid).map_or(0, |t| t.sig_blocked);
        let not_ours = blocked | !caught;
        let from_thread = k
            .threads
            .get_mut(&tid)
            .and_then(|t| dequeue_unmasked(&mut t.sig_pending, not_ours))
            .map(|sig| (sig, SignalTarget::Thread(tid)));
        let found = from_thread.or_else(|| {
            k.processes
                .get_mut(&pid)
                .and_then(|p| dequeue_unmasked(&mut p.sig_pending, not_ours))
                .map(|sig| (sig, SignalTarget::Process(pid)))
        });
        found.map(|(sig, target)| {
            let origin = k.sig2.origins.remove(&(target, sig));
            let saved_mask = k.sig2.suspend_saved.remove(&tid).unwrap_or(blocked);
            let alt = k
                .sig2
                .alt_stacks
                .get(&tid)
                .copied()
                .unwrap_or_else(disabled_alt_stack);
            (sig, k.signal_action(pid, sig), origin, saved_mask, alt)
        })
    };
    let Some((sig, act, origin, saved_mask, alt)) = picked else {
        publish_pending(&mut *caller, tid);
        return Ok(0);
    };

    // 1. Choose the stack.
    let was_on_alt = on_alt_stack(&alt, sp);
    let use_alt = (act.flags & SA_ONSTACK) != 0 && (alt.ss_flags & SS_DISABLE) == 0 && !was_on_alt;
    let top = if use_alt {
        alt.ss_sp.saturating_add(alt.ss_size)
    } else {
        sp
    };
    let frame_bytes = u64::try_from(SigFrame::BYTES).unwrap_or(u64::MAX);
    let Some(frame_addr) = top
        .checked_sub(frame_bytes)
        .map(|a| a & !(SigFrame::ALIGN.saturating_sub(1)))
    else {
        return Err(kill_with_sigsegv(caller));
    };

    // 2. Write the frame.
    let frame = SigFrame {
        handler: act.handler,
        flags: u32::try_from(act.flags & 0xffff_ffff).unwrap_or(0),
        signo: i32::from(sig),
        info: SigInfo {
            si_signo: i32::from(sig),
            si_errno: 0,
            si_code: origin.map_or(SI_USER, |o| o.code),
            si_pid: origin.map_or(0, |o| o.sender_pid),
            si_uid: 0,
            si_status: 0,
            si_value: 0,
            si_addr: 0,
        },
        uc: UContext {
            uc_flags: 0,
            uc_link: 0,
            uc_stack: StackT {
                ss_sp: alt.ss_sp,
                ss_flags: if (alt.ss_flags & SS_DISABLE) != 0 {
                    SS_DISABLE
                } else if was_on_alt {
                    SS_ONSTACK
                } else {
                    0
                },
                ss_size: alt.ss_size,
            },
            uc_sigmask: saved_mask,
            uc_mcontext: MContext {
                sp,
                pc: 0,
                fault_address: 0,
            },
        },
    };
    let Ok(mem) = caller.data().active_memory() else {
        return Ok(Errno::Esrch.to_syscall_ret());
    };
    if guest_write(caller, mem, frame_addr, &frame.encode()).is_err() {
        // No room for the frame: the stack is not mapped or not writable.
        return Err(kill_with_sigsegv(caller));
    }

    // 3. The handler's mask. 4. One-shot handlers.
    let k = &mut caller.data_mut().kernel;
    if let Some(t) = k.threads.get_mut(&tid) {
        t.sig_blocked |= act.mask;
        if (act.flags & SA_NODEFER) == 0 {
            t.sig_blocked |= sig_bit(sig);
        }
        t.sig_blocked &= !UNBLOCKABLE;
    }
    if (act.flags & SA_RESETHAND) != 0 {
        if let Some(p) = k.processes.get_mut(&pid) {
            let _ = p.sig_actions.set(sig, KSigAction::default());
        }
    }
    Ok(i64::from_ne_bytes(frame_addr.to_ne_bytes()))
}

/// `SYS_rt_sigreturn(frame)`: restore the signal mask saved in the frame. A handler may have
/// edited it.
pub(super) fn sys_rt_sigreturn(
    caller: &mut Caller<'_, StoreState>,
    frame: u64,
) -> wasmtime::Result<i64> {
    if frame < wasmos_abi::PAGE_SIZE {
        return Err(kill_with_sigsegv(caller));
    }
    let Ok(mem) = caller.data().active_memory() else {
        return Ok(Errno::Esrch.to_syscall_ret());
    };
    let mask_at = frame.saturating_add(u64::try_from(SigFrame::UC_SIGMASK_OFFSET).unwrap_or(0));
    let mask = guest_read(caller, mem, mask_at, 8)
        .ok()
        .and_then(|raw| <[u8; 8]>::try_from(raw.as_slice()).ok())
        .map(u64::from_le_bytes);
    let Some(mask) = mask else {
        return Err(kill_with_sigsegv(caller));
    };
    if let Ok(t) = caller.data_mut().kernel.active_thread_mut() {
        t.sig_blocked = mask & !UNBLOCKABLE;
    }
    Ok(0)
}

/// `sigaltstack(ss, old_ss)`, as on Linux. Whether the thread is on its alternate stack is
/// decided by comparing its stack pointer with the registered range.
pub(super) fn sys_sigaltstack(
    caller: &mut Caller<'_, StoreState>,
    new_ptr: u64,
    old_ptr: u64,
) -> Result<i64, Errno> {
    let tid = caller.data().kernel.current_tid;
    let mem = caller.data().active_memory()?;
    let sp_global = caller.data().vm.thread(tid)?.stack_pointer;
    let sp_i64 = sp_global.get(&mut *caller).i64().unwrap_or(0);
    let sp = u64::from_ne_bytes(sp_i64.to_ne_bytes());
    let current = caller
        .data()
        .kernel
        .sig2
        .alt_stacks
        .get(&tid)
        .copied()
        .unwrap_or_else(disabled_alt_stack);
    let on_stack = on_alt_stack(&current, sp);

    if old_ptr != 0 {
        let reported = StackT {
            ss_sp: current.ss_sp,
            ss_flags: if (current.ss_flags & SS_DISABLE) != 0 {
                SS_DISABLE
            } else if on_stack {
                SS_ONSTACK
            } else {
                0
            },
            ss_size: current.ss_size,
        };
        guest_write(caller, mem, old_ptr, &reported.encode())?;
    }
    if new_ptr != 0 {
        if on_stack {
            return Err(Errno::Eperm);
        }
        let raw = guest_read(
            caller,
            mem,
            new_ptr,
            u64::try_from(StackT::BYTES).unwrap_or(24),
        )?;
        let new = StackT::decode(&raw)?;
        if (new.ss_flags & !(SS_DISABLE | SS_ONSTACK)) != 0 {
            return Err(Errno::Einval);
        }
        if (new.ss_flags & SS_DISABLE) != 0 {
            caller.data_mut().kernel.sig2.alt_stacks.remove(&tid);
        } else {
            if new.ss_size < MINSIGSTKSZ {
                return Err(Errno::Enomem);
            }
            caller.data_mut().kernel.sig2.alt_stacks.insert(
                tid,
                StackT {
                    ss_sp: new.ss_sp,
                    ss_flags: 0,
                    ss_size: new.ss_size,
                },
            );
        }
    }
    Ok(0)
}

/// Is `fork` refused because a signal handler is running on the calling thread? The frames
/// under a handler stopped at a poll, not at a fork call site, so they cannot be unwound
/// (`docs/abi.md` section 8.3). libc keeps the count in the kernel block.
pub(super) fn fork_refused_in_handler(caller: &mut Caller<'_, StoreState>) -> bool {
    let s = caller.data();
    let (pid, tid) = (s.kernel.current_pid, s.kernel.current_tid);
    let Some(kb) = s
        .kernel
        .threads
        .get(&tid)
        .map(|t| t.kb_addr)
        .filter(|&kb| kb != 0)
    else {
        return false;
    };
    let Some(mem) = s.vm.processes.get(&pid).map(|p| p.memory) else {
        return false;
    };
    let depth_at = kb.saturating_add(kernel_block::SIG_DEPTH_OFFSET);
    guest_read(caller, mem, depth_at, 4)
        .ok()
        .and_then(|raw| <[u8; 4]>::try_from(raw.as_slice()).ok())
        .is_some_and(|raw| u32::from_le_bytes(raw) != 0)
}

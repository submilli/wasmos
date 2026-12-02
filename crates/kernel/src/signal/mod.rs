//! Linux `wasm64` / `asm-generic` signal table, masks, `struct k_sigaction` ABI,
//! default dispositions, and ABI v2 kernel signal delivery state.

pub mod delivery;

use std::collections::{BTreeMap, BTreeSet};

use wasmos_abi::Errno;
use wasmos_abi::signal::{SI_TKILL, SI_USER, SS_DISABLE, StackT};
use wasmos_abi::wire::UNBLOCKABLE_SIG_MASK;

pub use wasmos_abi::signal::{
    NSIG, SA_NOCLDSTOP, SA_NOCLDWAIT, SA_NODEFER, SA_RESETHAND, SA_RESTART, SA_SIGINFO, SIGABRT,
    SIGALRM, SIGBUS, SIGCHLD, SIGCONT, SIGFPE, SIGHUP, SIGILL, SIGINT, SIGKILL, SIGPIPE, SIGQUIT,
    SIGSEGV, SIGSTKFLT, SIGSTOP, SIGTERM, SIGTRAP, SIGTSTP, SIGTTIN, SIGTTOU, SIGURG, SIGUSR1,
    SIGUSR2, SIGWINCH, SIG_BLOCK, SIG_DFL, SIG_IGN, SIG_SETMASK, SIG_UNBLOCK,
};
pub use wasmos_abi::wire::KSigAction;

#[allow(unused_imports)]
pub use delivery::{
    SignalFault, fork_refused_in_handler_mem, publish_pending_mem, signal_handler_depth_mem,
    sys_rt_sigreturn_mem, sys_sigaltstack_mem, sys_sigdeliver_mem, syscall_exit_mem,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DefaultSignalAction {
    Terminate,
    Ignore,
    Stop,
    Continue,
}

#[must_use]
pub const fn default_action(sig: u8) -> DefaultSignalAction {
    match sig {
        SIGCHLD | SIGURG | SIGWINCH => DefaultSignalAction::Ignore,
        SIGSTOP | SIGTSTP | SIGTTIN | SIGTTOU => DefaultSignalAction::Stop,
        SIGCONT => DefaultSignalAction::Continue,
        _ => DefaultSignalAction::Terminate,
    }
}

#[must_use]
pub const fn sig_bit(sig: u8) -> u64 {
    if sig >= 1 && sig <= 64 {
        match 1_u64.checked_shl(sig.saturating_sub(1) as u32) {
            Some(v) => v,
            None => 0,
        }
    } else {
        0
    }
}

/// Per-process signal disposition table (`1..=64`, shared across threads unless unshared;
/// cloned on `fork()`, reset to `SIG_DFL` for caught signals on `execve()`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignalActions {
    actions: [KSigAction; 64],
}

impl Default for SignalActions {
    fn default() -> Self {
        Self {
            actions: [KSigAction::default(); 64],
        }
    }
}

impl SignalActions {
    #[must_use]
    pub fn get(&self, sig: u8) -> Option<KSigAction> {
        let idx = usize::from(sig.checked_sub(1)?);
        self.actions.get(idx).copied()
    }

    pub fn set(&mut self, sig: u8, act: KSigAction) -> Result<(), Errno> {
        if sig == 0 || sig > NSIG || sig == SIGKILL || sig == SIGSTOP {
            return Err(Errno::Einval);
        }
        let idx = usize::from(sig.saturating_sub(1));
        let slot = self.actions.get_mut(idx).ok_or(Errno::Einval)?;
        *slot = act;
        Ok(())
    }

    /// POSIX `execve()` rule: caught signals (`handler >= 2`) reset to `SIG_DFL`;
    /// `SIG_IGN` remains `SIG_IGN`.
    pub fn reset_on_exec(&mut self) {
        for slot in &mut self.actions {
            if slot.handler >= 2 {
                *slot = KSigAction::default();
            }
            slot.restorer = 0;
        }
    }
}

/// Updates `blocked_mask` according to `rt_sigprocmask(how, set)`.
pub fn apply_sigprocmask(blocked_mask: &mut u64, how: i32, set: u64) -> Result<(), Errno> {
    let sanitized = set & !UNBLOCKABLE_SIG_MASK;
    match how {
        SIG_BLOCK => *blocked_mask |= sanitized,
        SIG_UNBLOCK => *blocked_mask &= !sanitized,
        SIG_SETMASK => *blocked_mask = sanitized,
        _ => return Err(Errno::Einval),
    }
    *blocked_mask &= !UNBLOCKABLE_SIG_MASK;
    Ok(())
}

/// Picks and clears the lowest-numbered deliverable (unmasked) pending signal.
pub fn dequeue_unmasked(pending_mask: &mut u64, blocked_mask: u64) -> Option<u8> {
    let deliverable = *pending_mask & !blocked_mask;
    if deliverable == 0 {
        return None;
    }
    let bit_idx = deliverable.trailing_zeros();
    let sig = u8::try_from(bit_idx.saturating_add(1)).ok()?;
    *pending_mask &= !sig_bit(sig);
    Some(sig)
}

/// Whether an ABI v2 signal was sent to one thread or to the whole process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SignalTarget {
    Thread(i32),
    Process(i32),
}

/// What `siginfo_t` says about a pending signal.
#[derive(Clone, Copy, Debug)]
pub struct SignalOrigin {
    pub code: i32,
    pub sender_pid: i32,
    /// `si_addr` and the frame's `fault_address`: the address a fault was raised for
    /// (`SYS_sigfault`), zero for a signal that was sent.
    pub addr: u64,
}

/// Returns a disabled `stack_t` (`SS_DISABLE`).
#[must_use]
pub const fn disabled_alt_stack() -> StackT {
    StackT {
        ss_sp: 0,
        ss_flags: SS_DISABLE,
        ss_size: 0,
    }
}

/// Per-OS ABI v2 signal delivery state (`docs/abi.md` section 10).
#[derive(Default)]
pub struct SignalsV2 {
    /// `sigaltstack` setting per thread.
    pub alt_stacks: BTreeMap<i32, StackT>,
    /// Set by `rt_sigsuspend`: the mask to save in the next frame in place of the current one.
    pub suspend_saved: BTreeMap<i32, u64>,
    /// Threads whose interrupted syscall is to return the restart code and not `EINTR`.
    pub restart: BTreeSet<i32>,
    /// Sender metadata keyed by `(target, signo)`.
    pub origins: BTreeMap<(SignalTarget, u8), SignalOrigin>,
}

impl SignalsV2 {
    pub fn forget_process(&mut self, pid: i32) {
        self.origins
            .retain(|(target, _), _| *target != SignalTarget::Process(pid));
    }

    pub fn forget_thread(&mut self, tid: i32) {
        self.alt_stacks.remove(&tid);
        self.suspend_saved.remove(&tid);
        self.restart.remove(&tid);
        self.origins
            .retain(|(target, _), _| *target != SignalTarget::Thread(tid));
    }

    /// Cleans up per-thread ABI v2 signal state across `execve` while preserving process-directed
    /// signal origins and migrating any pending thread-directed origins from `caller_tid` to `pid`
    /// (`docs/arch.md` §7.3).
    pub fn prepare_exec(&mut self, pid: i32, old_tids: &[i32], caller_tid: i32) {
        let mut migrated = Vec::new();
        for &old_tid in old_tids {
            self.alt_stacks.remove(&old_tid);
            self.suspend_saved.remove(&old_tid);
            self.restart.remove(&old_tid);
        }
        self.alt_stacks.remove(&pid);
        self.suspend_saved.remove(&pid);
        self.restart.remove(&pid);
        self.origins.retain(|&(target, sig), origin| match target {
            SignalTarget::Process(_) => true,
            SignalTarget::Thread(t) if t == caller_tid => {
                if caller_tid != pid {
                    migrated.push((sig, *origin));
                    false
                } else {
                    true
                }
            }
            SignalTarget::Thread(t) => !old_tids.contains(&t),
        });
        for (sig, origin) in migrated {
            self.origins.insert((SignalTarget::Thread(pid), sig), origin);
        }
    }

    /// Remember the fault a signal stands for, for `siginfo_t` (`SYS_sigfault`).
    pub fn note_fault(&mut self, tid: i32, sig: u8, code: i32, addr: u64) {
        let origin = SignalOrigin { code, sender_pid: 0, addr };
        self.origins.insert((SignalTarget::Thread(tid), sig), origin);
    }

    /// Remember who sent a signal, for `siginfo_t`.
    pub fn note_sent(
        &mut self,
        target: SignalTarget,
        sig: u8,
        by_tkill: bool,
        sender_pid: i32,
    ) {
        let code = if by_tkill { SI_TKILL } else { SI_USER };
        self.origins.insert(
            (target, sig),
            SignalOrigin {
                code,
                sender_pid,
                addr: 0,
            },
        );
    }
}

#[cfg(test)]
mod tests;

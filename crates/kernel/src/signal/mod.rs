//! Linux `wasm64` / `asm-generic` signal table, masks, `struct k_sigaction` ABI,
//! default dispositions, and ABI v2 kernel signal delivery state.

pub mod delivery;
pub mod fault;
pub mod queue;

use std::collections::{BTreeMap, BTreeSet};

use wasmos_abi::Errno;
use wasmos_abi::signal::{SS_DISABLE, StackT};
use wasmos_abi::wire::UNBLOCKABLE_SIG_MASK;

use crate::event::WaitQueue;

pub use queue::{
    DEFAULT_RLIMIT_SIGPENDING, QUEUED_SIGNAL_BYTES, QueuedSignal, SigPending, default_siginfo,
    dequeue_from_pair, user_siginfo,
};
pub use wasmos_abi::signal::{
    CLD_CONTINUED, CLD_DUMPED, CLD_EXITED, CLD_KILLED, CLD_STOPPED, CLD_TRAPPED, NSIG,
    SA_NOCLDSTOP, SA_NOCLDWAIT, SA_NODEFER, SA_ONSTACK, SA_RESETHAND, SA_RESTART, SA_SIGINFO,
    SI_KERNEL, SI_QUEUE, SI_TIMER, SI_TKILL, SI_USER, SIG_BLOCK, SIG_DFL, SIG_IGN, SIG_SETMASK,
    SIG_UNBLOCK, SIGABRT, SIGALRM, SIGBUS, SIGCHLD, SIGCONT, SIGFPE, SIGHUP, SIGILL, SIGINT,
    SIGKILL, SIGPIPE, SIGPROF, SIGQUIT, SIGRTMAX, SIGRTMIN, SIGSEGV, SIGSTKFLT, SIGSTOP, SIGTERM,
    SIGTRAP, SIGTSTP, SIGTTIN, SIGTTOU, SIGURG, SIGUSR1, SIGUSR2, SIGVTALRM, SIGWINCH,
    SS_AUTODISARM, SigInfo,
};
pub use wasmos_abi::wire::KSigAction;

#[allow(unused_imports)]
pub use delivery::{
    SignalFault, fork_refused_in_handler_mem, publish_pending_mem, signal_handler_depth_mem,
    sys_rt_sigreturn_mem, sys_sigaltstack_mem, sys_sigdeliver_mem, syscall_exit_mem,
};
pub use fault::FaultContext;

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

/// Returns a disabled `stack_t` (`SS_DISABLE`), what a thread's alternate stack is when it was
/// disabled. One that was never set is all zeros.
#[must_use]
pub const fn disabled_alt_stack() -> StackT {
    StackT {
        ss_sp: 0,
        ss_flags: SS_DISABLE,
        ss_size: 0,
    }
}

/// Kernel state for an open `signalfd4` description.
#[derive(Clone)]
pub struct SignalFdEntry {
    pub mask: u64,
    pub wq: WaitQueue,
}

/// Per-OS ABI v2 signal delivery state (`docs/abi.md` section 10).
#[derive(Default)]
pub struct SignalsV2 {
    /// `sigaltstack` setting per thread.
    pub alt_stacks: BTreeMap<i32, StackT>,
    /// Set by `rt_sigsuspend` / `ppoll` / `pselect6` / `epoll_pwait*`: original mask to restore.
    pub suspend_saved: BTreeMap<i32, u64>,
    /// Threads whose interrupted syscall is to return the restart code and not `EINTR`.
    pub restart: BTreeSet<i32>,
    /// Open `signalfd` instances keyed by ID.
    pub signalfds: BTreeMap<u64, SignalFdEntry>,
    pub next_signalfd_id: u64,
    /// Faults of RV64 code raised for a handler and not yet delivered (`docs/abi.md` §12.8).
    pub faults: BTreeMap<i32, FaultContext>,
}

impl SignalsV2 {
    pub fn alloc_signalfd(&mut self, mask: u64) -> u64 {
        let id = self.next_signalfd_id;
        self.next_signalfd_id = self.next_signalfd_id.saturating_add(1);
        self.signalfds.insert(
            id,
            SignalFdEntry {
                mask: mask & !UNBLOCKABLE_SIG_MASK,
                wq: WaitQueue::new(),
            },
        );
        id
    }

    #[must_use]
    pub fn has_matching_signalfd(&self, sig: u8) -> bool {
        let bit = sig_bit(sig);
        bit != 0 && self.signalfds.values().any(|s| (s.mask & bit) != 0)
    }

    #[must_use]
    pub fn matching_signalfd_wqs(&self, sig: u8) -> Vec<WaitQueue> {
        let bit = sig_bit(sig);
        if bit == 0 {
            return Vec::new();
        }
        self.signalfds
            .values()
            .filter(|s| (s.mask & bit) != 0)
            .map(|s| s.wq.clone())
            .collect()
    }

    pub fn forget_process(&mut self, _pid: i32) {}

    pub fn forget_thread(&mut self, tid: i32) {
        self.alt_stacks.remove(&tid);
        self.suspend_saved.remove(&tid);
        self.restart.remove(&tid);
        self.faults.remove(&tid);
    }

    /// A new thread starts with its alternate stack disabled, as one Linux makes with
    /// `CLONE_VM` and without `CLONE_VFORK` does; a new process has its creator's.
    pub fn start_thread(&mut self, tid: i32) {
        self.alt_stacks.insert(tid, disabled_alt_stack());
    }

    /// What a program `tid` runs with `execve` keeps of its alternate stack: the flags, not
    /// the stack, which was memory of the program before (Linux's `begin_new_exec`).
    #[must_use]
    pub fn alt_stack_after_exec(&self, tid: i32) -> Option<StackT> {
        let flags = self.alt_stacks.get(&tid)?.ss_flags;
        (flags != 0).then_some(StackT { ss_sp: 0, ss_flags: flags, ss_size: 0 })
    }

    /// Cleans up per-thread ABI v2 signal state across `execve` (`docs/arch.md` §7.3). The
    /// caller goes on as thread `pid`.
    pub fn prepare_exec(&mut self, pid: i32, old_tids: &[i32], caller_tid: i32) {
        let kept = self.alt_stack_after_exec(caller_tid);
        for &old_tid in old_tids {
            self.forget_thread(old_tid);
        }
        self.forget_thread(pid);
        if let Some(alt) = kept {
            self.alt_stacks.insert(pid, alt);
        }
    }
}

#[cfg(test)]
mod altstack_tests;
#[cfg(test)]
mod fault_tests;
#[cfg(test)]
mod tests;

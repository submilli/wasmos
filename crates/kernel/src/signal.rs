//! Linux `wasm64` / `asm-generic` signal table, masks, `struct k_sigaction` ABI,
//! default dispositions, and ABI v2 kernel signal delivery state.

use std::collections::{BTreeMap, BTreeSet};

use wasmos_abi::Errno;
use wasmos_abi::signal::{SI_TKILL, SI_USER, SS_DISABLE, StackT};

pub use wasmos_abi::signal::{
    NSIG, SA_NOCLDSTOP, SA_NOCLDWAIT, SA_NODEFER, SA_RESETHAND, SA_RESTART, SA_SIGINFO, SIGABRT,
    SIGALRM, SIGBUS, SIGCHLD, SIGCONT, SIGFPE, SIGHUP, SIGILL, SIGINT, SIGKILL, SIGPIPE, SIGQUIT,
    SIGSEGV, SIGSTKFLT, SIGSTOP, SIGTERM, SIGTRAP, SIGTSTP, SIGTTIN, SIGTTOU, SIGURG, SIGUSR1,
    SIGUSR2, SIGWINCH, SIG_BLOCK, SIG_DFL, SIG_IGN, SIG_SETMASK, SIG_UNBLOCK,
};

const UNBLOCKABLE_MASK: u64 = (1_u64 << (SIGKILL - 1)) | (1_u64 << (SIGSTOP - 1));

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

/// Linux `struct k_sigaction` (32 bytes on 64-bit `asm-generic` with `SA_RESTORER`).
#[derive(Clone, Copy, Debug, Default)]
pub struct KSigAction {
    pub handler: u64,
    pub flags: u64,
    pub restorer: u64,
    pub mask: u64,
}

impl KSigAction {
    #[must_use]
    pub fn encode(&self) -> [u8; 32] {
        let mut buf = [0_u8; 32];
        if let Some(s) = buf.get_mut(0..8) {
            s.copy_from_slice(&self.handler.to_le_bytes());
        }
        if let Some(s) = buf.get_mut(8..16) {
            s.copy_from_slice(&self.flags.to_le_bytes());
        }
        if let Some(s) = buf.get_mut(16..24) {
            s.copy_from_slice(&self.restorer.to_le_bytes());
        }
        if let Some(s) = buf.get_mut(24..32) {
            s.copy_from_slice(&self.mask.to_le_bytes());
        }
        buf
    }

    pub fn decode(raw: &[u8]) -> Result<Self, Errno> {
        if raw.len() < 32 {
            return Err(Errno::Efault);
        }
        let rd = |off: usize| -> Result<u64, Errno> {
            let b: [u8; 8] = raw
                .get(off..off.saturating_add(8))
                .and_then(|s| s.try_into().ok())
                .ok_or(Errno::Efault)?;
            Ok(u64::from_le_bytes(b))
        };
        Ok(Self {
            handler: rd(0)?,
            flags: rd(8)?,
            restorer: rd(16)?,
            mask: rd(24)? & !UNBLOCKABLE_MASK,
        })
    }
}

/// Per-process signal disposition table (`1..=64`, shared across threads unless unshared;
/// cloned on `fork()`, reset to `SIG_DFL` for caught signals on `execve()`).
#[derive(Clone, Debug)]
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
        }
        for slot in &mut self.actions {
            slot.restorer = 0;
        }
    }
}

/// Updates `blocked_mask` according to `rt_sigprocmask(how, set)`.
pub fn apply_sigprocmask(blocked_mask: &mut u64, how: i32, set: u64) -> Result<(), Errno> {
    let sanitized = set & !UNBLOCKABLE_MASK;
    match how {
        SIG_BLOCK => *blocked_mask |= sanitized,
        SIG_UNBLOCK => *blocked_mask &= !sanitized,
        SIG_SETMASK => *blocked_mask = sanitized,
        _ => return Err(Errno::Einval),
    }
    *blocked_mask &= !UNBLOCKABLE_MASK;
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
pub(crate) enum SignalTarget {
    Thread(i32),
    Process(i32),
}

/// What `siginfo_t` says about a pending signal.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SignalOrigin {
    pub(crate) code: i32,
    pub(crate) sender_pid: i32,
}

/// Returns a disabled `stack_t` (`SS_DISABLE`).
#[must_use]
pub(crate) const fn disabled_alt_stack() -> StackT {
    StackT {
        ss_sp: 0,
        ss_flags: SS_DISABLE,
        ss_size: 0,
    }
}

/// Per-OS ABI v2 signal delivery state (`docs/abi.md` section 10).
#[derive(Default)]
pub(crate) struct SignalsV2 {
    /// `sigaltstack` setting per thread.
    pub(crate) alt_stacks: BTreeMap<i32, StackT>,
    /// Set by `rt_sigsuspend`: the mask to save in the next frame in place of the current one.
    pub(crate) suspend_saved: BTreeMap<i32, u64>,
    /// Threads whose interrupted syscall is to return the restart code and not `EINTR`.
    pub(crate) restart: BTreeSet<i32>,
    /// Sender metadata keyed by `(target, signo)`.
    pub(crate) origins: BTreeMap<(SignalTarget, u8), SignalOrigin>,
}

impl SignalsV2 {
    pub(crate) fn forget_process(&mut self, pid: i32) {
        self.origins
            .retain(|(target, _), _| *target != SignalTarget::Process(pid));
    }

    pub(crate) fn forget_thread(&mut self, tid: i32) {
        self.alt_stacks.remove(&tid);
        self.suspend_saved.remove(&tid);
        self.restart.remove(&tid);
        self.origins
            .retain(|(target, _), _| *target != SignalTarget::Thread(tid));
    }

    /// Remember who sent a signal, for `siginfo_t`.
    pub(crate) fn note_sent(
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
            },
        );
    }
}

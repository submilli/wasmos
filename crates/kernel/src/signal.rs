//! Linux `wasm64` / `asm-generic` signal table, masks, `struct k_sigaction` ABI,
//! and default dispositions.

use wasmos_abi::Errno;

pub const SIGHUP: u8 = 1;
pub const SIGINT: u8 = 2;
pub const SIGQUIT: u8 = 3;
pub const SIGILL: u8 = 4;
pub const SIGTRAP: u8 = 5;
pub const SIGABRT: u8 = 6;
pub const SIGBUS: u8 = 7;
pub const SIGFPE: u8 = 8;
pub const SIGKILL: u8 = 9;
pub const SIGUSR1: u8 = 10;
pub const SIGSEGV: u8 = 11;
pub const SIGUSR2: u8 = 12;
pub const SIGPIPE: u8 = 13;
pub const SIGALRM: u8 = 14;
pub const SIGTERM: u8 = 15;
pub const SIGSTKFLT: u8 = 16;
pub const SIGCHLD: u8 = 17;
pub const SIGCONT: u8 = 18;
pub const SIGSTOP: u8 = 19;
pub const SIGTSTP: u8 = 20;
pub const SIGTTIN: u8 = 21;
pub const SIGTTOU: u8 = 22;
pub const SIGURG: u8 = 23;
pub const SIGWINCH: u8 = 28;
pub const NSIG: u8 = 64;

pub const SIG_DFL: u64 = 0;
pub const SIG_IGN: u64 = 1;

pub const SA_NOCLDSTOP: u64 = 1;
pub const SA_NOCLDWAIT: u64 = 2;
pub const SA_SIGINFO: u64 = 4;
pub const SA_RESTART: u64 = 0x1000_0000;
pub const SA_NODEFER: u64 = 0x4000_0000;
pub const SA_RESETHAND: u64 = 0x8000_0000;

pub const SIG_BLOCK: i32 = 0;
pub const SIG_UNBLOCK: i32 = 1;
pub const SIG_SETMASK: i32 = 2;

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

//! Synchronous faults raised for a handler: the ones translated AArch64 code asks for with
//! `SYS_sigfault` (`docs/abi.md` §5.3, §18.6), and the ones of AArch64 dynamic code,
//! whose registers the handler sees and may edit (§12.8).

#![forbid(unsafe_code)]

use wasmos_abi::signal::{
    BUS_ADRALN, ILL_ILLOPC, SA_ONSTACK, SEGV_ACCERR, SEGV_MAPERR, SS_AUTODISARM, TRAP_BRKPT,
};

use super::{SIGBUS, SIGFPE, SIGILL, SIGSEGV, SIGTRAP, sig_bit};
use crate::state::KernelState;

/// The signals a fault of the program's own raises.
pub const FAULT_SIGNALS: [u8; 5] = [SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP];

/// A fault of dynamic code waiting to be delivered (`docs/abi.md` §12.8). The next
/// `SYS_sigdeliver` of its thread takes `sig` before any other signal, and writes `pc` and
/// `regs` into the frame's `mcontext_t`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FaultContext {
    pub sig: u8,
    /// The address of the faulting instruction.
    pub pc: u64,
    /// The guest address of the 272-byte arm64 `user_pt_regs` register block the vm wrote.
    pub regs: u64,
}

impl KernelState {
    /// Queues fault `sig` for thread `tid` with `si_code` `code` and `si_addr` `addr`, if a
    /// handler can take it: the signal is one a fault raises, it is caught, and the thread does
    /// not block it. Returns whether it was queued. Otherwise the default action applies, which
    /// the caller carries out; Linux does not defer a blocked fault either.
    pub fn queue_fault(&mut self, pid: i32, tid: i32, sig: u8, code: i32, addr: u64) -> bool {
        if !FAULT_SIGNALS.contains(&sig) || self.caught_mask(pid) & sig_bit(sig) == 0 {
            return false;
        }
        let budget = self.budget.clone();
        let Some(thread) = self.threads.get_mut(&tid).filter(|t| t.sig_blocked & sig_bit(sig) == 0) else {
            return false;
        };
        thread.sig_pending.push_fault(sig, code, addr, &budget);
        let _ = self.wake_thread(tid);
        true
    }

    /// Whether delivering `sig` to thread `tid` with stack pointer `sp` will switch onto an
    /// alternate signal stack (`SA_ONSTACK` with an enabled `sigaltstack` not currently in use).
    #[must_use]
    pub fn will_use_altstack(&self, pid: i32, tid: i32, sig: u8, sp: u64) -> bool {
        let act = self.signal_action(pid, sig);
        if (act.flags & SA_ONSTACK) == 0 {
            return false;
        }
        let Some(alt) = self.sig2.alt_stacks.get(&tid) else {
            return false;
        };
        if alt.ss_size == 0 {
            return false;
        }
        let on_alt = (alt.ss_flags & SS_AUTODISARM) == 0
            && sp > alt.ss_sp
            && sp.saturating_sub(alt.ss_sp) <= alt.ss_size;
        !on_alt
    }

    /// The `si_code` of fault `sig` of process `pid` at `addr`: for `SIGSEGV`, `SEGV_ACCERR`
    /// if a mapping covers `addr` and `SEGV_MAPERR` if none does.
    #[must_use]
    pub fn fault_code(&self, pid: i32, sig: u8, addr: u64) -> i32 {
        match sig {
            SIGILL => ILL_ILLOPC,
            SIGTRAP => TRAP_BRKPT,
            SIGBUS => BUS_ADRALN,
            _ if self.processes.get(&pid).is_some_and(|p| p.mm.vma_at(addr).is_some()) => SEGV_ACCERR,
            _ => SEGV_MAPERR,
        }
    }

    /// Raises fault `context.sig` at `addr` of AArch64 dynamic code for the handler of the
    /// active thread `tid` (`docs/abi.md` §12.8), with the registers in the block at
    /// `context.regs`. Returns whether a handler will take it; if so the next `SYS_sigdeliver`
    /// of the thread delivers it first.
    pub fn raise_code_fault(&mut self, pid: i32, tid: i32, context: FaultContext, addr: u64) -> bool {
        let code = self.fault_code(pid, context.sig, addr);
        if !self.queue_fault(pid, tid, context.sig, code, addr) {
            return false;
        }
        self.sig2.faults.insert(tid, context);
        true
    }

    /// Removes the fault context of `tid`, if `SYS_sigdeliver` has not taken it. A fault that
    /// is still here after the poll ran was never delivered, and its signal is dropped too.
    pub fn take_fault_context(&mut self, tid: i32) -> Option<FaultContext> {
        let context = self.sig2.faults.remove(&tid)?;
        if let Some(thread) = self.threads.get_mut(&tid) {
            thread.sig_pending.flush_mask(sig_bit(context.sig));
        }
        Some(context)
    }
}

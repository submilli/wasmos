//! Synchronous faults raised for a handler: the ones translated RISC-V code asks for with
//! `SYS_sigfault` (`docs/abi.md` §5.3, §16.6), and the ones of RV64 and AArch64 dynamic code,
//! whose registers the handler sees and may edit (§12.8, §12.9).

#![forbid(unsafe_code)]

use wasmos_abi::signal::{BUS_ADRALN, ILL_ILLOPC, SEGV_ACCERR, SEGV_MAPERR};

use super::{SIGBUS, SIGFPE, SIGILL, SIGSEGV, SIGTRAP, sig_bit};
use crate::mm::CodeArch;
use crate::state::KernelState;

/// The signals a fault of the program's own raises.
pub const FAULT_SIGNALS: [u8; 5] = [SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP];

/// A fault of dynamic code waiting to be delivered (`docs/abi.md` §12.8, §12.9). The next
/// `SYS_sigdeliver` of its thread takes `sig` before any other signal, and writes `pc` and
/// `regs` into the frame's `mcontext_t`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FaultContext {
    pub sig: u8,
    /// The address of the faulting instruction.
    pub pc: u64,
    /// The guest address of the register block the vm wrote: 256 bytes of riscv64 `__gregs`,
    /// or 272 of arm64 `user_pt_regs`.
    pub regs: u64,
    /// Whose registers they are, which decides the field of `mcontext_t` that names them.
    pub arch: CodeArch,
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

    /// The `si_code` of fault `sig` of process `pid` at `addr`: for `SIGSEGV`, `SEGV_ACCERR`
    /// if a mapping covers `addr` and `SEGV_MAPERR` if none does.
    #[must_use]
    pub fn fault_code(&self, pid: i32, sig: u8, addr: u64) -> i32 {
        match sig {
            SIGILL => ILL_ILLOPC,
            SIGBUS => BUS_ADRALN,
            _ if self.processes.get(&pid).is_some_and(|p| p.mm.vma_at(addr).is_some()) => SEGV_ACCERR,
            _ => SEGV_MAPERR,
        }
    }

    /// Raises fault `sig` at `addr` of RV64 code for the handler of the active thread `tid`
    /// (`docs/abi.md` §12.8), with the registers in the block at `regs`. Returns whether a
    /// handler will take it; if so the next `SYS_sigdeliver` of the thread delivers it first.
    pub fn raise_rv64_fault(&mut self, pid: i32, tid: i32, sig: u8, addr: u64, pc: u64, regs: u64) -> bool {
        self.raise_code_fault(pid, tid, FaultContext { sig, pc, regs, arch: CodeArch::Rv64 }, addr)
    }

    /// The same for a fault of the dynamic code `context` describes, of either instruction
    /// set (`docs/abi.md` §12.9).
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

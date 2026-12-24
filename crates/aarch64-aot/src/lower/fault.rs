//! Synchronous faults and traps raised for a signal handler (`docs/abi.md` §18.6).
//!
//! Memory faults in compiled code trap directly in the engine with the register file synced
//! before every access (`flow`), and the VM delivers the signal with exact registers and
//! restarts the thread through `__a64_fault_resume`. `brk` and illegal instructions raise
//! `SIGTRAP`/`SIGILL` via `SYS_sigfault` here, and native own code calls `fault_function`
//! for addresses outside the address space (`< PAGE_SIZE` or `>= 2^address_bits`).

use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::types::{I32, I64, I8};
use cranelift_codegen::ir::InstBuilder;
use wasmos_abi::signal::{ILL_ILLOPC, SEGV_MAPERR, SIGILL, SIGSEGV, SIGTRAP, TRAP_BRKPT};
use wasmtime_environ::WasmResult;
use wasmtime_internal_cranelift::ForeignCx;

use super::{Layout, Lower};
use crate::decode::{Inst, Op, RegSet};

impl Lower<'_, '_, '_, '_> {
    /// Raises `SIGTRAP` (`TRAP_BRKPT`) for `brk` or `SIGILL` (`ILL_ILLOPC`) for an undefined
    /// instruction, with `si_addr` and `pc` at the instruction (`docs/abi.md` §18.6). If a
    /// handler can take it, delivers the signal; otherwise ends the process with that signal.
    pub(super) fn trap_fault(&mut self, pc: u64, inst: &Inst, dirty: RegSet) -> WasmResult<()> {
        self.flush(dirty)?;
        let at = self.addr(pc);
        let is_brk = inst.op == Op::Brk;
        if let Some(sigfault) = self.layout.signals.sigfault {
            let (sig, code) = if is_brk { (SIGTRAP, TRAP_BRKPT) } else { (SIGILL, ILL_ILLOPC) };
            let signo = self.cx.builder.ins().iconst(I32, i64::from(sig));
            let si_code = self.cx.builder.ins().iconst(I32, i64::from(code));
            let handled = self.cx.call(sigfault, &[signo, si_code, at])?.and_then(|results| results.first().copied());
            let deliver = self.cx.builder.create_block();
            let unhandled = self.cx.builder.create_block();
            self.cx.builder.set_cold_block(deliver);
            self.cx.builder.set_cold_block(unhandled);
            match handled {
                Some(handled) => {
                    let handled = self.cx.builder.ins().icmp_imm_u(IntCC::Equal, handled, 1);
                    self.cx.builder.ins().brif(handled, deliver, &[], unhandled, &[]);
                }
                None => {
                    self.cx.builder.ins().jump(unhandled, &[]);
                }
            }
            self.cx.builder.switch_to_block(deliver);
            self.leave_to_signal(at)?;
            self.cx.builder.switch_to_block(unhandled);
        }
        self.cx.global_set(Layout::PC, at)?;
        if is_brk {
            let zero = self.iconst(0);
            let word = self.cx.builder.ins().iconst(I32, i64::from(inst.word));
            if self.cx.call(self.layout.exec_func, &[zero, word, at, zero])?.is_none() {
                return Ok(());
            }
        }
        self.cx.trap_unreachable();
        Ok(())
    }
}

/// With native code: what that code calls for an access whose base address is not one of
/// the process's, `(pc, address)`. The registers are in the register file, as at a fault
/// in compiled code, and what happens is the same: the handler's address comes back, or
/// the access is made and ends the process.
pub fn fault_function(cx: &mut ForeignCx<'_, '_, '_>, layout: &Layout) -> WasmResult<()> {
    let (pc, addr) = match *cx.params() {
        [pc, addr] => (pc, addr),
        _ => {
            cx.trap_unreachable();
            return Ok(());
        }
    };
    let deliver = cx.builder.create_block();
    let unhandled = cx.builder.create_block();
    let handled = match layout.signals.sigfault {
        Some(sigfault) => {
            let signo = cx.builder.ins().iconst(I32, i64::from(SIGSEGV));
            let code = cx.builder.ins().iconst(I32, i64::from(SEGV_MAPERR));
            cx.call(sigfault, &[signo, code, addr])?.and_then(|results| results.first().copied())
        }
        None => None,
    };
    match handled {
        Some(handled) => {
            let handled = cx.builder.ins().icmp_imm_u(IntCC::Equal, handled, 1);
            cx.builder.ins().brif(handled, deliver, &[], unhandled, &[]);
        }
        None => {
            cx.builder.ins().jump(unhandled, &[]);
        }
    }
    cx.builder.switch_to_block(deliver);
    cx.return_call(layout.signals.deliver_func, &[pc])?;
    cx.builder.switch_to_block(unhandled);
    if let Some((address, flags)) = cx.heap_addr(Layout::MEMORY, addr, 0, 1) {
        cx.builder.ins().load(I8, flags, address, 0);
    }
    cx.trap_unreachable();
    cx.builder.seal_all_blocks();
    Ok(())
}

/// With native code: what that code calls for `brk` or an illegal instruction, `(pc, word)`,
/// where `word` is the 32-bit `brk` encoding or 0 for an illegal instruction. If a handler
/// takes the signal its address comes back; otherwise the process ends with `SIGTRAP` or
/// `SIGILL`.
pub fn trap_function(cx: &mut ForeignCx<'_, '_, '_>, layout: &Layout) -> WasmResult<()> {
    let (pc, brk_word) = match *cx.params() {
        [pc, brk_word] => (pc, brk_word),
        _ => {
            cx.trap_unreachable();
            return Ok(());
        }
    };
    let is_brk = cx.builder.ins().icmp_imm_u(IntCC::NotEqual, brk_word, 0);
    let deliver = cx.builder.create_block();
    let unhandled = cx.builder.create_block();
    let handled = match layout.signals.sigfault {
        Some(sigfault) => {
            let sig_trap = cx.builder.ins().iconst(I32, i64::from(SIGTRAP));
            let sig_ill = cx.builder.ins().iconst(I32, i64::from(SIGILL));
            let signo = cx.builder.ins().select(is_brk, sig_trap, sig_ill);
            let code_trap = cx.builder.ins().iconst(I32, i64::from(TRAP_BRKPT));
            let code_ill = cx.builder.ins().iconst(I32, i64::from(ILL_ILLOPC));
            let code = cx.builder.ins().select(is_brk, code_trap, code_ill);
            cx.call(sigfault, &[signo, code, pc])?.and_then(|results| results.first().copied())
        }
        None => None,
    };
    match handled {
        Some(handled) => {
            let handled = cx.builder.ins().icmp_imm_u(IntCC::Equal, handled, 1);
            cx.builder.ins().brif(handled, deliver, &[], unhandled, &[]);
        }
        None => {
            cx.builder.ins().jump(unhandled, &[]);
        }
    }
    cx.builder.switch_to_block(deliver);
    cx.return_call(layout.signals.deliver_func, &[pc])?;
    cx.builder.switch_to_block(unhandled);
    cx.global_set(Layout::PC, pc)?;
    let brk_block = cx.builder.create_block();
    let ill_block = cx.builder.create_block();
    cx.builder.ins().brif(is_brk, brk_block, &[], ill_block, &[]);
    cx.builder.switch_to_block(brk_block);
    let zero = cx.builder.ins().iconst(I64, 0);
    let word = cx.builder.ins().ireduce(I32, brk_word);
    if cx.call(layout.exec_func, &[zero, word, pc, zero])?.is_some() {
        cx.trap_unreachable();
    }
    cx.builder.switch_to_block(ill_block);
    cx.trap_unreachable();
    cx.builder.seal_all_blocks();
    Ok(())
}

/// `__a64_resume(pc) -> pc`: steps translated code starting at `pc` on the reference executor
/// (`submilli.__a64_resume`) until it reaches a block start, an `svc`, or raises a signal
/// for a handler (`docs/abi.md` §18.6).
///
/// Every normal return address is 4-byte aligned, so the low two bits carry host outcomes:
/// - bit 0 (`1`): a signal was queued for `a64.pc` -> tail-call `__a64_signal`.
/// - bit 1 (`2`): an `svc` was reached at `a64.pc` -> tail-call `__a64_svc`.
pub fn resume_function(cx: &mut ForeignCx<'_, '_, '_>, layout: &Layout) -> WasmResult<()> {
    let Some(&pc) = cx.params().first() else {
        cx.trap_unreachable();
        return Ok(());
    };
    let Some(resumed) = cx.call(layout.resume_import, &[pc])?.and_then(|results| results.first().copied()) else {
        return Ok(());
    };
    let deliver_flag = cx.builder.ins().band_imm_s(resumed, 1);
    let deliver = cx.builder.create_block();
    let not_signal = cx.builder.create_block();
    cx.builder.set_cold_block(deliver);
    cx.builder.ins().brif(deliver_flag, deliver, &[], not_signal, &[]);
    cx.builder.switch_to_block(deliver);
    let at = cx.global_get(Layout::PC)?;
    cx.return_call(layout.signals.deliver_func, &[at])?;

    cx.builder.switch_to_block(not_signal);
    let syscall_flag = cx.builder.ins().band_imm_s(resumed, 2);
    let syscall = cx.builder.create_block();
    let cont = cx.builder.create_block();
    cx.builder.set_cold_block(syscall);
    cx.builder.ins().brif(syscall_flag, syscall, &[], cont, &[]);
    cx.builder.switch_to_block(syscall);
    let unused = cx.builder.ins().iconst(I64, 0);
    cx.return_call(layout.svc_func, &[unused])?;

    cx.builder.switch_to_block(cont);
    cx.return_(&[resumed]);
    cx.builder.seal_all_blocks();
    Ok(())
}

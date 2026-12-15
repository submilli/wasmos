//! A load or store through a null pointer, raised as a `SIGSEGV` a handler can take
//! (`docs/abi.md` §18.6).
//!
//! Any other fault is a trap, and the process ends with the signal's default action: at a
//! trap the registers this function holds as SSA values are lost. A null pointer is the one
//! fault a program commonly recovers from. The Go runtime relies on it: its compiler leaves
//! out the check of a pointer it will load from at a small offset, and its `SIGSEGV`
//! handler turns the fault into a panic. So every access through a base register that can
//! be null is preceded by a test for the null page, whose cold side stores the registers
//! and enters the handler as a signal that arrived at the faulting instruction would.
//!
//! There is an access like this every few instructions, so what each one costs is most of
//! what the test costs. A site has the test and the stores of the registers it changed,
//! which differ from site to site. The rest, asking the kernel and leaving for the handler,
//! is one block per function that every site jumps to with its address and `pc`.
//!
//! And a register is tested once in a block: at the first access through its value. A null
//! pointer faults there, whatever the offset. What a later access through the same value
//! misses is a pointer within an offset's reach of the end of the null page, where one
//! offset falls in the page and another does not: no pointer a program dereferences, and its fault ends the process.

use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::types::{I32, I64, I8};
use cranelift_codegen::ir::{self, InstBuilder};
use wasmos_abi::signal::{ILL_ILLOPC, SEGV_MAPERR, SIGILL, SIGSEGV, SIGTRAP, TRAP_BRKPT};
use wasmos_abi::PAGE_SIZE;
use wasmtime_environ::WasmResult;
use wasmtime_internal_cranelift::ForeignCx;

use super::{Layout, Lower};
use crate::decode::{xbit, Inst, Op, Reg, RegSet};
use crate::flow::NEVER_NULL;

impl Lower<'_, '_, '_, '_> {
    /// Before an access to `index + offset`, an address made from the value of register
    /// `base`: if that is in the null page and a handler will take
    /// the `SIGSEGV`, enter the handler with `pc` at the instruction being lowered. Otherwise
    /// the access is made anyway and its fault ends the process, with a crash report. With
    /// `Lower::sync` (`flow`), the dirty registers are stored here on the normal path first.
    pub(super) fn null_check(&mut self, base: Reg, index: ir::Value, offset: u32) -> WasmResult<()> {
        // The same test as `flow::Node`'s, which decided what the site stores.
        if self.layout.signals.sigfault.is_none() || (NEVER_NULL | self.checked) & xbit(base) != 0 {
            return Ok(());
        }
        self.checked |= xbit(base);
        if self.sync {
            self.flush(self.dirty)?;
            self.dirty = 0;
        }
        let addr = if offset == 0 { index } else { self.cx.builder.ins().iadd_imm_s(index, i64::from(offset)) };
        let null = self.cx.builder.ins().icmp_imm_u(IntCC::UnsignedLessThan, addr, PAGE_SIZE as i64);
        let site = self.cx.builder.create_block();
        let access = self.cx.builder.create_block();
        self.cx.builder.set_cold_block(site);
        self.cx.builder.ins().brif(null, site, &[], access, &[]);

        // The registers this instruction reads still hold what they held before it, so the
        // stored registers describe the state the fault interrupted.
        self.cx.builder.switch_to_block(site);
        self.flush(self.dirty)?;
        let pc = self.addr(self.at);
        let fault = self.fault_block();
        self.cx.builder.ins().jump(fault, &[pc.into(), addr.into()]);

        self.cx.builder.switch_to_block(access);
        Ok(())
    }

    /// The function's shared fault block, `(pc, addr)`, created on first use and filled in
    /// by `fault_exit` once the function's own blocks are.
    fn fault_block(&mut self) -> ir::Block {
        if let Some(block) = self.fault {
            return block;
        }
        let block = self.cx.builder.create_block();
        self.cx.builder.set_cold_block(block);
        self.cx.builder.append_block_param(block, I64);
        self.cx.builder.append_block_param(block, I64);
        self.fault = Some(block);
        block
    }

    /// Fills in the fault block, if any site uses it. The register file is up to date on
    /// every path to it. A handler may redirect `pc` anywhere, advance past the faulting
    /// instruction, or return to it: an address inside a block is stepped by
    /// [`resume_function`] until a block start (`docs/abi.md` §18.6).
    pub(super) fn fault_exit(&mut self) -> WasmResult<()> {
        let (Some(block), Some(sigfault)) = (self.fault, self.layout.signals.sigfault) else {
            return Ok(());
        };
        self.cx.builder.switch_to_block(block);
        let (pc, addr) = match *self.cx.builder.block_params(block) {
            [pc, addr] => (pc, addr),
            _ => {
                self.cx.trap_unreachable();
                return Ok(());
            }
        };
        let signo = self.cx.builder.ins().iconst(I32, i64::from(SIGSEGV));
        let code = self.cx.builder.ins().iconst(I32, i64::from(SEGV_MAPERR));
        let handled = self.cx.call(sigfault, &[signo, code, addr])?.and_then(|results| results.first().copied());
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
        self.leave_to_signal(pc)?;

        // No handler: make the access, which faults as the guest's own would have.
        self.cx.builder.switch_to_block(unhandled);
        if let Some((address, flags)) = self.cx.heap_addr(Layout::MEMORY, addr, 0, 1) {
            self.cx.builder.ins().load(I8, flags, address, 0);
        }
        self.cx.trap_unreachable();
        Ok(())
    }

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

/// `__a64_resume(pc) -> pc`: steps translated code starting at a mid-block address `pc` on
/// the reference executor (`submilli.__a64_resume`) until it reaches a block start or raises
/// a signal for a handler (`docs/abi.md` §18.6).
///
/// The host import returns a 4-byte-aligned address to continue at, or a value with bit 0
/// set after writing the interrupted `pc` to `Layout::PC` and queuing a signal, in which
/// case this function delivers the signal through `__a64_signal`.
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
    let cont = cx.builder.create_block();
    cx.builder.set_cold_block(deliver);
    cx.builder.ins().brif(deliver_flag, deliver, &[], cont, &[]);
    cx.builder.switch_to_block(deliver);
    let at = cx.global_get(Layout::PC)?;
    cx.return_call(layout.signals.deliver_func, &[at])?;
    cx.builder.switch_to_block(cont);
    cx.return_(&[resumed]);
    cx.builder.seal_all_blocks();
    Ok(())
}

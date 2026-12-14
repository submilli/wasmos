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
use wasmos_abi::signal::SIGSEGV;
use wasmos_abi::PAGE_SIZE;
use wasmtime_environ::WasmResult;
use wasmtime_internal_cranelift::ForeignCx;

use super::{Layout, Lower};
use crate::decode::{xbit, Reg};
use crate::flow::NEVER_NULL;

/// `si_code` of a fault at an address no mapping covers.
const SEGV_MAPERR: i64 = 1;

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
    /// every path to it. A handler is expected to leave the frame for somewhere else (the Go
    /// runtime's `sigpanic`, a `siglongjmp`): the faulting instruction is usually inside a
    /// block, where guest code cannot be entered, so returning to it ends the process
    /// (`docs/abi.md` §18.6).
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
        let code = self.cx.builder.ins().iconst(I32, SEGV_MAPERR);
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
            let code = cx.builder.ins().iconst(I32, SEGV_MAPERR);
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

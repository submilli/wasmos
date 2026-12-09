//! How a block ends: branches, jumps, calls, returns and traps.

use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::{InstBuilder, MemFlagsData, Value};
use wasmtime_environ::WasmResult;

use super::{indirect, Layout, Lower};
use crate::decode::{Inst, Op, RegSet};
use crate::flow::Flow;
use crate::program::Term;

impl Lower<'_, '_, '_, '_> {
    /// Continues at the constant address `target`: a jump inside the function, a tail call
    /// outside it.
    pub(super) fn goto(&mut self, target: u64, dirty: RegSet) -> WasmResult<()> {
        match self.ir_blocks.get(&target) {
            Some(&(_, block)) => {
                self.cx.builder.ins().jump(block, &[]);
                Ok(())
            }
            None => self.leave_to(target, dirty),
        }
    }

    /// Function index and argument for a direct transfer to `target`.
    fn direct_callee(&self, target: u64) -> u32 {
        match self.prog.and_then(|prog| prog.function_containing(target)) {
            Some(index) => self.layout.first_guest_func.saturating_add(index as u32),
            None => self.layout.unknown_func,
        }
    }

    fn leave_to(&mut self, target: u64, dirty: RegSet) -> WasmResult<()> {
        self.flush(dirty)?;
        if self.hart.is_some() {
            let pc = self.iconst(target);
            self.exit(pc);
            return Ok(());
        }
        let callee = self.direct_callee(target);
        let pc = self.addr(target);
        self.cx.return_call(callee, &[pc])
    }

    /// The target of a `jalr`: `(rs1 + imm) & !1`.
    fn jalr_target(&mut self, inst: &Inst) -> Value {
        let base = self.x(inst.rs1);
        let imm = self.iconst(inst.imm as u64);
        let sum = self.cx.builder.ins().iadd(base, imm);
        let mask = self.iconst(!1);
        self.cx.builder.ins().band(sum, mask)
    }

    pub(super) fn terminator(&mut self, pc: u64, inst: &Inst, term: Term, dirty: RegSet, flow: &Flow) -> WasmResult<()> {
        let next = pc.wrapping_add(u64::from(inst.len));
        if self.hart.is_some() {
            match term {
                Term::Ret => return self.region_jalr(pc, inst, true, dirty),
                Term::Call { .. } | Term::IndirectJump { .. } => return self.region_jalr(pc, inst, false, dirty),
                // A region ends before these (`region::translates`). Were one here, the
                // interpreter would run it.
                Term::Ecall { .. } | Term::Trap => return self.leave_to(pc, dirty),
                Term::Fall { .. } | Term::Branch { .. } | Term::Jump { .. } => {}
            }
        }
        match term {
            Term::Fall { next } => self.goto(next, dirty),
            Term::Branch { taken, fall } => {
                let cc = match inst.op {
                    Op::Beq => IntCC::Equal,
                    Op::Bne => IntCC::NotEqual,
                    Op::Blt => IntCC::SignedLessThan,
                    Op::Bge => IntCC::SignedGreaterThanOrEqual,
                    Op::Bltu => IntCC::UnsignedLessThan,
                    _ => IntCC::UnsignedGreaterThanOrEqual,
                };
                let (a, b) = (self.x(inst.rs1), self.x(inst.rs2));
                let cond = self.cx.builder.ins().icmp(cc, a, b);
                let mut stubs = Vec::new();
                let mut edge = |this: &mut Self, target: u64| match this.ir_blocks.get(&target) {
                    Some(&(_, block)) => block,
                    None => {
                        let stub = this.cx.builder.create_block();
                        stubs.push((stub, target));
                        stub
                    }
                };
                let then_block = edge(self, taken);
                let else_block = edge(self, fall);
                self.cx.builder.ins().brif(cond, then_block, &[], else_block, &[]);
                for (stub, target) in stubs {
                    self.cx.builder.switch_to_block(stub);
                    self.leave_to(target, dirty)?;
                }
                Ok(())
            }
            Term::Jump { target, link } => {
                let ret = self.addr(next);
                self.set_x(link, ret);
                self.goto(target, dirty)
            }
            Term::Call { target, ret } => {
                let callee_pc = match target {
                    Some(target) => self.addr(target),
                    None => self.jalr_target(inst),
                };
                let ret_value = self.addr(ret);
                self.set_x(inst.rd, ret_value);
                self.flush(dirty)?;
                let results = match target {
                    Some(target) => self.cx.call(self.direct_callee(target), &[callee_pc])?,
                    None => indirect::call_at(self.cx, self.layout, self.bias, callee_pc)?,
                };
                // `None`: the call was lowered to a trap, which ended the block.
                let Some(&resumed_at) = results.as_ref().and_then(|results| results.first()) else { return Ok(()) };
                self.drop_reservation()?;
                let Some(&(ret_index, ret_block)) = self.ir_blocks.get(&ret) else {
                    self.exit(resumed_at);
                    return Ok(());
                };
                let expected = self.addr(ret);
                let returned_here = self.cx.builder.ins().icmp(IntCC::Equal, resumed_at, expected);
                let resume = self.cx.builder.create_block();
                let elsewhere = self.cx.builder.create_block();
                self.cx.builder.set_cold_block(elsewhere);
                self.cx.builder.ins().brif(returned_here, resume, &[], elsewhere, &[]);
                self.cx.builder.switch_to_block(elsewhere);
                self.exit(resumed_at);
                self.cx.builder.switch_to_block(resume);
                self.reload(flow.live_in(ret_index))?;
                self.cx.builder.ins().jump(ret_block, &[]);
                Ok(())
            }
            Term::Ret => {
                let target = self.jalr_target(inst);
                self.flush(dirty)?;
                self.exit(target);
                Ok(())
            }
            Term::IndirectJump { link } => {
                let target = self.jalr_target(inst);
                let ret = self.addr(next);
                self.set_x(link, ret);
                // Inside this function it is a jump table or a computed goto; outside it is a
                // tail call through a function pointer.
                let start = self.addr(self.func.start);
                let offset = self.cx.builder.ins().isub(target, start);
                let size = self.iconst(self.func.end.saturating_sub(self.func.start));
                let inside = self.cx.builder.ins().icmp(IntCC::UnsignedLessThan, offset, size);
                let local = self.cx.builder.create_block();
                let outside = self.cx.builder.create_block();
                // Stored on both paths: see `flow` for why the local one does it too.
                self.flush(dirty)?;
                self.cx.builder.ins().brif(inside, local, &[], outside, &[]);
                self.cx.builder.switch_to_block(local);
                self.cx.builder.def_var(self.dispatch_pc, target);
                self.cx.builder.ins().jump(self.dispatch, &[]);
                self.cx.builder.switch_to_block(outside);
                indirect::jump_at(self.cx, self.layout, self.bias, target)
            }
            Term::Ecall { next } => self.ecall(pc, next, dirty),
            Term::Trap => {
                self.flush(dirty)?;
                let at = self.addr(pc);
                self.cx.global_set(Layout::PC, at)?;
                self.cx.trap_unreachable();
                Ok(())
            }
        }
    }

    /// Native address and access flags for `size` bytes at guest address `x[rs1] + imm`.
    ///
    /// A non-negative displacement is passed to the bounds check as a static offset, so one
    /// check on the base register covers every field reached from it. The only difference
    /// from RISC-V is an address that wraps past 2^64, which traps here instead of wrapping.
    ///
    /// A null pointer has been checked for already (`fault`), so that a handler can take the
    /// fault.
    pub(super) fn mem(&mut self, rs1: u8, imm: i64, size: u8) -> WasmResult<(Value, MemFlagsData)> {
        let base = self.x(rs1);
        let (index, offset) = match u32::try_from(imm) {
            Ok(offset) => (base, offset),
            Err(_) => {
                let disp = self.iconst(imm as u64);
                (self.cx.builder.ins().iadd(base, disp), 0)
            }
        };
        Ok(match self.cx.heap_addr(Layout::MEMORY, index, offset, size) {
            Some(access) => access,
            None => {
                // Statically out of bounds: a trap ended the block. What follows is dead.
                let dead = self.cx.builder.create_block();
                self.cx.builder.switch_to_block(dead);
                (self.iconst(0), MemFlagsData::new())
            }
        })
    }
}

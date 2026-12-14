//! How a block ends: branches, jumps, calls, returns and traps.

use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::{InstBuilder, Value};
use wasmtime_environ::WasmResult;

use super::{indirect, Layout, Lower};
use crate::decode::{Inst, Op, RegSet, LR};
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

    /// Function index for a direct transfer to `target`.
    fn direct_callee(&self, target: u64) -> u32 {
        if let Some(native) = self.layout.native {
            return native.enter();
        }
        match self.prog.and_then(|prog| prog.function_containing(target)) {
            Some(index) => self.layout.first_guest_func.saturating_add(index as u32),
            None => self.layout.unknown_func,
        }
    }

    fn leave_to(&mut self, target: u64, dirty: RegSet) -> WasmResult<()> {
        self.flush(dirty)?;
        if self.hart.is_some() {
            // A region goes on wherever the table of regions says (`region`).
            let pc = self.iconst(target);
            self.exit(pc);
            return Ok(());
        }
        let callee = self.direct_callee(target);
        let pc = self.addr(target);
        self.cx.return_call(callee, &[pc])
    }

    /// Whether the conditional branch `inst` is taken: a value that is zero if not.
    fn taken(&mut self, inst: &Inst) -> Value {
        match inst.op {
            Op::Bcond => self.cond(inst.cond),
            Op::Cbz | Op::Cbnz => {
                let value = self.r(inst.rd, inst.sf);
                let cc = if inst.op == Op::Cbz { IntCC::Equal } else { IntCC::NotEqual };
                self.cx.builder.ins().icmp_imm_s(cc, value, 0)
            }
            _ => {
                let value = self.x(inst.rd);
                let bit = self.cx.builder.ins().band_imm_s(value, 1_i64.wrapping_shl(inst.amount.into()));
                let cc = if inst.op == Op::Tbz { IntCC::Equal } else { IntCC::NotEqual };
                self.cx.builder.ins().icmp_imm_s(cc, bit, 0)
            }
        }
    }

    pub(super) fn terminator(&mut self, pc: u64, inst: &Inst, term: Term, dirty: RegSet, flow: &Flow) -> WasmResult<()> {
        if self.hart.is_some() {
            match term {
                Term::Ret | Term::IndirectJump | Term::Call { target: None, .. } => {
                    return self.region_leave(pc, inst, term, dirty);
                }
                // A region ends before these (`region::translates`, `region::term`). Were
                // one here, the interpreter would run it.
                Term::Svc { .. } | Term::Trap | Term::Call { target: Some(_), .. } => return self.leave_to(pc, dirty),
                // A `bl`: a jump that also writes the link register.
                Term::Jump { .. } if inst.op == Op::Bl => {
                    let link = self.iconst(pc.wrapping_add(crate::decode::INST_BYTES));
                    self.set_x(LR, link);
                }
                Term::Fall { .. } | Term::Branch { .. } | Term::Jump { .. } => {}
            }
        }
        match term {
            Term::Fall { next } => self.goto(next, dirty),
            Term::Branch { taken, fall } => {
                let cond = self.taken(inst);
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
            Term::Jump { target } => self.goto(target, dirty),
            Term::Call { target, ret } => {
                let callee_pc = match target {
                    Some(target) => self.addr(target),
                    None => self.x(inst.rn),
                };
                let ret_value = self.addr(ret);
                self.set_x(LR, ret_value);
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
                // An instruction is at a multiple of four. Dropping the low bits keeps the
                // value that stands for the `fork` unwind (`UNWOUND`) from being one a
                // program can return to.
                let target = self.x(inst.rn);
                let target = self.cx.builder.ins().band_imm_s(target, !3);
                self.flush(dirty)?;
                self.exit(target);
                Ok(())
            }
            Term::IndirectJump => {
                let target = self.x(inst.rn);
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
            Term::Svc { next } => self.svc(pc, next, dirty),
            Term::Trap => {
                self.flush(dirty)?;
                let at = self.addr(pc);
                self.cx.global_set(Layout::PC, at)?;
                self.cx.trap_unreachable();
                Ok(())
            }
        }
    }
}

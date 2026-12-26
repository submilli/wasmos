//! How a block ends.
//!
//! The code has a calling convention of its own. A guest `bl` is the host's `bl` and a
//! guest `ret` the host's `ret`, so the processor predicts returns as it does for the
//! program run natively. What a function gives back is two registers:
//!
//! - `t0`: the guest address execution goes on at;
//! - `t1`: zero only if that is the address the caller put in the guest's link register.
//!
//! A caller that gets a `t1` that is not zero does not go on: it returns the same `t0` to
//! its own caller, and so on down to the engine's loop, which enters the code again at that
//! address (`longjmp`, a goroutine switch). A function knows what its caller expects because
//! it was in the link register when it was entered: a function that calls keeps that on the
//! host stack beside the host's return address (it has a **frame**), and one that neither
//! calls nor writes the link register still has it there.
//!
//! So code is of two kinds, and every transfer between them keeps what each relies on: code
//! with a frame has its record on top of the host stack, code without one has the host's
//! return address in `x30`.

use wasmos_aarch64::encode::asm;

use super::buffer::{Helper, Label};
use super::emit::{Emit, Stub, Target};
use super::slot;
use super::stats::Skip;
use crate::decode::{Inst, Op, INST_BYTES, LR};
use crate::program::Term;

impl Emit<'_> {
    pub(super) fn terminator(&mut self, pc: u64, inst: &Inst, term: Term, following: Option<u64>) -> Result<(), Skip> {
        self.at = pc;
        self.code.at(Some(pc));
        match term {
            Term::Fall { next } => self.fall(next, following),
            Term::Jump { target } => {
                self.goto(target);
                Ok(())
            }
            Term::Branch { taken, fall } => {
                self.branch(inst, taken)?;
                self.fall(fall, following)
            }
            Term::Call { target, ret } => {
                self.call(inst, target, ret)?;
                self.fall(ret, following)
            }
            Term::Ret => self.ret(inst),
            Term::IndirectJump => self.indirect_jump(inst),
            Term::Svc { next } => {
                self.svc(pc);
                self.fall(next, following)
            }
            // `block`'s.
            Term::Trap => Err(Skip::Control),
        }
    }

    /// The `svc` at `pc`: the kernel is asked by a function compiled code has for it, which
    /// says where the program goes on. That is after the instruction, unless a handler
    /// runs first or the call was one that does not come back here.
    fn svc(&mut self, pc: u64) {
        let (t0, t1) = (self.regs.t0, self.regs.t1);
        let at = self.code.label();
        self.mov(t0, pc);
        self.helper(Helper::Syscall);
        self.mov(t1, pc.wrapping_add(INST_BYTES));
        self.code.emit(asm::eor_reg(t1, t1, t0));
        self.jump_if_not_zero(t1, at);
        self.later(Stub::Away { at });
    }

    /// Goes on at `next`: nothing to do if that is the block that follows.
    pub(super) fn fall(&mut self, next: u64, following: Option<u64>) -> Result<(), Skip> {
        if following == Some(next) {
            self.cross(next);
        } else {
            self.goto(next);
        }
        Ok(())
    }

    /// Local target label for `target`: jumps to `H_inner` (skipping `H_precheck`) when
    /// `self.f.block_start -> target` is an intra-loop backedge to a hoisted loop header.
    fn local_label(&self, target: u64, body: Label) -> Label {
        let is_back = self
            .checked_loops
            .get(self.f.index)
            .is_some_and(|c| c.is_backedge(self.f.block_start, target));
        if is_back {
            self.f.inner_labels.get(&target).copied().unwrap_or(body)
        } else {
            body
        }
    }

    /// Continues at the constant address `target`, in this function or not.
    pub(super) fn goto(&mut self, target: u64) {
        let (t0, t1) = (self.regs.t0, self.regs.t1);
        match (self.target(target), self.f.framed) {
            (Target::Local(body), _) if self.region_of(target) == self.f.region => {
                self.code.b(self.local_label(target, body));
            }
            // Into another region, or out of this one.
            (Target::Local(body), _) => {
                self.give_back();
                self.code.b(self.outer_label(target).unwrap_or(body));
            }
            // Code with a frame goes on in this one's: the record says what is true of
            // whoever returns.
            (Target::Other { body, framed: true, .. }, true) | (Target::Other { body, framed: false, .. }, false) => {
                self.give_back();
                self.code.b(body);
            }
            // A tail call, if the link register is what it was on entry. Otherwise what is
            // jumped to returns here first, and this function's own return says the rest.
            (Target::Other { body, framed: false, .. }, true) => {
                let at = self.code.label();
                self.code.emit(asm::ldr(t1, asm::SP, 8));
                let link = self.regs.link();
                self.code.emit(asm::eor_reg(t1, t1, link));
                self.jump_if_not_zero(t1, at);
                self.code.emit(asm::ldp(asm::Index::Post, 30, t1, asm::SP, 16));
                self.give_back();
                self.code.b(body);
                self.later(Stub::Nested { at, to: Some(body) });
            }
            (Target::Other { entry: Some(entry), .. }, false) => {
                self.give_back();
                self.code.b(entry);
            }
            (Target::Other { body, .. }, false) => {
                let full = self.code.label();
                self.push_record(full);
                self.give_back();
                self.code.b(body);
                self.later(Stub::Overflow { at: full, pc: target });
            }
            (Target::Nowhere, _) => {
                self.mov(t0, target);
                self.give_back();
                self.code.b(self.f.leave);
            }
        }
    }

    /// The conditional branch `inst`, to `taken`.
    fn branch(&mut self, inst: &Inst, taken: u64) -> Result<(), Skip> {
        let to = match self.target(taken) {
            Target::Local(body) if self.region_of(taken) == self.f.region => self.local_label(taken, body),
            _ => {
                let at = self.code.label();
                self.later(Stub::Goto { at, target: taken });
                at
            }
        };
        let t0 = self.regs.t0;
        // The long form: the condition turned round, over a jump.
        let past = self.code.label();
        match inst.op {
            // `al` and `nv` always hold.
            Op::Bcond if inst.cond & 0xe == 0xe => self.code.b(to),
            Op::Bcond if self.f.near => self.code.b_cond(inst.cond, to),
            Op::Bcond => {
                self.code.b_cond(inst.cond ^ 1, past);
                self.code.b(to);
            }
            Op::Cbz | Op::Cbnz => {
                let nonzero = inst.op == Op::Cbnz;
                let reg = self.read(inst.rd, t0);
                if self.f.near {
                    self.code.cbz(nonzero, inst.sf, reg, to);
                } else {
                    self.code.cbz(!nonzero, inst.sf, reg, past);
                    self.code.b(to);
                }
            }
            Op::Tbz | Op::Tbnz => {
                let nonzero = inst.op == Op::Tbnz;
                let reg = self.read(inst.rd, t0);
                if self.f.very_near {
                    self.code.tbz(nonzero, reg, inst.amount, to);
                } else {
                    self.code.tbz(!nonzero, reg, inst.amount, past);
                    self.code.b(to);
                }
            }
            _ => return Err(Skip::Control),
        }
        self.code.bind(past);
        Ok(())
    }

    /// `bl` and `blr`. What follows is the block at `ret`, which is where the callee's
    /// `ret` comes back to when it returns where it was called from.
    fn call(&mut self, inst: &Inst, target: Option<u64>, ret: u64) -> Result<(), Skip> {
        let (t0, t1) = (self.regs.t0, self.regs.t1);
        if !self.f.framed {
            return Err(Skip::Control);
        }
        match target {
            Some(target) => {
                self.set(LR, ret, t0);
                let to = match self.target(target) {
                    Target::Other { entry: Some(entry), .. } => entry,
                    // Its own start: the first block's label is past the prologue.
                    Target::Local(_) if target == self.f.start => self.f.entry,
                    _ => {
                        self.mov(t0, target);
                        self.shared.call_out
                    }
                };
                self.give_back();
                self.code.bl(to);
            }
            None => {
                let (range, mid, back) = (self.code.label(), self.code.label(), self.code.label());
                let home = self.f.span;
                let (base, label, bits) = self.spans.get(home).map(|s| (s.base, s.label, s.bits)).ok_or(Skip::Control)?;
                // Read callee before `set(LR, ret)`: only `blr x30` needs an upfront save to
                // `slot::ARG` because `set(LR, ret)` overwrites guest `LR`; all other registers
                // (host- or frame-resident) remain intact for cold `CallMid`/`CallMiss` stubs.
                let mut callee = self.read(inst.rn, t0);
                if inst.rn == LR {
                    self.code.emit(asm::stur(callee, 29, slot::offset(slot::ARG)));
                    if callee != t0 {
                        self.code.emit(asm::mov_reg(t0, callee));
                        callee = t0;
                    }
                }
                self.set(LR, ret, t1);
                self.lookup_data(callee, base, label, bits, range).ok_or(Skip::Control)?;
                self.jump_if_bit0(mid);
                self.code.emit(asm::add_reg(t0, t1, t0));
                self.give_back();
                self.code.emit(asm::blr(t0));
                self.code.bind(back);
                self.later(Stub::CallMiss { range, guest_rn: inst.rn, back });
                self.later(Stub::CallMid { at: mid, guest_rn: inst.rn, back });
            }
        }
        self.jump_if_not_zero(t1, self.f.exit);
        self.borrow();
        Ok(())
    }

    /// `tbnz t0, #0`, wherever `to` is in the function.
    fn jump_if_bit0(&mut self, to: Label) {
        let t0 = self.regs.t0;
        if self.f.very_near {
            self.code.tbz(true, t0, 0, to);
        } else {
            let past = self.code.label();
            self.code.tbz(false, t0, 0, past);
            self.code.b(to);
            self.code.bind(past);
        }
    }

    /// `ret`: the address without its low bits, as compiled code returns it
    /// (`lower::control`), and whether it is what the caller expects.
    fn ret(&mut self, inst: &Inst) -> Result<(), Skip> {
        let (t0, t1) = (self.regs.t0, self.regs.t1);
        if !self.f.framed && inst.rn == LR {
            let link = self.regs.link();
            self.code.emit(asm::and_imm(t0, link, !3).ok_or(Skip::Rewrite)?);
            self.code.emit(asm::mov_reg(t1, asm::ZR));
            self.give_back();
            self.code.emit(asm::RET);
            return Ok(());
        }
        let to = self.read(inst.rn, t0);
        self.code.emit(asm::and_imm(t0, to, !3).ok_or(Skip::Rewrite)?);
        if self.f.framed {
            self.code.emit(asm::ldp(asm::Index::Post, 30, t1, asm::SP, 16));
        } else {
            // Without a frame the link register is still what the caller put there.
            let link = self.regs.link();
            self.code.emit(asm::mov_reg(t1, link));
        }
        self.code.emit(asm::eor_reg(t1, t1, t0));
        self.give_back();
        self.code.emit(asm::RET);
        Ok(())
    }

    /// `br`: a jump table, a computed `goto`, or a tail call through a pointer.
    fn indirect_jump(&mut self, inst: &Inst) -> Result<(), Skip> {
        let (t0, t1) = (self.regs.t0, self.regs.t1);
        let range = self.code.label();
        let to = self.read(inst.rn, t0);
        if let Some(lt) = self.local_tables.get(self.f.index).cloned().flatten() {
            let prechecks = self
                .checked_loops
                .get(self.f.index)
                .and_then(|c| c.dispatch.as_ref())
                .filter(|spec| self.f.block_start == spec.entry_pc && !spec.prechecks.is_empty())
                .map(|spec| spec.prechecks.clone());
            let src = if let Some(prechecks) = prechecks {
                if to != t0 {
                    self.code.emit(asm::mov_reg(t0, to));
                }
                let bail = self.code.label();
                let bits = self.host.address_bits as u8;
                for check in prechecks {
                    if let super::checked::Precheck::Base { reg, neg } = check {
                        let r = self.read(reg, t1);
                        let r = if neg > 0 {
                            self.code.emit(asm::sub_imm(t1, r, neg, false));
                            t1
                        } else {
                            r
                        };
                        self.code.emit(asm::lsr(t1, r, bits));
                        self.jump_if_not_zero(t1, bail);
                    }
                }
                self.later(Stub::BailDispatch { at: bail });
                t0
            } else {
                to
            };
            if lt.br_reg.is_none() {
                self.code.emit(asm::stur(src, 29, slot::offset(slot::ARG)));
            }
            self.lookup_data(src, lt.base, lt.label, lt.bits, range).ok_or(Skip::Control)?;
            self.code.emit(asm::add_reg(t0, t1, t0));
            if self.f.framed {
                self.code.emit(asm::sub_imm(t0, t0, 1, false));
            }
            self.give_back();
            self.code.emit(asm::br(t0));
            self.later(Stub::LocalJumpMiss { range, guest_rn: inst.rn });
            return Ok(());
        }
        let mid = self.code.label();
        let home = self.f.span;
        let (base, label, bits) = self.spans.get(home).map(|s| (s.base, s.label, s.bits)).ok_or(Skip::Control)?;
        self.lookup_data(to, base, label, bits, range).ok_or(Skip::Control)?;
        self.later(Stub::JumpMiss { range, guest_rn: inst.rn });
        self.jump_if_bit0(mid);
        self.code.emit(asm::add_reg(t0, t1, t0));
        if self.f.framed {
            // Where a function starts, or code without a frame: a tail call, as in `goto`.
            let at = self.code.label();
            self.code.emit(asm::ldr(t1, asm::SP, 8));
            let link = self.regs.link();
            self.code.emit(asm::eor_reg(t1, t1, link));
            self.jump_if_not_zero(t1, at);
            self.code.emit(asm::ldp(asm::Index::Post, 30, t1, asm::SP, 16));
            self.give_back();
            self.code.emit(asm::br(t0));
            self.later(Stub::Nested { at, to: None });
            // Code with a frame (or `shared.miss_framed`, which reads `slot::ARG`).
            self.code.bind(mid);
            self.code.emit(asm::add_reg(t0, t1, t0));
            self.code.emit(asm::sub_imm(t0, t0, 1, false));
            let raw = self.read(inst.rn, t1);
            self.code.emit(asm::stur(raw, 29, slot::offset(slot::ARG)));
            self.give_back();
            self.code.emit(asm::br(t0));
        } else {
            self.give_back();
            self.code.emit(asm::br(t0));
            self.later(Stub::JumpMid { at: mid, guest_rn: inst.rn });
        }
        Ok(())
    }
}

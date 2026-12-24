//! What goes after a function's blocks, and the tests that lead there.

use wasmos_aarch64::encode::asm;

use super::buffer::{Helper, Label};
use super::emit::{Emit, Stub};
use super::far::{From, Via};
use super::slot;
use crate::program::Block;

impl Emit<'_> {
    /// What goes after a function's blocks: its stubs and the ways out of it.
    pub(super) fn cold(&mut self, blocks: &[Block]) {
        while let Some((region, pc, stub)) = self.f.stubs.pop_front() {
            self.enter(region);
            self.code.at(pc);
            self.stub(stub);
        }
        self.enter(None);
        self.code.at(None);
        let (t0, t1) = (self.regs.t0, self.regs.t1);
        self.code.bind(self.f.leave);
        self.helper(Helper::Fallback);
        self.code.bind(self.f.exit);
        if self.f.framed {
            self.code.emit(asm::ldp(asm::Index::Post, 30, t1, asm::SP, 16));
            self.code.emit(asm::eor_reg(t1, t1, t0));
        } else {
            // Whether this is where the caller expects is not known here: say it is not.
            self.code.emit(asm::movz(t1, 1, 0));
        }
        self.code.emit(asm::RET);
        // Where a block of a region is entered from outside it.
        for block in blocks {
            let region = self.region_of(block.start);
            if let (Some(_), Some(outer), Some(inner)) = (region, self.outer_label(block.start), self.block_label(block.start)) {
                self.enter(region);
                self.code.at(Some(block.start));
                self.code.bind(outer);
                self.borrow();
                self.code.b(inner);
            }
        }
        self.enter(None);
        self.code.at(None);
    }

    /// A fault (`Helper::Fault`), `brk` or an illegal instruction (`Helper::Trap`) at the
    /// guest instruction at `pc`, with the address (the `brk` word, or 0) in `t0`: asks the
    /// helper, and leaves the function for what it gives back. The call is made here, where
    /// the instruction is, so that its return address on the host stack says which one it
    /// was (`frames`).
    pub(super) fn raise(&mut self, helper: Helper, pc: u64) {
        let t0 = self.regs.t0;
        self.code.emit(asm::stur(t0, 29, slot::offset(slot::ADDR)));
        self.mov(t0, pc);
        self.give_back();
        self.call_thunk(helper);
        self.code.b(self.f.exit);
    }

    /// Calls a function of the module. In a function without a frame the link register
    /// holds the way back, and is kept.
    pub(super) fn helper(&mut self, helper: Helper) {
        self.give_back();
        self.call_thunk(helper);
        self.borrow();
    }

    /// The call of `helper`'s thunk, with the registers given back.
    fn call_thunk(&mut self, helper: Helper) {
        if self.f.framed {
            self.call_helper(helper, Via::Call);
        } else {
            self.code.emit(asm::stp(asm::Index::Pre, 30, asm::ZR, asm::SP, -16));
            self.call_helper(helper, Via::Call);
            self.code.emit(asm::ldp(asm::Index::Post, 30, self.regs.t1, asm::SP, 16));
        }
    }

    /// Puts the record of a function with a frame on the host stack, and goes to `overflow`
    /// if that took the stack below the code's limit. Uses `t1`.
    pub(super) fn push_record(&mut self, overflow: Label) {
        let t1 = self.regs.t1;
        let link = self.regs.link();
        self.code.emit(asm::stp(asm::Index::Pre, 30, link, asm::SP, -16));
        self.code.emit(asm::ldur(t1, 29, slot::offset(slot::LIMIT)));
        self.code.emit(asm::sub_ext(t1, asm::SP, t1, 3, 0));
        if self.f.very_near {
            self.code.tbz(true, t1, 63, overflow);
        } else {
            self.code.emit(asm::lsr(t1, t1, 63));
            self.jump_if_not_zero(t1, overflow);
        }
    }

    /// The engine's preemption check, at the start of the block at `pc`.
    pub(super) fn poll(&mut self, pc: u64) {
        let (t0, t1) = (self.regs.t0, self.regs.t1);
        let (at, back) = (self.code.label(), self.code.label());
        self.code.emit(asm::ldur(t0, 29, slot::offset(slot::EPOCH)));
        self.code.emit(asm::ldr(t0, t0, 0));
        self.code.emit(asm::ldur(t1, 29, slot::offset(slot::DEADLINE)));
        self.code.emit(asm::sub_reg(t0, t0, t1));
        // Not negative: the deadline has come.
        if self.f.very_near {
            self.code.tbz(false, t0, 63, at);
        } else {
            self.code.emit(asm::lsr(t0, t0, 63));
            self.jump_if_zero(t0, at);
        }
        self.code.bind(back);
        self.later(Stub::Poll { at, back, pc });
    }

    pub(super) fn stub(&mut self, stub: Stub) {
        let (t0, t1) = (self.regs.t0, self.regs.t1);
        match stub {
            Stub::Away { at } => {
                self.code.bind(at);
                self.give_back();
                self.code.b(self.f.exit);
            }
            Stub::Poll { at, back, pc } => {
                self.code.bind(at);
                self.mov(t0, pc);
                self.helper(Helper::Poll);
                // Back with the same address: nothing was delivered, go on.
                self.mov(t1, pc);
                self.code.emit(asm::eor_reg(t1, t1, t0));
                self.jump_if_zero(t1, back);
                self.give_back();
                self.code.b(self.f.exit);
            }
            Stub::Fault { at, pc, guest, offset } => {
                self.code.bind(at);
                // The address the access would have been at, as a fault reports it.
                if offset < 0 {
                    self.sub_const(t0, guest, offset.unsigned_abs(), t1);
                } else {
                    self.add_const(t0, guest, offset.unsigned_abs(), t1);
                }
                self.raise(Helper::Fault, pc);
            }
            Stub::Goto { at, target } => {
                self.code.bind(at);
                self.goto(target);
            }
            Stub::Nested { at, to } => {
                self.code.bind(at);
                self.give_back();
                match to {
                    Some(to) => self.code.bl(to),
                    None => self.code.emit(asm::blr(t0)),
                }
                self.code.b(self.f.exit);
            }
            Stub::CallMiss { range, entry, back } if self.spans.len() > 1 => {
                let home = self.f.span;
                let (label, base) = self.spans.get(home).map_or((self.f.exit, 0), |s| (s.label, s.base));
                // Entry miss in `home`: disjoint span windows guarantee no other span holds it.
                self.code.bind(entry);
                self.code.address(t0, label);
                self.code.emit(asm::sub_reg(t0, t1, t0));
                self.add_const(t0, t0, base, t1);
                self.give_back();
                self.code.bl(self.shared.call_out);
                self.borrow();
                self.code.b(back);
                // Range miss in `home`: check the module's other spans (and `far` if linked).
                self.code.bind(range);
                self.add_const(t0, t0, base, t1);
                self.give_back();
                self.code.bl(if self.linked { self.shared.multi_call } else { self.shared.ways_call });
                self.borrow();
                self.code.b(back);
            }
            Stub::CallMiss { range, entry, back } if self.linked => {
                let nofar = self.code.label();
                self.missed_far(self.f.span, range, entry, From::Call, nofar);
                self.borrow();
                self.code.b(back);
                self.code.bind(nofar);
                self.code.bl(self.shared.call_out);
                self.borrow();
                self.code.b(back);
            }
            Stub::CallMiss { range, entry, back } => {
                self.missed(self.f.span, range, entry);
                self.give_back();
                self.code.bl(self.shared.call_out);
                self.borrow();
                self.code.b(back);
            }
            Stub::JumpMiss { range, entry } if self.spans.len() > 1 => {
                let home = self.f.span;
                let (label, base) = self.spans.get(home).map_or((self.f.exit, 0), |s| (s.label, s.base));
                self.code.bind(entry);
                self.code.address(t0, label);
                self.code.emit(asm::sub_reg(t0, t1, t0));
                self.add_const(t0, t0, base, t1);
                self.give_back();
                self.code.b(self.f.leave);
                self.code.bind(range);
                self.add_const(t0, t0, base, t1);
                self.give_back();
                let to = match (self.linked, self.f.framed) {
                    (true, true) => self.shared.multi_framed_jump,
                    (true, false) => self.shared.multi_jump,
                    (false, true) => self.shared.ways_framed_jump,
                    (false, false) => self.shared.ways_jump,
                };
                self.code.b(to);
            }
            Stub::JumpMiss { range, entry } if self.linked => {
                let nofar = self.code.label();
                let from = if self.f.framed { From::FramedJump } else { From::Jump };
                self.missed_far(self.f.span, range, entry, from, nofar);
                self.code.bind(nofar);
                self.code.b(self.f.leave);
            }
            Stub::JumpMiss { range, entry } => {
                self.missed(self.f.span, range, entry);
                self.give_back();
                self.code.b(self.f.leave);
            }
            Stub::Left { at, next_pc } => {
                self.code.bind(at);
                self.code.emit(asm::sub_reg(t1, self.regs.stack(), self.regs.mem));
                self.code.emit(asm::stur(t1, 29, slot::offset(slot::ADDR)));
                self.give_back();
                self.mov(t0, next_pc);
                self.code.b(if self.f.framed { self.shared.bail_framed } else { self.shared.bail_unframed });
            }
            Stub::BadStack { at, next_pc, guest } => {
                self.code.bind(at);
                self.code.emit(asm::stur(guest, 29, slot::offset(slot::ADDR)));
                self.give_back();
                self.mov(t0, next_pc);
                self.code.b(if self.f.framed { self.shared.bail_framed } else { self.shared.bail_unframed });
            }
            Stub::CallMid { at, back } => {
                self.code.bind(at);
                self.give_back();
                self.code.bl(self.shared.mid);
                self.borrow();
                self.code.b(back);
            }
            Stub::JumpMid { at } => {
                self.code.bind(at);
                self.give_back();
                self.code.b(self.shared.mid);
            }
            Stub::Overflow { at, pc } => {
                self.code.bind(at);
                self.give_back();
                self.mov(t0, pc);
                self.code.b(self.shared.reset);
            }
        }
    }
}

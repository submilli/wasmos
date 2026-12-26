//! What goes after a function's blocks, and the tests that lead there.

use wasmos_aarch64::encode::asm;

use super::buffer::{Helper, Label, Trap};
use super::emit::Emit;
use super::far::{From, Via};
use super::slot;
use crate::decode::{Reg, LR};
use crate::program::Block;

/// Code of a function that is out of its way: where a test that almost never holds goes.
pub(super) enum Stub {
    /// The engine asks for the processor, or a signal waits: at the start of the block at `pc`.
    Poll { at: Label, back: Label, pc: u64 },
    /// An access whose address is out of range: 1-word trap on the unmapped null page at `[mem]`.
    Fault { at: Label },
    /// A loop-header precheck found an out-of-range base address: fall back at `pc`.
    BailLoop { at: Label, pc: u64 },
    /// A threaded-dispatch entry precheck failed with the `br` target already in `t0`.
    BailDispatch { at: Label },
    /// An indirect jump missed a `checked_dispatch` local table: reload target and leave.
    LocalJumpMiss { range: Label, guest_rn: Reg },
    /// A branch to `target`, which is not in the function.
    Goto { at: Label, target: u64 },
    /// A jump out of a function with a frame that turned out not to be a tail call.
    Nested { at: Label, to: Option<Label> },
    /// An indirect call missed the home span's range.
    CallMiss { range: Label, guest_rn: Reg, back: Label },
    /// An indirect jump missed the home span's range.
    JumpMiss { range: Label, guest_rn: Reg },
    /// The stack pointer was moved to where no address of the process is, by an instruction
    /// before `next_pc`: leave own code at `next_pc` with the exact guest stack pointer.
    Left { at: Label, next_pc: u64 },
    /// An instruction set the stack pointer (`guest`) to a value outside the process: leave
    /// own code at `next_pc` with `guest` as `sp` so execution faults only if `sp` is used.
    BadStack { at: Label, next_pc: u64, guest: u8 },
    /// An instruction set the [`Home::Base`](super::Home::Base) register (`guest`) to a value
    /// outside `[0, 2^address_bits)`: leave own code at `next_pc` with exact guest `sp` and `base`.
    BadBase { at: Label, next_pc: u64, guest: u8 },
    /// A call of framed code (or `shared.miss_framed`): push a frame and jump to `t0`.
    CallMid { at: Label, guest_rn: Reg, back: Label },
    /// A jump from an unframed function to framed code (or `shared.miss_framed`).
    JumpMid { at: Label, guest_rn: Reg },
    /// The program goes on at the address in `t0`, which is not where this code does.
    Away { at: Label },
    /// A record found the host stack used up, on the way to `pc`: the code starts again
    /// there, with none of its records (`Shared::reset`).
    Overflow { at: Label, pc: u64 },
}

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
        // Miss stub for this function's `checked_dispatch` local table (same record state).
        if let Some(lt) = self.local_tables.get(self.f.index).cloned().flatten() {
            self.code.bind(lt.miss);
            match lt.br_reg {
                Some(reg) => {
                    let r = self.read(reg, t0);
                    if r != t0 {
                        self.code.emit(asm::mov_reg(t0, r));
                    }
                }
                None => self.code.emit(asm::ldur(t0, 29, slot::offset(slot::ARG))),
            }
            self.code.b(self.f.leave);
        }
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

    /// Puts the record of a function with a frame on the host stack without checking the limit
    /// (used at entry when the limit check is deferred to calling paths).
    pub(super) fn push_record_only(&mut self) {
        let link = self.regs.link();
        self.code.emit(asm::stp(asm::Index::Pre, 30, link, asm::SP, -16));
    }

    /// Goes to `overflow` if the host stack is below `slot::LIMIT`. Uses `t1`.
    pub(super) fn check_limit(&mut self, overflow: Label) {
        let t1 = self.regs.t1;
        self.code.emit(asm::ldur(t1, 29, slot::offset(slot::LIMIT)));
        self.code.emit(asm::sub_ext(t1, asm::SP, t1, 3, 0));
        if self.f.very_near {
            self.code.tbz(true, t1, 63, overflow);
        } else {
            self.code.emit(asm::lsr(t1, t1, 63));
            self.jump_if_not_zero(t1, overflow);
        }
    }

    /// Puts the record of a function with a frame on the host stack, and goes to `overflow`
    /// if that took the stack below the code's limit. Uses `t1`.
    pub(super) fn push_record(&mut self, overflow: Label) {
        self.push_record_only();
        self.check_limit(overflow);
    }

    /// The engine's preemption check, at the start of the block at `pc`: a single load from
    /// the safepoint page (`[mem - 256]`), which faults and redirects to `Stub::Poll` when armed.
    pub(super) fn poll(&mut self, pc: u64) {
        let (at, back) = (self.code.label(), self.code.label());
        self.code.safepoint(at);
        self.code.emit(asm::ldur(asm::ZR, self.regs.mem, -256));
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
            Stub::Fault { at } => {
                self.code.bind(at);
                self.code.trap(Trap::Memory);
                self.code.emit(asm::ldur(asm::ZR, self.regs.mem, 0));
            }
            Stub::BailLoop { at, pc } => {
                self.code.bind(at);
                self.mov(t0, pc);
                self.give_back();
                self.code.b(self.f.leave);
            }
            Stub::BailDispatch { at } => {
                self.code.bind(at);
                self.give_back();
                self.code.b(self.f.leave);
            }
            Stub::LocalJumpMiss { range, guest_rn } => {
                self.code.bind(range);
                let raw = self.read(guest_rn, t0);
                if raw != t0 {
                    self.code.emit(asm::mov_reg(t0, raw));
                }
                self.give_back();
                self.code.b(self.f.leave);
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
            Stub::CallMiss { range, guest_rn, back } => {
                self.code.bind(range);
                if guest_rn == LR {
                    self.code.emit(asm::ldur(t0, 29, slot::offset(slot::ARG)));
                } else {
                    let raw = self.read(guest_rn, t0);
                    if raw != t0 {
                        self.code.emit(asm::mov_reg(t0, raw));
                    }
                }
                self.give_back();
                if self.spans.len() > 1 {
                    self.code.bl(if self.linked { self.shared.multi_call } else { self.shared.ways_call });
                } else if self.linked {
                    let nofar = self.code.label();
                    self.far(From::Call, nofar);
                    self.code.b(back);
                    self.code.bind(nofar);
                    self.code.bl(self.shared.call_out);
                } else {
                    self.code.bl(self.shared.call_out);
                }
                self.code.b(back);
            }
            Stub::JumpMiss { range, guest_rn } => {
                self.code.bind(range);
                let raw = self.read(guest_rn, t0);
                if raw != t0 {
                    self.code.emit(asm::mov_reg(t0, raw));
                }
                self.give_back();
                if self.spans.len() > 1 {
                    let to = match (self.linked, self.f.framed) {
                        (true, true) => self.shared.multi_framed_jump,
                        (true, false) => self.shared.multi_jump,
                        (false, true) => self.shared.ways_framed_jump,
                        (false, false) => self.shared.ways_jump,
                    };
                    self.code.b(to);
                } else if self.linked {
                    let nofar = self.code.label();
                    let from = if self.f.framed { From::FramedJump } else { From::Jump };
                    self.far(from, nofar);
                    self.code.bind(nofar);
                    self.code.b(self.f.leave);
                } else {
                    self.code.b(self.f.leave);
                }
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
            Stub::BadBase { at, next_pc, guest } => {
                self.code.bind(at);
                if guest != t1 {
                    self.code.emit(asm::mov_reg(t1, guest));
                }
                self.code.emit(asm::sub_reg(t0, self.regs.stack(), self.regs.mem));
                self.code.emit(asm::stur(t0, 29, slot::offset(slot::ADDR)));
                self.give_back();
                self.mov(t0, next_pc);
                self.code.b(if self.f.framed {
                    self.shared.bail_base_framed
                } else {
                    self.shared.bail_base_unframed
                });
            }
            Stub::CallMid { at, guest_rn, back } => {
                self.code.bind(at);
                self.code.emit(asm::add_reg(t0, t1, t0));
                self.code.emit(asm::sub_imm(t0, t0, 1, false));
                if guest_rn != LR {
                    let raw = self.read(guest_rn, t1);
                    self.code.emit(asm::stur(raw, 29, slot::offset(slot::ARG)));
                }
                self.give_back();
                self.code.bl(self.shared.mid);
                self.code.b(back);
            }
            Stub::JumpMid { at, guest_rn } => {
                self.code.bind(at);
                self.code.emit(asm::add_reg(t0, t1, t0));
                self.code.emit(asm::sub_imm(t0, t0, 1, false));
                let raw = self.read(guest_rn, t1);
                self.code.emit(asm::stur(raw, 29, slot::offset(slot::ARG)));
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

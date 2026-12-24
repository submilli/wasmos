//! From a guest address to its code: the table, and what is shared by every function.

use wasmos_aarch64::encode::{self, asm};

use super::buffer::{Callee, Code, Helper, Label};
use super::emit::Emit;
use super::far::{From, Via};
use super::slot;
use crate::decode::Op;
use crate::program::Block;

impl Emit<'_> {
    /// The start of the code: where it is entered with an address in `t0`.
    /// The frame is the entry thunk's, whose module's helpers it is to call.
    pub(super) fn preamble(&mut self) -> Option<()> {
        let (t0, t1) = (self.regs.t0, self.regs.t1);
        let (range, entry, framed, nofar) = (self.code.label(), self.code.label(), self.code.label(), self.code.label());
        self.code.near(t1, self.shared.helpers);
        self.code.emit(asm::stur(t1, 29, slot::offset(slot::HELPERS)));
        self.code.emit(asm::stur(t0, 29, slot::offset(slot::ARG)));
        self.sub_const(t0, t0, self.base, t1);
        self.lookup(range, entry)?;
        self.code.tbz(true, t0, 0, framed);
        self.code.emit(asm::add_reg(t0, t1, t0));
        self.code.emit(asm::br(t0));
        if self.linked {
            self.code.bind(entry);
            self.code.emit(asm::ldur(t0, 29, slot::offset(slot::ARG)));
            self.code.b(nofar);
            self.code.bind(range);
            self.code.emit(asm::ldur(t0, 29, slot::offset(slot::ARG)));
            self.far(From::Jump, nofar);
        } else {
            self.code.bind(range);
            self.code.bind(entry);
            self.code.emit(asm::ldur(t0, 29, slot::offset(slot::ARG)));
        }
        self.code.bind(nofar);
        self.call_helper(Helper::Fallback, Via::Tail);
        self.code.bind(framed);
        self.under_frame();
        Some(())
    }

    /// With an entry of the table in `t0` and its address in `t1`, for code that needs a
    /// frame: puts one under it and jumps to it.
    fn under_frame(&mut self) {
        let (t0, t1, full) = (self.regs.t0, self.regs.t1, self.code.label());
        // Which address it is, for when the record finds the stack used up.
        self.code.emit(asm::stur(t1, 29, slot::offset(slot::ARG)));
        self.code.emit(asm::add_reg(t0, t1, t0));
        self.code.emit(asm::sub_imm(t0, t0, 1, false));
        self.push_record(full);
        self.code.emit(asm::br(t0));
        self.code.bind(full);
        self.code.emit(asm::ldur(t1, 29, slot::offset(slot::ARG)));
        self.code.address(t0, self.shared.table);
        self.code.emit(asm::sub_reg(t0, t1, t0));
        self.add_const(t0, t0, self.base, t1);
        self.code.b(self.shared.reset);
    }

    /// What every function uses, after the last of them: everything that branches here
    /// branches forward, which is what lets a reader of the code know what the registers
    /// hold on arrival (`verify`).
    pub(super) fn shared(&mut self) {
        let t1 = self.regs.t1;
        self.code.bind(self.shared.mid);
        self.under_frame();

        self.code.bind(self.shared.call_out);
        self.code.emit(asm::stp(asm::Index::Pre, 30, self.regs.link(), asm::SP, -16));
        self.call_helper(Helper::Fallback, Via::Call);
        self.code.emit(asm::ldp(asm::Index::Post, 30, t1, asm::SP, 16));
        self.code.emit(asm::eor_reg(t1, t1, self.regs.t0));
        self.code.emit(asm::RET);

        // Back in the function that entered the code, with the host stack as that left it.
        self.code.bind(self.shared.reset);
        self.code.emit(asm::sub_imm(asm::SP, 29, slot::FRAME, false));
        self.code.emit(asm::ldur(30, 29, slot::offset(slot::RETURN)));
        self.code.emit(asm::RET);

        // Same, for leaving own code with an out-of-range guest stack pointer in `slot::ADDR`.
        for bail in [self.shared.bail_framed, self.shared.bail_unframed] {
            self.code.bind(bail);
            self.code.emit(asm::sub_imm(asm::SP, 29, slot::FRAME, false));
            self.code.emit(asm::ldur(30, 29, slot::offset(slot::BAIL)));
            self.code.emit(asm::RET);
        }
    }

    /// From an address less the table's first, in `t0`, to its entry: leaves the entry in
    /// `t0` and the entry's own address, which it counts from, in `t1`. Goes to `range` for
    /// an address the table has no entry for, with `t0` unchanged, and to `entry` for one
    /// whose entry says no block starts there.
    pub(super) fn lookup(&mut self, range: Label, entry: Label) -> Option<()> {
        let (t0, t1) = (self.regs.t0, self.regs.t1);
        // An address that is not a multiple of four has its low bits on top after this.
        self.code.emit(asm::ror(t1, t0, 2));
        self.code.emit(asm::lsr(t1, t1, self.bits as u8));
        self.jump_if_not_zero(t1, range);
        // Nothing past the table is read while the test is still being guessed.
        let mask = 1_u64.checked_shl(self.bits)?.wrapping_sub(1) << 2;
        self.code.emit(asm::and_imm(t0, t0, mask)?);
        self.code.address(t1, self.shared.table);
        self.code.emit(asm::add_reg(t1, t1, t0));
        self.code.emit(encode::single(Op::Ldrs, 2, true, t0, t1, 0)?);
        self.jump_if_zero(t0, entry);
        Some(())
    }

    /// The two places a look-up goes to when it finds nothing, which leave the address
    /// that was looked up in `t0`.
    pub(super) fn missed(&mut self, range: Label, entry: Label) {
        let (t0, t1) = (self.regs.t0, self.regs.t1);
        self.code.bind(entry);
        self.code.address(t0, self.shared.table);
        self.code.emit(asm::sub_reg(t0, t1, t0));
        self.code.bind(range);
        self.add_const(t0, t0, self.base, t1);
    }

    /// [`Self::missed`], for code that goes on in another module's code at an address the
    /// table does not reach (`far`), entering it as `from`: an address the table reaches is
    /// this module's, and goes to `nofar` as one no module has. The registers are given back
    /// on the way to either.
    pub(super) fn missed_far(&mut self, range: Label, entry: Label, from: From, nofar: Label) {
        let (t0, t1) = (self.regs.t0, self.regs.t1);
        self.code.bind(entry);
        self.code.address(t0, self.shared.table);
        self.code.emit(asm::sub_reg(t0, t1, t0));
        self.add_const(t0, t0, self.base, t1);
        self.give_back();
        self.code.b(nofar);
        self.code.bind(range);
        self.add_const(t0, t0, self.base, t1);
        self.give_back();
        self.far(from, nofar);
    }

    /// The table: for every instruction from `base`, how far the code of the block that
    /// starts there is from the entry, or zero. Bit 0 says the code needs a frame.
    pub(super) fn table(&mut self, all: &[Vec<Block>]) {
        self.code.data();
        self.code.bind(self.shared.table);
        let mut flags = vec![0_u32; self.blocks.len()];
        for (index, function) in all.iter().enumerate() {
            let framed = self.framed.get(index).copied().unwrap_or(true);
            for block in function.iter().skip(1) {
                let at = block.start.saturating_sub(self.base) / 4;
                if let Some(flag) = flags.get_mut(at as usize) {
                    *flag = u32::from(framed);
                }
            }
        }
        let mut starts = vec![None; self.blocks.len()];
        for (func, &entry) in self.program.functions.iter().zip(&self.entries) {
            let at = func.start.saturating_sub(self.base) / 4;
            if let Some(start) = starts.get_mut(at as usize) {
                *start = Some(entry);
            }
        }
        for at in 0..1_usize << self.bits {
            let body = self.outer.get(at).copied().flatten();
            match (starts.get(at).copied().flatten(), body) {
                (Some(entry), Some(_)) => self.code.distance(entry, 0),
                (None, Some(body)) => self.code.distance(body, flags.get(at).copied().unwrap_or(0)),
                _ => self.code.emit(0),
            }
        }
    }
}

/// Code that has nothing of the program: whatever address it is entered with, compiled
/// code runs.
pub(super) fn nothing() -> super::Blob {
    let mut code = Code::default();
    code.tail(Callee::Thunk(Helper::Fallback));
    code.finish().unwrap_or_default()
}

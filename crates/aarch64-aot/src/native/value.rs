//! Guest registers and constants in host registers, and branches within a function.

use wasmos_aarch64::encode::{self, asm};

use super::buffer::Label;
use super::emit::{Emit, Stub, Target, DRIFT};
use super::stats::Skip;
use super::plan::Home;
use super::{slot, NULL_PAGES};
use crate::decode::{Reg, INST_BYTES, ZR};

impl Emit<'_> {
    /// `cbz reg`, wherever `to` is in the function.
    pub(super) fn jump_if_zero(&mut self, reg: u8, to: Label) {
        if self.f.near {
            self.code.cbz(false, true, reg, to);
        } else {
            let past = self.code.label();
            self.code.cbz(true, true, reg, past);
            self.code.b(to);
            self.code.bind(past);
        }
    }

    /// `cbnz reg`, wherever `to` is in the function.
    pub(super) fn jump_if_not_zero(&mut self, reg: u8, to: Label) {
        if self.f.near {
            self.code.cbz(true, true, reg, to);
        } else {
            let past = self.code.label();
            self.code.cbz(false, true, reg, past);
            self.code.b(to);
            self.code.bind(past);
        }
    }

    /// The span containing `pc`, if any.
    pub(super) fn span_of(&self, pc: u64) -> Option<usize> {
        if self.spans.len() == 1 {
            let s = self.spans.first()?;
            return (pc >= s.base && pc.saturating_sub(s.base) < s.words.saturating_mul(4)).then_some(0);
        }
        let idx = self.spans.partition_point(|s| s.base <= pc).checked_sub(1)?;
        let s = self.spans.get(idx)?;
        (pc.saturating_sub(s.base) < s.words.saturating_mul(4)).then_some(idx)
    }

    /// `(span_index, slot_index)` for instruction address `pc`.
    pub(super) fn locate(&self, pc: u64) -> Option<(usize, usize)> {
        if pc & 3 != 0 {
            return None;
        }
        let si = self.span_of(pc)?;
        let base = self.spans.get(si)?.base;
        let at = usize::try_from(pc.checked_sub(base)? / 4).ok()?;
        Some((si, at))
    }

    /// The label of the block that starts at `pc`.
    pub(super) fn block_label(&self, pc: u64) -> Option<Label> {
        let (si, at) = self.locate(pc)?;
        self.spans.get(si)?.blocks.get(at).copied().flatten()
    }

    /// Where the block that starts at `pc` is entered from outside its function.
    pub(super) fn outer_label(&self, pc: u64) -> Option<Label> {
        let (si, at) = self.locate(pc)?;
        self.spans.get(si)?.outer.get(at).copied().flatten()
    }

    pub(super) fn target(&self, pc: u64) -> Target {
        let Some(body) = self.block_label(pc) else { return Target::Nowhere };
        let Some(index) = self.program.function_containing(pc) else { return Target::Nowhere };
        if index == self.f.index {
            return Target::Local(body);
        }
        // From another function, the registers are where the program has them.
        let Some(body) = self.outer_label(pc) else { return Target::Nowhere };
        let starts = self.program.functions.get(index).is_some_and(|func| func.start == pc);
        let entry = if starts { self.entries.get(index).copied() } else { None };
        Target::Other { body, framed: self.framed.get(index).copied().unwrap_or(true), entry }
    }

    /// A guest register's value in a host register: its own, or `scratch` filled from the
    /// frame. The zero register is the host's.
    pub(super) fn read(&mut self, reg: Reg, scratch: u8) -> u8 {
        if reg == ZR {
            return asm::ZR;
        }
        match self.regs.home(reg) {
            Home::Reg(host) => host,
            Home::Frame(n) => {
                self.f.spoiled |= self.spoils(false);
                self.code.emit(asm::ldur(scratch, 29, slot::offset(slot::GUEST.saturating_add(n))));
                scratch
            }
            Home::Stack(host) | Home::Base(host) => {
                self.code.emit(asm::sub_reg(scratch, host, self.regs.mem));
                scratch
            }
        }
    }

    /// Adds `by`, which is small, to the stack pointer: one instruction, as in the guest.
    ///
    /// The register holds a host address, and this can take it out of the memory. That is
    /// tested before the block ends ([`Self::stack_settled`]), and until then it is outside
    /// by less than [`DRIFT`], which stays in the pages around the memory: also in what
    /// the processor runs ahead of the test, where every step out is one more test to
    /// guess wrong. Uses `t1` when it has to test first.
    pub(super) fn stack_moved(&mut self, by: i64) -> Result<(), Skip> {
        let size = u16::try_from(by.unsigned_abs()).ok().filter(|&size| u32::from(size) <= DRIFT).ok_or(Skip::Stack)?;
        let d = i32::from(size);
        let lim = DRIFT as i32;
        let neg_lim = lim.saturating_neg();
        if by < 0 {
            if self.lo_drift.saturating_add(d) > lim {
                self.stack_settled(self.at);
            }
            self.lo_drift = self.lo_drift.saturating_add(d);
            self.hi_drift = self.hi_drift.saturating_sub(d).max(neg_lim);
        } else if d > 0 {
            if self.hi_drift.saturating_add(d) > lim {
                self.stack_settled(self.at);
            }
            self.lo_drift = self.lo_drift.saturating_sub(d).max(neg_lim);
            self.hi_drift = self.hi_drift.saturating_add(d);
        }
        let stack = self.regs.stack();
        self.code.emit(if by < 0 { asm::sub_imm(stack, stack, size, false) } else { asm::add_imm(stack, stack, size, false) });
        Ok(())
    }

    /// If the stack pointer may be outside `[mem + NULL_PAGE, mem + 2^address_bits)`: tests
    /// the needed bound(s). If out of range, leaves own code at `next_pc` with the exact guest
    /// stack pointer so execution continues in compiled/executor code and faults only if `sp`
    /// is actually used. Uses `t1`.
    pub(super) fn stack_settled(&mut self, next_pc: u64) {
        if self.lo_drift <= 0 && self.hi_drift <= 0 {
            return;
        }
        let (t1, stack) = (self.regs.t1, self.regs.stack());
        let at = self.code.label();
        self.code.emit(asm::sub_reg(t1, stack, self.regs.mem));
        if self.lo_drift > 0 {
            self.code.emit(asm::sub_imm(t1, t1, NULL_PAGES, true));
            self.lo_drift = 0;
        }
        self.hi_drift = 0;
        self.code.emit(asm::lsr(t1, t1, self.host.address_bits as u8));
        self.jump_if_not_zero(t1, at);
        self.later(Stub::Left { at, next_pc });
    }

    /// The host register to compute a guest register's new value in.
    pub(super) fn place(&self, reg: Reg, scratch: u8) -> u8 {
        self.regs.host(reg).unwrap_or(scratch)
    }

    /// After a value was computed in `place(reg, scratch)`: puts it where `reg` lives.
    pub(super) fn written(&mut self, reg: Reg, scratch: u8) {
        match self.regs.home(reg) {
            Home::Reg(_) => {}
            Home::Frame(n) => {
                self.f.spoiled |= self.spoils(true);
                self.code.emit(asm::stur(scratch, 29, slot::offset(slot::GUEST.saturating_add(n))));
            }
            Home::Stack(host) => self.stack_written(host, scratch),
            Home::Base(host) => self.base_written(host, scratch),
        }
    }

    /// A [`Home::Base`] register = the value in `scratch`, which is `t0` or `t1`; uses the
    /// other. Tests `guest >> address_bits != 0` and bails cleanly if out of range, then cuts
    /// to `space` and adds `mem`.
    fn base_written(&mut self, host: u8, scratch: u8) {
        let (t0, t1, mem) = (self.regs.t0, self.regs.t1, self.regs.mem);
        let other = if scratch == t0 { t1 } else { t0 };
        if other == t0 {
            self.held = None;
        }
        let at = self.code.label();
        self.code.emit(asm::lsr(other, scratch, self.host.address_bits as u8));
        self.jump_if_not_zero(other, at);
        self.later(Stub::BadBase { at, next_pc: self.at.wrapping_add(INST_BYTES), guest: scratch });
        self.code.emit(asm::and_imm(host, scratch, self.host.space()).unwrap_or(asm::UDF));
        self.code.emit(asm::add_reg(host, mem, host));
    }

    /// The stack pointer = the value in `scratch`, which is `t0` or `t1`; uses the other.
    ///
    /// The value is tested first: less the null page, it is to be below the size of the
    /// address space, as an address that is accessed is (`memory`). Then it is cut to that
    /// size all the same, so that the register holds an address of the memory and the
    /// pages after it whatever the processor guessed of the test, and never one before
    /// the null page's end, which the engine takes no fault at.
    fn stack_written(&mut self, host: u8, scratch: u8) {
        let (t0, t1, mem) = (self.regs.t0, self.regs.t1, self.regs.mem);
        let other = if scratch == t0 { t1 } else { t0 };
        if other == t0 {
            self.held = None;
        }
        let at = self.code.label();
        self.code.emit(asm::sub_imm(other, scratch, NULL_PAGES, true));
        self.code.emit(asm::lsr(other, other, self.host.address_bits as u8));
        self.jump_if_not_zero(other, at);
        self.later(Stub::BadStack { at, next_pc: self.at.wrapping_add(INST_BYTES), guest: scratch });
        self.code.emit(asm::sub_imm(host, scratch, NULL_PAGES, true));
        self.code.emit(asm::and_imm(host, host, self.host.space()).unwrap_or(asm::UDF));
        self.code.emit(asm::add_reg(host, mem, host));
        self.code.emit(asm::add_imm(host, host, NULL_PAGES, true));
        self.lo_drift = 0;
        self.hi_drift = 0;
    }

    /// `rd = value`, in a host register.
    pub(super) fn mov(&mut self, rd: u8, value: u64) {
        self.code.emit_all(encode::mov_imm(rd, value).as_slice());
    }

    /// Guest register `reg` = `value`.
    pub(super) fn set(&mut self, reg: Reg, value: u64, scratch: u8) {
        if reg == ZR {
            return;
        }
        let place = self.place(reg, scratch);
        self.mov(place, value);
        self.written(reg, scratch);
    }

    /// `rd = rn - value`, with `scratch` for a value no instruction holds.
    pub(super) fn sub_const(&mut self, rd: u8, rn: u8, value: u64, scratch: u8) {
        if value < 4096 {
            self.code.emit(asm::sub_imm(rd, rn, value as u16, false));
        } else if value & 0xfff == 0 && value >> 12 < 4096 {
            self.code.emit(asm::sub_imm(rd, rn, (value >> 12) as u16, true));
        } else {
            self.mov(scratch, value);
            self.code.emit(asm::sub_reg(rd, rn, scratch));
        }
    }
}

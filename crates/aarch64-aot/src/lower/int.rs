//! Integer arithmetic and logic.
//!
//! A 32-bit instruction computes on `i32` values and writes its result zero-extended, which
//! is what writing a `w` register does.

use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::types::{I16, I32, I64, I8};
use cranelift_codegen::ir::{InstBuilder, Type, Value};

use super::flags::FlagSrc;
use super::Lower;
use crate::decode::{Extend, Inst, Mode, Op, Reg, Shift};

/// The type an integer instruction computes in.
pub(super) const fn ty(sf: bool) -> Type {
    if sf { I64 } else { I32 }
}

impl Lower<'_, '_, '_, '_> {
    /// The constant `value` of type `ty`, which is `I32` or `I64`.
    pub(super) fn c(&mut self, ty: Type, value: u64) -> Value {
        let value = if ty == I32 { i64::from(value as u32 as i32) } else { value as i64 };
        self.cx.builder.ins().iconst(ty, value)
    }

    /// General register `reg` as the instruction's width has it.
    pub(super) fn r(&mut self, reg: Reg, sf: bool) -> Value {
        let value = self.x(reg);
        if sf { value } else { self.cx.builder.ins().ireduce(I32, value) }
    }

    /// Writes `value`, an `i32` or an `i64`, to general register `reg`.
    pub(super) fn set_r(&mut self, reg: Reg, value: Value) {
        let value = match self.cx.builder.func.dfg.value_type(value) {
            I64 => value,
            _ => self.cx.builder.ins().uextend(I64, value),
        };
        self.set_x(reg, value);
    }

    /// `value`, a 64-bit register, extended from the width `extend` names.
    pub(super) fn extend(&mut self, value: Value, extend: Extend) -> Value {
        let narrow = |this: &mut Self, ty: Type, signed: bool| {
            let low = this.cx.builder.ins().ireduce(ty, value);
            if signed { this.cx.builder.ins().sextend(I64, low) } else { this.cx.builder.ins().uextend(I64, low) }
        };
        match extend {
            Extend::Uxtb => narrow(self, I8, false),
            Extend::Uxth => narrow(self, I16, false),
            Extend::Uxtw => narrow(self, I32, false),
            Extend::Sxtb => narrow(self, I8, true),
            Extend::Sxth => narrow(self, I16, true),
            Extend::Sxtw => narrow(self, I32, true),
            Extend::Uxtx | Extend::Sxtx => value,
        }
    }

    /// `value` shifted by the constant `amount`.
    fn shift_by(&mut self, value: Value, kind: Shift, amount: u8) -> Value {
        if amount == 0 {
            return value;
        }
        let amount = i64::from(amount);
        match kind {
            Shift::Lsl => self.cx.builder.ins().ishl_imm_u(value, amount),
            Shift::Lsr => self.cx.builder.ins().ushr_imm_u(value, amount),
            Shift::Asr => self.cx.builder.ins().sshr_imm_u(value, amount),
            Shift::Ror => self.cx.builder.ins().rotr_imm_u(value, amount),
        }
    }

    /// The second operand of an arithmetic or logical instruction.
    pub(super) fn operand(&mut self, inst: &Inst) -> Value {
        match inst.mode {
            Mode::Shifted => {
                let value = self.r(inst.rm, inst.sf);
                self.shift_by(value, Shift::of(inst.shift), inst.amount)
            }
            Mode::Extended => {
                let value = self.x(inst.rm);
                let extended = self.extend(value, Extend::of(inst.shift));
                let shifted = self.shift_by(extended, Shift::Lsl, inst.amount);
                if inst.sf { shifted } else { self.cx.builder.ins().ireduce(I32, shifted) }
            }
            Mode::Imm | Mode::Pre | Mode::Post | Mode::Literal => self.c(ty(inst.sf), inst.imm as u64),
        }
    }

    pub(super) fn add_sub(&mut self, inst: &Inst) {
        let (a, b) = (self.r(inst.rn, inst.sf), self.operand(inst));
        let subtract = matches!(inst.op, Op::Sub | Op::Subs);
        match inst.op {
            Op::Adds => self.set_flags(FlagSrc::Add(a, b)),
            Op::Subs => self.set_flags(FlagSrc::Sub(a, b)),
            _ => {}
        }
        // `cmp` and `cmn` compute no result.
        if inst.rd == crate::decode::ZR {
            return;
        }
        let result = if subtract { self.cx.builder.ins().isub(a, b) } else { self.cx.builder.ins().iadd(a, b) };
        self.set_r(inst.rd, result);
    }

    /// `adc`, `sbc` and the forms that set the flags: `a + b + C`, with `b` inverted to
    /// subtract.
    pub(super) fn carry(&mut self, inst: &Inst) {
        let ty = ty(inst.sf);
        let (a, b) = (self.r(inst.rn, inst.sf), self.r(inst.rm, inst.sf));
        let b = if matches!(inst.op, Op::Sbc | Op::Sbcs) { self.cx.builder.ins().bnot(b) } else { b };
        let carry = self.cond(2);
        let carry = self.cx.builder.ins().uextend(ty, carry);
        let partial = self.cx.builder.ins().iadd(a, b);
        let sum = self.cx.builder.ins().iadd(partial, carry);
        if matches!(inst.op, Op::Adcs | Op::Sbcs) {
            let n = self.cx.builder.ins().icmp_imm_s(IntCC::SignedLessThan, sum, 0);
            let z = self.cx.builder.ins().icmp_imm_s(IntCC::Equal, sum, 0);
            let first = self.cx.builder.ins().icmp(IntCC::UnsignedLessThan, partial, a);
            let second = self.cx.builder.ins().icmp(IntCC::UnsignedLessThan, sum, partial);
            let c = self.cx.builder.ins().bor(first, second);
            let from_a = self.cx.builder.ins().bxor(a, sum);
            let from_b = self.cx.builder.ins().bxor(b, sum);
            let both = self.cx.builder.ins().band(from_a, from_b);
            let v = self.cx.builder.ins().icmp_imm_s(IntCC::SignedLessThan, both, 0);
            let packed = self.pack_bits(n, z, c, v);
            self.set_flags(FlagSrc::Value(packed));
        }
        self.set_r(inst.rd, sum);
    }

    pub(super) fn logical(&mut self, inst: &Inst) {
        let (a, b) = (self.r(inst.rn, inst.sf), self.operand(inst));
        let ins = self.cx.builder.ins();
        let result = match inst.op {
            Op::And | Op::Ands => ins.band(a, b),
            Op::Bic | Op::Bics => ins.band_not(a, b),
            Op::Orr => ins.bor(a, b),
            Op::Orn => ins.bor_not(a, b),
            Op::Eor => ins.bxor(a, b),
            _ => ins.bxor_not(a, b),
        };
        if matches!(inst.op, Op::Ands | Op::Bics) {
            self.set_flags(FlagSrc::Logic(result));
        }
        self.set_r(inst.rd, result);
    }

    /// `sbfm`, `bfm` and `ubfm`, whose field positions are constants: shifts and masks.
    pub(super) fn bitfield(&mut self, inst: &Inst) {
        let ty = ty(inst.sf);
        let bits: u8 = if inst.sf { 64 } else { 32 };
        let (immr, imms) = (inst.amount, inst.flags);
        let src = self.r(inst.rn, inst.sf);
        let ones = |len: u8| if len >= 64 { u64::MAX } else { !u64::MAX.wrapping_shl(len.into()) };
        // A field of `src` moved down to bit 0, or its low `len` bits moved up to `at`.
        let (len, at, down) =
            if imms >= immr { (imms.wrapping_sub(immr).wrapping_add(1), 0, immr) } else { (imms.wrapping_add(1), bits.wrapping_sub(immr), 0) };
        let result = match inst.op {
            Op::Sbfm => {
                // The field's top bit to the top, then back down with its sign.
                let up = bits.wrapping_sub(len).wrapping_sub(down);
                let top = self.shift_by(src, Shift::Lsl, up);
                self.shift_by(top, Shift::Asr, bits.wrapping_sub(len).wrapping_sub(at))
            }
            _ => {
                let low = self.shift_by(src, Shift::Lsr, down);
                let mask = self.c(ty, ones(len));
                let field = self.cx.builder.ins().band(low, mask);
                let placed = self.shift_by(field, Shift::Lsl, at);
                if inst.op == Op::Bfm {
                    let dst = self.r(inst.rd, inst.sf);
                    let keep = self.c(ty, !ones(len).wrapping_shl(at.into()));
                    let rest = self.cx.builder.ins().band(dst, keep);
                    self.cx.builder.ins().bor(rest, placed)
                } else {
                    placed
                }
            }
        };
        self.set_r(inst.rd, result);
    }

    /// The instructions with two register operands and no flags.
    pub(super) fn two_source(&mut self, inst: &Inst) {
        let ty = ty(inst.sf);
        let (a, b) = (self.r(inst.rn, inst.sf), self.r(inst.rm, inst.sf));
        let result = match inst.op {
            // Cranelift takes a shift amount modulo the operand width, as A64 does.
            Op::Lslv => self.cx.builder.ins().ishl(a, b),
            Op::Lsrv => self.cx.builder.ins().ushr(a, b),
            Op::Asrv => self.cx.builder.ins().sshr(a, b),
            Op::Rorv => self.cx.builder.ins().rotr(a, b),
            Op::Smulh => self.cx.builder.ins().smulhi(a, b),
            Op::Umulh => self.cx.builder.ins().umulhi(a, b),
            Op::Extr if inst.amount == 0 => b,
            Op::Extr if inst.rn == inst.rm => self.shift_by(a, Shift::Ror, inst.amount),
            Op::Extr => {
                let bits: u8 = if inst.sf { 64 } else { 32 };
                let low = self.shift_by(b, Shift::Lsr, inst.amount);
                let high = self.shift_by(a, Shift::Lsl, bits.wrapping_sub(inst.amount));
                self.cx.builder.ins().bor(low, high)
            }
            _ => self.divide(inst.op == Op::Sdiv, ty, a, b),
        };
        self.set_r(inst.rd, result);
    }

    /// A64 division never traps: dividing by zero gives zero, and the one signed overflow
    /// gives the dividend. Cranelift's division traps in both cases, so the divisor is
    /// replaced by one first.
    fn divide(&mut self, signed: bool, ty: Type, a: Value, b: Value) -> Value {
        let zero = self.c(ty, 0);
        let one = self.c(ty, 1);
        let by_zero = self.cx.builder.ins().icmp(IntCC::Equal, b, zero);
        let unsafe_divisor = if signed {
            let min = self.c(ty, if ty == I32 { i32::MIN as u32 as u64 } else { i64::MIN as u64 });
            let ones = self.c(ty, u64::MAX);
            let a_min = self.cx.builder.ins().icmp(IntCC::Equal, a, min);
            let b_ones = self.cx.builder.ins().icmp(IntCC::Equal, b, ones);
            let overflow = self.cx.builder.ins().band(a_min, b_ones);
            self.cx.builder.ins().bor(by_zero, overflow)
        } else {
            by_zero
        };
        let divisor = self.cx.builder.ins().select(unsafe_divisor, one, b);
        // With the divisor replaced by one, the overflow case already gives the right answer.
        let quotient =
            if signed { self.cx.builder.ins().sdiv(a, divisor) } else { self.cx.builder.ins().udiv(a, divisor) };
        self.cx.builder.ins().select(by_zero, zero, quotient)
    }

    /// `madd`, `msub` and the forms that widen 32-bit operands.
    pub(super) fn multiply(&mut self, inst: &Inst) {
        let (a, b) = match inst.op {
            Op::Madd | Op::Msub => (self.r(inst.rn, inst.sf), self.r(inst.rm, inst.sf)),
            _ => {
                let extend = if matches!(inst.op, Op::Smaddl | Op::Smsubl) { Extend::Sxtw } else { Extend::Uxtw };
                let (n, m) = (self.x(inst.rn), self.x(inst.rm));
                (self.extend(n, extend), self.extend(m, extend))
            }
        };
        let wide = inst.sf || !matches!(inst.op, Op::Madd | Op::Msub);
        let product = self.cx.builder.ins().imul(a, b);
        let result = if inst.ra == crate::decode::ZR && matches!(inst.op, Op::Madd | Op::Smaddl | Op::Umaddl) {
            product
        } else {
            let addend = self.r(inst.ra, wide);
            match inst.op {
                Op::Madd | Op::Smaddl | Op::Umaddl => self.cx.builder.ins().iadd(addend, product),
                _ => self.cx.builder.ins().isub(addend, product),
            }
        };
        self.set_r(inst.rd, result);
    }

    /// The instructions with one register operand.
    pub(super) fn one_source(&mut self, inst: &Inst) {
        let ty = ty(inst.sf);
        let a = self.r(inst.rn, inst.sf);
        let result = match inst.op {
            Op::Rbit => self.cx.builder.ins().bitrev(a),
            Op::Rev => self.cx.builder.ins().bswap(a),
            // The bytes of each 32-bit half swapped: all eight swapped, and the halves back.
            Op::Rev32 => {
                let swapped = self.cx.builder.ins().bswap(a);
                self.shift_by(swapped, Shift::Ror, 32)
            }
            Op::Rev16 => {
                let odd = self.c(ty, 0xff00_ff00_ff00_ff00);
                let even = self.c(ty, 0x00ff_00ff_00ff_00ff);
                let high = self.cx.builder.ins().band(a, odd);
                let low = self.cx.builder.ins().band(a, even);
                let down = self.shift_by(high, Shift::Lsr, 8);
                let up = self.shift_by(low, Shift::Lsl, 8);
                self.cx.builder.ins().bor(down, up)
            }
            Op::Clz => self.cx.builder.ins().clz(a),
            _ => self.cx.builder.ins().cls(a),
        };
        self.set_r(inst.rd, result);
    }

    /// `csel`, `csinc`, `csinv` and `csneg`.
    pub(super) fn conditional_select(&mut self, inst: &Inst) {
        let cond = self.cond(inst.cond);
        let (a, b) = (self.r(inst.rn, inst.sf), self.r(inst.rm, inst.sf));
        let otherwise = match inst.op {
            Op::Csel => b,
            Op::Csinc => self.cx.builder.ins().iadd_imm_s(b, 1),
            Op::Csinv => self.cx.builder.ins().bnot(b),
            _ => self.cx.builder.ins().ineg(b),
        };
        let result = self.cx.builder.ins().select(cond, a, otherwise);
        self.set_r(inst.rd, result);
    }

    /// `ccmp` and `ccmn`: a comparison if the condition holds, and given flags if not.
    pub(super) fn conditional_compare(&mut self, inst: &Inst) {
        let cond = self.cond(inst.cond);
        let (a, b) = (self.r(inst.rn, inst.sf), self.operand(inst));
        let then = Box::new(if inst.op == Op::Ccmp { FlagSrc::Sub(a, b) } else { FlagSrc::Add(a, b) });
        self.set_flags(FlagSrc::Either { cond, then, otherwise: inst.flags });
    }

    /// `movk`: sixteen bits of the register replaced.
    pub(super) fn move_keep(&mut self, inst: &Inst) {
        let old = self.x(inst.rd);
        let at = u32::from(inst.amount);
        let keep = !(0xffff_u64.wrapping_shl(at)) & if inst.sf { u64::MAX } else { 0xffff_ffff };
        let rest = self.cx.builder.ins().band_imm_s(old, keep as i64);
        let value = self.cx.builder.ins().bor_imm_s(rest, (inst.imm as u64).wrapping_shl(at) as i64);
        self.set_x(inst.rd, value);
    }
}

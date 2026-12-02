//! F and D instructions.
//!
//! A float register is an `f64` SSA value. A single-precision value lives in it NaN-boxed, as
//! on hardware: the low 32 bits hold the value and the high 32 bits are all ones.
//!
//! Where this differs from RISC-V, all of it about state most programs never look at:
//! - the accrued exception flags (`fflags`) are not updated;
//! - arithmetic always rounds to nearest-even: a dynamic rounding mode other than that, and a
//!   static one on anything but a float-to-integer conversion, is ignored.
//!
//! Every NaN an arithmetic instruction produces is the canonical one, as RISC-V specifies
//! (`canonical`); the host's own NaN differs between x86-64 and arm64. Moves, loads, stores
//! and sign injection keep a NaN's bits. The interpreter gives every instruction the same
//! meaning (`crates/rv64/src/interp/float.rs`), and a test compares the two bit for bit
//! (`crates/vm/tests/rv64_fp_differential.rs`).

use cranelift_codegen::ir::condcodes::{FloatCC, IntCC};
use cranelift_codegen::ir::types::{F32, F64, I32, I64};
use cranelift_codegen::ir::immediates::{Ieee32, Ieee64};
use cranelift_codegen::ir::{InstBuilder, MemFlagsData, Value};

use wasmtime_environ::WasmResult;

use super::Lower;
use crate::decode::{Inst, Op};

const BOX: u64 = 0xffff_ffff_0000_0000;
const CANONICAL_F32: u32 = 0x7fc0_0000;
const CANONICAL_F64: u64 = 0x7ff8_0000_0000_0000;

impl Lower<'_, '_, '_, '_> {
    fn bits64(&mut self, value: Value) -> Value {
        self.cx.builder.ins().bitcast(I64, MemFlagsData::new(), value)
    }

    fn float_of_bits64(&mut self, bits: Value) -> Value {
        self.cx.builder.ins().bitcast(F64, MemFlagsData::new(), bits)
    }

    /// The single-precision value in float register `reg`; the canonical NaN if the register
    /// does not hold a boxed single.
    fn f32(&mut self, reg: u8) -> Value {
        let value = self.f(reg);
        let bits = self.bits64(value);
        let low = self.cx.builder.ins().ireduce(I32, bits);
        let thirty_two = self.iconst(32);
        let high = self.cx.builder.ins().ushr(bits, thirty_two);
        let ones = self.iconst(0xffff_ffff);
        let boxed = self.cx.builder.ins().icmp(IntCC::Equal, high, ones);
        let nan = self.cx.builder.ins().iconst(I32, 0x7fc0_0000);
        let single = self.cx.builder.ins().select(boxed, low, nan);
        self.cx.builder.ins().bitcast(F32, MemFlagsData::new(), single)
    }

    /// Boxes the 32-bit pattern `bits` into float register `reg`.
    fn set_f32_bits(&mut self, reg: u8, bits: Value) {
        let wide = self.cx.builder.ins().uextend(I64, bits);
        let mask = self.iconst(BOX);
        let boxed = self.cx.builder.ins().bor(wide, mask);
        let value = self.float_of_bits64(boxed);
        self.set_f(reg, value);
    }

    fn fget(&mut self, reg: u8, dbl: bool) -> Value {
        if dbl { self.f(reg) } else { self.f32(reg) }
    }

    fn fset(&mut self, reg: u8, dbl: bool, value: Value) {
        if dbl {
            self.set_f(reg, value);
        } else {
            let bits = self.cx.builder.ins().bitcast(I32, MemFlagsData::new(), value);
            self.set_f32_bits(reg, bits);
        }
    }

    fn fconst(&mut self, dbl: bool, value: f64) -> Value {
        if dbl {
            self.cx.builder.ins().f64const(value)
        } else {
            self.cx.builder.ins().f32const(value as f32)
        }
    }

    fn is_nan(&mut self, value: Value) -> Value {
        self.cx.builder.ins().fcmp(FloatCC::Unordered, value, value)
    }

    /// `value`, the result of an arithmetic instruction, with a NaN replaced by the canonical
    /// one.
    fn canonical(&mut self, value: Value, dbl: bool) -> Value {
        let nan = self.is_nan(value);
        let canonical = if dbl {
            self.cx.builder.ins().f64const(Ieee64::with_bits(CANONICAL_F64))
        } else {
            self.cx.builder.ins().f32const(Ieee32::with_bits(CANONICAL_F32))
        };
        self.cx.builder.ins().select(nan, canonical, value)
    }

    /// Writes the result of an arithmetic instruction: a NaN becomes the canonical one.
    fn fset_arith(&mut self, reg: u8, dbl: bool, value: Value) {
        let value = self.canonical(value, dbl);
        self.fset(reg, dbl, value);
    }

    pub(super) fn float(&mut self, inst: &Inst) -> WasmResult<()> {
        use Op::*;
        let (rd, rs1, rs2, dbl) = (inst.rd, inst.rs1, inst.rs2, inst.dbl);
        match inst.op {
            Fl => {
                let (addr, flags) = self.mem(rs1, inst.imm, if dbl { 8 } else { 4 })?;
                if dbl {
                    let value = self.cx.builder.ins().load(F64, flags, addr, 0);
                    self.set_f(rd, value);
                } else {
                    let bits = self.cx.builder.ins().load(I32, flags, addr, 0);
                    self.set_f32_bits(rd, bits);
                }
            }
            Fs => {
                let value = self.f(rs2);
                let (addr, flags) = self.mem(rs1, inst.imm, if dbl { 8 } else { 4 })?;
                if dbl {
                    self.cx.builder.ins().store(flags, value, addr, 0);
                } else {
                    // `fsw` stores the low half whatever the register holds.
                    let bits = self.bits64(value);
                    self.cx.builder.ins().istore32(flags, bits, addr, 0);
                }
            }
            Fadd | Fsub | Fmul | Fdiv => {
                let (a, b) = (self.fget(rs1, dbl), self.fget(rs2, dbl));
                let ins = self.cx.builder.ins();
                let value = match inst.op {
                    Fadd => ins.fadd(a, b),
                    Fsub => ins.fsub(a, b),
                    Fmul => ins.fmul(a, b),
                    _ => ins.fdiv(a, b),
                };
                self.fset_arith(rd, dbl, value);
            }
            Fsqrt => {
                let a = self.fget(rs1, dbl);
                let value = self.cx.builder.ins().sqrt(a);
                self.fset_arith(rd, dbl, value);
            }
            Fmadd | Fmsub | Fnmsub | Fnmadd => {
                let (mut a, b, mut c) = (self.fget(rs1, dbl), self.fget(rs2, dbl), self.fget(inst.rs3, dbl));
                // fmsub: a*b - c, fnmsub: -(a*b) + c, fnmadd: -(a*b) - c
                if matches!(inst.op, Fnmsub | Fnmadd) {
                    a = self.cx.builder.ins().fneg(a);
                }
                if matches!(inst.op, Fmsub | Fnmadd) {
                    c = self.cx.builder.ins().fneg(c);
                }
                let value = self.cx.builder.ins().fma(a, b, c);
                self.fset_arith(rd, dbl, value);
            }
            Fmin | Fmax => {
                // RISC-V returns the other operand when one is a NaN, and the canonical NaN
                // when both are; Cranelift returns a NaN when either is.
                let (a, b) = (self.fget(rs1, dbl), self.fget(rs2, dbl));
                let both = if inst.op == Fmin {
                    self.cx.builder.ins().fmin(a, b)
                } else {
                    self.cx.builder.ins().fmax(a, b)
                };
                let (a_nan, b_nan) = (self.is_nan(a), self.is_nan(b));
                let unless_b_nan = self.cx.builder.ins().select(b_nan, a, both);
                let value = self.cx.builder.ins().select(a_nan, b, unless_b_nan);
                self.fset_arith(rd, dbl, value);
            }
            Fsgnj | Fsgnjn | Fsgnjx => {
                let (a, b) = (self.fget(rs1, dbl), self.fget(rs2, dbl));
                let value = match inst.op {
                    // The same register twice is how `fmv`, `fneg` and `fabs` are spelled.
                    Fsgnj if rs1 == rs2 => a,
                    Fsgnjn if rs1 == rs2 => self.cx.builder.ins().fneg(a),
                    Fsgnjx if rs1 == rs2 => self.cx.builder.ins().fabs(a),
                    Fsgnj => self.cx.builder.ins().fcopysign(a, b),
                    Fsgnjn => {
                        let flipped = self.cx.builder.ins().fneg(b);
                        self.cx.builder.ins().fcopysign(a, flipped)
                    }
                    _ => {
                        // The sign becomes sign(a) ^ sign(b): flip a's sign when b is negative.
                        let negated = self.cx.builder.ins().fneg(a);
                        let plus_one = self.fconst(dbl, 1.0);
                        let signed_one = self.cx.builder.ins().fcopysign(plus_one, b);
                        let zero = self.fconst(dbl, 0.0);
                        let b_negative = self.cx.builder.ins().fcmp(FloatCC::LessThan, signed_one, zero);
                        self.cx.builder.ins().select(b_negative, negated, a)
                    }
                };
                self.fset(rd, dbl, value);
            }
            FcvtFloat => {
                // `dbl` is the destination format.
                if dbl {
                    let a = self.f32(rs1);
                    let value = self.cx.builder.ins().fpromote(F64, a);
                    self.fset_arith(rd, true, value);
                } else {
                    let a = self.f(rs1);
                    let value = self.cx.builder.ins().fdemote(F32, a);
                    self.fset_arith(rd, false, value);
                }
            }
            FcvtToInt => {
                let a = self.fget(rs1, dbl);
                let rounded = self.round(a, dbl, inst.rm);
                let nan = self.is_nan(a);
                let (ty, signed) = match rs2 {
                    0 => (I32, true),
                    1 => (I32, false),
                    2 => (I64, true),
                    _ => (I64, false),
                };
                // Saturating, as RISC-V specifies; only NaN differs (it converts to the
                // largest value, not zero).
                let converted = if signed {
                    self.cx.builder.ins().fcvt_to_sint_sat(ty, rounded)
                } else {
                    self.cx.builder.ins().fcvt_to_uint_sat(ty, rounded)
                };
                let largest = match (ty == I32, signed) {
                    (true, true) => i64::from(i32::MAX),
                    (false, true) => i64::MAX,
                    (_, false) => -1,
                };
                let largest = self.cx.builder.ins().iconst(ty, largest);
                let value = self.cx.builder.ins().select(nan, largest, converted);
                // A 32-bit result is sign-extended, the unsigned one too.
                let value = if ty == I32 { self.cx.builder.ins().sextend(I64, value) } else { value };
                self.set_x(rd, value);
            }
            FcvtFromInt => {
                let source = self.x(rs1);
                let ty = if dbl { F64 } else { F32 };
                let ins = self.cx.builder.ins();
                let value = match rs2 {
                    0 => {
                        let low = ins.ireduce(I32, source);
                        self.cx.builder.ins().fcvt_from_sint(ty, low)
                    }
                    1 => {
                        let low = ins.ireduce(I32, source);
                        self.cx.builder.ins().fcvt_from_uint(ty, low)
                    }
                    2 => ins.fcvt_from_sint(ty, source),
                    _ => ins.fcvt_from_uint(ty, source),
                };
                self.fset(rd, dbl, value);
            }
            FmvToInt => {
                let value = self.f(rs1);
                let bits = self.bits64(value);
                let value = if dbl {
                    bits
                } else {
                    let low = self.cx.builder.ins().ireduce(I32, bits);
                    self.cx.builder.ins().sextend(I64, low)
                };
                self.set_x(rd, value);
            }
            FmvFromInt => {
                let bits = self.x(rs1);
                if dbl {
                    let value = self.float_of_bits64(bits);
                    self.set_f(rd, value);
                } else {
                    let low = self.cx.builder.ins().ireduce(I32, bits);
                    self.set_f32_bits(rd, low);
                }
            }
            Feq | Flt | Fle => {
                let (a, b) = (self.fget(rs1, dbl), self.fget(rs2, dbl));
                let cc = match inst.op {
                    Feq => FloatCC::Equal,
                    Flt => FloatCC::LessThan,
                    _ => FloatCC::LessThanOrEqual,
                };
                let bit = self.cx.builder.ins().fcmp(cc, a, b);
                let value = self.cx.builder.ins().uextend(I64, bit);
                self.set_x(rd, value);
            }
            Fclass => {
                let value = self.classify(rs1, dbl);
                self.set_x(rd, value);
            }
            // `inst` sends only the operations above here.
            _ => {}
        }
        Ok(())
    }

    /// Rounds `value` to an integral value in rounding mode `rm`, ahead of a conversion that
    /// truncates.
    fn round(&mut self, value: Value, dbl: bool, rm: u8) -> Value {
        match rm {
            1 => value,
            2 => self.cx.builder.ins().floor(value),
            3 => self.cx.builder.ins().ceil(value),
            4 => {
                // To nearest, ties away from zero. `value - trunc(value)` is exact.
                let whole = self.cx.builder.ins().trunc(value);
                let frac = self.cx.builder.ins().fsub(value, whole);
                let frac = self.cx.builder.ins().fabs(frac);
                let half = self.fconst(dbl, 0.5);
                let away = self.cx.builder.ins().fcmp(FloatCC::GreaterThanOrEqual, frac, half);
                let one = self.fconst(dbl, 1.0);
                let step = self.cx.builder.ins().fcopysign(one, value);
                let bumped = self.cx.builder.ins().fadd(whole, step);
                self.cx.builder.ins().select(away, bumped, whole)
            }
            // Nearest-even, and the dynamic mode, which is taken to be nearest-even.
            _ => self.cx.builder.ins().nearest(value),
        }
    }

    /// `fclass`: a one-hot classification of the value in float register `reg`.
    fn classify(&mut self, reg: u8, dbl: bool) -> Value {
        let value = self.f(reg);
        let raw = self.bits64(value);
        // Work on a 64-bit pattern either way; a single is widened to its own fields.
        let (bits, exp_bits, frac_bits) = if dbl {
            (raw, 11u64, 52u64)
        } else {
            let mask = self.iconst(0xffff_ffff);
            let low = self.cx.builder.ins().band(raw, mask);
            let thirty_two = self.iconst(32);
            let high = self.cx.builder.ins().ushr(raw, thirty_two);
            let boxed = self.cx.builder.ins().icmp(IntCC::Equal, high, mask);
            let nan = self.iconst(0x7fc0_0000);
            (self.cx.builder.ins().select(boxed, low, nan), 8, 23)
        };
        let exp_max = u64::MAX >> 64_u64.saturating_sub(exp_bits);
        let sign_shift = self.iconst(exp_bits.saturating_add(frac_bits));
        let negative = self.cx.builder.ins().ushr(bits, sign_shift);
        let frac_shift = self.iconst(frac_bits);
        let exp_field = self.cx.builder.ins().ushr(bits, frac_shift);
        let exp_mask = self.iconst(exp_max);
        let exp = self.cx.builder.ins().band(exp_field, exp_mask);
        let frac_mask = self.iconst(u64::MAX >> 64_u64.saturating_sub(frac_bits));
        let frac = self.cx.builder.ins().band(bits, frac_mask);
        let quiet_shift = self.iconst(frac_bits.saturating_sub(1));
        let quiet = self.cx.builder.ins().ushr(frac, quiet_shift);

        let zero = self.iconst(0);
        let exp_zero = self.cx.builder.ins().icmp(IntCC::Equal, exp, zero);
        let exp_ones = self.cx.builder.ins().icmp(IntCC::Equal, exp, exp_mask);
        let frac_zero = self.cx.builder.ins().icmp(IntCC::Equal, frac, zero);

        // Bit index for a positive value of each kind; the negative one is `7 - index`
        // for the four ordinary kinds (infinity 7/0, normal 6/1, subnormal 5/2, zero 4/3).
        let c = |this: &mut Self, v: u64| this.iconst(v);
        let (inf, normal, subnormal, zero_kind) = (c(self, 7), c(self, 6), c(self, 5), c(self, 4));
        let small = self.cx.builder.ins().select(frac_zero, zero_kind, subnormal);
        let finite = self.cx.builder.ins().select(exp_zero, small, normal);
        let ordinary = self.cx.builder.ins().select(exp_ones, inf, finite);
        let seven = self.iconst(7);
        let mirrored = self.cx.builder.ins().isub(seven, ordinary);
        let is_negative = self.cx.builder.ins().icmp(IntCC::NotEqual, negative, zero);
        let ordinary = self.cx.builder.ins().select(is_negative, mirrored, ordinary);
        // NaN: 8 signaling, 9 quiet, whatever the sign.
        let eight = self.iconst(8);
        let nan_index = self.cx.builder.ins().iadd(eight, quiet);
        let frac_nonzero = self.cx.builder.ins().icmp(IntCC::NotEqual, frac, zero);
        let is_nan = self.cx.builder.ins().band(exp_ones, frac_nonzero);
        let index = self.cx.builder.ins().select(is_nan, nan_index, ordinary);
        let one = self.iconst(1);
        self.cx.builder.ins().ishl(one, index)
    }
}

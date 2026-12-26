//! Scalar floating point.
//!
//! A floating-point register is the low bits of a SIMD register, and writing one clears the
//! rest. Within a block the scalar last written to a register is remembered, so a chain of
//! floating-point operations computes on scalars and builds the vectors only for what
//! outlives the block.
//!
//! The arithmetic is the model of `wasmos_aarch64::fp`: the host's, with every NaN it
//! computes replaced by the default NaN.

use cranelift_codegen::ir::condcodes::FloatCC;
use cranelift_codegen::ir::types::{F32, F32X4, F64, F64X2, I32, I32X4, I64, I64X2, I8X16};
use cranelift_codegen::ir::{Endianness, InstBuilder, MemFlagsData, Type, Value};
use wasmos_aarch64::fp::{DEFAULT_NAN_32, DEFAULT_NAN_64};
use wasmtime_environ::WasmResult;

use super::flags::FlagSrc;
use super::Lower;
use crate::decode::{Inst, Mode, Op, Rounding};

/// The flags a vector is reinterpreted under: lane 0 is the low bits, as in memory.
fn lanes() -> MemFlagsData {
    MemFlagsData::new().with_endianness(Endianness::Little)
}

/// Whether the reference executor runs the scalar floating-point instruction `inst`: half
/// precision, fixed point and rounding to nearest with ties away are rare.
pub(super) fn rare(inst: &Inst) -> bool {
    match inst.op {
        Op::Fcvt => inst.size == 1 || inst.flags == 1,
        Op::Frint => Rounding::of(inst.flags) == Rounding::Away,
        Op::Scvtf | Op::Ucvtf => inst.amount != 0,
        Op::Fcvts | Op::Fcvtu => inst.amount != 0 || Rounding::of(inst.flags) == Rounding::Away,
        _ => false,
    }
}

impl Lower<'_, '_, '_, '_> {
    /// The low bits of SIMD register `reg` as a scalar of type `ty`, `F32` or `F64`.
    pub(super) fn scalar(&mut self, reg: u8, ty: Type) -> Value {
        let known = self.scalars.get(usize::from(reg & 31)).copied().flatten();
        if let Some(value) = known.filter(|&value| self.cx.builder.func.dfg.value_type(value) == ty) {
            return value;
        }
        let vector = self.v(reg);
        let lanes_ty = if ty == F32 { F32X4 } else { F64X2 };
        let typed = self.cx.builder.ins().bitcast(lanes_ty, lanes(), vector);
        self.cx.builder.ins().extractlane(typed, 0)
    }

    /// Writes the scalar `value` to SIMD register `reg` and clears the register's other bits.
    pub(super) fn set_scalar(&mut self, reg: u8, value: Value) {
        let lanes_ty = if self.cx.builder.func.dfg.value_type(value) == F32 { F32X4 } else { F64X2 };
        let vector = self.cx.builder.ins().scalar_to_vector(lanes_ty, value);
        let bytes = self.cx.builder.ins().bitcast(I8X16, lanes(), vector);
        self.set_v(reg, bytes);
        if let Some(slot) = self.scalars.get_mut(usize::from(reg & 31)) {
            *slot = Some(value);
        }
    }

    /// The low bits of SIMD register `reg` as an integer of type `ty`, `I32` or `I64`.
    pub(super) fn bits(&mut self, reg: u8, ty: Type) -> Value {
        let vector = self.v(reg);
        let lanes_ty = if ty == I32 { I32X4 } else { I64X2 };
        let typed = self.cx.builder.ins().bitcast(lanes_ty, lanes(), vector);
        self.cx.builder.ins().extractlane(typed, 0)
    }

    /// Writes the integer `value` to the low bits of SIMD register `reg` and clears the rest.
    pub(super) fn set_bits(&mut self, reg: u8, value: Value) {
        let lanes_ty = if self.cx.builder.func.dfg.value_type(value) == I32 { I32X4 } else { I64X2 };
        let vector = self.cx.builder.ins().scalar_to_vector(lanes_ty, value);
        let bytes = self.cx.builder.ins().bitcast(I8X16, lanes(), vector);
        self.set_v(reg, bytes);
    }

    /// `value` as it is written: a NaN is the default NaN.
    pub(super) fn canonical(&mut self, value: Value) -> Value {
        let default = self.default_nan(self.cx.builder.func.dfg.value_type(value));
        let nan = self.cx.builder.ins().fcmp(FloatCC::Unordered, value, value);
        self.cx.builder.ins().select(nan, default, value)
    }

    fn default_nan(&mut self, ty: Type) -> Value {
        if ty == F32 {
            self.cx.builder.ins().f32const(f32::from_bits(DEFAULT_NAN_32))
        } else {
            self.cx.builder.ins().f64const(f64::from_bits(DEFAULT_NAN_64))
        }
    }

    /// `fmaxnm` and `fminnm`: a quiet NaN beside a number is taken as missing, so each
    /// operand that is one is replaced by the other before the comparison.
    fn number(&mut self, max: bool, a: Value, b: Value) -> Value {
        let ty = self.cx.builder.func.dfg.value_type(a);
        let (int, quiet) = if ty == F32 { (I32, 0x0040_0000_u64) } else { (I64, 0x0008_0000_0000_0000) };
        let quiet_nan = |this: &mut Self, value: Value| {
            let nan = this.cx.builder.ins().fcmp(FloatCC::Unordered, value, value);
            let bits = this.cx.builder.ins().bitcast(int, MemFlagsData::new(), value);
            let mask = this.c(int, quiet);
            let quiet = this.cx.builder.ins().band(bits, mask);
            let quiet = this.cx.builder.ins().icmp_imm_s(cranelift_codegen::ir::condcodes::IntCC::NotEqual, quiet, 0);
            this.cx.builder.ins().band(nan, quiet)
        };
        let (a_missing, b_missing) = (quiet_nan(self, a), quiet_nan(self, b));
        let a_number = self.cx.builder.ins().fcmp(FloatCC::Ordered, a, a);
        let b_number = self.cx.builder.ins().fcmp(FloatCC::Ordered, b, b);
        let take_b = self.cx.builder.ins().band(a_missing, b_number);
        let take_a = self.cx.builder.ins().band(b_missing, a_number);
        let first = self.cx.builder.ins().select(take_b, b, a);
        let second = self.cx.builder.ins().select(take_a, a, b);
        if max { self.cx.builder.ins().fmax(first, second) } else { self.cx.builder.ins().fmin(first, second) }
    }

    /// `value` rounded to an integral value in its own format, if the engine has the mode.
    fn round(&mut self, value: Value, rounding: Rounding) -> Option<Value> {
        let ins = self.cx.builder.ins();
        Some(match rounding {
            Rounding::Nearest | Rounding::Current => ins.nearest(value),
            Rounding::Up => ins.ceil(value),
            Rounding::Down => ins.floor(value),
            Rounding::Zero => ins.trunc(value),
            Rounding::Away => return None,
        })
    }

    /// A scalar floating-point instruction.
    pub(super) fn float(&mut self, inst: &Inst) -> WasmResult<()> {
        let ty = if inst.size == 2 { F32 } else { F64 };
        let int = if inst.sf { I64 } else { I32 };
        if rare(inst) {
            return self.execute(inst);
        }
        let value = match inst.op {
            Op::Fmov => self.scalar(inst.rn, ty),
            Op::Fabs => {
                let a = self.scalar(inst.rn, ty);
                self.cx.builder.ins().fabs(a)
            }
            Op::Fneg => {
                let a = self.scalar(inst.rn, ty);
                self.cx.builder.ins().fneg(a)
            }
            Op::Fsqrt => {
                let a = self.scalar(inst.rn, ty);
                let root = self.cx.builder.ins().sqrt(a);
                self.canonical(root)
            }
            Op::Fcvt => {
                let a = self.scalar(inst.rn, ty);
                let converted =
                    if inst.flags == 3 { self.cx.builder.ins().fpromote(F64, a) } else { self.cx.builder.ins().fdemote(F32, a) };
                self.canonical(converted)
            }
            Op::Frint => {
                let a = self.scalar(inst.rn, ty);
                let rounded = self.round(a, Rounding::of(inst.flags)).unwrap_or(a);
                self.canonical(rounded)
            }
            Op::Fadd | Op::Fsub | Op::Fmul | Op::Fdiv | Op::Fnmul | Op::Fmax | Op::Fmin | Op::Fmaxnm | Op::Fminnm => {
                let (a, b) = (self.scalar(inst.rn, ty), self.scalar(inst.rm, ty));
                let ins = self.cx.builder.ins();
                let result = match inst.op {
                    Op::Fadd => ins.fadd(a, b),
                    Op::Fsub => ins.fsub(a, b),
                    Op::Fmul => ins.fmul(a, b),
                    Op::Fdiv => ins.fdiv(a, b),
                    // The product is negated after it is made a default NaN: the one
                    // result that is a NaN with its sign set.
                    Op::Fnmul => {
                        let product = ins.fmul(a, b);
                        let product = self.canonical(product);
                        let negated = self.cx.builder.ins().fneg(product);
                        self.set_scalar(inst.rd, negated);
                        return Ok(());
                    }
                    Op::Fmax => ins.fmax(a, b),
                    Op::Fmin => ins.fmin(a, b),
                    op => self.number(op == Op::Fmaxnm, a, b),
                };
                self.canonical(result)
            }
            // `rd = ±ra ± rn * rm`, rounded once.
            Op::Fmadd | Op::Fmsub | Op::Fnmadd | Op::Fnmsub => {
                let (a, b, c) = (self.scalar(inst.rn, ty), self.scalar(inst.rm, ty), self.scalar(inst.ra, ty));
                let a = if matches!(inst.op, Op::Fmsub | Op::Fnmadd) { self.cx.builder.ins().fneg(a) } else { a };
                let c = if matches!(inst.op, Op::Fnmadd | Op::Fnmsub) { self.cx.builder.ins().fneg(c) } else { c };
                let result = self.cx.builder.ins().fma(a, b, c);
                self.canonical(result)
            }
            Op::Fcmp | Op::Fccmp => {
                let a = self.scalar(inst.rn, ty);
                let with_zero = inst.op == Op::Fcmp && inst.mode == Mode::Imm;
                let b = match (with_zero, ty) {
                    (false, _) => self.scalar(inst.rm, ty),
                    (true, F32) => self.cx.builder.ins().f32const(0.0),
                    (true, _) => self.cx.builder.ins().f64const(0.0),
                };
                let compared = FlagSrc::Float(a, b);
                if inst.op == Op::Fccmp {
                    let cond = self.cond(inst.cond);
                    self.set_flags(FlagSrc::Either { cond, then: Box::new(compared), otherwise: inst.flags });
                } else {
                    self.set_flags(compared);
                }
                return Ok(());
            }
            Op::Fcsel => {
                let cond = self.cond(inst.cond);
                let (a, b) = (self.scalar(inst.rn, ty), self.scalar(inst.rm, ty));
                self.cx.builder.ins().select(cond, a, b)
            }
            Op::FmovImm if ty == F32 => self.cx.builder.ins().f32const(f32::from_bits(inst.imm as u32)),
            Op::FmovImm => self.cx.builder.ins().f64const(f64::from_bits(inst.imm as u64)),
            Op::Scvtf | Op::Ucvtf => {
                let a = self.r(inst.rn, inst.sf);
                if inst.op == Op::Scvtf {
                    self.cx.builder.ins().fcvt_from_sint(ty, a)
                } else {
                    self.cx.builder.ins().fcvt_from_uint(ty, a)
                }
            }
            // To an integer: saturated at its range, and zero for a NaN.
            Op::Fcvts | Op::Fcvtu => {
                let a = self.scalar(inst.rn, ty);
                let rounded = self.round(a, Rounding::of(inst.flags)).unwrap_or(a);
                let result = if inst.op == Op::Fcvts {
                    self.cx.builder.ins().fcvt_to_sint_sat(int, rounded)
                } else {
                    self.cx.builder.ins().fcvt_to_uint_sat(int, rounded)
                };
                self.set_r(inst.rd, result);
                return Ok(());
            }
            Op::FmovToInt => {
                let result = if inst.flags != 0 {
                    // The upper half of the vector.
                    let vector = self.v(inst.rn);
                    let halves = self.cx.builder.ins().bitcast(I64X2, lanes(), vector);
                    self.cx.builder.ins().extractlane(halves, 1)
                } else {
                    let a = self.scalar(inst.rn, ty);
                    self.cx.builder.ins().bitcast(int, MemFlagsData::new(), a)
                };
                self.set_r(inst.rd, result);
                return Ok(());
            }
            Op::FmovFromInt if inst.flags != 0 => {
                let vector = self.v(inst.rd);
                let halves = self.cx.builder.ins().bitcast(I64X2, lanes(), vector);
                let high = self.x(inst.rn);
                let halves = self.cx.builder.ins().insertlane(halves, high, 1);
                let bytes = self.cx.builder.ins().bitcast(I8X16, lanes(), halves);
                self.set_v(inst.rd, bytes);
                return Ok(());
            }
            _ => {
                let a = self.r(inst.rn, inst.sf);
                self.cx.builder.ins().bitcast(ty, MemFlagsData::new(), a)
            }
        };
        self.set_scalar(inst.rd, value);
        Ok(())
    }
}

//! Numeric instructions: constants, arithmetic, comparisons and conversions.
//!
//! Ported from upstream's `code_translator.rs`, one Cranelift instruction for one Wasm
//! instruction. The ones that can trap (division, remainder, conversion of a float to an
//! integer) use the Cranelift instruction that traps by itself, with the codes of
//! [`crate::trap`].

use cranelift_codegen::ir::condcodes::{FloatCC, IntCC};
use cranelift_codegen::ir::immediates::{Ieee32, Ieee64};
use cranelift_codegen::ir::{types, InstBuilder, MemFlagsData, Type, Value};
use wasmparser::Operator;

use super::Cx;
use crate::error::CompileError;

fn unary(
    cx: &mut Cx<'_, '_>,
    f: impl FnOnce(&mut Cx<'_, '_>, Value) -> Value,
) -> Result<(), CompileError> {
    let arg = cx.s.pop1()?;
    let value = f(cx, arg);
    cx.s.push1(value);
    Ok(())
}

fn binary(
    cx: &mut Cx<'_, '_>,
    f: impl FnOnce(&mut Cx<'_, '_>, Value, Value) -> Value,
) -> Result<(), CompileError> {
    let (first, second) = cx.s.pop2()?;
    let value = f(cx, first, second);
    cx.s.push1(value);
    Ok(())
}

/// A comparison of integers. Its result is an `i32` of 0 or 1.
fn icmp(cx: &mut Cx<'_, '_>, cc: IntCC) -> Result<(), CompileError> {
    binary(cx, |cx, a, b| {
        let flag = cx.b.ins().icmp(cc, a, b);
        cx.b.ins().uextend(types::I32, flag)
    })
}

/// A comparison of floats. Its result is an `i32` of 0 or 1.
fn fcmp(cx: &mut Cx<'_, '_>, cc: FloatCC) -> Result<(), CompileError> {
    binary(cx, |cx, a, b| {
        let flag = cx.b.ins().fcmp(cc, a, b);
        cx.b.ins().uextend(types::I32, flag)
    })
}

fn convert(
    cx: &mut Cx<'_, '_>,
    f: impl FnOnce(&mut Cx<'_, '_>, Type, Value) -> Value,
    to: Type,
) -> Result<(), CompileError> {
    unary(cx, |cx, arg| f(cx, to, arg))
}

/// One numeric instruction. An instruction of a proposal the engine does not accept is an
/// error here; validation refuses it before.
pub(super) fn operator(cx: &mut Cx<'_, '_>, op: &Operator<'_>) -> Result<(), CompileError> {
    use types::{F32, F64, I32, I64};
    match op {
        Operator::I32Const { value } => {
            // The constant's bits, zero-extended: Cranelift wants an `i32` constant so.
            let value = cx.b.ins().iconst(I32, i64::from(value.cast_unsigned()));
            cx.s.push1(value);
        }
        Operator::I64Const { value } => {
            let value = cx.b.ins().iconst(I64, *value);
            cx.s.push1(value);
        }
        Operator::F32Const { value } => {
            let value = cx.b.ins().f32const(Ieee32::with_bits(value.bits()));
            cx.s.push1(value);
        }
        Operator::F64Const { value } => {
            let value = cx.b.ins().f64const(Ieee64::with_bits(value.bits()));
            cx.s.push1(value);
        }

        Operator::I32Clz | Operator::I64Clz => unary(cx, |cx, a| cx.b.ins().clz(a))?,
        Operator::I32Ctz | Operator::I64Ctz => unary(cx, |cx, a| cx.b.ins().ctz(a))?,
        Operator::I32Popcnt | Operator::I64Popcnt => unary(cx, |cx, a| cx.b.ins().popcnt(a))?,
        Operator::I64ExtendI32S => convert(cx, |cx, ty, a| cx.b.ins().sextend(ty, a), I64)?,
        Operator::I64ExtendI32U => convert(cx, |cx, ty, a| cx.b.ins().uextend(ty, a), I64)?,
        Operator::I32WrapI64 => convert(cx, |cx, ty, a| cx.b.ins().ireduce(ty, a), I32)?,
        Operator::I32Extend8S => unary(cx, |cx, a| {
            let low = cx.b.ins().ireduce(types::I8, a);
            cx.b.ins().sextend(I32, low)
        })?,
        Operator::I32Extend16S => unary(cx, |cx, a| {
            let low = cx.b.ins().ireduce(types::I16, a);
            cx.b.ins().sextend(I32, low)
        })?,
        Operator::I64Extend8S => unary(cx, |cx, a| {
            let low = cx.b.ins().ireduce(types::I8, a);
            cx.b.ins().sextend(I64, low)
        })?,
        Operator::I64Extend16S => unary(cx, |cx, a| {
            let low = cx.b.ins().ireduce(types::I16, a);
            cx.b.ins().sextend(I64, low)
        })?,
        Operator::I64Extend32S => unary(cx, |cx, a| {
            let low = cx.b.ins().ireduce(I32, a);
            cx.b.ins().sextend(I64, low)
        })?,
        Operator::F32Sqrt | Operator::F64Sqrt => unary(cx, |cx, a| cx.b.ins().sqrt(a))?,
        Operator::F32Ceil | Operator::F64Ceil => unary(cx, |cx, a| cx.b.ins().ceil(a))?,
        Operator::F32Floor | Operator::F64Floor => unary(cx, |cx, a| cx.b.ins().floor(a))?,
        Operator::F32Trunc | Operator::F64Trunc => unary(cx, |cx, a| cx.b.ins().trunc(a))?,
        Operator::F32Nearest | Operator::F64Nearest => unary(cx, |cx, a| cx.b.ins().nearest(a))?,
        Operator::F32Abs | Operator::F64Abs => unary(cx, |cx, a| cx.b.ins().fabs(a))?,
        Operator::F32Neg | Operator::F64Neg => unary(cx, |cx, a| cx.b.ins().fneg(a))?,

        Operator::F64ConvertI64U | Operator::F64ConvertI32U => {
            convert(cx, |cx, ty, a| cx.b.ins().fcvt_from_uint(ty, a), F64)?;
        }
        Operator::F64ConvertI64S | Operator::F64ConvertI32S => {
            convert(cx, |cx, ty, a| cx.b.ins().fcvt_from_sint(ty, a), F64)?;
        }
        Operator::F32ConvertI64U | Operator::F32ConvertI32U => {
            convert(cx, |cx, ty, a| cx.b.ins().fcvt_from_uint(ty, a), F32)?;
        }
        Operator::F32ConvertI64S | Operator::F32ConvertI32S => {
            convert(cx, |cx, ty, a| cx.b.ins().fcvt_from_sint(ty, a), F32)?;
        }
        Operator::F64PromoteF32 => convert(cx, |cx, ty, a| cx.b.ins().fpromote(ty, a), F64)?,
        Operator::F32DemoteF64 => convert(cx, |cx, ty, a| cx.b.ins().fdemote(ty, a), F32)?,
        Operator::I64TruncF64S | Operator::I64TruncF32S => {
            convert(cx, |cx, ty, a| cx.b.ins().fcvt_to_sint(ty, a), I64)?;
        }
        Operator::I32TruncF64S | Operator::I32TruncF32S => {
            convert(cx, |cx, ty, a| cx.b.ins().fcvt_to_sint(ty, a), I32)?;
        }
        Operator::I64TruncF64U | Operator::I64TruncF32U => {
            convert(cx, |cx, ty, a| cx.b.ins().fcvt_to_uint(ty, a), I64)?;
        }
        Operator::I32TruncF64U | Operator::I32TruncF32U => {
            convert(cx, |cx, ty, a| cx.b.ins().fcvt_to_uint(ty, a), I32)?;
        }
        Operator::I32TruncSatF32S | Operator::I32TruncSatF64S => {
            convert(cx, |cx, ty, a| cx.b.ins().fcvt_to_sint_sat(ty, a), I32)?;
        }
        Operator::I32TruncSatF32U | Operator::I32TruncSatF64U => {
            convert(cx, |cx, ty, a| cx.b.ins().fcvt_to_uint_sat(ty, a), I32)?;
        }
        Operator::I64TruncSatF32S | Operator::I64TruncSatF64S => {
            convert(cx, |cx, ty, a| cx.b.ins().fcvt_to_sint_sat(ty, a), I64)?;
        }
        Operator::I64TruncSatF32U | Operator::I64TruncSatF64U => {
            convert(cx, |cx, ty, a| cx.b.ins().fcvt_to_uint_sat(ty, a), I64)?;
        }
        Operator::F32ReinterpretI32 => {
            convert(cx, |cx, ty, a| cx.b.ins().bitcast(ty, MemFlagsData::new(), a), F32)?;
        }
        Operator::F64ReinterpretI64 => {
            convert(cx, |cx, ty, a| cx.b.ins().bitcast(ty, MemFlagsData::new(), a), F64)?;
        }
        Operator::I32ReinterpretF32 => {
            convert(cx, |cx, ty, a| cx.b.ins().bitcast(ty, MemFlagsData::new(), a), I32)?;
        }
        Operator::I64ReinterpretF64 => {
            convert(cx, |cx, ty, a| cx.b.ins().bitcast(ty, MemFlagsData::new(), a), I64)?;
        }

        Operator::I32Add | Operator::I64Add => binary(cx, |cx, a, b| cx.b.ins().iadd(a, b))?,
        Operator::I32Sub | Operator::I64Sub => binary(cx, |cx, a, b| cx.b.ins().isub(a, b))?,
        Operator::I32Mul | Operator::I64Mul => binary(cx, |cx, a, b| cx.b.ins().imul(a, b))?,
        Operator::I32And | Operator::I64And => binary(cx, |cx, a, b| cx.b.ins().band(a, b))?,
        Operator::I32Or | Operator::I64Or => binary(cx, |cx, a, b| cx.b.ins().bor(a, b))?,
        Operator::I32Xor | Operator::I64Xor => binary(cx, |cx, a, b| cx.b.ins().bxor(a, b))?,
        Operator::I32Shl | Operator::I64Shl => binary(cx, |cx, a, b| cx.b.ins().ishl(a, b))?,
        Operator::I32ShrS | Operator::I64ShrS => binary(cx, |cx, a, b| cx.b.ins().sshr(a, b))?,
        Operator::I32ShrU | Operator::I64ShrU => binary(cx, |cx, a, b| cx.b.ins().ushr(a, b))?,
        Operator::I32Rotl | Operator::I64Rotl => binary(cx, |cx, a, b| cx.b.ins().rotl(a, b))?,
        Operator::I32Rotr | Operator::I64Rotr => binary(cx, |cx, a, b| cx.b.ins().rotr(a, b))?,
        // Division and remainder trap by themselves: by zero, and `sdiv` on overflow.
        Operator::I32DivS | Operator::I64DivS => binary(cx, |cx, a, b| cx.b.ins().sdiv(a, b))?,
        Operator::I32DivU | Operator::I64DivU => binary(cx, |cx, a, b| cx.b.ins().udiv(a, b))?,
        Operator::I32RemS | Operator::I64RemS => binary(cx, |cx, a, b| cx.b.ins().srem(a, b))?,
        Operator::I32RemU | Operator::I64RemU => binary(cx, |cx, a, b| cx.b.ins().urem(a, b))?,

        Operator::F32Add | Operator::F64Add => binary(cx, |cx, a, b| cx.b.ins().fadd(a, b))?,
        Operator::F32Sub | Operator::F64Sub => binary(cx, |cx, a, b| cx.b.ins().fsub(a, b))?,
        Operator::F32Mul | Operator::F64Mul => binary(cx, |cx, a, b| cx.b.ins().fmul(a, b))?,
        Operator::F32Div | Operator::F64Div => binary(cx, |cx, a, b| cx.b.ins().fdiv(a, b))?,
        Operator::F32Min | Operator::F64Min => binary(cx, |cx, a, b| cx.b.ins().fmin(a, b))?,
        Operator::F32Max | Operator::F64Max => binary(cx, |cx, a, b| cx.b.ins().fmax(a, b))?,
        Operator::F32Copysign | Operator::F64Copysign => {
            binary(cx, |cx, a, b| cx.b.ins().fcopysign(a, b))?;
        }

        Operator::I32Eqz | Operator::I64Eqz => unary(cx, |cx, a| {
            let flag = cx.b.ins().icmp_imm_s(IntCC::Equal, a, 0);
            cx.b.ins().uextend(I32, flag)
        })?,
        Operator::I32Eq | Operator::I64Eq => icmp(cx, IntCC::Equal)?,
        Operator::I32Ne | Operator::I64Ne => icmp(cx, IntCC::NotEqual)?,
        Operator::I32LtS | Operator::I64LtS => icmp(cx, IntCC::SignedLessThan)?,
        Operator::I32LtU | Operator::I64LtU => icmp(cx, IntCC::UnsignedLessThan)?,
        Operator::I32GtS | Operator::I64GtS => icmp(cx, IntCC::SignedGreaterThan)?,
        Operator::I32GtU | Operator::I64GtU => icmp(cx, IntCC::UnsignedGreaterThan)?,
        Operator::I32LeS | Operator::I64LeS => icmp(cx, IntCC::SignedLessThanOrEqual)?,
        Operator::I32LeU | Operator::I64LeU => icmp(cx, IntCC::UnsignedLessThanOrEqual)?,
        Operator::I32GeS | Operator::I64GeS => icmp(cx, IntCC::SignedGreaterThanOrEqual)?,
        Operator::I32GeU | Operator::I64GeU => icmp(cx, IntCC::UnsignedGreaterThanOrEqual)?,
        Operator::F32Eq | Operator::F64Eq => fcmp(cx, FloatCC::Equal)?,
        Operator::F32Ne | Operator::F64Ne => fcmp(cx, FloatCC::NotEqual)?,
        Operator::F32Lt | Operator::F64Lt => fcmp(cx, FloatCC::LessThan)?,
        Operator::F32Gt | Operator::F64Gt => fcmp(cx, FloatCC::GreaterThan)?,
        Operator::F32Le | Operator::F64Le => fcmp(cx, FloatCC::LessThanOrEqual)?,
        Operator::F32Ge | Operator::F64Ge => fcmp(cx, FloatCC::GreaterThanOrEqual)?,

        _ => {
            return Err(CompileError::Invalid {
                message: format!("the instruction {op:?} is not supported"),
                offset: 0,
            });
        }
    }
    Ok(())
}

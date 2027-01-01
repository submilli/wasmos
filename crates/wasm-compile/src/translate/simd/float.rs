//! Floating-point 128-bit SIMD instructions: comparisons, arithmetic, min/max/pmin/pmax,
//! rounding, and conversions.

use cranelift_codegen::ir::condcodes::FloatCC;
use cranelift_codegen::ir::{types, InstBuilder, Type, Value};
use wasmparser::Operator;

use super::{optionally_bitcast, pop1_as, pop2_as, zero_vec};
use crate::error::CompileError;
use crate::translate::Cx;

fn unary(
    cx: &mut Cx<'_, '_>,
    ty: Type,
    f: impl FnOnce(&mut Cx<'_, '_>, Value) -> Value,
) -> Result<(), CompileError> {
    let a = pop1_as(cx, ty)?;
    let value = f(cx, a);
    cx.s.push1(value);
    Ok(())
}

fn binary(
    cx: &mut Cx<'_, '_>,
    ty: Type,
    f: impl FnOnce(&mut Cx<'_, '_>, Value, Value) -> Value,
) -> Result<(), CompileError> {
    let (a, b) = pop2_as(cx, ty)?;
    let value = f(cx, a, b);
    cx.s.push1(value);
    Ok(())
}

fn fcmp(cx: &mut Cx<'_, '_>, ty: Type, cc: FloatCC) -> Result<(), CompileError> {
    binary(cx, ty, |cx, a, b| cx.b.ins().fcmp(cc, a, b))
}

/// Vector rounding: native vector op when the host has hardware rounding (all arm64 and
/// x86-64 with SSE4.1), or scalar lane-by-lane rounding (using the runtime's rounding
/// libcalls) under `Options::baseline` on x86-64.
fn round(
    cx: &mut Cx<'_, '_>,
    ty: Type,
    f: impl Fn(&mut Cx<'_, '_>, Value) -> Value,
) -> Result<(), CompileError> {
    let a = pop1_as(cx, ty)?;
    let result = if cx.env.has_round {
        f(cx, a)
    } else {
        let mut out = zero_vec(&mut cx.b, ty);
        let lanes = u8::try_from(ty.lane_count())
            .map_err(|_| CompileError::Internal("vector lane count outside u8"))?;
        for lane in 0..lanes {
            let elem = cx.b.ins().extractlane(a, lane);
            let rounded = f(cx, elem);
            out = cx.b.ins().insertlane(out, rounded, lane);
        }
        out
    };
    cx.s.push1(result);
    Ok(())
}

/// One floating-point 128-bit SIMD instruction. Returns `false` if `op` is not one.
pub(super) fn operator(cx: &mut Cx<'_, '_>, op: &Operator<'_>) -> Result<bool, CompileError> {
    use types::{F32X4, F64X2, I32, I32X4, I64X2};
    match op {
        Operator::F32x4Eq => fcmp(cx, F32X4, FloatCC::Equal)?,
        Operator::F64x2Eq => fcmp(cx, F64X2, FloatCC::Equal)?,
        Operator::F32x4Ne => fcmp(cx, F32X4, FloatCC::NotEqual)?,
        Operator::F64x2Ne => fcmp(cx, F64X2, FloatCC::NotEqual)?,
        Operator::F32x4Lt => fcmp(cx, F32X4, FloatCC::LessThan)?,
        Operator::F64x2Lt => fcmp(cx, F64X2, FloatCC::LessThan)?,
        Operator::F32x4Gt => fcmp(cx, F32X4, FloatCC::GreaterThan)?,
        Operator::F64x2Gt => fcmp(cx, F64X2, FloatCC::GreaterThan)?,
        Operator::F32x4Le => fcmp(cx, F32X4, FloatCC::LessThanOrEqual)?,
        Operator::F64x2Le => fcmp(cx, F64X2, FloatCC::LessThanOrEqual)?,
        Operator::F32x4Ge => fcmp(cx, F32X4, FloatCC::GreaterThanOrEqual)?,
        Operator::F64x2Ge => fcmp(cx, F64X2, FloatCC::GreaterThanOrEqual)?,

        Operator::F32x4Add => binary(cx, F32X4, |cx, a, b| cx.b.ins().fadd(a, b))?,
        Operator::F64x2Add => binary(cx, F64X2, |cx, a, b| cx.b.ins().fadd(a, b))?,
        Operator::F32x4Sub => binary(cx, F32X4, |cx, a, b| cx.b.ins().fsub(a, b))?,
        Operator::F64x2Sub => binary(cx, F64X2, |cx, a, b| cx.b.ins().fsub(a, b))?,
        Operator::F32x4Mul => binary(cx, F32X4, |cx, a, b| cx.b.ins().fmul(a, b))?,
        Operator::F64x2Mul => binary(cx, F64X2, |cx, a, b| cx.b.ins().fmul(a, b))?,
        Operator::F32x4Div => binary(cx, F32X4, |cx, a, b| cx.b.ins().fdiv(a, b))?,
        Operator::F64x2Div => binary(cx, F64X2, |cx, a, b| cx.b.ins().fdiv(a, b))?,
        Operator::F32x4Max => binary(cx, F32X4, |cx, a, b| cx.b.ins().fmax(a, b))?,
        Operator::F64x2Max => binary(cx, F64X2, |cx, a, b| cx.b.ins().fmax(a, b))?,
        Operator::F32x4Min => binary(cx, F32X4, |cx, a, b| cx.b.ins().fmin(a, b))?,
        Operator::F64x2Min => binary(cx, F64X2, |cx, a, b| cx.b.ins().fmin(a, b))?,

        // fpmax(a, b) = if a < b { b } else { a }; fpmin(a, b) = if b < a { b } else { a }.
        Operator::F32x4PMax => binary(cx, F32X4, |cx, a, b| {
            let cmp = cx.b.ins().fcmp(FloatCC::LessThan, a, b);
            let cmp = optionally_bitcast(&mut cx.b, cmp, F32X4);
            cx.b.ins().bitselect(cmp, b, a)
        })?,
        Operator::F64x2PMax => binary(cx, F64X2, |cx, a, b| {
            let cmp = cx.b.ins().fcmp(FloatCC::LessThan, a, b);
            let cmp = optionally_bitcast(&mut cx.b, cmp, F64X2);
            cx.b.ins().bitselect(cmp, b, a)
        })?,
        Operator::F32x4PMin => binary(cx, F32X4, |cx, a, b| {
            let cmp = cx.b.ins().fcmp(FloatCC::LessThan, b, a);
            let cmp = optionally_bitcast(&mut cx.b, cmp, F32X4);
            cx.b.ins().bitselect(cmp, b, a)
        })?,
        Operator::F64x2PMin => binary(cx, F64X2, |cx, a, b| {
            let cmp = cx.b.ins().fcmp(FloatCC::LessThan, b, a);
            let cmp = optionally_bitcast(&mut cx.b, cmp, F64X2);
            cx.b.ins().bitselect(cmp, b, a)
        })?,

        Operator::F32x4Sqrt => unary(cx, F32X4, |cx, a| cx.b.ins().sqrt(a))?,
        Operator::F64x2Sqrt => unary(cx, F64X2, |cx, a| cx.b.ins().sqrt(a))?,
        Operator::F32x4Neg => unary(cx, F32X4, |cx, a| cx.b.ins().fneg(a))?,
        Operator::F64x2Neg => unary(cx, F64X2, |cx, a| cx.b.ins().fneg(a))?,
        Operator::F32x4Abs => unary(cx, F32X4, |cx, a| cx.b.ins().fabs(a))?,
        Operator::F64x2Abs => unary(cx, F64X2, |cx, a| cx.b.ins().fabs(a))?,

        Operator::F32x4Ceil => round(cx, F32X4, |cx, a| cx.b.ins().ceil(a))?,
        Operator::F64x2Ceil => round(cx, F64X2, |cx, a| cx.b.ins().ceil(a))?,
        Operator::F32x4Floor => round(cx, F32X4, |cx, a| cx.b.ins().floor(a))?,
        Operator::F64x2Floor => round(cx, F64X2, |cx, a| cx.b.ins().floor(a))?,
        Operator::F32x4Trunc => round(cx, F32X4, |cx, a| cx.b.ins().trunc(a))?,
        Operator::F64x2Trunc => round(cx, F64X2, |cx, a| cx.b.ins().trunc(a))?,
        Operator::F32x4Nearest => round(cx, F32X4, |cx, a| cx.b.ins().nearest(a))?,
        Operator::F64x2Nearest => round(cx, F64X2, |cx, a| cx.b.ins().nearest(a))?,

        Operator::F32x4ConvertI32x4S => {
            unary(cx, I32X4, |cx, a| cx.b.ins().fcvt_from_sint(F32X4, a))?;
        }
        Operator::F32x4ConvertI32x4U => {
            unary(cx, I32X4, |cx, a| cx.b.ins().fcvt_from_uint(F32X4, a))?;
        }
        Operator::F64x2ConvertLowI32x4S => unary(cx, I32X4, |cx, a| {
            let widened = cx.b.ins().swiden_low(a);
            cx.b.ins().fcvt_from_sint(F64X2, widened)
        })?,
        Operator::F64x2ConvertLowI32x4U => unary(cx, I32X4, |cx, a| {
            let widened = cx.b.ins().uwiden_low(a);
            cx.b.ins().fcvt_from_uint(F64X2, widened)
        })?,
        Operator::F64x2PromoteLowF32x4 => unary(cx, F32X4, |cx, a| cx.b.ins().fvpromote_low(a))?,
        Operator::F32x4DemoteF64x2Zero => unary(cx, F64X2, |cx, a| cx.b.ins().fvdemote(a))?,
        Operator::I32x4TruncSatF32x4S => {
            unary(cx, F32X4, |cx, a| cx.b.ins().fcvt_to_sint_sat(I32X4, a))?;
        }
        Operator::I32x4TruncSatF32x4U => {
            unary(cx, F32X4, |cx, a| cx.b.ins().fcvt_to_uint_sat(I32X4, a))?;
        }
        Operator::I32x4TruncSatF64x2SZero => unary(cx, F64X2, |cx, a| {
            let converted = cx.b.ins().fcvt_to_sint_sat(I64X2, a);
            let zero = zero_vec(&mut cx.b, I64X2);
            cx.b.ins().snarrow(converted, zero)
        })?,
        Operator::I32x4TruncSatF64x2UZero => unary(cx, F64X2, |cx, a| {
            if cx.env.has_round {
                let converted = cx.b.ins().fcvt_to_uint_sat(I64X2, a);
                let zero = zero_vec(&mut cx.b, I64X2);
                cx.b.ins().uunarrow(converted, zero)
            } else {
                let lane0 = cx.b.ins().extractlane(a, 0);
                let lane1 = cx.b.ins().extractlane(a, 1);
                let r0 = cx.b.ins().fcvt_to_uint_sat(I32, lane0);
                let r1 = cx.b.ins().fcvt_to_uint_sat(I32, lane1);
                let out = zero_vec(&mut cx.b, I32X4);
                let out = cx.b.ins().insertlane(out, r0, 0);
                cx.b.ins().insertlane(out, r1, 1)
            }
        })?,

        _ => return Ok(false),
    }
    Ok(true)
}

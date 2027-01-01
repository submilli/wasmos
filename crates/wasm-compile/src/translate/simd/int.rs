//! Integer 128-bit SIMD instructions: arithmetic, saturating operations, shifts,
//! comparisons, narrowing, extending, pairwise extending additions, extending multiplies,
//! and dot product.

use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::{types, InstBuilder, Type, Value};
use wasmparser::Operator;

use super::{optionally_bitcast, pop1_as, pop2_as, require_pshufb};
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

fn shift(
    cx: &mut Cx<'_, '_>,
    ty: Type,
    f: impl FnOnce(&mut Cx<'_, '_>, Value, Value) -> Value,
) -> Result<(), CompileError> {
    let (a, count) = cx.s.pop2()?;
    let a = optionally_bitcast(&mut cx.b, a, ty);
    let value = f(cx, a, count);
    cx.s.push1(value);
    Ok(())
}

fn icmp(cx: &mut Cx<'_, '_>, ty: Type, cc: IntCC) -> Result<(), CompileError> {
    binary(cx, ty, |cx, a, b| cx.b.ins().icmp(cc, a, b))
}

fn extadd_pairwise(cx: &mut Cx<'_, '_>, src_ty: Type, signed: bool) -> Result<(), CompileError> {
    let a = pop1_as(cx, src_ty)?;
    let (low, high) = if signed {
        (cx.b.ins().swiden_low(a), cx.b.ins().swiden_high(a))
    } else {
        (cx.b.ins().uwiden_low(a), cx.b.ins().uwiden_high(a))
    };
    let result = cx.b.ins().iadd_pairwise(low, high);
    cx.s.push1(result);
    Ok(())
}

fn extmul(
    cx: &mut Cx<'_, '_>,
    src_ty: Type,
    high: bool,
    signed: bool,
) -> Result<(), CompileError> {
    let (a, b) = pop2_as(cx, src_ty)?;
    let (wa, wb) = match (high, signed) {
        (false, true) => (cx.b.ins().swiden_low(a), cx.b.ins().swiden_low(b)),
        (true, true) => (cx.b.ins().swiden_high(a), cx.b.ins().swiden_high(b)),
        (false, false) => (cx.b.ins().uwiden_low(a), cx.b.ins().uwiden_low(b)),
        (true, false) => (cx.b.ins().uwiden_high(a), cx.b.ins().uwiden_high(b)),
    };
    let result = cx.b.ins().imul(wa, wb);
    cx.s.push1(result);
    Ok(())
}

/// One integer 128-bit SIMD instruction. Returns `false` if `op` is not one.
pub(super) fn operator(cx: &mut Cx<'_, '_>, op: &Operator<'_>) -> Result<bool, CompileError> {
    use types::{I16X8, I32X4, I64X2, I8X16};
    match op {
        Operator::I8x16Add => binary(cx, I8X16, |cx, a, b| cx.b.ins().iadd(a, b))?,
        Operator::I16x8Add => binary(cx, I16X8, |cx, a, b| cx.b.ins().iadd(a, b))?,
        Operator::I32x4Add => binary(cx, I32X4, |cx, a, b| cx.b.ins().iadd(a, b))?,
        Operator::I64x2Add => binary(cx, I64X2, |cx, a, b| cx.b.ins().iadd(a, b))?,

        Operator::I8x16AddSatS => binary(cx, I8X16, |cx, a, b| cx.b.ins().sadd_sat(a, b))?,
        Operator::I16x8AddSatS => binary(cx, I16X8, |cx, a, b| cx.b.ins().sadd_sat(a, b))?,
        Operator::I8x16AddSatU => binary(cx, I8X16, |cx, a, b| cx.b.ins().uadd_sat(a, b))?,
        Operator::I16x8AddSatU => binary(cx, I16X8, |cx, a, b| cx.b.ins().uadd_sat(a, b))?,

        Operator::I8x16Sub => binary(cx, I8X16, |cx, a, b| cx.b.ins().isub(a, b))?,
        Operator::I16x8Sub => binary(cx, I16X8, |cx, a, b| cx.b.ins().isub(a, b))?,
        Operator::I32x4Sub => binary(cx, I32X4, |cx, a, b| cx.b.ins().isub(a, b))?,
        Operator::I64x2Sub => binary(cx, I64X2, |cx, a, b| cx.b.ins().isub(a, b))?,

        Operator::I8x16SubSatS => binary(cx, I8X16, |cx, a, b| cx.b.ins().ssub_sat(a, b))?,
        Operator::I16x8SubSatS => binary(cx, I16X8, |cx, a, b| cx.b.ins().ssub_sat(a, b))?,
        Operator::I8x16SubSatU => binary(cx, I8X16, |cx, a, b| cx.b.ins().usub_sat(a, b))?,
        Operator::I16x8SubSatU => binary(cx, I16X8, |cx, a, b| cx.b.ins().usub_sat(a, b))?,

        Operator::I8x16MinS => binary(cx, I8X16, |cx, a, b| cx.b.ins().smin(a, b))?,
        Operator::I16x8MinS => binary(cx, I16X8, |cx, a, b| cx.b.ins().smin(a, b))?,
        Operator::I32x4MinS => binary(cx, I32X4, |cx, a, b| cx.b.ins().smin(a, b))?,
        Operator::I8x16MinU => binary(cx, I8X16, |cx, a, b| cx.b.ins().umin(a, b))?,
        Operator::I16x8MinU => binary(cx, I16X8, |cx, a, b| cx.b.ins().umin(a, b))?,
        Operator::I32x4MinU => binary(cx, I32X4, |cx, a, b| cx.b.ins().umin(a, b))?,

        Operator::I8x16MaxS => binary(cx, I8X16, |cx, a, b| cx.b.ins().smax(a, b))?,
        Operator::I16x8MaxS => binary(cx, I16X8, |cx, a, b| cx.b.ins().smax(a, b))?,
        Operator::I32x4MaxS => binary(cx, I32X4, |cx, a, b| cx.b.ins().smax(a, b))?,
        Operator::I8x16MaxU => binary(cx, I8X16, |cx, a, b| cx.b.ins().umax(a, b))?,
        Operator::I16x8MaxU => binary(cx, I16X8, |cx, a, b| cx.b.ins().umax(a, b))?,
        Operator::I32x4MaxU => binary(cx, I32X4, |cx, a, b| cx.b.ins().umax(a, b))?,

        Operator::I8x16AvgrU => binary(cx, I8X16, |cx, a, b| cx.b.ins().avg_round(a, b))?,
        Operator::I16x8AvgrU => binary(cx, I16X8, |cx, a, b| cx.b.ins().avg_round(a, b))?,

        Operator::I8x16Neg => unary(cx, I8X16, |cx, a| cx.b.ins().ineg(a))?,
        Operator::I16x8Neg => unary(cx, I16X8, |cx, a| cx.b.ins().ineg(a))?,
        Operator::I32x4Neg => unary(cx, I32X4, |cx, a| cx.b.ins().ineg(a))?,
        Operator::I64x2Neg => unary(cx, I64X2, |cx, a| cx.b.ins().ineg(a))?,

        Operator::I8x16Abs => unary(cx, I8X16, |cx, a| cx.b.ins().iabs(a))?,
        Operator::I16x8Abs => unary(cx, I16X8, |cx, a| cx.b.ins().iabs(a))?,
        Operator::I32x4Abs => unary(cx, I32X4, |cx, a| cx.b.ins().iabs(a))?,
        Operator::I64x2Abs => unary(cx, I64X2, |cx, a| cx.b.ins().iabs(a))?,

        Operator::I16x8Mul => binary(cx, I16X8, |cx, a, b| cx.b.ins().imul(a, b))?,
        Operator::I32x4Mul => binary(cx, I32X4, |cx, a, b| cx.b.ins().imul(a, b))?,
        Operator::I64x2Mul => binary(cx, I64X2, |cx, a, b| cx.b.ins().imul(a, b))?,

        Operator::I8x16Popcnt => {
            require_pshufb(cx)?;
            unary(cx, I8X16, |cx, a| cx.b.ins().popcnt(a))?;
        }
        Operator::I16x8Q15MulrSatS => {
            require_pshufb(cx)?;
            binary(cx, I16X8, |cx, a, b| cx.b.ins().sqmul_round_sat(a, b))?;
        }

        Operator::I8x16Shl => shift(cx, I8X16, |cx, a, n| cx.b.ins().ishl(a, n))?,
        Operator::I16x8Shl => shift(cx, I16X8, |cx, a, n| cx.b.ins().ishl(a, n))?,
        Operator::I32x4Shl => shift(cx, I32X4, |cx, a, n| cx.b.ins().ishl(a, n))?,
        Operator::I64x2Shl => shift(cx, I64X2, |cx, a, n| cx.b.ins().ishl(a, n))?,
        Operator::I8x16ShrU => shift(cx, I8X16, |cx, a, n| cx.b.ins().ushr(a, n))?,
        Operator::I16x8ShrU => shift(cx, I16X8, |cx, a, n| cx.b.ins().ushr(a, n))?,
        Operator::I32x4ShrU => shift(cx, I32X4, |cx, a, n| cx.b.ins().ushr(a, n))?,
        Operator::I64x2ShrU => shift(cx, I64X2, |cx, a, n| cx.b.ins().ushr(a, n))?,
        Operator::I8x16ShrS => shift(cx, I8X16, |cx, a, n| cx.b.ins().sshr(a, n))?,
        Operator::I16x8ShrS => shift(cx, I16X8, |cx, a, n| cx.b.ins().sshr(a, n))?,
        Operator::I32x4ShrS => shift(cx, I32X4, |cx, a, n| cx.b.ins().sshr(a, n))?,
        Operator::I64x2ShrS => shift(cx, I64X2, |cx, a, n| cx.b.ins().sshr(a, n))?,

        Operator::I8x16Eq => icmp(cx, I8X16, IntCC::Equal)?,
        Operator::I16x8Eq => icmp(cx, I16X8, IntCC::Equal)?,
        Operator::I32x4Eq => icmp(cx, I32X4, IntCC::Equal)?,
        Operator::I64x2Eq => icmp(cx, I64X2, IntCC::Equal)?,
        Operator::I8x16Ne => icmp(cx, I8X16, IntCC::NotEqual)?,
        Operator::I16x8Ne => icmp(cx, I16X8, IntCC::NotEqual)?,
        Operator::I32x4Ne => icmp(cx, I32X4, IntCC::NotEqual)?,
        Operator::I64x2Ne => icmp(cx, I64X2, IntCC::NotEqual)?,
        Operator::I8x16LtS => icmp(cx, I8X16, IntCC::SignedLessThan)?,
        Operator::I16x8LtS => icmp(cx, I16X8, IntCC::SignedLessThan)?,
        Operator::I32x4LtS => icmp(cx, I32X4, IntCC::SignedLessThan)?,
        Operator::I64x2LtS => icmp(cx, I64X2, IntCC::SignedLessThan)?,
        Operator::I8x16GtS => icmp(cx, I8X16, IntCC::SignedGreaterThan)?,
        Operator::I16x8GtS => icmp(cx, I16X8, IntCC::SignedGreaterThan)?,
        Operator::I32x4GtS => icmp(cx, I32X4, IntCC::SignedGreaterThan)?,
        Operator::I64x2GtS => icmp(cx, I64X2, IntCC::SignedGreaterThan)?,
        Operator::I8x16LeS => icmp(cx, I8X16, IntCC::SignedLessThanOrEqual)?,
        Operator::I16x8LeS => icmp(cx, I16X8, IntCC::SignedLessThanOrEqual)?,
        Operator::I32x4LeS => icmp(cx, I32X4, IntCC::SignedLessThanOrEqual)?,
        Operator::I64x2LeS => icmp(cx, I64X2, IntCC::SignedLessThanOrEqual)?,
        Operator::I8x16GeS => icmp(cx, I8X16, IntCC::SignedGreaterThanOrEqual)?,
        Operator::I16x8GeS => icmp(cx, I16X8, IntCC::SignedGreaterThanOrEqual)?,
        Operator::I32x4GeS => icmp(cx, I32X4, IntCC::SignedGreaterThanOrEqual)?,
        Operator::I64x2GeS => icmp(cx, I64X2, IntCC::SignedGreaterThanOrEqual)?,
        Operator::I8x16LtU => icmp(cx, I8X16, IntCC::UnsignedLessThan)?,
        Operator::I16x8LtU => icmp(cx, I16X8, IntCC::UnsignedLessThan)?,
        Operator::I32x4LtU => icmp(cx, I32X4, IntCC::UnsignedLessThan)?,
        Operator::I8x16GtU => icmp(cx, I8X16, IntCC::UnsignedGreaterThan)?,
        Operator::I16x8GtU => icmp(cx, I16X8, IntCC::UnsignedGreaterThan)?,
        Operator::I32x4GtU => icmp(cx, I32X4, IntCC::UnsignedGreaterThan)?,
        Operator::I8x16LeU => icmp(cx, I8X16, IntCC::UnsignedLessThanOrEqual)?,
        Operator::I16x8LeU => icmp(cx, I16X8, IntCC::UnsignedLessThanOrEqual)?,
        Operator::I32x4LeU => icmp(cx, I32X4, IntCC::UnsignedLessThanOrEqual)?,
        Operator::I8x16GeU => icmp(cx, I8X16, IntCC::UnsignedGreaterThanOrEqual)?,
        Operator::I16x8GeU => icmp(cx, I16X8, IntCC::UnsignedGreaterThanOrEqual)?,
        Operator::I32x4GeU => icmp(cx, I32X4, IntCC::UnsignedGreaterThanOrEqual)?,

        Operator::I8x16NarrowI16x8S => binary(cx, I16X8, |cx, a, b| cx.b.ins().snarrow(a, b))?,
        Operator::I16x8NarrowI32x4S => binary(cx, I32X4, |cx, a, b| cx.b.ins().snarrow(a, b))?,
        Operator::I8x16NarrowI16x8U => binary(cx, I16X8, |cx, a, b| cx.b.ins().unarrow(a, b))?,
        Operator::I16x8NarrowI32x4U => binary(cx, I32X4, |cx, a, b| cx.b.ins().unarrow(a, b))?,

        Operator::I16x8ExtendLowI8x16S => unary(cx, I8X16, |cx, a| cx.b.ins().swiden_low(a))?,
        Operator::I16x8ExtendHighI8x16S => unary(cx, I8X16, |cx, a| cx.b.ins().swiden_high(a))?,
        Operator::I16x8ExtendLowI8x16U => unary(cx, I8X16, |cx, a| cx.b.ins().uwiden_low(a))?,
        Operator::I16x8ExtendHighI8x16U => unary(cx, I8X16, |cx, a| cx.b.ins().uwiden_high(a))?,
        Operator::I32x4ExtendLowI16x8S => unary(cx, I16X8, |cx, a| cx.b.ins().swiden_low(a))?,
        Operator::I32x4ExtendHighI16x8S => unary(cx, I16X8, |cx, a| cx.b.ins().swiden_high(a))?,
        Operator::I32x4ExtendLowI16x8U => unary(cx, I16X8, |cx, a| cx.b.ins().uwiden_low(a))?,
        Operator::I32x4ExtendHighI16x8U => unary(cx, I16X8, |cx, a| cx.b.ins().uwiden_high(a))?,
        Operator::I64x2ExtendLowI32x4S => unary(cx, I32X4, |cx, a| cx.b.ins().swiden_low(a))?,
        Operator::I64x2ExtendHighI32x4S => unary(cx, I32X4, |cx, a| cx.b.ins().swiden_high(a))?,
        Operator::I64x2ExtendLowI32x4U => unary(cx, I32X4, |cx, a| cx.b.ins().uwiden_low(a))?,
        Operator::I64x2ExtendHighI32x4U => unary(cx, I32X4, |cx, a| cx.b.ins().uwiden_high(a))?,

        Operator::I16x8ExtAddPairwiseI8x16S => extadd_pairwise(cx, I8X16, true)?,
        Operator::I16x8ExtAddPairwiseI8x16U => extadd_pairwise(cx, I8X16, false)?,
        Operator::I32x4ExtAddPairwiseI16x8S => extadd_pairwise(cx, I16X8, true)?,
        Operator::I32x4ExtAddPairwiseI16x8U => extadd_pairwise(cx, I16X8, false)?,

        Operator::I16x8ExtMulLowI8x16S => extmul(cx, I8X16, false, true)?,
        Operator::I16x8ExtMulHighI8x16S => extmul(cx, I8X16, true, true)?,
        Operator::I16x8ExtMulLowI8x16U => extmul(cx, I8X16, false, false)?,
        Operator::I16x8ExtMulHighI8x16U => extmul(cx, I8X16, true, false)?,
        Operator::I32x4ExtMulLowI16x8S => extmul(cx, I16X8, false, true)?,
        Operator::I32x4ExtMulHighI16x8S => extmul(cx, I16X8, true, true)?,
        Operator::I32x4ExtMulLowI16x8U => extmul(cx, I16X8, false, false)?,
        Operator::I32x4ExtMulHighI16x8U => extmul(cx, I16X8, true, false)?,
        Operator::I64x2ExtMulLowI32x4S => extmul(cx, I32X4, false, true)?,
        Operator::I64x2ExtMulHighI32x4S => extmul(cx, I32X4, true, true)?,
        Operator::I64x2ExtMulLowI32x4U => extmul(cx, I32X4, false, false)?,
        Operator::I64x2ExtMulHighI32x4U => extmul(cx, I32X4, true, false)?,

        Operator::I32x4DotI16x8S => {
            let (a, b) = pop2_as(cx, I16X8)?;
            let alow = cx.b.ins().swiden_low(a);
            let blow = cx.b.ins().swiden_low(b);
            let low = cx.b.ins().imul(alow, blow);
            let ahigh = cx.b.ins().swiden_high(a);
            let bhigh = cx.b.ins().swiden_high(b);
            let high = cx.b.ins().imul(ahigh, bhigh);
            let result = cx.b.ins().iadd_pairwise(low, high);
            cx.s.push1(result);
        }

        _ => return Ok(false),
    }
    Ok(true)
}

//! Fixed-width 128-bit SIMD instructions (`docs/wasm-engine.md` §1, §5).
//!
//! Ported from upstream's translator (`wasmtime-cranelift`, `translate/code_translator.rs`),
//! split across this module (constants, lanes, shuffles, bitwise, boolean), [`int`]
//! (integer arithmetic, shifts, comparisons, widening/narrowing), and [`float`]
//! (floating-point arithmetic, comparisons, rounding, conversions). SIMD memory loads and
//! stores live in [`super::memory`] so every guest memory access stays in one place.
//!
//! Wasm has a single `v128` value type while Cranelift uses typed vectors (`I8X16`,
//! `I16X8`, `I32X4`, `I64X2`, `F32X4`, `F64X2`). The canonical Cranelift representation at
//! every boundary (locals, globals, calls, returns, `select`, block parameters) is `I8X16`;
//! each SIMD operator bitcasts its operands to the lane type it acts on.

mod float;
mod int;

use cranelift_codegen::ir::{types, ConstantData, Endianness, InstBuilder, MemFlagsData, Type, Value};
use cranelift_frontend::FunctionBuilder;
use wasmparser::Operator;

use super::Cx;
use crate::error::CompileError;

/// Bitcasts `value` to `ty` (little-endian lane order) if its Cranelift type differs.
pub(super) fn optionally_bitcast(b: &mut FunctionBuilder<'_>, value: Value, ty: Type) -> Value {
    if b.func.dfg.value_type(value) == ty {
        value
    } else {
        let flags = MemFlagsData::new().with_endianness(Endianness::Little);
        b.ins().bitcast(ty, flags, value)
    }
}

/// Bitcasts any 128-bit vector value to its canonical Cranelift type (`I8X16`), leaving
/// scalar and reference values unchanged.
pub(super) fn canonicalize_v128(b: &mut FunctionBuilder<'_>, value: Value) -> Value {
    if b.func.dfg.value_type(value).is_vector() {
        optionally_bitcast(b, value, types::I8X16)
    } else {
        value
    }
}

pub(super) fn pop1_as(cx: &mut Cx<'_, '_>, ty: Type) -> Result<Value, CompileError> {
    let a = cx.s.pop1()?;
    Ok(optionally_bitcast(&mut cx.b, a, ty))
}

pub(super) fn pop2_as(cx: &mut Cx<'_, '_>, ty: Type) -> Result<(Value, Value), CompileError> {
    let (a, b) = cx.s.pop2()?;
    let a = optionally_bitcast(&mut cx.b, a, ty);
    let b = optionally_bitcast(&mut cx.b, b, ty);
    Ok((a, b))
}

pub(super) fn pop3_as(
    cx: &mut Cx<'_, '_>,
    ty: Type,
) -> Result<(Value, Value, Value), CompileError> {
    let (a, b, c) = cx.s.pop3()?;
    let a = optionally_bitcast(&mut cx.b, a, ty);
    let b = optionally_bitcast(&mut cx.b, b, ty);
    let c = optionally_bitcast(&mut cx.b, c, ty);
    Ok((a, b, c))
}

pub(super) fn zero_vec(b: &mut FunctionBuilder<'_>, ty: Type) -> Value {
    let handle = b.func.dfg.constants.insert(vec![0u8; 16].into());
    b.ins().vconst(ty, handle)
}

pub(super) fn require_pshufb(cx: &Cx<'_, '_>) -> Result<(), CompileError> {
    if cx.env.has_pshufb {
        Ok(())
    } else {
        Err(CompileError::UnsupportedHost(
            "128-bit SIMD requires SSSE3 and SSE4.1 on x86-64".to_string(),
        ))
    }
}

fn splat_narrow(cx: &mut Cx<'_, '_>, ty: Type) -> Result<(), CompileError> {
    let val = cx.s.pop1()?;
    let reduced = cx.b.ins().ireduce(ty.lane_type(), val);
    let splatted = cx.b.ins().splat(ty, reduced);
    cx.s.push1(splatted);
    Ok(())
}

fn splat(cx: &mut Cx<'_, '_>, ty: Type) -> Result<(), CompileError> {
    let val = cx.s.pop1()?;
    let splatted = cx.b.ins().splat(ty, val);
    cx.s.push1(splatted);
    Ok(())
}

fn extract_lane_ext(
    cx: &mut Cx<'_, '_>,
    ty: Type,
    lane: u8,
    signed: bool,
) -> Result<(), CompileError> {
    let vector = pop1_as(cx, ty)?;
    let extracted = cx.b.ins().extractlane(vector, lane);
    let extended = if signed {
        cx.b.ins().sextend(types::I32, extracted)
    } else {
        cx.b.ins().uextend(types::I32, extracted)
    };
    cx.s.push1(extended);
    Ok(())
}

fn extract_lane(cx: &mut Cx<'_, '_>, ty: Type, lane: u8) -> Result<(), CompileError> {
    let vector = pop1_as(cx, ty)?;
    let extracted = cx.b.ins().extractlane(vector, lane);
    cx.s.push1(extracted);
    Ok(())
}

fn replace_lane_narrow(cx: &mut Cx<'_, '_>, ty: Type, lane: u8) -> Result<(), CompileError> {
    let (vector, replacement) = cx.s.pop2()?;
    let reduced = cx.b.ins().ireduce(ty.lane_type(), replacement);
    let vector = optionally_bitcast(&mut cx.b, vector, ty);
    let updated = cx.b.ins().insertlane(vector, reduced, lane);
    cx.s.push1(updated);
    Ok(())
}

fn replace_lane(cx: &mut Cx<'_, '_>, ty: Type, lane: u8) -> Result<(), CompileError> {
    let (vector, replacement) = cx.s.pop2()?;
    let vector = optionally_bitcast(&mut cx.b, vector, ty);
    let updated = cx.b.ins().insertlane(vector, replacement, lane);
    cx.s.push1(updated);
    Ok(())
}

fn all_true(cx: &mut Cx<'_, '_>, ty: Type) -> Result<(), CompileError> {
    let a = pop1_as(cx, ty)?;
    let flag = cx.b.ins().vall_true(a);
    let result = cx.b.ins().uextend(types::I32, flag);
    cx.s.push1(result);
    Ok(())
}

fn bitmask(cx: &mut Cx<'_, '_>, ty: Type) -> Result<(), CompileError> {
    let a = pop1_as(cx, ty)?;
    let result = cx.b.ins().vhigh_bits(types::I32, a);
    cx.s.push1(result);
    Ok(())
}

/// One fixed-width 128-bit SIMD instruction (excluding memory loads and stores, which live
/// in [`super::memory`]). Returns `false`, having done nothing, if `op` is not one.
pub(super) fn operator(cx: &mut Cx<'_, '_>, op: &Operator<'_>) -> Result<bool, CompileError> {
    use types::{F32X4, F64X2, I16X8, I32, I32X4, I64X2, I8X16};
    match op {
        Operator::V128Const { value } => {
            let handle = cx.b.func.dfg.constants.insert(value.bytes().to_vec().into());
            let val = cx.b.ins().vconst(I8X16, handle);
            cx.s.push1(val);
        }

        Operator::I8x16Splat => splat_narrow(cx, I8X16)?,
        Operator::I16x8Splat => splat_narrow(cx, I16X8)?,
        Operator::I32x4Splat => splat(cx, I32X4)?,
        Operator::I64x2Splat => splat(cx, I64X2)?,
        Operator::F32x4Splat => splat(cx, F32X4)?,
        Operator::F64x2Splat => splat(cx, F64X2)?,

        Operator::I8x16ExtractLaneS { lane } => extract_lane_ext(cx, I8X16, *lane, true)?,
        Operator::I8x16ExtractLaneU { lane } => extract_lane_ext(cx, I8X16, *lane, false)?,
        Operator::I16x8ExtractLaneS { lane } => extract_lane_ext(cx, I16X8, *lane, true)?,
        Operator::I16x8ExtractLaneU { lane } => extract_lane_ext(cx, I16X8, *lane, false)?,
        Operator::I32x4ExtractLane { lane } => extract_lane(cx, I32X4, *lane)?,
        Operator::I64x2ExtractLane { lane } => extract_lane(cx, I64X2, *lane)?,
        Operator::F32x4ExtractLane { lane } => extract_lane(cx, F32X4, *lane)?,
        Operator::F64x2ExtractLane { lane } => extract_lane(cx, F64X2, *lane)?,

        Operator::I8x16ReplaceLane { lane } => replace_lane_narrow(cx, I8X16, *lane)?,
        Operator::I16x8ReplaceLane { lane } => replace_lane_narrow(cx, I16X8, *lane)?,
        Operator::I32x4ReplaceLane { lane } => replace_lane(cx, I32X4, *lane)?,
        Operator::I64x2ReplaceLane { lane } => replace_lane(cx, I64X2, *lane)?,
        Operator::F32x4ReplaceLane { lane } => replace_lane(cx, F32X4, *lane)?,
        Operator::F64x2ReplaceLane { lane } => replace_lane(cx, F64X2, *lane)?,

        Operator::I8x16Shuffle { lanes } => {
            require_pshufb(cx)?;
            let (a, b) = pop2_as(cx, I8X16)?;
            let mask = cx.b.func.dfg.immediates.push(ConstantData::from(&lanes[..]));
            let result = cx.b.ins().shuffle(a, b, mask);
            cx.s.push1(result);
        }
        Operator::I8x16Swizzle => {
            require_pshufb(cx)?;
            let (a, b) = pop2_as(cx, I8X16)?;
            let result = cx.b.ins().swizzle(a, b);
            cx.s.push1(result);
        }

        Operator::V128Or => {
            let (a, b) = pop2_as(cx, I8X16)?;
            let result = cx.b.ins().bor(a, b);
            cx.s.push1(result);
        }
        Operator::V128Xor => {
            let (a, b) = pop2_as(cx, I8X16)?;
            let result = cx.b.ins().bxor(a, b);
            cx.s.push1(result);
        }
        Operator::V128And => {
            let (a, b) = pop2_as(cx, I8X16)?;
            let result = cx.b.ins().band(a, b);
            cx.s.push1(result);
        }
        Operator::V128AndNot => {
            let (a, b) = pop2_as(cx, I8X16)?;
            let result = cx.b.ins().band_not(a, b);
            cx.s.push1(result);
        }
        Operator::V128Not => {
            let a = pop1_as(cx, I8X16)?;
            let result = cx.b.ins().bnot(a);
            cx.s.push1(result);
        }
        Operator::V128Bitselect => {
            let (a, b, c) = pop3_as(cx, I8X16)?;
            // Wasm takes (v1, v2, mask); Cranelift's `bitselect` takes (mask, v1, v2).
            let result = cx.b.ins().bitselect(c, a, b);
            cx.s.push1(result);
        }
        Operator::V128AnyTrue => {
            let a = pop1_as(cx, I8X16)?;
            let flag = cx.b.ins().vany_true(a);
            let result = cx.b.ins().uextend(I32, flag);
            cx.s.push1(result);
        }

        Operator::I8x16AllTrue => all_true(cx, I8X16)?,
        Operator::I16x8AllTrue => all_true(cx, I16X8)?,
        Operator::I32x4AllTrue => all_true(cx, I32X4)?,
        Operator::I64x2AllTrue => all_true(cx, I64X2)?,

        Operator::I8x16Bitmask => bitmask(cx, I8X16)?,
        Operator::I16x8Bitmask => bitmask(cx, I16X8)?,
        Operator::I32x4Bitmask => bitmask(cx, I32X4)?,
        Operator::I64x2Bitmask => bitmask(cx, I64X2)?,

        _ => return Ok(int::operator(cx, op)? || float::operator(cx, op)?),
    }
    Ok(true)
}

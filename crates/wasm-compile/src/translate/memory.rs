//! Memory instructions: loads, stores, `memory.size` and `memory.grow`.
//!
//! Every load and store asks [`FuncEnv::address`](super::env::FuncEnv::address) for its
//! address and uses nothing else. The alignment a module states is a hint and is ignored, as
//! upstream ignores it.

use cranelift_codegen::ir::{types, InstBuilder, MemFlagsData, Type};
use wasmparser::{MemArg, Operator};

use super::simd;
use super::Cx;
use crate::error::CompileError;
use crate::trap::TrapCode;

/// The flags of an access to guest memory: little-endian, and a fault is an access out of
/// bounds.
pub(crate) fn guest() -> MemFlagsData {
    MemFlagsData::new()
        .with_endianness(cranelift_codegen::ir::Endianness::Little)
        .with_trap_code(Some(TrapCode::MemoryOutOfBounds.to_ir()))
}

/// How many bytes an access reads or writes, and how a load fills the rest of its result.
#[derive(Clone, Copy)]
enum Opcode {
    /// The whole value.
    Load,
    Sload8,
    Uload8,
    Sload16,
    Uload16,
    Sload32,
    Uload32,
    Sload8x8,
    Uload8x8,
    Sload16x4,
    Uload16x4,
    Sload32x2,
    Uload32x2,
    /// The whole value.
    Store,
    Istore8,
    Istore16,
    Istore32,
}

fn load(
    cx: &mut Cx<'_, '_>,
    memarg: &MemArg,
    opcode: Opcode,
    ty: Type,
    size: u8,
) -> Result<(), CompileError> {
    let index = cx.s.pop1()?;
    let address = cx.env.address(&mut cx.b, memarg.memory, index, memarg.offset, size)?;
    let ins = cx.b.ins();
    let value = match opcode {
        Opcode::Load => ins.load(ty, guest(), address, 0),
        Opcode::Sload8 => ins.sload8(ty, guest(), address, 0),
        Opcode::Uload8 => ins.uload8(ty, guest(), address, 0),
        Opcode::Sload16 => ins.sload16(ty, guest(), address, 0),
        Opcode::Uload16 => ins.uload16(ty, guest(), address, 0),
        Opcode::Sload32 => ins.sload32(guest(), address, 0),
        Opcode::Uload32 => ins.uload32(guest(), address, 0),
        Opcode::Sload8x8 => ins.sload8x8(guest(), address, 0),
        Opcode::Uload8x8 => ins.uload8x8(guest(), address, 0),
        Opcode::Sload16x4 => ins.sload16x4(guest(), address, 0),
        Opcode::Uload16x4 => ins.uload16x4(guest(), address, 0),
        Opcode::Sload32x2 => ins.sload32x2(guest(), address, 0),
        Opcode::Uload32x2 => ins.uload32x2(guest(), address, 0),
        Opcode::Store | Opcode::Istore8 | Opcode::Istore16 | Opcode::Istore32 => {
            return Err(CompileError::Internal("a store where a load was translated"));
        }
    };
    cx.s.push1(value);
    Ok(())
}

fn store(
    cx: &mut Cx<'_, '_>,
    memarg: &MemArg,
    opcode: Opcode,
    size: u8,
) -> Result<(), CompileError> {
    let (index, value) = cx.s.pop2()?;
    let address = cx.env.address(&mut cx.b, memarg.memory, index, memarg.offset, size)?;
    let ins = cx.b.ins();
    match opcode {
        Opcode::Store => ins.store(guest(), value, address, 0),
        Opcode::Istore8 => ins.istore8(guest(), value, address, 0),
        Opcode::Istore16 => ins.istore16(guest(), value, address, 0),
        Opcode::Istore32 => ins.istore32(guest(), value, address, 0),
        _ => return Err(CompileError::Internal("a load where a store was translated")),
    };
    Ok(())
}

fn load_splat(cx: &mut Cx<'_, '_>, memarg: &MemArg, ty: Type, size: u8) -> Result<(), CompileError> {
    load(cx, memarg, Opcode::Load, ty.lane_type(), size)?;
    let scalar = cx.s.pop1()?;
    let splatted = cx.b.ins().splat(ty, scalar);
    cx.s.push1(splatted);
    Ok(())
}

fn load_zero(cx: &mut Cx<'_, '_>, memarg: &MemArg, ty: Type, size: u8) -> Result<(), CompileError> {
    load(cx, memarg, Opcode::Load, ty.lane_type(), size)?;
    let scalar = cx.s.pop1()?;
    let vec = cx.b.ins().scalar_to_vector(ty, scalar);
    cx.s.push1(vec);
    Ok(())
}

fn load_lane(
    cx: &mut Cx<'_, '_>,
    memarg: &MemArg,
    ty: Type,
    size: u8,
    lane: u8,
) -> Result<(), CompileError> {
    let vector = simd::pop1_as(cx, ty)?;
    load(cx, memarg, Opcode::Load, ty.lane_type(), size)?;
    let replacement = cx.s.pop1()?;
    let updated = cx.b.ins().insertlane(vector, replacement, lane);
    cx.s.push1(updated);
    Ok(())
}

fn store_lane(
    cx: &mut Cx<'_, '_>,
    memarg: &MemArg,
    ty: Type,
    size: u8,
    lane: u8,
) -> Result<(), CompileError> {
    let vector = simd::pop1_as(cx, ty)?;
    let extracted = cx.b.ins().extractlane(vector, lane);
    cx.s.push1(extracted);
    store(cx, memarg, Opcode::Store, size)
}

/// One memory instruction. Returns `false`, having done nothing, if `op` is not one.
pub(super) fn operator(cx: &mut Cx<'_, '_>, op: &Operator<'_>) -> Result<bool, CompileError> {
    use types::{F32, F64, I16X8, I32, I32X4, I64, I64X2, I8X16};
    match op {
        Operator::I32Load { memarg } => load(cx, memarg, Opcode::Load, I32, 4)?,
        Operator::I64Load { memarg } => load(cx, memarg, Opcode::Load, I64, 8)?,
        Operator::F32Load { memarg } => load(cx, memarg, Opcode::Load, F32, 4)?,
        Operator::F64Load { memarg } => load(cx, memarg, Opcode::Load, F64, 8)?,
        Operator::I32Load8S { memarg } => load(cx, memarg, Opcode::Sload8, I32, 1)?,
        Operator::I32Load8U { memarg } => load(cx, memarg, Opcode::Uload8, I32, 1)?,
        Operator::I32Load16S { memarg } => load(cx, memarg, Opcode::Sload16, I32, 2)?,
        Operator::I32Load16U { memarg } => load(cx, memarg, Opcode::Uload16, I32, 2)?,
        Operator::I64Load8S { memarg } => load(cx, memarg, Opcode::Sload8, I64, 1)?,
        Operator::I64Load8U { memarg } => load(cx, memarg, Opcode::Uload8, I64, 1)?,
        Operator::I64Load16S { memarg } => load(cx, memarg, Opcode::Sload16, I64, 2)?,
        Operator::I64Load16U { memarg } => load(cx, memarg, Opcode::Uload16, I64, 2)?,
        Operator::I64Load32S { memarg } => load(cx, memarg, Opcode::Sload32, I64, 4)?,
        Operator::I64Load32U { memarg } => load(cx, memarg, Opcode::Uload32, I64, 4)?,
        Operator::V128Load { memarg } => load(cx, memarg, Opcode::Load, I8X16, 16)?,
        Operator::V128Load8x8S { memarg } => load(cx, memarg, Opcode::Sload8x8, I16X8, 8)?,
        Operator::V128Load8x8U { memarg } => load(cx, memarg, Opcode::Uload8x8, I16X8, 8)?,
        Operator::V128Load16x4S { memarg } => load(cx, memarg, Opcode::Sload16x4, I32X4, 8)?,
        Operator::V128Load16x4U { memarg } => load(cx, memarg, Opcode::Uload16x4, I32X4, 8)?,
        Operator::V128Load32x2S { memarg } => load(cx, memarg, Opcode::Sload32x2, I64X2, 8)?,
        Operator::V128Load32x2U { memarg } => load(cx, memarg, Opcode::Uload32x2, I64X2, 8)?,
        Operator::V128Load8Splat { memarg } => load_splat(cx, memarg, I8X16, 1)?,
        Operator::V128Load16Splat { memarg } => load_splat(cx, memarg, I16X8, 2)?,
        Operator::V128Load32Splat { memarg } => load_splat(cx, memarg, I32X4, 4)?,
        Operator::V128Load64Splat { memarg } => load_splat(cx, memarg, I64X2, 8)?,
        Operator::V128Load32Zero { memarg } => load_zero(cx, memarg, I32X4, 4)?,
        Operator::V128Load64Zero { memarg } => load_zero(cx, memarg, I64X2, 8)?,
        Operator::V128Load8Lane { memarg, lane } => load_lane(cx, memarg, I8X16, 1, *lane)?,
        Operator::V128Load16Lane { memarg, lane } => load_lane(cx, memarg, I16X8, 2, *lane)?,
        Operator::V128Load32Lane { memarg, lane } => load_lane(cx, memarg, I32X4, 4, *lane)?,
        Operator::V128Load64Lane { memarg, lane } => load_lane(cx, memarg, I64X2, 8, *lane)?,
        Operator::I32Store { memarg } | Operator::F32Store { memarg } => {
            store(cx, memarg, Opcode::Store, 4)?;
        }
        Operator::I64Store { memarg } | Operator::F64Store { memarg } => {
            store(cx, memarg, Opcode::Store, 8)?;
        }
        Operator::V128Store { memarg } => store(cx, memarg, Opcode::Store, 16)?,
        Operator::V128Store8Lane { memarg, lane } => store_lane(cx, memarg, I8X16, 1, *lane)?,
        Operator::V128Store16Lane { memarg, lane } => store_lane(cx, memarg, I16X8, 2, *lane)?,
        Operator::V128Store32Lane { memarg, lane } => store_lane(cx, memarg, I32X4, 4, *lane)?,
        Operator::V128Store64Lane { memarg, lane } => store_lane(cx, memarg, I64X2, 8, *lane)?,
        Operator::I32Store8 { memarg } | Operator::I64Store8 { memarg } => {
            store(cx, memarg, Opcode::Istore8, 1)?;
        }
        Operator::I32Store16 { memarg } | Operator::I64Store16 { memarg } => {
            store(cx, memarg, Opcode::Istore16, 2)?;
        }
        Operator::I64Store32 { memarg } => store(cx, memarg, Opcode::Istore32, 4)?,
        Operator::MemorySize { mem } => {
            let pages = cx.env.memory_size(&mut cx.b, *mem)?;
            cx.s.push1(pages);
        }
        Operator::MemoryGrow { mem } => {
            let delta = cx.s.pop1()?;
            let old = cx.env.memory_grow(&mut cx.b, *mem, delta)?;
            cx.s.push1(old);
        }
        Operator::MemoryCopy { dst_mem, src_mem } => {
            let (dst, src, len) = cx.s.pop3()?;
            cx.env.memory_copy(&mut cx.b, *dst_mem, *src_mem, dst, src, len)?;
        }
        Operator::MemoryFill { mem } => {
            let (dst, val, len) = cx.s.pop3()?;
            cx.env.memory_fill(&mut cx.b, *mem, dst, val, len)?;
        }
        Operator::MemoryInit { data_index, mem } => {
            let (dst, src, len) = cx.s.pop3()?;
            cx.env.memory_init(&mut cx.b, *mem, *data_index, dst, src, len)?;
        }
        Operator::DataDrop { data_index } => {
            cx.env.data_drop(&mut cx.b, *data_index)?;
        }
        _ => return Ok(false),
    }
    Ok(true)
}

//! The atomic instructions of the threads proposal: loads, stores, read-modify-write,
//! compare-exchange, `atomic.fence`, and `memory.atomic.wait*` and `notify` on a memory that
//! is not shared (`docs/wasm-engine.md` §3.4).
//!
//! Each is the host's atomic operation of the same width, on any memory. The address is
//! first tested for alignment, which the specification makes a trap, and then made by
//! [`FuncEnv::address`](super::env::FuncEnv::address) like that of any other access.
//!
//! A memory declared `shared` is refused when a module is compiled, so `wait` and `notify`
//! have only what the specification says of a memory that is not: a `wait` traps, and a
//! `notify` wakes nobody and returns 0. Both look at their address first, as an access
//! would.

use cranelift_codegen::ir::{types, AtomicRmwOp, InstBuilder, Type, Value};
use wasmparser::{MemArg, Operator};

use super::memory::guest;
use super::Cx;
use crate::error::CompileError;
use crate::trap::TrapCode;

/// The address of an atomic access of `ty` at `index + memarg.offset`: a trap if it is not a
/// multiple of the size of the access, then whatever an access there is.
///
/// Alignment comes first, as the specification has it, and it is a property of the low bits
/// alone, so it is tested on the index and the low bits of the offset without their sum.
fn atomic_address(
    cx: &mut Cx<'_, '_>,
    memarg: &MemArg,
    index: Value,
    ty: Type,
) -> Result<Value, CompileError> {
    let size = u8::try_from(ty.bytes()).map_err(|_| CompileError::Internal("an atomic access of no size"))?;
    let mask = u64::from(size.saturating_sub(1));
    if mask != 0 {
        let low = (memarg.offset & mask).cast_signed();
        let sum = if low == 0 { index } else { cx.b.ins().iadd_imm_s(index, low) };
        let misaligned = cx.b.ins().band_imm_s(sum, mask.cast_signed());
        cx.b.ins().trapnz(misaligned, TrapCode::UnalignedAtomic.to_ir());
    }
    cx.env.address(&mut cx.b, memarg.memory, index, memarg.offset, size)
}

/// A value of an instruction's type as the `access` bytes that are in memory: the low ones.
fn narrow(cx: &mut Cx<'_, '_>, value: Value, access: Type) -> Value {
    if cx.b.func.dfg.value_type(value) == access {
        value
    } else {
        cx.b.ins().ireduce(access, value)
    }
}

/// What was in memory as a value of the instruction's type: extended with zeros.
fn widen(cx: &mut Cx<'_, '_>, value: Value, ty: Type) -> Value {
    if cx.b.func.dfg.value_type(value) == ty {
        value
    } else {
        cx.b.ins().uextend(ty, value)
    }
}

fn load(cx: &mut Cx<'_, '_>, memarg: &MemArg, ty: Type, access: Type) -> Result<(), CompileError> {
    let index = cx.s.pop1()?;
    let address = atomic_address(cx, memarg, index, access)?;
    let value = cx.b.ins().atomic_load(access, guest(), address);
    let value = widen(cx, value, ty);
    cx.s.push1(value);
    Ok(())
}

fn store(cx: &mut Cx<'_, '_>, memarg: &MemArg, access: Type) -> Result<(), CompileError> {
    let (index, value) = cx.s.pop2()?;
    let address = atomic_address(cx, memarg, index, access)?;
    let value = narrow(cx, value, access);
    cx.b.ins().atomic_store(guest(), value, address);
    Ok(())
}

fn rmw(
    cx: &mut Cx<'_, '_>,
    memarg: &MemArg,
    op: AtomicRmwOp,
    ty: Type,
    access: Type,
) -> Result<(), CompileError> {
    let (index, operand) = cx.s.pop2()?;
    let address = atomic_address(cx, memarg, index, access)?;
    let operand = narrow(cx, operand, access);
    let old = cx.b.ins().atomic_rmw(access, guest(), op, address, operand);
    let old = widen(cx, old, ty);
    cx.s.push1(old);
    Ok(())
}

fn cmpxchg(cx: &mut Cx<'_, '_>, memarg: &MemArg, ty: Type, access: Type) -> Result<(), CompileError> {
    let (index, expected, replacement) = cx.s.pop3()?;
    let address = atomic_address(cx, memarg, index, access)?;
    // What is compared is what is in memory: the low bytes of the expected value.
    let expected = narrow(cx, expected, access);
    let replacement = narrow(cx, replacement, access);
    let old = cx.b.ins().atomic_cas(guest(), address, expected, replacement);
    let old = widen(cx, old, ty);
    cx.s.push1(old);
    Ok(())
}

/// The address a `wait` or `notify` names is tested as an access of `access` there would
/// be: for alignment, and by reading it, which traps outside the memory.
fn probe(cx: &mut Cx<'_, '_>, memarg: &MemArg, index: Value, access: Type) -> Result<(), CompileError> {
    let address = atomic_address(cx, memarg, index, access)?;
    cx.b.ins().atomic_load(access, guest(), address);
    Ok(())
}

/// `memory.atomic.wait32` and `wait64` on a memory that is not shared: a trap, once the
/// address has been found to be one an access could be made at.
fn wait(cx: &mut Cx<'_, '_>, memarg: &MemArg, access: Type) -> Result<(), CompileError> {
    let (index, _expected, _timeout) = cx.s.pop3()?;
    probe(cx, memarg, index, access)?;
    cx.b.ins().trap(TrapCode::ExpectedSharedMemory.to_ir());
    cx.s.reachable = false;
    Ok(())
}

/// One atomic instruction. Returns `false`, having done nothing, if `op` is not one.
pub(super) fn operator(cx: &mut Cx<'_, '_>, op: &Operator<'_>) -> Result<bool, CompileError> {
    use types::{I16, I32, I64, I8};
    use AtomicRmwOp::{Add, And, Or, Sub, Xchg, Xor};
    match op {
        Operator::AtomicFence => {
            cx.b.ins().fence();
        }
        Operator::MemoryAtomicNotify { memarg } => {
            // Nobody waits on a memory that is not shared.
            let (index, _count) = cx.s.pop2()?;
            probe(cx, memarg, index, I32)?;
            let woken = cx.b.ins().iconst(I32, 0);
            cx.s.push1(woken);
        }
        Operator::MemoryAtomicWait32 { memarg } => wait(cx, memarg, I32)?,
        Operator::MemoryAtomicWait64 { memarg } => wait(cx, memarg, I64)?,

        Operator::I32AtomicLoad { memarg } => load(cx, memarg, I32, I32)?,
        Operator::I64AtomicLoad { memarg } => load(cx, memarg, I64, I64)?,
        Operator::I32AtomicLoad8U { memarg } => load(cx, memarg, I32, I8)?,
        Operator::I32AtomicLoad16U { memarg } => load(cx, memarg, I32, I16)?,
        Operator::I64AtomicLoad8U { memarg } => load(cx, memarg, I64, I8)?,
        Operator::I64AtomicLoad16U { memarg } => load(cx, memarg, I64, I16)?,
        Operator::I64AtomicLoad32U { memarg } => load(cx, memarg, I64, I32)?,

        Operator::I32AtomicStore { memarg } => store(cx, memarg, I32)?,
        Operator::I64AtomicStore { memarg } => store(cx, memarg, I64)?,
        Operator::I32AtomicStore8 { memarg } | Operator::I64AtomicStore8 { memarg } => {
            store(cx, memarg, I8)?;
        }
        Operator::I32AtomicStore16 { memarg } | Operator::I64AtomicStore16 { memarg } => {
            store(cx, memarg, I16)?;
        }
        Operator::I64AtomicStore32 { memarg } => store(cx, memarg, I32)?,

        Operator::I32AtomicRmwAdd { memarg } => rmw(cx, memarg, Add, I32, I32)?,
        Operator::I64AtomicRmwAdd { memarg } => rmw(cx, memarg, Add, I64, I64)?,
        Operator::I32AtomicRmw8AddU { memarg } => rmw(cx, memarg, Add, I32, I8)?,
        Operator::I32AtomicRmw16AddU { memarg } => rmw(cx, memarg, Add, I32, I16)?,
        Operator::I64AtomicRmw8AddU { memarg } => rmw(cx, memarg, Add, I64, I8)?,
        Operator::I64AtomicRmw16AddU { memarg } => rmw(cx, memarg, Add, I64, I16)?,
        Operator::I64AtomicRmw32AddU { memarg } => rmw(cx, memarg, Add, I64, I32)?,

        Operator::I32AtomicRmwSub { memarg } => rmw(cx, memarg, Sub, I32, I32)?,
        Operator::I64AtomicRmwSub { memarg } => rmw(cx, memarg, Sub, I64, I64)?,
        Operator::I32AtomicRmw8SubU { memarg } => rmw(cx, memarg, Sub, I32, I8)?,
        Operator::I32AtomicRmw16SubU { memarg } => rmw(cx, memarg, Sub, I32, I16)?,
        Operator::I64AtomicRmw8SubU { memarg } => rmw(cx, memarg, Sub, I64, I8)?,
        Operator::I64AtomicRmw16SubU { memarg } => rmw(cx, memarg, Sub, I64, I16)?,
        Operator::I64AtomicRmw32SubU { memarg } => rmw(cx, memarg, Sub, I64, I32)?,

        Operator::I32AtomicRmwAnd { memarg } => rmw(cx, memarg, And, I32, I32)?,
        Operator::I64AtomicRmwAnd { memarg } => rmw(cx, memarg, And, I64, I64)?,
        Operator::I32AtomicRmw8AndU { memarg } => rmw(cx, memarg, And, I32, I8)?,
        Operator::I32AtomicRmw16AndU { memarg } => rmw(cx, memarg, And, I32, I16)?,
        Operator::I64AtomicRmw8AndU { memarg } => rmw(cx, memarg, And, I64, I8)?,
        Operator::I64AtomicRmw16AndU { memarg } => rmw(cx, memarg, And, I64, I16)?,
        Operator::I64AtomicRmw32AndU { memarg } => rmw(cx, memarg, And, I64, I32)?,

        Operator::I32AtomicRmwOr { memarg } => rmw(cx, memarg, Or, I32, I32)?,
        Operator::I64AtomicRmwOr { memarg } => rmw(cx, memarg, Or, I64, I64)?,
        Operator::I32AtomicRmw8OrU { memarg } => rmw(cx, memarg, Or, I32, I8)?,
        Operator::I32AtomicRmw16OrU { memarg } => rmw(cx, memarg, Or, I32, I16)?,
        Operator::I64AtomicRmw8OrU { memarg } => rmw(cx, memarg, Or, I64, I8)?,
        Operator::I64AtomicRmw16OrU { memarg } => rmw(cx, memarg, Or, I64, I16)?,
        Operator::I64AtomicRmw32OrU { memarg } => rmw(cx, memarg, Or, I64, I32)?,

        Operator::I32AtomicRmwXor { memarg } => rmw(cx, memarg, Xor, I32, I32)?,
        Operator::I64AtomicRmwXor { memarg } => rmw(cx, memarg, Xor, I64, I64)?,
        Operator::I32AtomicRmw8XorU { memarg } => rmw(cx, memarg, Xor, I32, I8)?,
        Operator::I32AtomicRmw16XorU { memarg } => rmw(cx, memarg, Xor, I32, I16)?,
        Operator::I64AtomicRmw8XorU { memarg } => rmw(cx, memarg, Xor, I64, I8)?,
        Operator::I64AtomicRmw16XorU { memarg } => rmw(cx, memarg, Xor, I64, I16)?,
        Operator::I64AtomicRmw32XorU { memarg } => rmw(cx, memarg, Xor, I64, I32)?,

        Operator::I32AtomicRmwXchg { memarg } => rmw(cx, memarg, Xchg, I32, I32)?,
        Operator::I64AtomicRmwXchg { memarg } => rmw(cx, memarg, Xchg, I64, I64)?,
        Operator::I32AtomicRmw8XchgU { memarg } => rmw(cx, memarg, Xchg, I32, I8)?,
        Operator::I32AtomicRmw16XchgU { memarg } => rmw(cx, memarg, Xchg, I32, I16)?,
        Operator::I64AtomicRmw8XchgU { memarg } => rmw(cx, memarg, Xchg, I64, I8)?,
        Operator::I64AtomicRmw16XchgU { memarg } => rmw(cx, memarg, Xchg, I64, I16)?,
        Operator::I64AtomicRmw32XchgU { memarg } => rmw(cx, memarg, Xchg, I64, I32)?,

        Operator::I32AtomicRmwCmpxchg { memarg } => cmpxchg(cx, memarg, I32, I32)?,
        Operator::I64AtomicRmwCmpxchg { memarg } => cmpxchg(cx, memarg, I64, I64)?,
        Operator::I32AtomicRmw8CmpxchgU { memarg } => cmpxchg(cx, memarg, I32, I8)?,
        Operator::I32AtomicRmw16CmpxchgU { memarg } => cmpxchg(cx, memarg, I32, I16)?,
        Operator::I64AtomicRmw8CmpxchgU { memarg } => cmpxchg(cx, memarg, I64, I8)?,
        Operator::I64AtomicRmw16CmpxchgU { memarg } => cmpxchg(cx, memarg, I64, I16)?,
        Operator::I64AtomicRmw32CmpxchgU { memarg } => cmpxchg(cx, memarg, I64, I32)?,
        _ => return Ok(false),
    }
    Ok(true)
}

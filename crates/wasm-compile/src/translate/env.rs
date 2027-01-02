//! How compiled code reaches what is outside the function: memories, globals, tables, other
//! functions and the runtime (`docs/wasm-engine.md` §3).
//!
//! This half of the translator is not ported. It is the contract of [`crate::layout`] written
//! as Cranelift IR, and it is the only place that knows the contract. Calls are in
//! [`calls`], globals and safepoints in [`state`]; memories are here.

mod bulk;
mod calls;
mod exceptions;
mod state;

pub(crate) use state::Poll;

use std::collections::HashMap;

use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::{
    self, types, AbiParam, ArgumentPurpose, FuncRef, InstBuilder, MemFlagsData, SigRef, Signature,
    Value,
};
use cranelift_codegen::isa::CallConv;
use cranelift_frontend::FunctionBuilder;

use super::simd::canonicalize_v128;
use crate::error::CompileError;
use crate::layout::{builtin, instance, InstanceLayout, MemoryPlan, VALUE_SLOT};
use crate::module::ModuleDesc;
use crate::trap::TrapCode;
use crate::types::{AddrType, FuncType, ValType};

/// The namespace of the names compiled code calls a module's own functions by. The index is
/// the function's index in the module.
pub(crate) const FUNC_NAMESPACE: u32 = 0;

/// The Cranelift type of a value type.
pub(crate) fn value_type(ty: ValType) -> ir::Type {
    match ty {
        ValType::I32 => types::I32,
        ValType::I64 | ValType::FuncRef | ValType::ExternRef | ValType::ExnRef => types::I64,
        ValType::F32 => types::F32,
        ValType::F64 => types::F64,
        ValType::V128 => types::I8X16,
    }
}

/// Whether a function type returns its results through a hidden return-area pointer parameter
/// rather than in registers. Cranelift's `tail` calling convention does not spill excess
/// returns to the stack, so any type with more than one result uses a caller-provided buffer
/// of `VALUE_SLOT`-byte slots (which a tail call forwards without allocating a new frame).
pub(crate) fn uses_ret_ptr(ty: &FuncType) -> bool {
    ty.results().len() > 1
}

/// The signature of a compiled function of type `ty` (`docs/wasm-engine.md` §3.5): the
/// instance context, the thread context, then the parameters (plus a return-area pointer when
/// [`uses_ret_ptr`] is true), in Cranelift's `tail` convention.
///
/// The thread context is the parameter Cranelift calls the "VM context". Cranelift gives that
/// name no meaning of its own; it is the one parameter a function's stack limit can be read
/// from, and the limit belongs to the thread.
pub(crate) fn wasm_signature(ptr: ir::Type, ty: &FuncType) -> Signature {
    let mut sig = Signature::new(CallConv::Tail);
    sig.params.push(AbiParam::new(ptr));
    sig.params.push(AbiParam::special(ptr, ArgumentPurpose::VMContext));
    sig.params.extend(ty.params().iter().map(|ty| AbiParam::new(value_type(*ty))));
    if uses_ret_ptr(ty) {
        sig.params.push(AbiParam::new(ptr));
    } else {
        sig.returns.extend(ty.results().iter().map(|ty| AbiParam::new(value_type(*ty))));
    }
    sig
}

/// An access to a return-area buffer owned by the caller or entry trampoline.
pub(super) fn slot_mem() -> MemFlagsData {
    MemFlagsData::trusted().with_endianness(ir::Endianness::Little)
}

/// Byte offset of slot `index` inside a return-area buffer.
pub(super) fn slot_offset(index: usize) -> Result<i32, CompileError> {
    u32::try_from(index)
        .ok()
        .and_then(|index| index.checked_mul(VALUE_SLOT))
        .and_then(|offset| i32::try_from(offset).ok())
        .ok_or(CompileError::TooLarge("a function type"))
}

/// A load or store of a field that holds the same value for as long as the instance lives.
fn fixed() -> MemFlagsData {
    MemFlagsData::trusted().with_readonly().with_can_move()
}

/// A load or store of a field that can change, at an address that cannot fault.
fn plain() -> MemFlagsData {
    MemFlagsData::trusted()
}

const LAYOUT: CompileError = CompileError::Internal("an index has no place in the instance context");

/// What a function being translated knows of its module and its two contexts.
pub(crate) struct FuncEnv<'m> {
    pub(crate) desc: &'m ModuleDesc,
    layout: &'m InstanceLayout,
    memory: MemoryPlan,
    pub(crate) ptr: ir::Type,
    host_call_conv: CallConv,
    /// Whether safepoints check anything (`Options::safepoints`).
    safepoints: bool,
    /// The instance context this function was called with.
    pub(crate) vmctx: Value,
    /// The thread context this function was called with.
    pub(crate) thread: Value,
    /// The caller's return-area pointer when this function has more than one result.
    pub(crate) ret_ptr: Option<Value>,
    /// Whether the target ISA lowers vector rounding and `fcvt_to_uint_sat(I64X2, F64X2)`
    /// natively (all arm64, and x86-64 with SSE4.1).
    pub(crate) has_round: bool,
    /// Whether the target ISA lowers `swizzle`, `shuffle`, `popcnt(I8X16)` and
    /// `sqmul_round_sat` natively (all arm64, and x86-64 with SSSE3).
    pub(crate) has_pshufb: bool,
    /// Where an exception of a call goes: the landing of the innermost `try_table` of
    /// this function that the code being translated is in (`translate/exceptions.rs`).
    pub(crate) landing: Option<ir::Block>,
    /// Where the function lists its references to exceptions for the runtime, and how
    /// many bytes that is.
    roots: Option<(ir::StackSlot, u32)>,
    /// The thread's word of when it looks next, as the function last read it: what the
    /// safepoints of its loops compare the clock with (`translate/env/state.rs`).
    looks_at: Option<cranelift_frontend::Variable>,
    /// The signature of the slow half of a safepoint.
    safepoint_sig: Option<SigRef>,
    sigs: HashMap<u32, SigRef>,
    funcs: HashMap<u32, FuncRef>,
    builtin_sigs: HashMap<u32, SigRef>,
}

impl<'m> FuncEnv<'m> {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        desc: &'m ModuleDesc,
        layout: &'m InstanceLayout,
        memory: MemoryPlan,
        ptr: ir::Type,
        host_call_conv: CallConv,
        safepoints: bool,
        vmctx: Value,
        thread: Value,
        ret_ptr: Option<Value>,
        has_round: bool,
        has_pshufb: bool,
    ) -> Self {
        Self {
            desc,
            layout,
            memory,
            ptr,
            host_call_conv,
            safepoints,
            vmctx,
            thread,
            ret_ptr,
            has_round,
            has_pshufb,
            landing: None,
            roots: None,
            looks_at: None,
            safepoint_sig: None,
            sigs: HashMap::new(),
            funcs: HashMap::new(),
            builtin_sigs: HashMap::new(),
        }
    }

    /// Emits a return from the current function, storing results into `ret_ptr` when the
    /// function returns more than one value.
    pub(crate) fn emit_return(
        &self,
        b: &mut FunctionBuilder<'_>,
        values: &[Value],
    ) -> Result<(), CompileError> {
        let values: Vec<Value> = values.iter().map(|v| canonicalize_v128(b, *v)).collect();
        if let Some(ret_ptr) = self.ret_ptr {
            for (index, value) in values.iter().enumerate() {
                b.ins().store(slot_mem(), *value, ret_ptr, slot_offset(index)?);
            }
            b.ins().return_(&[]);
        } else {
            b.ins().return_(&values);
        }
        Ok(())
    }

    /// The module's type with this index.
    pub(crate) fn func_type(&self, ty: u32) -> Result<&'m FuncType, CompileError> {
        usize::try_from(ty)
            .ok()
            .and_then(|ty| self.desc.types.get(ty))
            .ok_or(CompileError::Internal("a type index past the module's types"))
    }

    /// The parameters and results of a block.
    pub(crate) fn block_type(
        &self,
        ty: wasmparser::BlockType,
    ) -> Result<(Vec<ValType>, Vec<ValType>), CompileError> {
        Ok(match ty {
            wasmparser::BlockType::Empty => (Vec::new(), Vec::new()),
            wasmparser::BlockType::Type(ty) => {
                let ty = match ty {
                    wasmparser::ValType::I32 => ValType::I32,
                    wasmparser::ValType::I64 => ValType::I64,
                    wasmparser::ValType::F32 => ValType::F32,
                    wasmparser::ValType::F64 => ValType::F64,
                    wasmparser::ValType::V128 => ValType::V128,
                    wasmparser::ValType::Ref(r) if r == wasmparser::RefType::FUNCREF => {
                        ValType::FuncRef
                    }
                    wasmparser::ValType::Ref(r) if r == wasmparser::RefType::EXTERNREF => {
                        ValType::ExternRef
                    }
                    wasmparser::ValType::Ref(r) if r == wasmparser::RefType::EXNREF => {
                        ValType::ExnRef
                    }
                    _ => return Err(CompileError::Internal("a block of an unsupported type")),
                };
                (Vec::new(), vec![ty])
            }
            wasmparser::BlockType::FuncType(ty) => {
                let ty = self.func_type(ty)?;
                (ty.params().to_vec(), ty.results().to_vec())
            }
        })
    }

    /// A pointer-sized field of the instance context that never changes.
    fn field(&self, b: &mut FunctionBuilder<'_>, offset: i32) -> Value {
        b.ins().load(self.ptr, fixed(), self.vmctx, offset)
    }

    /// The type of the indices of a memory.
    pub(crate) fn memory_addr(&self, memory: u32) -> Result<AddrType, CompileError> {
        let ty = usize::try_from(memory).ok().and_then(|memory| self.desc.memories.get(memory));
        Ok(ty.ok_or(CompileError::Internal("a memory the module does not have"))?.addr)
    }

    /// The type of the indices of a table, for an instruction that reads or writes the
    /// table itself. There is none for a table that is filled lazily: its elements are not
    /// all there, and only an indirect call knows what to do about one that is not.
    pub(crate) fn table_addr(&self, table: u32) -> Result<AddrType, CompileError> {
        if self.desc.is_lazy_table(table) {
            return Err(CompileError::Internal("an instruction on a table that is filled lazily"));
        }
        let ty = usize::try_from(table).ok().and_then(|table| self.desc.tables.get(table));
        Ok(ty.ok_or(CompileError::Internal("a table the module does not have"))?.addr)
    }

    /// Calls a runtime builtin from `layout::builtin`, passing `vmctx` and `thread` first.
    pub(crate) fn call_builtin(
        &mut self,
        b: &mut FunctionBuilder<'_>,
        index: u32,
        params: &[ir::Type],
        returns: &[ir::Type],
        args: &[Value],
    ) -> Result<Vec<Value>, CompileError> {
        let sig = match self.builtin_sigs.get(&index) {
            Some(sig) => *sig,
            None => {
                let mut sig = Signature::new(self.host_call_conv);
                sig.params.push(AbiParam::new(self.ptr));
                sig.params.push(AbiParam::new(self.ptr));
                sig.params.extend(params.iter().map(|ty| AbiParam::new(*ty)));
                sig.returns.extend(returns.iter().map(|ty| AbiParam::new(*ty)));
                let sig = b.import_signature(sig);
                self.builtin_sigs.insert(index, sig);
                sig
            }
        };
        let builtins = self.field(b, instance::BUILTINS);
        let offset = i32::try_from(index.saturating_mul(8)).map_err(|_| LAYOUT)?;
        let target = b.ins().load(self.ptr, fixed(), builtins, offset);
        let mut all = Vec::with_capacity(args.len().saturating_add(2));
        all.push(self.vmctx);
        all.push(self.thread);
        all.extend_from_slice(args);
        let inst = b.ins().call_indirect(sig, target, &all);
        Ok(b.inst_results(inst).to_vec())
    }

    /// An index of a memory or a table as a value of the host's address width: one of 32
    /// bits is extended with zeros.
    fn widen(&self, b: &mut FunctionBuilder<'_>, addr: AddrType, index: Value) -> Value {
        match addr {
            AddrType::I32 => b.ins().uextend(self.ptr, index),
            AddrType::I64 => index,
        }
    }

    /// The host address of an access of `size` bytes at `index + offset` in a memory.
    ///
    /// **Every memory access of compiled code gets its address here, and this function is the
    /// sandbox** (`docs/wasm-engine.md` §3.4). What it may assume of a memory is the
    /// [`MemoryPlan`]: a reservation that never moves, a guard after it, and nothing
    /// accessible past the memory's length in either. There are two forms.
    ///
    /// *The access ends within the guard* (`offset + size + pad <= guard`). Nothing is
    /// compared with the memory's length. An index that can name a byte past the
    /// reservation, which is an `i64` one, is clamped to the reservation plus `pad`; an
    /// `i32` one cannot pass its 4 GiB. Either way the address is inside the reservation or
    /// the guard, so an access past the memory's length lands on a page that is not
    /// accessible, and the fault is the trap.
    ///
    /// `pad` is 0 unless the offset is not a multiple of `size`, and then what brings it to
    /// the next one. An atomic access comes here with `index + offset` tested to be such a
    /// multiple, and the clamp has to keep it one: an arm64 host raises an alignment fault
    /// before the page's, which is not a trap. So the clamp depends on the index, and on
    /// the offset only where that is not aligned: accesses to the aligned fields of one
    /// structure share it, and the offset is folded into the instruction's address.
    ///
    /// *Otherwise* the end of the access is compared with the memory's length first, and
    /// the trap is explicit. A sum that does not fit 64 bits is such a trap.
    pub(crate) fn address(
        &mut self,
        b: &mut FunctionBuilder<'_>,
        memory: u32,
        index: Value,
        offset: u64,
        size: u8,
    ) -> Result<Value, CompileError> {
        let slot = self.layout.memory(memory).ok_or(LAYOUT)?;
        let addr = self.memory_addr(memory)?;
        let can_pass = self.memory.index_can_pass(addr);
        let index = self.widen(b, addr, index);
        // On arm64, atomic instructions raise an alignment fault before checking page
        // permissions (Windows delivers `STATUS_DATATYPE_MISALIGNMENT` with no faulting
        // address). When clamping an `i64` index to the reservation, pad the clamp so
        // `clamp + offset` stays aligned to `size` (within `[reservation + offset,
        // reservation + offset + size)`) for naturally-aligned widths up to 8 bytes.
        let align = u64::from(size);
        let pad = if can_pass && align > 1 && align <= 8 && align.is_power_of_two() {
            let rem = offset & align.saturating_sub(1);
            if rem == 0 { 0 } else { align.saturating_sub(rem) }
        } else {
            0
        };
        let end = offset.checked_add(align);
        let guard_end = end.and_then(|end| end.checked_add(pad));
        let index = if guard_end.is_some_and(|end| end <= self.memory.guard) {
            if can_pass {
                let reservation = self.memory.reservation(addr);
                let limit = b.ins().iconst(self.ptr, reservation.cast_signed());
                let clamped = if pad == 0 {
                    limit
                } else {
                    b.ins().iconst(self.ptr, reservation.saturating_add(pad).cast_signed())
                };
                let outside = b.ins().icmp(IntCC::UnsignedGreaterThan, index, limit);
                // A conditional move, which a mispredicted branch cannot skip: the access
                // is inside the reservation or the guard speculatively as well.
                b.ins().select_spectre_guard(outside, clamped, index)
            } else {
                index
            }
        } else {
            let out_of_bounds = TrapCode::MemoryOutOfBounds.to_ir();
            // An `i32` index is below 2^32 and its offset at most 2^32, so their sum cannot
            // wrap. An `i64` index can be anything.
            let add = |b: &mut FunctionBuilder<'_>, to: Value, bytes: u64| {
                let bytes = b.ins().iconst(self.ptr, bytes.cast_signed());
                if can_pass {
                    b.ins().uadd_overflow_trap(to, bytes, out_of_bounds)
                } else {
                    b.ins().iadd(to, bytes)
                }
            };
            let access_end = match end {
                Some(end) => add(b, index, end),
                // `offset + size` alone is past 2^64: the second sum always traps.
                None => {
                    let start = add(b, index, offset);
                    add(b, start, u64::from(size))
                }
            };
            let length_at = self.field(b, slot.checked_add(8).ok_or(LAYOUT)?);
            let length = b.ins().load(self.ptr, plain(), length_at, 0);
            let outside = b.ins().icmp(IntCC::UnsignedGreaterThan, access_end, length);
            b.ins().trapnz(outside, out_of_bounds);
            index
        };
        let base = self.field(b, slot);
        let address = b.ins().iadd(base, index);
        Ok(if offset == 0 { address } else { b.ins().iadd_imm_s(address, offset.cast_signed()) })
    }

    /// `memory.size`, in pages, as a value of the memory's index type.
    pub(crate) fn memory_size(
        &mut self,
        b: &mut FunctionBuilder<'_>,
        memory: u32,
    ) -> Result<Value, CompileError> {
        let slot = self.layout.memory(memory).ok_or(LAYOUT)?;
        let length_at = self.field(b, slot.checked_add(8).ok_or(LAYOUT)?);
        let length = b.ins().load(self.ptr, plain(), length_at, 0);
        let pages = b.ins().ushr_imm_u(length, 16);
        Ok(match self.memory_addr(memory)? {
            AddrType::I32 => b.ins().ireduce(types::I32, pages),
            AddrType::I64 => pages,
        })
    }

    /// `memory.grow`, which the runtime does. The delta and the result are of the memory's
    /// index type.
    pub(crate) fn memory_grow(
        &mut self,
        b: &mut FunctionBuilder<'_>,
        memory: u32,
        delta: Value,
    ) -> Result<Value, CompileError> {
        let addr = self.memory_addr(memory)?;
        let memory = b.ins().iconst(types::I32, i64::from(memory));
        let delta = self.widen(b, addr, delta);
        let results = self.call_builtin(
            b,
            builtin::MEMORY_GROW,
            &[types::I32, types::I64],
            &[types::I64],
            &[memory, delta],
        )?;
        let old = results.first().copied().ok_or(LAYOUT)?;
        // All ones for a memory that did not grow, which is -1 in either width.
        Ok(match addr {
            AddrType::I32 => b.ins().ireduce(types::I32, old),
            AddrType::I64 => old,
        })
    }
}

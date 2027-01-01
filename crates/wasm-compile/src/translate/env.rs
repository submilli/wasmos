//! How compiled code reaches what is outside the function: memories, globals, tables, other
//! functions and the runtime (`docs/wasm-engine.md` §3).
//!
//! This half of the translator is not ported. It is the contract of [`crate::layout`] written
//! as Cranelift IR, and it is the only place that knows the contract.

use std::collections::HashMap;

use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::{
    self, types, AbiParam, ArgumentPurpose, ExtFuncData, ExternalName, FuncRef, InstBuilder,
    MemFlagsData, SigRef, Signature, UserExternalName, Value,
};
use cranelift_codegen::isa::CallConv;
use cranelift_frontend::FunctionBuilder;

use crate::error::CompileError;
use crate::layout::{builtin, func_ref, instance, GlobalPlace, InstanceLayout, MemoryPlan};
use crate::module::ModuleDesc;
use crate::trap::TrapCode;
use crate::types::{FuncType, ValType};

/// The namespace of the names compiled code calls a module's own functions by. The index is
/// the function's index in the module.
pub(crate) const FUNC_NAMESPACE: u32 = 0;

/// The Cranelift type of a value type.
pub(crate) fn value_type(ty: ValType) -> ir::Type {
    match ty {
        ValType::I32 => types::I32,
        ValType::I64 => types::I64,
        ValType::F32 => types::F32,
        ValType::F64 => types::F64,
    }
}

/// The signature of a compiled function of type `ty` (`docs/wasm-engine.md` §3.5): the
/// instance context, the thread context, then the parameters, in Cranelift's `tail`
/// convention.
///
/// The thread context is the parameter Cranelift calls the "VM context". Cranelift gives that
/// name no meaning of its own; it is the one parameter a function's stack limit can be read
/// from, and the limit belongs to the thread.
pub(crate) fn wasm_signature(ptr: ir::Type, ty: &FuncType) -> Signature {
    let mut sig = Signature::new(CallConv::Tail);
    sig.params.push(AbiParam::new(ptr));
    sig.params.push(AbiParam::special(ptr, ArgumentPurpose::VMContext));
    sig.params.extend(ty.params().iter().map(|ty| AbiParam::new(value_type(*ty))));
    sig.returns.extend(ty.results().iter().map(|ty| AbiParam::new(value_type(*ty))));
    sig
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
    /// The instance context this function was called with.
    pub(crate) vmctx: Value,
    /// The thread context this function was called with.
    pub(crate) thread: Value,
    sigs: HashMap<u32, SigRef>,
    funcs: HashMap<u32, FuncRef>,
    grow_sig: Option<SigRef>,
}

impl<'m> FuncEnv<'m> {
    pub(crate) fn new(
        desc: &'m ModuleDesc,
        layout: &'m InstanceLayout,
        memory: MemoryPlan,
        ptr: ir::Type,
        host_call_conv: CallConv,
        vmctx: Value,
        thread: Value,
    ) -> Self {
        Self {
            desc,
            layout,
            memory,
            ptr,
            host_call_conv,
            vmctx,
            thread,
            sigs: HashMap::new(),
            funcs: HashMap::new(),
            grow_sig: None,
        }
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

    fn sig_ref(&mut self, b: &mut FunctionBuilder<'_>, ty: u32) -> Result<SigRef, CompileError> {
        if let Some(sig) = self.sigs.get(&ty) {
            return Ok(*sig);
        }
        let sig = b.import_signature(wasm_signature(self.ptr, self.func_type(ty)?));
        self.sigs.insert(ty, sig);
        Ok(sig)
    }

    fn call_args(&self, context: Value, args: &[Value]) -> Vec<Value> {
        let mut all = Vec::with_capacity(args.len().saturating_add(2));
        all.push(context);
        all.push(self.thread);
        all.extend_from_slice(args);
        all
    }

    /// `call`: a function of this module by its code, an imported one through the instance
    /// context. Either way the callee runs on the caller's thread.
    pub(crate) fn call(
        &mut self,
        b: &mut FunctionBuilder<'_>,
        func: u32,
        args: &[Value],
    ) -> Result<Vec<Value>, CompileError> {
        let ty = usize::try_from(func)
            .ok()
            .and_then(|func| self.desc.funcs.get(func))
            .copied()
            .ok_or(CompileError::Internal("a call of a function the module does not have"))?;
        let sig = self.sig_ref(b, ty)?;
        let inst = if self.desc.is_imported_func(func) {
            let slot = self.layout.imported_func(func).ok_or(LAYOUT)?;
            let code = self.field(b, slot);
            let context = self.field(b, slot.checked_add(8).ok_or(LAYOUT)?);
            let args = self.call_args(context, args);
            b.ins().call_indirect(sig, code, &args)
        } else {
            let callee = match self.funcs.get(&func) {
                Some(callee) => *callee,
                None => {
                    let name = b.func.declare_imported_user_function(UserExternalName {
                        namespace: FUNC_NAMESPACE,
                        index: func,
                    });
                    let callee = b.import_function(ExtFuncData {
                        name: ExternalName::user(name),
                        signature: sig,
                        colocated: true,
                        patchable: false,
                    });
                    self.funcs.insert(func, callee);
                    callee
                }
            };
            let args = self.call_args(self.vmctx, args);
            b.ins().call(callee, &args)
        };
        Ok(b.inst_results(inst).to_vec())
    }

    /// `call_indirect`: the three checks the specification asks for, in its order, then the
    /// call. An element is the address of a function record, or zero.
    pub(crate) fn call_indirect(
        &mut self,
        b: &mut FunctionBuilder<'_>,
        table: u32,
        ty: u32,
        index: Value,
        args: &[Value],
    ) -> Result<Vec<Value>, CompileError> {
        let slot = self.layout.table(table).ok_or(LAYOUT)?;
        let base = self.field(b, slot);
        let length_at = self.field(b, slot.checked_add(8).ok_or(LAYOUT)?);
        let length = b.ins().load(self.ptr, plain(), length_at, 0);
        let index = b.ins().uextend(self.ptr, index);
        let outside = b.ins().icmp(IntCC::UnsignedGreaterThanOrEqual, index, length);
        b.ins().trapnz(outside, TrapCode::UndefinedElement.to_ir());

        let scaled = b.ins().ishl_imm_u(index, 3);
        let element = b.ins().iadd(base, scaled);
        let record = b.ins().load(self.ptr, plain(), element, 0);
        b.ins().trapz(record, TrapCode::UninitializedElement.to_ir());

        let wanted_at = self.layout.type_id(ty).ok_or(LAYOUT)?;
        let wanted = b.ins().load(types::I64, fixed(), self.vmctx, wanted_at);
        let readonly = MemFlagsData::trusted().with_readonly();
        let actual = b.ins().load(types::I64, readonly, record, func_ref::TYPE_ID);
        let same = b.ins().icmp(IntCC::Equal, wanted, actual);
        b.ins().trapz(same, TrapCode::IndirectCallTypeMismatch.to_ir());

        let code = b.ins().load(self.ptr, readonly, record, func_ref::CODE);
        let context = b.ins().load(self.ptr, readonly, record, func_ref::CONTEXT);
        let sig = self.sig_ref(b, ty)?;
        let args = self.call_args(context, args);
        let inst = b.ins().call_indirect(sig, code, &args);
        Ok(b.inst_results(inst).to_vec())
    }

    /// The host address of an access of `size` bytes at `index + offset` in a memory.
    ///
    /// **Every memory access of compiled code gets its address here, and this function is the
    /// sandbox** (`docs/wasm-engine.md` §3.4). The index is 32 bits, zero-extended, so it
    /// names a byte of the first 4 GiB of the reservation. When the offset and the size keep
    /// the access inside the guard that follows, nothing is checked: an access past the
    /// memory's length lands on pages that are not accessible, and the fault is the trap.
    /// Otherwise the end of the access is compared with the memory's length first.
    pub(crate) fn address(
        &mut self,
        b: &mut FunctionBuilder<'_>,
        memory: u32,
        index: Value,
        offset: u64,
        size: u8,
    ) -> Result<Value, CompileError> {
        let slot = self.layout.memory(memory).ok_or(LAYOUT)?;
        let end = offset
            .checked_add(u64::from(size))
            .and_then(|end| i64::try_from(end).ok())
            .ok_or(CompileError::Internal("a memory offset past what an i32 memory can have"))?;
        let offset = end.checked_sub(i64::from(size)).ok_or(LAYOUT)?;
        let index = b.ins().uextend(self.ptr, index);
        if end.unsigned_abs() > self.memory.guard {
            // index < 2^32 and end <= 2^32 + 8, so the sum cannot wrap.
            let length_at = self.field(b, slot.checked_add(8).ok_or(LAYOUT)?);
            let length = b.ins().load(self.ptr, plain(), length_at, 0);
            let access_end = b.ins().iadd_imm_s(index, end);
            let outside = b.ins().icmp(IntCC::UnsignedGreaterThan, access_end, length);
            b.ins().trapnz(outside, TrapCode::MemoryOutOfBounds.to_ir());
        }
        let base = self.field(b, slot);
        let address = b.ins().iadd(base, index);
        Ok(if offset == 0 { address } else { b.ins().iadd_imm_s(address, offset) })
    }

    /// `memory.size`, in pages.
    pub(crate) fn memory_size(
        &mut self,
        b: &mut FunctionBuilder<'_>,
        memory: u32,
    ) -> Result<Value, CompileError> {
        let slot = self.layout.memory(memory).ok_or(LAYOUT)?;
        let length_at = self.field(b, slot.checked_add(8).ok_or(LAYOUT)?);
        let length = b.ins().load(self.ptr, plain(), length_at, 0);
        let pages = b.ins().ushr_imm_u(length, 16);
        Ok(b.ins().ireduce(types::I32, pages))
    }

    /// `memory.grow`, which the runtime does.
    pub(crate) fn memory_grow(
        &mut self,
        b: &mut FunctionBuilder<'_>,
        memory: u32,
        delta: Value,
    ) -> Result<Value, CompileError> {
        let sig = match self.grow_sig {
            Some(sig) => sig,
            None => {
                let mut sig = Signature::new(self.host_call_conv);
                sig.params.push(AbiParam::new(self.ptr));
                sig.params.push(AbiParam::new(self.ptr));
                sig.params.push(AbiParam::new(types::I32));
                sig.params.push(AbiParam::new(types::I64));
                sig.returns.push(AbiParam::new(types::I64));
                let sig = b.import_signature(sig);
                self.grow_sig = Some(sig);
                sig
            }
        };
        let builtins = self.field(b, instance::BUILTINS);
        let offset = i32::try_from(builtin::MEMORY_GROW.saturating_mul(8)).map_err(|_| LAYOUT)?;
        let grow = b.ins().load(self.ptr, fixed(), builtins, offset);
        let memory = b.ins().iconst(types::I32, i64::from(memory));
        let delta = b.ins().uextend(types::I64, delta);
        let inst = b.ins().call_indirect(sig, grow, &[self.vmctx, self.thread, memory, delta]);
        let old = b.inst_results(inst).first().copied().ok_or(LAYOUT)?;
        Ok(b.ins().ireduce(types::I32, old))
    }

    fn global_place(
        &self,
        b: &mut FunctionBuilder<'_>,
        global: u32,
    ) -> Result<(Value, i32, ir::Type), CompileError> {
        let ty = usize::try_from(global)
            .ok()
            .and_then(|global| self.desc.globals.get(global))
            .ok_or(CompileError::Internal("a global the module does not have"))?;
        let ty = value_type(ty.content);
        Ok(match self.layout.global(global).ok_or(LAYOUT)? {
            GlobalPlace::Inline(offset) => (self.vmctx, offset, ty),
            GlobalPlace::Indirect(offset) => (self.field(b, offset), 0, ty),
        })
    }

    /// `global.get`.
    pub(crate) fn global_get(
        &mut self,
        b: &mut FunctionBuilder<'_>,
        global: u32,
    ) -> Result<Value, CompileError> {
        let (base, offset, ty) = self.global_place(b, global)?;
        Ok(b.ins().load(ty, plain(), base, offset))
    }

    /// `global.set`.
    pub(crate) fn global_set(
        &mut self,
        b: &mut FunctionBuilder<'_>,
        global: u32,
        value: Value,
    ) -> Result<(), CompileError> {
        let (base, offset, _) = self.global_place(b, global)?;
        b.ins().store(plain(), value, base, offset);
        Ok(())
    }

    /// A safepoint: the start of a function or of a loop's body (`docs/wasm-engine.md` §3.7).
    ///
    /// Nothing is emitted here yet. It is where a check of fuel, of a deadline or of a
    /// request to stop will go, which is why every loop header and every entry calls it.
    pub(crate) fn safepoint(&mut self, _b: &mut FunctionBuilder<'_>) {}
}

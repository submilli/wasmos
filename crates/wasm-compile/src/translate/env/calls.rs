//! Calls: direct, through a table, and each of the two as a tail call
//! (`docs/wasm-engine.md` §3.1, §3.3).
//!
//! Every function has one shape, so a call never has to know what it calls: a function of
//! the module, one of another module, or a host function's trampoline. That is also what
//! lets any call be a tail call: the callee takes the caller's place on the stack, whatever
//! it is.

use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::{
    self, types, BlockArg, BlockCall, ExceptionTableData, ExceptionTableItem, ExtFuncData,
    ExternalName, FuncRef, InstBuilder, MemFlagsData, SigRef, StackSlotData, StackSlotKind,
    UserExternalName, Value,
};
use cranelift_frontend::FunctionBuilder;

use super::{
    fixed, plain, slot_mem, slot_offset, uses_ret_ptr, value_type, wasm_signature, FuncEnv,
    FUNC_NAMESPACE, LAYOUT,
};
use crate::error::CompileError;
use crate::layout::{builtin, func_ref, VALUE_SLOT};
use crate::translate::simd::canonicalize_v128;
use crate::trap::TrapCode;
use crate::types::FuncType;

/// What a call goes to.
#[derive(Clone, Copy)]
enum Callee {
    /// Code of this module, which runs with this instance's context.
    Own(FuncRef),
    /// Code at an address, and the context it runs with.
    Other { sig: SigRef, code: Value, context: Value },
}

/// What a call of signature `sig` inside a `try_table` needs: where it returns to, a new
/// block that takes what it returns, and where an exception goes, which is `landing` with
/// the exception (`translate/exceptions.rs`).
pub(super) fn handled(
    b: &mut FunctionBuilder<'_>,
    sig: SigRef,
    landing: ir::Block,
) -> Result<(ir::ExceptionTable, ir::Block, Vec<Value>), CompileError> {
    let missing = CompileError::Internal("a call of an unknown signature");
    let returns = &b.func.dfg.signatures.get(sig).ok_or(missing)?.returns;
    let returns: Vec<ir::Type> = returns.iter().map(|ret| ret.value_type).collect();
    let next = b.create_block();
    let returned: Vec<Value> = returns.iter().map(|ty| b.append_block_param(next, *ty)).collect();
    let passed = (0..returns.len())
        .map(|index| u32::try_from(index).map(BlockArg::TryCallRet))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| CompileError::TooLarge("a function type"))?;
    let dfg = &mut b.func.dfg;
    let normal = BlockCall::new(next, passed, &mut dfg.value_lists);
    let caught = BlockCall::new(landing, [BlockArg::TryCallExn(0)], &mut dfg.value_lists);
    let items = [ExceptionTableItem::Default(caught)];
    let table = dfg.exception_tables.push(ExceptionTableData::new(sig, normal, items));
    Ok((table, next, returned))
}

impl FuncEnv<'_> {
    fn sig_ref(&mut self, b: &mut FunctionBuilder<'_>, ty: u32) -> Result<SigRef, CompileError> {
        if let Some(sig) = self.sigs.get(&ty) {
            return Ok(*sig);
        }
        let sig = b.import_signature(wasm_signature(self.ptr, self.func_type(ty)?));
        self.sigs.insert(ty, sig);
        Ok(sig)
    }

    fn call_args(
        &self,
        b: &mut FunctionBuilder<'_>,
        context: Value,
        args: &[Value],
        ret_ptr: Option<Value>,
    ) -> Vec<Value> {
        let extra = 2usize.saturating_add(usize::from(ret_ptr.is_some()));
        let mut all = Vec::with_capacity(args.len().saturating_add(extra));
        all.push(context);
        all.push(self.thread);
        all.extend(args.iter().map(|arg| canonicalize_v128(b, *arg)));
        if let Some(ret_ptr) = ret_ptr {
            all.push(ret_ptr);
        }
        all
    }

    /// The function with this index: one of this module by its code, an imported one
    /// through the instance context.
    fn function(&mut self, b: &mut FunctionBuilder<'_>, func: u32) -> Result<Callee, CompileError> {
        let ty = usize::try_from(func)
            .ok()
            .and_then(|func| self.desc.funcs.get(func))
            .copied()
            .ok_or(CompileError::Internal("a call of a function the module does not have"))?;
        let sig = self.sig_ref(b, ty)?;
        if self.desc.is_imported_func(func) {
            let slot = self.layout.imported_func(func).ok_or(LAYOUT)?;
            let code = self.field(b, slot);
            let context = self.field(b, slot.checked_add(8).ok_or(LAYOUT)?);
            return Ok(Callee::Other { sig, code, context });
        }
        if let Some(callee) = self.funcs.get(&func) {
            return Ok(Callee::Own(*callee));
        }
        let name = b
            .func
            .declare_imported_user_function(UserExternalName { namespace: FUNC_NAMESPACE, index: func });
        let callee = b.import_function(ExtFuncData {
            name: ExternalName::user(name),
            signature: sig,
            colocated: true,
            patchable: false,
        });
        self.funcs.insert(func, callee);
        Ok(Callee::Own(callee))
    }

    /// The function in element `index` of a table, after the three checks the specification
    /// asks for, in its order. An element is the address of a function record, or zero.
    fn element(
        &mut self,
        b: &mut FunctionBuilder<'_>,
        table: u32,
        ty: u32,
        index: Value,
    ) -> Result<Callee, CompileError> {
        let addr = usize::try_from(table).ok().and_then(|table| self.desc.tables.get(table));
        let addr = addr.ok_or(CompileError::Internal("a table the module does not have"))?.addr;
        let slot = self.layout.table(table).ok_or(LAYOUT)?;
        let base = self.field(b, slot);
        let length_at = self.field(b, slot.checked_add(8).ok_or(LAYOUT)?);
        let length = b.ins().load(self.ptr, plain(), length_at, 0);
        let index = self.widen(b, addr, index);
        let outside = b.ins().icmp(IntCC::UnsignedGreaterThanOrEqual, index, length);
        b.ins().trapnz(outside, TrapCode::UndefinedElement.to_ir());

        // The index is below the length of a table that exists, so the shift cannot wrap.
        let scaled = b.ins().ishl_imm_u(index, 3);
        let element = b.ins().iadd(base, scaled);
        let record = b.ins().load(self.ptr, plain(), element, 0);
        let record = if self.desc.is_lazy_table(table) {
            self.applied(b, table, index, record)?
        } else {
            b.ins().trapz(record, TrapCode::UninitializedElement.to_ir());
            record
        };

        let wanted_at = self.layout.type_id(ty).ok_or(LAYOUT)?;
        let wanted = b.ins().load(types::I64, fixed(), self.vmctx, wanted_at);
        let readonly = MemFlagsData::trusted().with_readonly();
        let actual = b.ins().load(types::I64, readonly, record, func_ref::TYPE_ID);
        let same = b.ins().icmp(IntCC::Equal, wanted, actual);
        b.ins().trapz(same, TrapCode::IndirectCallTypeMismatch.to_ir());

        let code = b.ins().load(self.ptr, readonly, record, func_ref::CODE);
        let context = b.ins().load(self.ptr, readonly, record, func_ref::CONTEXT);
        Ok(Callee::Other { sig: self.sig_ref(b, ty)?, code, context })
    }

    /// An element of a table that is filled lazily (`Extensions::lazy_tables`). One that is
    /// null may be one the module's segments have not been applied to yet: the runtime is
    /// asked, in a cold block, and writes the element. What is null after that is null. The
    /// path of an element that is there is the one every table has, a test of the element.
    fn applied(
        &mut self,
        b: &mut FunctionBuilder<'_>,
        table: u32,
        index: Value,
        record: Value,
    ) -> Result<Value, CompileError> {
        let (ask, known) = (b.create_block(), b.create_block());
        let found = b.append_block_param(known, self.ptr);
        b.set_cold_block(ask);
        b.ins().brif(record, known, &[BlockArg::Value(record)], ask, &[]);
        b.seal_block(ask);
        b.switch_to_block(ask);
        let table = b.ins().iconst(types::I32, i64::from(table));
        let params = [types::I32, types::I64];
        let asked = self.call_builtin(b, builtin::TABLE_ELEMENT, &params, &[types::I64], &[table, index])?;
        let asked = asked.first().copied().ok_or(LAYOUT)?;
        b.ins().trapz(asked, TrapCode::UninitializedElement.to_ir());
        b.ins().jump(known, &[BlockArg::Value(asked)]);
        b.seal_block(known);
        b.switch_to_block(known);
        Ok(found)
    }

    /// A call that comes back. Either way the callee runs on the caller's thread.
    fn emit(
        &self,
        b: &mut FunctionBuilder<'_>,
        callee: &Callee,
        ty: &FuncType,
        args: &[Value],
    ) -> Result<Vec<Value>, CompileError> {
        let ret_ptr = if uses_ret_ptr(ty) {
            let bytes = u32::try_from(ty.results().len())
                .ok()
                .and_then(|n| n.checked_mul(VALUE_SLOT))
                .ok_or(CompileError::TooLarge("a function type"))?;
            let slot =
                b.create_sized_stack_slot(StackSlotData::new(StackSlotKind::ExplicitSlot, bytes, 4));
            Some(b.ins().stack_addr(self.ptr, slot, 0))
        } else {
            None
        };
        let returned = match (*callee, self.landing) {
            (Callee::Own(func), None) => {
                let all = self.call_args(b, self.vmctx, args, ret_ptr);
                let inst = b.ins().call(func, &all);
                b.inst_results(inst).to_vec()
            }
            (Callee::Other { sig, code, context }, None) => {
                let all = self.call_args(b, context, args, ret_ptr);
                let inst = b.ins().call_indirect(sig, code, &all);
                b.inst_results(inst).to_vec()
            }
            // Inside a `try_table` the call has a handler, and ends its block.
            (Callee::Own(func), Some(landing)) => {
                let all = self.call_args(b, self.vmctx, args, ret_ptr);
                let sig = b.func.dfg.ext_funcs.get(func).map(|data| data.signature);
                let sig = sig.ok_or(CompileError::Internal("a call of an unknown function"))?;
                let (table, next, returned) = handled(b, sig, landing)?;
                b.ins().try_call(func, &all, table);
                b.seal_block(next);
                b.switch_to_block(next);
                returned
            }
            (Callee::Other { sig, code, context }, Some(landing)) => {
                let all = self.call_args(b, context, args, ret_ptr);
                let (table, next, returned) = handled(b, sig, landing)?;
                b.ins().try_call_indirect(code, &all, table);
                b.seal_block(next);
                b.switch_to_block(next);
                returned
            }
        };
        let Some(ret_ptr) = ret_ptr else {
            return Ok(returned);
        };
        let mut results = Vec::with_capacity(ty.results().len());
        for (index, ty) in ty.results().iter().enumerate() {
            results.push(b.ins().load(value_type(*ty), slot_mem(), ret_ptr, slot_offset(index)?));
        }
        Ok(results)
    }

    /// A call that does not come back: the callee takes this function's frame, and returns
    /// to this function's caller. The block ends here.
    fn emit_tail(
        &self,
        b: &mut FunctionBuilder<'_>,
        callee: &Callee,
        ty: &FuncType,
        args: &[Value],
    ) -> Result<(), CompileError> {
        let ret_ptr = if uses_ret_ptr(ty) {
            Some(
                self.ret_ptr
                    .ok_or(CompileError::Internal("a multi-value tail call without return area"))?,
            )
        } else {
            None
        };
        match *callee {
            Callee::Own(func) => {
                let all = self.call_args(b, self.vmctx, args, ret_ptr);
                b.ins().return_call(func, &all);
            }
            Callee::Other { sig, code, context } => {
                let all = self.call_args(b, context, args, ret_ptr);
                b.ins().return_call_indirect(sig, code, &all);
            }
        }
        Ok(())
    }

    /// `call`.
    pub(crate) fn call(
        &mut self,
        b: &mut FunctionBuilder<'_>,
        func: u32,
        args: &[Value],
    ) -> Result<Vec<Value>, CompileError> {
        let callee = self.function(b, func)?;
        let ty = self
            .desc
            .func_type(func)
            .ok_or(CompileError::Internal("a call of an unknown function"))?;
        self.emit(b, &callee, ty, args)
    }

    /// `call_indirect`.
    pub(crate) fn call_indirect(
        &mut self,
        b: &mut FunctionBuilder<'_>,
        table: u32,
        ty: u32,
        index: Value,
        args: &[Value],
    ) -> Result<Vec<Value>, CompileError> {
        let callee = self.element(b, table, ty, index)?;
        let ty = self.func_type(ty)?;
        self.emit(b, &callee, ty, args)
    }

    /// `return_call`.
    pub(crate) fn return_call(
        &mut self,
        b: &mut FunctionBuilder<'_>,
        func: u32,
        args: &[Value],
    ) -> Result<(), CompileError> {
        let callee = self.function(b, func)?;
        let ty = self
            .desc
            .func_type(func)
            .ok_or(CompileError::Internal("a call of an unknown function"))?;
        self.emit_tail(b, &callee, ty, args)
    }

    /// `return_call_indirect`. The checks of the table element trap in this function, before
    /// its frame is given up.
    pub(crate) fn return_call_indirect(
        &mut self,
        b: &mut FunctionBuilder<'_>,
        table: u32,
        ty: u32,
        index: Value,
        args: &[Value],
    ) -> Result<(), CompileError> {
        let callee = self.element(b, table, ty, index)?;
        let ty = self.func_type(ty)?;
        self.emit_tail(b, &callee, ty, args)
    }
}

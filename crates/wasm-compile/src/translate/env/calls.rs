//! Calls: direct, through a table, and each of the two as a tail call
//! (`docs/wasm-engine.md` §3.1, §3.3).
//!
//! Every function has one shape, so a call never has to know what it calls: a function of
//! the module, one of another module, or a host function's trampoline. That is also what
//! lets any call be a tail call: the callee takes the caller's place on the stack, whatever
//! it is.

use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::{
    types, ExtFuncData, ExternalName, FuncRef, InstBuilder, MemFlagsData, SigRef,
    UserExternalName, Value,
};
use cranelift_frontend::FunctionBuilder;

use super::{fixed, plain, wasm_signature, FuncEnv, FUNC_NAMESPACE, LAYOUT};
use crate::error::CompileError;
use crate::layout::func_ref;
use crate::trap::TrapCode;

/// What a call goes to.
enum Callee {
    /// Code of this module, which runs with this instance's context.
    Own(FuncRef),
    /// Code at an address, and the context it runs with.
    Other { sig: SigRef, code: Value, context: Value },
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

    fn call_args(&self, context: Value, args: &[Value]) -> Vec<Value> {
        let mut all = Vec::with_capacity(args.len().saturating_add(2));
        all.push(context);
        all.push(self.thread);
        all.extend_from_slice(args);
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
        b.ins().trapz(record, TrapCode::UninitializedElement.to_ir());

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

    /// A call that comes back. Either way the callee runs on the caller's thread.
    fn emit(&self, b: &mut FunctionBuilder<'_>, callee: &Callee, args: &[Value]) -> Vec<Value> {
        let inst = match *callee {
            Callee::Own(func) => b.ins().call(func, &self.call_args(self.vmctx, args)),
            Callee::Other { sig, code, context } => {
                b.ins().call_indirect(sig, code, &self.call_args(context, args))
            }
        };
        b.inst_results(inst).to_vec()
    }

    /// A call that does not come back: the callee takes this function's frame, and returns
    /// to this function's caller. The block ends here.
    fn emit_tail(&self, b: &mut FunctionBuilder<'_>, callee: &Callee, args: &[Value]) {
        match *callee {
            Callee::Own(func) => b.ins().return_call(func, &self.call_args(self.vmctx, args)),
            Callee::Other { sig, code, context } => {
                b.ins().return_call_indirect(sig, code, &self.call_args(context, args))
            }
        };
    }

    /// `call`.
    pub(crate) fn call(
        &mut self,
        b: &mut FunctionBuilder<'_>,
        func: u32,
        args: &[Value],
    ) -> Result<Vec<Value>, CompileError> {
        let callee = self.function(b, func)?;
        Ok(self.emit(b, &callee, args))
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
        Ok(self.emit(b, &callee, args))
    }

    /// `return_call`.
    pub(crate) fn return_call(
        &mut self,
        b: &mut FunctionBuilder<'_>,
        func: u32,
        args: &[Value],
    ) -> Result<(), CompileError> {
        let callee = self.function(b, func)?;
        self.emit_tail(b, &callee, args);
        Ok(())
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
        self.emit_tail(b, &callee, args);
        Ok(())
    }
}

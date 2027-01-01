//! The trampolines between the host's calling convention and that of compiled code
//! (`docs/wasm-engine.md` §3.5).
//!
//! There are two for each function type. The *entry trampoline* is what the host calls to
//! run a compiled function: it takes the arguments out of an array, records where a trap
//! should come back to, calls, and puts the results into the array. The *host trampoline* is
//! the code of a host function: compiled code calls it like any function, and it puts the
//! arguments into an array and calls the runtime.

use cranelift_codegen::ir::{
    self, types, AbiParam, BlockArg, BlockCall, ExceptionTableData, ExceptionTableItem,
    InstBuilder, MemFlagsData, Signature, StackSlotData, StackSlotKind, Value,
};
use cranelift_codegen::Context;
use cranelift_frontend::{FunctionBuilder, FunctionBuilderContext};

use crate::artifact::Trampolines;
use crate::compiler::Compiler;
use crate::error::CompileError;
use crate::layout::{host, thread, VALUE_SLOT};
use crate::link;
use crate::translate::{uses_ret_ptr, value_type, wasm_signature};
use crate::trap::TrapCode;
use crate::types::{FuncType, ValType};

const BROKEN: CompileError = CompileError::Internal("a trampoline lost a parameter");

/// An access to the array of values, which the host owns: it cannot fault.
fn array() -> MemFlagsData {
    MemFlagsData::trusted().with_endianness(ir::Endianness::Little)
}

fn slot_offset(index: usize) -> Result<i32, CompileError> {
    u32::try_from(index)
        .ok()
        .and_then(|index| index.checked_mul(VALUE_SLOT))
        .and_then(|offset| i32::try_from(offset).ok())
        .ok_or(CompileError::TooLarge("a function type"))
}

fn load_values(
    b: &mut FunctionBuilder<'_>,
    types: &[ValType],
    values: Value,
) -> Result<Vec<Value>, CompileError> {
    let mut loaded = Vec::with_capacity(types.len());
    for (index, ty) in types.iter().enumerate() {
        loaded.push(b.ins().load(value_type(*ty), array(), values, slot_offset(index)?));
    }
    Ok(loaded)
}

fn store_values(
    b: &mut FunctionBuilder<'_>,
    stored: &[Value],
    values: Value,
) -> Result<(), CompileError> {
    for (index, value) in stored.iter().enumerate() {
        b.ins().store(array(), *value, values, slot_offset(index)?);
    }
    Ok(())
}

impl Compiler {
    /// Compiles the two trampolines of a function type.
    pub fn trampolines(&self, ty: &FuncType) -> Result<Trampolines, CompileError> {
        let mut ctx = Context::new();
        let mut builder_ctx = FunctionBuilderContext::new();
        self.entry_trampoline(ty, &mut ctx, &mut builder_ctx)?;
        let entry = self.emit(&mut ctx)?;
        ctx.clear();
        self.host_trampoline(ty, &mut ctx, &mut builder_ctx)?;
        let host = self.emit(&mut ctx)?;
        let linked = link::link(&[entry, host], |_| None, self.call_reach())?;
        let offset = |index: usize| linked.offsets.get(index).copied().ok_or(BROKEN);
        Ok(Trampolines { entry: offset(0)?, host: offset(1)?, code: linked.code })
    }

    /// `fn(code, context, thread context, values) -> status`, in the host's C convention.
    /// The status is 0 when the function returned and 1 when it trapped.
    fn entry_trampoline(
        &self,
        ty: &FuncType,
        ctx: &mut Context,
        builder_ctx: &mut FunctionBuilderContext,
    ) -> Result<(), CompileError> {
        let ptr = self.isa().pointer_type();
        let mut sig = Signature::new(self.isa().default_call_conv());
        sig.params.extend([AbiParam::new(ptr); 4]);
        sig.returns.push(AbiParam::new(types::I32));
        ctx.func.signature = sig;
        let callee_sig = wasm_signature(ptr, ty);
        let result_types: Vec<ir::Type> =
            callee_sig.returns.iter().map(|ret| ret.value_type).collect();

        let mut b = FunctionBuilder::new(&mut ctx.func, builder_ctx);
        let block0 = b.create_block();
        b.append_block_params_for_function_params(block0);
        b.switch_to_block(block0);
        b.seal_block(block0);
        let &[code, context, thread_ctx, values] = b.block_params(block0) else {
            return Err(BROKEN);
        };

        // The call is the only thing in its block, so that the block names its handler.
        let calling = b.create_block();
        let returned = b.create_block();
        let trapped = b.create_block();
        b.ins().jump(calling, &[]);
        b.switch_to_block(calling);
        b.seal_block(calling);

        let multi = uses_ret_ptr(ty);
        let mut args = vec![context, thread_ctx];
        args.extend(load_values(&mut b, ty.params(), values)?);
        if multi {
            // All arguments are already in SSA values, so the callee can write its results
            // directly into `values`.
            args.push(values);
        }

        // Where a trap comes back to: this frame, at the handler of the call below. The
        // runtime restores what was here before when the trampoline returns.
        let plain = MemFlagsData::trusted();
        let fp = b.ins().get_frame_pointer(ptr);
        b.ins().store(plain, fp, thread_ctx, thread::ENTRY_FP);
        let sp = b.ins().get_stack_pointer(ptr);
        b.ins().store(plain, sp, thread_ctx, thread::ENTRY_SP);
        let handler = b.ins().get_exception_handler_address(ptr, calling, 0);
        b.ins().store(plain, handler, thread_ctx, thread::ENTRY_PC);

        let results: Vec<Value> =
            result_types.iter().map(|ty| b.append_block_param(returned, *ty)).collect();
        let sig_ref = b.import_signature(callee_sig);
        let dfg = &mut b.func.dfg;
        let result_args: Vec<BlockArg> = (0..result_types.len())
            .map(|index| u32::try_from(index).map(BlockArg::TryCallRet))
            .collect::<Result<_, _>>()
            .map_err(|_| CompileError::TooLarge("a function type"))?;
        let normal = BlockCall::new(returned, result_args, &mut dfg.value_lists);
        let on_trap = BlockCall::new(trapped, [], &mut dfg.value_lists);
        let table = dfg.exception_tables.push(ExceptionTableData::new(
            sig_ref,
            normal,
            [ExceptionTableItem::Default(on_trap)],
        ));
        b.ins().try_call_indirect(code, &args, table);
        b.seal_block(returned);
        b.seal_block(trapped);

        b.switch_to_block(returned);
        if !multi {
            store_values(&mut b, &results, values)?;
        }
        let ok = b.ins().iconst(types::I32, 0);
        b.ins().return_(&[ok]);

        // A trap set the stack and frame pointers back to this frame and continued here.
        // Every register a caller expects preserved was saved by the prologue, because the
        // call clobbers them all.
        b.switch_to_block(trapped);
        let failed = b.ins().iconst(types::I32, 1);
        b.ins().return_(&[failed]);
        b.finalize(self.isa().frontend_config());
        Ok(())
    }

    /// A compiled function `(host context, thread context, params...) -> results` that calls
    /// the shim the host context names:
    /// `fn(host context, thread context, values, frame pointer) -> status`.
    /// A status other than 0 means the host function did not return normally, and the
    /// trampoline traps.
    fn host_trampoline(
        &self,
        ty: &FuncType,
        ctx: &mut Context,
        builder_ctx: &mut FunctionBuilderContext,
    ) -> Result<(), CompileError> {
        let ptr = self.isa().pointer_type();
        ctx.func.signature = wasm_signature(ptr, ty);
        let mut shim_sig = Signature::new(self.isa().default_call_conv());
        shim_sig.params.extend([AbiParam::new(ptr); 4]);
        shim_sig.returns.push(AbiParam::new(types::I32));

        let mut b = FunctionBuilder::new(&mut ctx.func, builder_ctx);
        let block0 = b.create_block();
        b.append_block_params_for_function_params(block0);
        b.switch_to_block(block0);
        b.seal_block(block0);
        let multi = uses_ret_ptr(ty);
        let params = b.block_params(block0).to_vec();
        let (Some(context), Some(thread_ctx)) = (params.first().copied(), params.get(1).copied())
        else {
            return Err(BROKEN);
        };
        let wasm_end = 2usize.saturating_add(ty.params().len());
        let wasm_params = params.get(2..wasm_end).ok_or(BROKEN)?;
        let ret_ptr = if multi { Some(params.get(wasm_end).copied().ok_or(BROKEN)?) } else { None };

        let slots = ty.params().len().max(ty.results().len()).max(1);
        let bytes = u32::try_from(slots)
            .ok()
            .and_then(|slots| slots.checked_mul(VALUE_SLOT))
            .ok_or(CompileError::TooLarge("a function type"))?;
        let slot = b.create_sized_stack_slot(StackSlotData::new(StackSlotKind::ExplicitSlot, bytes, 4));
        let values = b.ins().stack_addr(ptr, slot, 0);
        store_values(&mut b, wasm_params, values)?;

        let fixed = MemFlagsData::trusted().with_readonly();
        let shim = b.ins().load(ptr, fixed, context, host::SHIM);
        let shim_sig = b.import_signature(shim_sig);
        // The shim is told where this frame is: an exception the host function raised goes
        // on from here, to the handler of whoever called this trampoline.
        let fp = b.ins().get_frame_pointer(ptr);
        let call = b.ins().call_indirect(shim_sig, shim, &[context, thread_ctx, values, fp]);
        let status = b.inst_results(call).first().copied().ok_or(BROKEN)?;
        b.ins().trapnz(status, TrapCode::Host.to_ir());

        let results = load_values(&mut b, ty.results(), values)?;
        if let Some(ret_ptr) = ret_ptr {
            store_values(&mut b, &results, ret_ptr)?;
            b.ins().return_(&[]);
        } else {
            b.ins().return_(&results);
        }
        b.finalize(self.isa().frontend_config());
        Ok(())
    }
}

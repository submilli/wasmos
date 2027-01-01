//! Translation of a function body to Cranelift IR (`docs/wasm-engine.md` §4).
//!
//! The instruction half is a port of upstream's translator (`wasmtime-cranelift`,
//! `translate/code_translator.rs` and `func_translator.rs`, under the same licence): its
//! stacks, its treatment of unreachable code, its way of carrying values between blocks in
//! variables. It is cut to the instructions the engine accepts, split by kind of instruction,
//! and written without a panic. The other half, how memories, globals, tables and calls are
//! reached, is [`env`] and is not a port.

mod atomics;
mod control;
mod env;
mod exceptions;
mod memory;
mod numeric;
mod simd;
mod stack;

use cranelift_codegen::ir::{self, InstBuilder, Value};
use cranelift_codegen::isa::CallConv;
use cranelift_frontend::{FunctionBuilder, FunctionBuilderContext, Variable};
use wasmparser::{FuncValidator, FunctionBody, Operator, ValidatorResources};

pub(crate) use env::{uses_ret_ptr, value_type, wasm_signature, FuncEnv, Poll, FUNC_NAMESPACE};
pub(crate) use memory::guest;

use crate::error::CompileError;
use crate::layout::{InstanceLayout, MemoryPlan};
use crate::module::ModuleDesc;
use crate::types::{FuncType, ValType};
use stack::Stacks;

/// What every function of a module is translated against.
pub(crate) struct ModuleEnv<'m> {
    pub(crate) desc: &'m ModuleDesc,
    pub(crate) layout: &'m InstanceLayout,
    pub(crate) memory: MemoryPlan,
    pub(crate) ptr: ir::Type,
    pub(crate) host_call_conv: CallConv,
    pub(crate) frontend: cranelift_codegen::isa::TargetFrontendConfig,
    pub(crate) has_round: bool,
    pub(crate) has_pshufb: bool,
    /// Whether safepoints check anything.
    pub(crate) safepoints: bool,
    /// Whether a Wasm body records where in the binary each instruction came from.
    pub(crate) locations: bool,
}

impl<'m> ModuleEnv<'m> {
    /// What a function being built is translated against.
    pub(crate) fn func_env(&self, vmctx: Value, thread: Value, ret_ptr: Option<Value>) -> FuncEnv<'m> {
        FuncEnv::new(
            self.desc,
            self.layout,
            self.memory,
            self.ptr,
            self.host_call_conv,
            self.safepoints,
            vmctx,
            thread,
            ret_ptr,
            self.has_round,
            self.has_pshufb,
        )
    }

    /// What the safepoints of function `func` do when a poll is asked for: at its entry,
    /// and at its loops. The poll function does not poll itself.
    pub(crate) fn polls(&self, func: u32) -> (Poll, Poll) {
        let extensions = &self.desc.extensions;
        match extensions.poll {
            Some(poll) if poll != func => {
                let at_entry = extensions.unpolled.binary_search(&func).is_err();
                (if at_entry { Poll::Call(poll) } else { Poll::None }, Poll::Call(poll))
            }
            _ => (Poll::None, Poll::None),
        }
    }
}

/// State kept between functions so that its allocations are reused.
pub(crate) struct Translator {
    builder_ctx: FunctionBuilderContext,
    stacks: Stacks,
}

/// The function being translated: the IR builder, the two stacks and the environment.
pub(crate) struct Cx<'m, 'f> {
    pub(crate) b: FunctionBuilder<'f>,
    pub(crate) s: &'f mut Stacks,
    pub(crate) env: FuncEnv<'m>,
    /// The variable of each local, parameters first.
    locals: Vec<Variable>,
    /// The locals that are references to exceptions.
    exn_locals: Vec<Variable>,
    /// What a loop's safepoint does when a poll is asked for.
    pub(crate) poll: Poll,
}

impl Cx<'_, '_> {
    /// A new block that takes values of these types, in variables (upstream's
    /// `block_with_params`).
    pub(crate) fn block_with_params(&mut self, params: &[ValType]) -> ir::Block {
        let block = self.b.create_block();
        let vars = params.iter().map(|ty| self.b.declare_var(value_type(*ty))).collect();
        self.s.block_vars.insert(block, vars);
        block
    }

    /// Hands `values` to `block`: defines the variables it reads its parameters from.
    fn set_block_params(&mut self, block: ir::Block, values: &[Value]) -> Result<(), CompileError> {
        let vars = self.s.block_vars.get(&block).map_or(&[][..], Vec::as_slice);
        if vars.len() != values.len() {
            return Err(CompileError::Internal("a jump with the wrong number of values"));
        }
        for (var, value) in vars.iter().zip(values) {
            let value = simd::canonicalize_v128(&mut self.b, *value);
            self.b.def_var(*var, value);
        }
        Ok(())
    }

    /// Pushes the values `block` was handed, now that it is the current block.
    pub(crate) fn push_block_params(&mut self, block: ir::Block) {
        for var in self.s.block_vars.get(&block).map_or(&[][..], Vec::as_slice) {
            let value = self.b.use_var(*var);
            self.s.values.push(value);
        }
    }

    /// A jump to `block` that carries the top `count` values. They stay on the stack.
    pub(crate) fn jump_with_top(&mut self, block: ir::Block, count: usize) -> Result<(), CompileError> {
        let values = self.s.peekn(count)?.to_vec();
        self.set_block_params(block, &values)?;
        self.b.ins().jump(block, &[]);
        Ok(())
    }

    /// A two-way branch. `then_values` go to `then_block`; `else_block` is handed the top
    /// `else_count` values.
    pub(crate) fn brif(
        &mut self,
        cond: Value,
        then_block: ir::Block,
        then_values: &[Value],
        else_block: ir::Block,
        else_values: &[Value],
    ) -> Result<ir::Inst, CompileError> {
        self.set_block_params(then_block, then_values)?;
        self.set_block_params(else_block, else_values)?;
        Ok(self.b.ins().brif(cond, then_block, &[], else_block, &[]))
    }

    fn local(&self, index: u32) -> Result<Variable, CompileError> {
        usize::try_from(index)
            .ok()
            .and_then(|index| self.locals.get(index))
            .copied()
            .ok_or(CompileError::Internal("a local the function does not have"))
    }

    /// One instruction.
    fn operator(&mut self, op: &Operator<'_>) -> Result<(), CompileError> {
        if !self.s.reachable {
            return control::unreachable_operator(self, op);
        }
        match op {
            Operator::LocalGet { local_index } => {
                let value = self.b.use_var(self.local(*local_index)?);
                self.s.push1(value);
            }
            Operator::LocalSet { local_index } => {
                let value = self.s.pop1()?;
                let value = simd::canonicalize_v128(&mut self.b, value);
                self.b.def_var(self.local(*local_index)?, value);
            }
            Operator::LocalTee { local_index } => {
                let value = self.s.peek1()?;
                let value = simd::canonicalize_v128(&mut self.b, value);
                self.b.def_var(self.local(*local_index)?, value);
            }
            Operator::GlobalGet { global_index } => {
                let value = self.env.global_get(&mut self.b, *global_index)?;
                self.s.push1(value);
            }
            Operator::GlobalSet { global_index } => {
                let value = self.s.pop1()?;
                let value = simd::canonicalize_v128(&mut self.b, value);
                self.env.global_set(&mut self.b, *global_index, value)?;
            }
            Operator::Drop => {
                self.s.pop1()?;
            }
            Operator::Nop => {}
            Operator::Select | Operator::TypedSelect { .. } => {
                let (first, second, cond) = self.s.pop3()?;
                let first = simd::canonicalize_v128(&mut self.b, first);
                let second = simd::canonicalize_v128(&mut self.b, second);
                let value = self.b.ins().select(cond, first, second);
                self.s.push1(value);
            }
            Operator::RefNull { .. } => {
                let null = self.b.ins().iconst(self.env.ptr, 0);
                self.s.push1(null);
            }
            Operator::RefIsNull => {
                let value = self.s.pop1()?;
                let flag = self.b.ins().icmp_imm_s(cranelift_codegen::ir::condcodes::IntCC::Equal, value, 0);
                let result = self.b.ins().uextend(ir::types::I32, flag);
                self.s.push1(result);
            }
            Operator::RefFunc { function_index } => {
                let record = self.env.ref_func(&mut self.b, *function_index)?;
                self.s.push1(record);
            }
            Operator::TableGet { table } => {
                let index = self.s.pop1()?;
                let value = self.env.table_get(&mut self.b, *table, index)?;
                self.s.push1(value);
            }
            Operator::TableSet { table } => {
                let (index, value) = self.s.pop2()?;
                self.env.table_set(&mut self.b, *table, index, value)?;
            }
            Operator::TableSize { table } => {
                let size = self.env.table_size(&mut self.b, *table)?;
                self.s.push1(size);
            }
            Operator::TableGrow { table } => {
                let (init, delta) = self.s.pop2()?;
                let old = self.env.table_grow(&mut self.b, *table, init, delta)?;
                self.s.push1(old);
            }
            Operator::TableFill { table } => {
                let (dst, val, len) = self.s.pop3()?;
                self.env.table_fill(&mut self.b, *table, dst, val, len)?;
            }
            Operator::TableCopy { dst_table, src_table } => {
                let (dst, src, len) = self.s.pop3()?;
                self.env.table_copy(&mut self.b, *dst_table, *src_table, dst, src, len)?;
            }
            Operator::TableInit { elem_index, table } => {
                let (dst, src, len) = self.s.pop3()?;
                self.env.table_init(&mut self.b, *table, *elem_index, dst, src, len)?;
            }
            Operator::ElemDrop { elem_index } => {
                self.env.elem_drop(&mut self.b, *elem_index)?;
            }
            Operator::Call { function_index } => {
                let params = self
                    .env
                    .desc
                    .func_type(*function_index)
                    .ok_or(CompileError::Internal("a call of an unknown function"))?
                    .params()
                    .len();
                let args = self.s.peekn(params)?.to_vec();
                let results = self.env.call(&mut self.b, *function_index, &args)?;
                self.s.popn(params)?;
                self.s.values.extend(results);
            }
            Operator::CallIndirect { type_index, table_index } => {
                let params = self.env.func_type(*type_index)?.params().len();
                let index = self.s.pop1()?;
                let args = self.s.peekn(params)?.to_vec();
                let results =
                    self.env.call_indirect(&mut self.b, *table_index, *type_index, index, &args)?;
                self.s.popn(params)?;
                self.s.values.extend(results);
            }
            Operator::ReturnCall { function_index } => {
                let params = self
                    .env
                    .desc
                    .func_type(*function_index)
                    .ok_or(CompileError::Internal("a call of an unknown function"))?
                    .params()
                    .len();
                let args = self.s.peekn(params)?.to_vec();
                self.env.return_call(&mut self.b, *function_index, &args)?;
                self.s.popn(params)?;
                self.s.reachable = false;
            }
            Operator::ReturnCallIndirect { type_index, table_index } => {
                let params = self.env.func_type(*type_index)?.params().len();
                let index = self.s.pop1()?;
                let args = self.s.peekn(params)?.to_vec();
                self.env.return_call_indirect(&mut self.b, *table_index, *type_index, index, &args)?;
                self.s.popn(params)?;
                self.s.reachable = false;
            }
            Operator::Unreachable
            | Operator::Block { .. }
            | Operator::Loop { .. }
            | Operator::If { .. }
            | Operator::Else
            | Operator::End
            | Operator::Br { .. }
            | Operator::BrIf { .. }
            | Operator::BrTable { .. }
            | Operator::Return => control::operator(self, op)?,
            Operator::Throw { .. } | Operator::ThrowRef | Operator::TryTable { .. } => {
                exceptions::operator(self, op)?;
            }
            _ => {
                if !memory::operator(self, op)?
                    && !atomics::operator(self, op)?
                    && !simd::operator(self, op)?
                {
                    numeric::operator(self, op)?;
                }
            }
        }
        Ok(())
    }
}

impl Translator {
    pub(crate) fn new() -> Self {
        Self { builder_ctx: FunctionBuilderContext::new(), stacks: Stacks::new() }
    }

    /// Validates `body` and translates it into `func`, whose signature is already that of
    /// the function's type.
    pub(crate) fn translate(
        &mut self,
        module: &ModuleEnv<'_>,
        validator: &mut FuncValidator<ValidatorResources>,
        body: &FunctionBody<'_>,
        ty: &FuncType,
        index: u32,
        func: &mut ir::Function,
    ) -> Result<(), CompileError> {
        let invalid = |e: wasmparser::BinaryReaderError| CompileError::invalid(&e);
        let malformed = |e: wasmparser::BinaryReaderError| CompileError::malformed(&e);
        let params = ty.params();
        let results = ty.results().len();
        let return_types: Vec<ir::Type> = ty.results().iter().map(|t| value_type(*t)).collect();

        let mut b = FunctionBuilder::new(func, &mut self.builder_ctx);
        let entry = b.create_block();
        b.append_block_params_for_function_params(entry);
        b.switch_to_block(entry);
        b.seal_block(entry);
        b.ensure_inserted_block();

        // The two contexts, then the function's own parameters, then the return-area pointer
        // if the function returns more than one value.
        let entry_params = b.block_params(entry).to_vec();
        let mut entry_params = entry_params.into_iter();
        let missing = || CompileError::Internal("a function without its context parameters");
        let vmctx = entry_params.next().ok_or_else(missing)?;
        let thread = entry_params.next().ok_or_else(missing)?;
        let (mut locals, mut exn_locals) = (Vec::new(), Vec::new());
        for ty in params {
            let value = entry_params.next().ok_or_else(missing)?;
            let var = b.declare_var(value_type(*ty));
            b.def_var(var, value);
            locals.push(var);
        }
        let ret_ptr = if uses_ret_ptr(ty) {
            Some(entry_params.next().ok_or_else(missing)?)
        } else {
            None
        };

        let exit = b.create_block();
        self.stacks.initialize(exit, results);
        let exit_vars = return_types.iter().map(|ty| b.declare_var(*ty)).collect();
        self.stacks.block_vars.insert(exit, exit_vars);

        // The declared locals start as zero.
        let mut reader = body.get_binary_reader();
        for _ in 0..reader.read_var_u32().map_err(malformed)? {
            let offset = reader.original_position();
            let count = reader.read_var_u32().map_err(malformed)?;
            let reader_ty: wasmparser::ValType = reader.read().map_err(malformed)?;
            validator.define_locals(offset, count, reader_ty).map_err(invalid)?;
            let (ty, zero) = match reader_ty {
                wasmparser::ValType::I32 => (ir::types::I32, b.ins().iconst(ir::types::I32, 0)),
                wasmparser::ValType::I64 => (ir::types::I64, b.ins().iconst(ir::types::I64, 0)),
                wasmparser::ValType::F32 => (ir::types::F32, b.ins().f32const(ir::immediates::Ieee32::with_bits(0))),
                wasmparser::ValType::F64 => (ir::types::F64, b.ins().f64const(ir::immediates::Ieee64::with_bits(0))),
                wasmparser::ValType::V128 => (ir::types::I8X16, simd::zero_vec(&mut b, ir::types::I8X16)),
                wasmparser::ValType::Ref(_) => (module.ptr, b.ins().iconst(module.ptr, 0)),
            };
            let exception = wasmparser::ValType::Ref(wasmparser::RefType::EXNREF);
            for _ in 0..count {
                let var = b.declare_var(ty);
                b.def_var(var, zero);
                locals.push(var);
                if reader_ty == exception {
                    exn_locals.push(var);
                }
            }
        }

        let env = module.func_env(vmctx, thread, ret_ptr);
        let (at_entry, at_loops) = module.polls(index);
        let mut cx = Cx { b, s: &mut self.stacks, env, locals, exn_locals, poll: at_loops };
        cx.env.safepoint(&mut cx.b, at_entry)?;

        let mut ops = wasmparser::OperatorsReader::new(reader);
        while !ops.eof() {
            let offset = ops.original_position();
            let op = ops.read().map_err(malformed)?;
            validator.op(offset, &op).map_err(invalid)?;
            if module.locations {
                // Where the instruction is in the binary, which is what a frame of a
                // backtrace gives for it.
                let loc = u32::try_from(offset).unwrap_or(u32::MAX);
                cx.b.set_srcloc(ir::SourceLoc::new(loc));
            }
            cx.operator(&op)?;
        }
        ops.finish().map_err(malformed)?;

        // The function's final `end` switched to the exit block and pushed the results.
        if cx.s.reachable && !cx.b.is_unreachable() {
            let returns = std::mem::take(&mut cx.s.values);
            cx.env.emit_return(&mut cx.b, &returns)?;
        }
        cx.s.values.clear();
        cx.b.finalize(module.frontend);
        Ok(())
    }
}

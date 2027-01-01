//! Compiling the bodies of a module, in parallel (`docs/wasm-engine.md` §5.1).
//!
//! A body is WebAssembly from the binary, or it is the embedder's: machine code it hands
//! over, or Cranelift IR it builds ([`crate::body`]). Whatever it is, it becomes a
//! [`Body`] for the linker.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};

use cranelift_codegen::binemit::Reloc;
use cranelift_codegen::ir::{self, GlobalValueData, MemFlagsData};
use cranelift_codegen::Context;
use cranelift_frontend::{FunctionBuilder, FunctionBuilderContext};
use wasmparser::FuncValidatorAllocations;

use crate::body::{BodyCx, FunctionSource, MachineCode, MachineCx, RelocKind};
use crate::compiler::Compiler;
use crate::error::CompileError;
use crate::layout::thread;
use crate::link::{Body, Relocation, Target};
use crate::parse;
use crate::translate::{uses_ret_ptr, wasm_signature, ModuleEnv, Poll, Translator, FUNC_NAMESPACE};
use crate::types::FuncType;

/// One function to compile.
pub(crate) enum Job<'a> {
    /// A body of the Wasm binary.
    Wasm(parse::Body<'a>),
    /// A body the embedder's source gives.
    Custom,
}

const UNKNOWN: CompileError = CompileError::Internal("a body for a function the module does not have");
const NO_SOURCE: CompileError = CompileError::Internal("a custom body without a source");

/// Compiles every body, on as many threads as the host has processors.
pub(crate) fn compile_bodies(
    compiler: &Compiler,
    module: &ModuleEnv<'_>,
    jobs: Vec<Job<'_>>,
    source: Option<&dyn FunctionSource>,
) -> Result<Vec<Body>, CompileError> {
    let count = jobs.len();
    let workers = std::thread::available_parallelism().map_or(1, usize::from).min(count);
    let queue = Mutex::new(jobs.into_iter().enumerate());
    let done: Mutex<Vec<Option<Body>>> = Mutex::new((0..count).map(|_| None).collect());
    let failed = AtomicBool::new(false);
    let error: Mutex<Option<CompileError>> = Mutex::new(None);

    let work = || {
        let mut worker = Worker::new();
        loop {
            if failed.load(Ordering::Relaxed) {
                return;
            }
            let next = queue.lock().unwrap_or_else(PoisonError::into_inner).next();
            let Some((position, job)) = next else { return };
            match worker.function(compiler, module, position, job, source) {
                Ok(body) => {
                    let mut done = done.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Some(slot) = done.get_mut(position) {
                        *slot = Some(body);
                    }
                }
                Err(err) => {
                    failed.store(true, Ordering::Relaxed);
                    error.lock().unwrap_or_else(PoisonError::into_inner).get_or_insert(err);
                    return;
                }
            }
        }
    };
    if workers <= 1 {
        work();
    } else {
        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(work);
            }
        });
    }

    if let Some(err) = error.into_inner().unwrap_or_else(PoisonError::into_inner) {
        return Err(err);
    }
    done.into_inner()
        .unwrap_or_else(PoisonError::into_inner)
        .into_iter()
        .collect::<Option<Vec<Body>>>()
        .ok_or(CompileError::Internal("a function was not compiled"))
}

/// What one compiling thread keeps between functions.
struct Worker {
    translator: Translator,
    builder_ctx: FunctionBuilderContext,
    ctx: Context,
    allocations: FuncValidatorAllocations,
}

/// A body of machine code as the linker takes one.
fn machine_body(compiler: &Compiler, module: &ModuleEnv<'_>, code: MachineCode) -> Result<Body, CompileError> {
    let mut relocs = Vec::with_capacity(code.relocs.len());
    for reloc in &code.relocs {
        if module.desc.is_imported_func(reloc.func) || module.desc.func_type(reloc.func).is_none() {
            let why = format!("a relocation to function {}, which the module does not define", reloc.func);
            return Err(CompileError::Body(why));
        }
        let kind = match reloc.kind {
            RelocKind::X86PcRel4 => Reloc::X86CallPCRel4,
            RelocKind::Arm64Branch26 => Reloc::Arm64Call,
        };
        let target = Target::Func(reloc.func);
        relocs.push(Relocation { offset: reloc.offset, kind, target, addend: reloc.addend });
    }
    if code.align != 0 && !code.align.is_power_of_two() {
        return Err(CompileError::Body("an alignment that is not a power of two".to_string()));
    }
    Ok(Body {
        bytes: code.bytes,
        align: code.align.max(compiler.isa().function_alignment().minimum),
        relocs,
        traps: code.traps,
        redirects: code.redirects,
        locations: code.locations,
        handlers: Vec::new(),
    })
}

impl Worker {
    fn new() -> Self {
        Self {
            translator: Translator::new(),
            builder_ctx: FunctionBuilderContext::new(),
            ctx: Context::new(),
            allocations: FuncValidatorAllocations::default(),
        }
    }

    /// An empty function of type `ty` in the context: its name, its signature, and the
    /// stack limit its prologue checks.
    fn start(&mut self, module: &ModuleEnv<'_>, index: u32, ty: &FuncType) {
        self.ctx.clear();
        let func = &mut self.ctx.func;
        func.name = ir::UserFuncName::user(FUNC_NAMESPACE, index);
        func.signature = wasm_signature(module.ptr, ty);
        // The stack limit is the first word of the thread context, and the thread context
        // is the parameter Cranelift can read in a prologue (`wasm_signature`).
        let thread_ctx = func.create_global_value(GlobalValueData::VMContext);
        let flags = func.dfg.mem_flags.insert_unchecked(MemFlagsData::trusted());
        let limit = func.create_global_value(GlobalValueData::Load {
            base: thread_ctx,
            offset: thread::STACK_LIMIT.into(),
            global_type: module.ptr,
            flags,
        });
        func.stack_limit = Some(limit);
    }

    /// Compiles the `position`-th function the module defines.
    fn function(
        &mut self,
        compiler: &Compiler,
        module: &ModuleEnv<'_>,
        position: usize,
        job: Job<'_>,
        source: Option<&dyn FunctionSource>,
    ) -> Result<Body, CompileError> {
        let index = u32::try_from(position)
            .ok()
            .and_then(|position| position.checked_add(module.desc.imported_funcs))
            .ok_or(UNKNOWN)?;
        let ty = module.desc.func_type(index).ok_or(UNKNOWN)?;
        match job {
            Job::Wasm(body) => {
                self.start(module, index, ty);
                let allocations = std::mem::take(&mut self.allocations);
                let mut validator = body.validator.into_validator(allocations);
                let func = &mut self.ctx.func;
                let translated =
                    self.translator.translate(module, &mut validator, &body.body, ty, index, func);
                self.allocations = validator.into_allocations();
                translated?;
            }
            Job::Custom => {
                let source = source.ok_or(NO_SOURCE)?;
                let cx = MachineCx {
                    isa: compiler.isa(),
                    desc: module.desc,
                    layout: module.layout,
                    memory: module.memory,
                    safepoints: module.safepoints,
                };
                if let Some(code) = source.machine_code(index, &cx)? {
                    return machine_body(compiler, module, code);
                }
                self.start(module, index, ty);
                self.custom(module, index, ty, source)?;
            }
        }
        compiler.emit(&mut self.ctx)
    }

    /// Has the source build the body of `index` as IR.
    fn custom(
        &mut self,
        module: &ModuleEnv<'_>,
        index: u32,
        ty: &FuncType,
        source: &dyn FunctionSource,
    ) -> Result<(), CompileError> {
        let mut b = FunctionBuilder::new(&mut self.ctx.func, &mut self.builder_ctx);
        let entry = b.create_block();
        b.append_block_params_for_function_params(entry);
        b.switch_to_block(entry);
        b.seal_block(entry);
        b.ensure_inserted_block();

        let missing = || CompileError::Internal("a function without its context parameters");
        let mut all = b.block_params(entry).to_vec().into_iter();
        let vmctx = all.next().ok_or_else(missing)?;
        let thread = all.next().ok_or_else(missing)?;
        let mut params: Vec<ir::Value> = all.collect();
        let ret_ptr = if uses_ret_ptr(ty) { Some(params.pop().ok_or_else(missing)?) } else { None };

        let mut env = module.func_env(vmctx, thread, ret_ptr);
        let (entry_poll, at_entry, at_loops) = if source.takes_poll(index) {
            let block = b.create_block();
            (Some(block), Poll::Block(block), Poll::None)
        } else {
            let (at_entry, at_loops) = module.polls(index);
            (None, at_entry, at_loops)
        };
        env.safepoint(&mut b, at_entry)?;
        let mut cx = BodyCx { builder: &mut b, env, params, entry_poll, poll: at_loops };
        source.body(index, &mut cx)?;

        b.seal_all_blocks();
        // What the source left has to be a function before Cranelift is given it: every
        // block ends in a branch, a return or a trap.
        let func = &*b.func;
        let ends = |block| func.layout.last_inst(block).is_some_and(|inst| func.dfg.insts[inst].opcode().is_terminator());
        if !func.layout.blocks().all(ends) {
            return Err(CompileError::Body(format!("function {index} has a block that does not end")));
        }
        b.finalize(module.frontend);
        Ok(())
    }
}

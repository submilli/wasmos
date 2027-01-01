//! The compiler: a Wasm binary in, an [`Artifact`] out (`docs/wasm-engine.md` §5).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};

use cranelift_codegen::control::ControlPlane;
use cranelift_codegen::ir::{self, ExternalName, GlobalValueData, LibCall, MemFlagsData};
use cranelift_codegen::isa::OwnedTargetIsa;
use cranelift_codegen::settings::{self, Configurable};
use cranelift_codegen::{Context, FinalizedRelocTarget};
use wasmparser::FuncValidatorAllocations;

use crate::artifact::{Artifact, Libcall, TrapSite};
use crate::error::CompileError;
use crate::layout::{thread, InstanceLayout, MemoryPlan};
use crate::link::{self, Body, Relocation, Target};
use crate::parse;
use crate::translate::{wasm_signature, ModuleEnv, Translator, FUNC_NAMESPACE};
use crate::trap::TrapCode;

/// What a compiler is made with.
#[derive(Clone, Copy, Debug, Default)]
pub struct Options {
    /// What compiled code may assume of a memory.
    pub memory: MemoryPlan,
    /// Compile for the least processor of the host's architecture, not for the one the
    /// compiler runs on. Code for the least x86-64 calls the runtime to round a float, so
    /// tests use this to reach that path.
    pub baseline: bool,
}

/// Compiles modules for the host it runs on.
pub struct Compiler {
    isa: OwnedTargetIsa,
    memory: MemoryPlan,
}

fn setting(err: settings::SetError) -> CompileError {
    CompileError::UnsupportedHost(err.to_string())
}

fn isa_flag(isa: &dyn cranelift_codegen::isa::TargetIsa, name: &str) -> bool {
    isa.isa_flags().into_iter().find(|flag| flag.name == name).and_then(|flag| flag.as_bool())
        == Some(true)
}

/// Checks that the host ISA supports everything compiled code needs.
///
/// On x86-64, 128-bit SIMD requires SSE4.1 (and SSE3/SSSE3 which it builds on) so that
/// every Cranelift vector instruction (`shuffle`, `swizzle`, `popcnt`, `sqmul_round_sat`,
/// vector rounding and saturating float-to-int conversions) lowers natively without host
/// builtins. On arm64, AdvSIMD (NEON) is part of the baseline architecture.
fn check_host_isa(
    isa: &dyn cranelift_codegen::isa::TargetIsa,
    baseline: bool,
) -> Result<(), CompileError> {
    if isa.pointer_bytes() != 8 {
        return Err(CompileError::UnsupportedHost("not a 64-bit host".to_string()));
    }
    if !baseline && isa.name() == "x86_64" {
        let missing: Vec<&str> = ["has_sse3", "has_ssse3", "has_sse41"]
            .into_iter()
            .filter(|name| !isa_flag(isa, name))
            .collect();
        if !missing.is_empty() {
            return Err(CompileError::UnsupportedHost(format!(
                "x86-64 host lacks SSE4.1 required for 128-bit SIMD (missing {})",
                missing.join(", ")
            )));
        }
    }
    Ok(())
}

impl Compiler {
    /// A compiler for this host.
    pub fn for_host(options: &Options) -> Result<Self, CompileError> {
        let mut flags = settings::builder();
        flags.set("opt_level", "speed").map_err(setting)?;
        // Frames are linked by frame pointer, so a stack can be walked without tables.
        flags.set("preserve_frame_pointers", "true").map_err(setting)?;
        flags.set("unwind_info", "false").map_err(setting)?;
        flags.set("is_pic", "false").map_err(setting)?;
        flags.set("use_colocated_libcalls", "false").map_err(setting)?;
        // A frame larger than a page touches each page on its way down, as a stack that
        // grows by guard page needs (Windows).
        flags.set("enable_probestack", "true").map_err(setting)?;
        flags.set("probestack_strategy", "inline").map_err(setting)?;
        let verify = if cfg!(debug_assertions) { "true" } else { "false" };
        flags.set("enable_verifier", verify).map_err(setting)?;
        let builder = cranelift_native::builder_with_options(!options.baseline)
            .map_err(|why| CompileError::UnsupportedHost(why.to_string()))?;
        let isa = builder
            .finish(settings::Flags::new(flags))
            .map_err(|err| CompileError::UnsupportedHost(err.to_string()))?;
        check_host_isa(&*isa, options.baseline)?;
        Ok(Self { isa, memory: options.memory })
    }

    /// What compiled code assumes of a memory. The runtime has to provide it.
    pub fn memory_plan(&self) -> MemoryPlan {
        self.memory
    }

    pub(crate) fn isa(&self) -> &dyn cranelift_codegen::isa::TargetIsa {
        &*self.isa
    }

    /// Compiles what `ctx` holds and takes the result apart.
    pub(crate) fn emit(&self, ctx: &mut Context) -> Result<Body, CompileError> {
        if let Err(err) = ctx.compile(self.isa(), &mut ControlPlane::default()) {
            return Err(CompileError::Codegen(format!("{:?}", err.inner)));
        }
        let compiled = ctx
            .compiled_code()
            .ok_or(CompileError::Internal("a compiled function without code"))?;
        let buffer = &compiled.buffer;
        let mut body = Body {
            bytes: buffer.data().to_vec(),
            align: buffer.alignment.max(self.isa.function_alignment().minimum),
            ..Body::default()
        };
        for trap in buffer.traps() {
            let code = TrapCode::from_ir(trap.code)
                .ok_or(CompileError::Internal("a trap site with a code of no trap"))?;
            body.traps.push(TrapSite { offset: trap.offset, code });
        }
        for reloc in buffer.relocs() {
            let target = match &reloc.target {
                FinalizedRelocTarget::ExternalName(ExternalName::User(name)) => {
                    let name = ctx
                        .func
                        .params
                        .user_named_funcs()
                        .get(*name)
                        .ok_or(CompileError::Internal("a relocation to an unknown name"))?;
                    if name.namespace != FUNC_NAMESPACE {
                        return Err(CompileError::Internal("a relocation to an unknown namespace"));
                    }
                    Target::Func(name.index)
                }
                FinalizedRelocTarget::ExternalName(ExternalName::LibCall(libcall)) => {
                    Target::Libcall(match libcall {
                        LibCall::CeilF32 => Libcall::CeilF32,
                        LibCall::CeilF64 => Libcall::CeilF64,
                        LibCall::FloorF32 => Libcall::FloorF32,
                        LibCall::FloorF64 => Libcall::FloorF64,
                        LibCall::TruncF32 => Libcall::TruncF32,
                        LibCall::TruncF64 => Libcall::TruncF64,
                        LibCall::NearestF32 => Libcall::NearestF32,
                        LibCall::NearestF64 => Libcall::NearestF64,
                        _ => return Err(CompileError::Internal("a libcall the runtime lacks")),
                    })
                }
                _ => return Err(CompileError::Internal("a relocation to an unknown target")),
            };
            body.relocs.push(Relocation {
                offset: reloc.offset,
                kind: reloc.kind,
                target,
                addend: reloc.addend,
            });
        }
        Ok(body)
    }

    /// Validates and compiles a module.
    pub fn compile(&self, wasm: &[u8]) -> Result<Artifact, CompileError> {
        let parse::Parsed { desc, bodies } = parse::parse(wasm)?;
        let layout = InstanceLayout::new(&desc)?;
        let module = ModuleEnv {
            desc: &desc,
            layout: &layout,
            memory: self.memory,
            ptr: self.isa.pointer_type(),
            host_call_conv: self.isa.default_call_conv(),
            frontend: self.isa.frontend_config(),
            has_round: self.isa.has_round(),
            has_pshufb: self.isa.name() != "x86_64" || self.isa.has_x86_pshufb_lowering(),
        };
        let imported = desc.imported_funcs;
        let compiled = self.compile_bodies(&module, bodies)?;
        let linked = link::link(&compiled, |func| {
            usize::try_from(func.checked_sub(imported)?).ok()
        })?;
        Ok(Artifact { funcs: linked.offsets, code: linked.code, desc, layout })
    }

    /// Compiles every body, on as many threads as the host has processors.
    fn compile_bodies(
        &self,
        module: &ModuleEnv<'_>,
        bodies: Vec<parse::Body<'_>>,
    ) -> Result<Vec<Body>, CompileError> {
        let count = bodies.len();
        let workers = std::thread::available_parallelism().map_or(1, usize::from).min(count);
        let queue = Mutex::new(bodies.into_iter().enumerate());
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
                let Some((position, body)) = next else { return };
                match worker.function(self, module, position, body) {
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
}

/// What one compiling thread keeps between functions.
struct Worker {
    translator: Translator,
    ctx: Context,
    allocations: FuncValidatorAllocations,
}

impl Worker {
    fn new() -> Self {
        Self {
            translator: Translator::new(),
            ctx: Context::new(),
            allocations: FuncValidatorAllocations::default(),
        }
    }

    /// Validates, translates and compiles the `position`-th function the module defines.
    fn function(
        &mut self,
        compiler: &Compiler,
        module: &ModuleEnv<'_>,
        position: usize,
        body: parse::Body<'_>,
    ) -> Result<Body, CompileError> {
        let unknown = CompileError::Internal("a body for a function the module does not have");
        let index = u32::try_from(position)
            .ok()
            .and_then(|position| position.checked_add(module.desc.imported_funcs))
            .ok_or(unknown)?;
        let ty = module
            .desc
            .func_type(index)
            .ok_or(CompileError::Internal("a body for a function the module does not have"))?;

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

        let allocations = std::mem::take(&mut self.allocations);
        let mut validator = body.validator.into_validator(allocations);
        let translated = self.translator.translate(
            module,
            &mut validator,
            &body.body,
            ty,
            func,
        );
        self.allocations = validator.into_allocations();
        translated?;
        compiler.emit(&mut self.ctx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_isa_check_refuses_x86_64_without_sse41() {
        let mut flags = settings::builder();
        let _ = flags.set("opt_level", "speed");
        let builder = cranelift_native::builder_with_options(false);
        let Ok(builder) = builder else { return };
        let Ok(baseline_isa) = builder.finish(settings::Flags::new(flags)) else { return };
        let checked = check_host_isa(&*baseline_isa, false);
        if baseline_isa.name() == "x86_64" {
            assert!(matches!(checked, Err(CompileError::UnsupportedHost(_))));
        } else {
            assert!(checked.is_ok());
        }
    }
}

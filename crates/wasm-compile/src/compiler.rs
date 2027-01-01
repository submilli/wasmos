//! The compiler: a Wasm binary in, an [`Artifact`] out (`docs/wasm-engine.md` §5).

use std::hash::{Hash, Hasher};

use cranelift_codegen::control::ControlPlane;
use cranelift_codegen::ir::{ExternalName, LibCall};
use cranelift_codegen::isa::OwnedTargetIsa;
use cranelift_codegen::settings::{self, Configurable};
use cranelift_codegen::{Context, FinalizedMachExceptionHandler, FinalizedRelocTarget};

use crate::artifact::{Artifact, Handler, Libcall, Location, TrapSite};
use crate::body::FunctionSource;
use crate::error::CompileError;
use crate::jobs::{self, Job};
use crate::layout::{InstanceLayout, MemoryPlan};
use crate::link::{self, Body, CallReach, Relocation, Target};
use crate::module::ModuleDesc;
use crate::options::ModuleOptions;
use crate::parse;
use crate::translate::{ModuleEnv, FUNC_NAMESPACE};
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
    /// Compiled code checks a deadline and the embedder's requests at every function entry
    /// and loop header (`docs/wasm-engine.md` §3.7). Off, it checks nothing and cannot be
    /// stopped from outside.
    pub safepoints: bool,
    /// A Wasm body records where in the binary each of its instructions came from, for
    /// the frames of a backtrace. Costs memory for every module.
    pub locations: bool,
    /// Every call between two functions of a module goes through a veneer, as one further
    /// than the processor's call instruction reaches has to (`docs/wasm-engine.md` §5.2).
    /// Tests use this to reach that path with a small module. It changes nothing on x86-64,
    /// whose calls have no veneers.
    pub force_veneers: bool,
}

/// Compiles modules for the host it runs on.
pub struct Compiler {
    isa: OwnedTargetIsa,
    options: Options,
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
        Ok(Self { isa, options: *options })
    }

    /// What compiled code assumes of a memory. The runtime has to provide it.
    pub fn memory_plan(&self) -> MemoryPlan {
        self.options.memory
    }

    /// What this compiler was made with.
    pub fn options(&self) -> &Options {
        &self.options
    }

    /// A number that differs between two compilers whose code differs for the same module:
    /// it covers the build of this crate, the target with every setting, and the options.
    /// What a stored artifact is checked against (`docs/wasm-engine.md` §5.4).
    pub fn fingerprint(&self) -> u64 {
        // The hasher's keys are fixed, so the same build gives the same number in every
        // process.
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        env!("WASMOS_WASM_COMPILE_FINGERPRINT").hash(&mut hasher);
        self.isa.triple().to_string().hash(&mut hasher);
        self.isa.flags().to_string().hash(&mut hasher);
        for flag in self.isa.isa_flags() {
            flag.name.hash(&mut hasher);
            (flag.as_bool(), flag.as_num(), flag.as_enum()).hash(&mut hasher);
        }
        let Options { memory, baseline, safepoints, locations, force_veneers } = self.options;
        (memory.guard, memory.reservation64, baseline, safepoints, locations).hash(&mut hasher);
        force_veneers.hash(&mut hasher);
        hasher.finish()
    }

    pub(crate) fn isa(&self) -> &dyn cranelift_codegen::isa::TargetIsa {
        &*self.isa
    }

    /// How the linker makes calls.
    pub(crate) fn call_reach(&self) -> CallReach {
        CallReach { bytes: CallReach::ARM64, force_veneers: self.options.force_veneers }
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
        for range in buffer.get_srclocs_sorted() {
            if !range.loc.is_default() {
                body.locations.push(Location { start: range.start, end: range.end, loc: range.loc.bits() });
            }
        }
        for site in buffer.call_sites() {
            // The translator gives a call one handler, which takes every exception
            // (`translate/exceptions.rs`), and a trampoline likewise.
            let handler = match site.exception_handlers {
                [] => continue,
                [FinalizedMachExceptionHandler::Default(handler)] => *handler,
                _ => return Err(CompileError::Internal("a call with handlers of another shape")),
            };
            let frame = site
                .frame_offset
                .ok_or(CompileError::Internal("a call with a handler and no frame"))?;
            body.handlers.push(Handler { ret: site.ret_addr, frame, handler });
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

    fn module_env<'m>(&self, desc: &'m ModuleDesc, layout: &'m InstanceLayout) -> ModuleEnv<'m> {
        ModuleEnv {
            desc,
            layout,
            memory: self.options.memory,
            ptr: self.isa.pointer_type(),
            host_call_conv: self.isa.default_call_conv(),
            frontend: self.isa.frontend_config(),
            has_round: self.isa.has_round(),
            has_pshufb: self.isa.name() != "x86_64" || self.isa.has_x86_pshufb_lowering(),
            safepoints: self.options.safepoints,
            locations: self.options.locations,
        }
    }

    fn finish(
        &self,
        desc: ModuleDesc,
        jobs: Vec<Job<'_>>,
        source: Option<&dyn FunctionSource>,
    ) -> Result<Artifact, CompileError> {
        let layout = InstanceLayout::new(&desc)?;
        let module = self.module_env(&desc, &layout);
        let imported = desc.imported_funcs;
        let compiled = jobs::compile_bodies(self, &module, jobs, source)?;
        let position = |func: u32| usize::try_from(func.checked_sub(imported)?).ok();
        let linked = link::link(&compiled, position, self.call_reach())?;
        Ok(Artifact { funcs: linked.offsets, code: linked.code, desc, layout })
    }

    /// Validates and compiles a module as the specification has it.
    pub fn compile(&self, wasm: &[u8]) -> Result<Artifact, CompileError> {
        self.compile_with(wasm, &ModuleOptions::default())
    }

    /// Validates and compiles a module, with the extensions `options` names in it.
    pub fn compile_with(
        &self,
        wasm: &[u8],
        options: &ModuleOptions,
    ) -> Result<Artifact, CompileError> {
        let parse::Parsed { mut desc, bodies } = parse::parse(wasm)?;
        if let Err(escapes) = desc.restriction() {
            // Refused for where it has a reference to an exception only if it is valid:
            // the bodies are checked first, and what is wrong with one is the error.
            for body in bodies {
                let mut validator = body.validator.into_validator(Default::default());
                validator.validate(&body.body).map_err(|e| CompileError::invalid(&e))?;
            }
            return Err(escapes);
        }
        desc.extensions = options.resolve(&desc)?;
        self.finish(desc, bodies.into_iter().map(Job::Wasm).collect(), None)
    }

    /// Validates a module that is described by a structure and compiles it, with the
    /// bodies of its functions from `source` (`docs/wasm-engine.md` §5.5).
    pub fn compile_desc(
        &self,
        desc: ModuleDesc,
        source: &dyn FunctionSource,
    ) -> Result<Artifact, CompileError> {
        desc.validate()?;
        let jobs = (0..desc.defined_funcs()).map(|_| Job::Custom).collect();
        self.finish(desc, jobs, Some(source))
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

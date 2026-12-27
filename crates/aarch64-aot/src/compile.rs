//! ELF in; a module description and a source of its function bodies out.

use std::sync::{Arc, OnceLock};

use wasmtime_environ::{DefinedFuncIndex, EntityRef, WasmResult};
use wasmtime_internal_cranelift::{ForeignCode, ForeignCx, ForeignFunctionSource, ForeignMachineCode, ForeignMachineCx};

use crate::elf::{Image, Kind};
use crate::envelope::{self, RESUME_DEFINED_FUNC, SYNTHETIC_FUNCS};
use crate::lower::{self, Layout};
use crate::native::{self, Callee, Funcs, Helper, Native, NativeOutcome, NativeReport, Role, SkipCounts};
use crate::program::Program;
use crate::tables::Tables;
use crate::Error;

/// Identifies this translator's output. It changes whenever anything that decides the
/// generated code changes (see `build.rs`), with nothing to bump by hand. Whoever caches a
/// compiled module makes this part of the key.
pub const FINGERPRINT: &str = env!("WASMOS_AARCH64_AOT_FINGERPRINT");

/// A translated executable, ready for the engine to compile.
pub struct Translation {
    /// The module's description: an ABI v2 WebAssembly binary with placeholder function
    /// bodies. Valid input for anything that reads a module's header, imports or sections.
    pub envelope: Vec<u8>,
    /// What `CodeBuilder::compile_module_with_foreign_code` takes: the body of each function
    /// of `envelope`, as Cranelift IR.
    pub code: Box<dyn std::any::Any + Send + Sync>,
    /// Handle to the lazy code source so callers can inspect the native build outcome after
    /// compilation completes (`docs/arch.md` §8.17).
    state: Arc<GuestCode>,
}

impl Translation {
    /// Returns the native own-code build status and counts for this translation.
    ///
    /// Call after `CodeBuilder::compile_module_with_foreign_code(&*translation.code)` finishes:
    /// own code is built lazily when the engine first asks for a function.
    #[must_use]
    pub fn native_report(&self) -> NativeReport {
        self.state.report()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NativeRequest {
    Requested,
    Disabled,
    ObjectWithoutAddress,
}

/// Supplies each function body of a translated module as Cranelift IR.
struct GuestCode {
    program: Program,
    layout: Layout,
    segments: Vec<(u64, u32)>,
    request: NativeRequest,
    /// The guest's code as machine code, in a module that has it (`native`): built when the
    /// engine first asks for one of its functions, for the memory layout the engine has.
    native: OnceLock<Native>,
    /// `layout` without the native code: what guest functions are compiled with when that
    /// code could not be built.
    plain: OnceLock<Layout>,
}

/// How a file is translated.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// Also build the code from the file's own instructions (`docs/arch.md` §8.17). A module
    /// made so compiles only for an arm64 host. An object made so is for one address
    /// ([`translate_object_with`]); every module of a process has to be made so, or none,
    /// since one goes to another's code with the registers where they are.
    pub native: bool,
}

impl GuestCode {
    /// One of the functions only an executable has: the entries the kernel calls and the
    /// loop that keeps guest code running. In an object nothing calls them.
    fn of_executable(
        &self,
        cx: &mut ForeignCx<'_, '_, '_>,
        build: impl FnOnce(&mut ForeignCx<'_, '_, '_>) -> WasmResult<()>,
    ) -> WasmResult<()> {
        match self.program.image.kind {
            Kind::Executable => build(cx),
            Kind::Object => lower::unknown_function(cx),
        }
    }
}

impl GuestCode {
    /// The module's native code, built when the engine first asks for a function that
    /// depends on it, for the memory layout the engine has.
    fn native(&self, cx: &ForeignMachineCx<'_>) -> WasmResult<&Native> {
        let host = crate::machine::host(cx)?;
        Ok(self.native.get_or_init(|| native::build(&self.program, host)))
    }

    /// In a module with native code, the body of a guest function that compiled code runs
    /// nothing of: a single tail call to `__a64_resume`, which steps mid-block addresses on
    /// the reference executor (`docs/abi.md` §18.6). Nothing is compiled for the function
    /// itself. `None` for any other function, which is then compiled. Asked for every guest
    /// function and enter-anywhere copy before it is, so the code is built by the time
    /// `guest_layout` is.
    fn unreached(&self, index: DefinedFuncIndex, cx: &ForeignMachineCx<'_>) -> WasmResult<Option<ForeignMachineCode>> {
        let (Some(_), Some(guest)) = (self.layout.native, index.index().checked_sub(SYNTHETIC_FUNCS as usize)) else {
            return Ok(None);
        };
        let native = self.native(cx)?;
        if guest < self.program.functions.len() && !native.runs_compiled(guest) {
            return crate::machine::resume_stub(DefinedFuncIndex::from_u32(RESUME_DEFINED_FUNC), cx).map(Some);
        }
        Ok(None)
    }

    /// What a guest function is compiled with. In a module with native code every transfer
    /// between guest functions goes to that code. If none could be built for the program,
    /// that would be a way round for every call, so the functions are compiled as in a
    /// module without it, and call each other. The engine asks for a function's machine
    /// code before it has it compiled (`machine_code`), so by then the code was built or not.
    fn guest_layout(&self) -> &Layout {
        match self.native.get() {
            Some(native) if !native.is_built() => self.plain.get_or_init(|| Layout { native: None, ..self.layout.clone() }),
            _ => &self.layout,
        }
    }

    /// What happened to native own-code generation for this module.
    fn report(&self) -> NativeReport {
        let total_functions = u32::try_from(self.program.functions.len()).unwrap_or(u32::MAX);
        if let Some(native) = self.native.get() {
            return native.report(total_functions);
        }
        let outcome = match self.request {
            NativeRequest::Requested => NativeOutcome::NotAttempted,
            NativeRequest::Disabled => NativeOutcome::Disabled,
            NativeRequest::ObjectWithoutAddress => NativeOutcome::ObjectWithoutAddress,
        };
        NativeReport {
            outcome,
            functions: total_functions,
            compiled_functions: total_functions,
            blocks_built: 0,
            blocks_left: 0,
            skip_reasons: SkipCounts::default(),
            framed: 0,
            borrowing: 0,
        }
    }

    /// What function `index` is to the module's native code, if it is one of that code's.
    fn native_role(&self, index: DefinedFuncIndex) -> Option<Role> {
        self.layout.native?;
        let guest = self.program.functions.len().saturating_add(self.program.twins.len());
        Funcs::role(index.index().checked_sub(SYNTHETIC_FUNCS as usize)?.checked_sub(guest)?)
    }
}

impl ForeignFunctionSource for GuestCode {
    fn translate(&self, index: DefinedFuncIndex, cx: &mut ForeignCx<'_, '_, '_>) -> WasmResult<()> {
        match index.index() {
            0 => self.of_executable(cx, |cx| lower::start_function(cx, &self.layout, &self.segments)),
            1 => self.of_executable(cx, |cx| lower::enter_function(cx, &self.layout)),
            2 => lower::unknown_function(cx),
            3 => lower::deliver_function(cx, &self.layout),
            4 => lower::sigreturn_function(cx, &self.layout),
            5 => lower::thread_clone_function(cx, &self.layout),
            6 => self.of_executable(cx, |cx| lower::thread_start_function(cx, &self.layout)),
            7 => lower::route_function(cx, &self.layout),
            8 => lower::arrive_function(cx, &self.layout),
            9 => lower::state_function(cx, &self.layout),
            10 => lower::resume_function(cx, &self.layout),
            11 => lower::svc_function(cx, &self.layout),
            12 => self.of_executable(cx, |cx| lower::fault_resume_function(cx, &self.layout)),
            n => {
                let guest = n.saturating_sub(SYNTHETIC_FUNCS as usize);
                match guest.checked_sub(self.program.functions.len()) {
                    None => lower::guest_function(cx, &self.program, self.guest_layout(), guest, false),
                    Some(ordinal) => match self.program.twins.get(ordinal) {
                        Some(&twin) => lower::guest_function(cx, &self.program, self.guest_layout(), twin, true),
                        None => match self.native_role(index) {
                            Some(Role::Callee(Callee::Compiled(Helper::Fallback))) => lower::fallback_function(cx, &self.layout),
                            Some(Role::Callee(Callee::Compiled(Helper::Poll))) => lower::poll_function(cx, &self.layout),
                            Some(Role::Callee(Callee::Compiled(Helper::Fault))) => lower::fault_function(cx, &self.layout),
                            Some(Role::Callee(Callee::Compiled(Helper::Trap))) => lower::trap_function(cx, &self.layout),
                            Some(Role::Callee(Callee::Compiled(Helper::Syscall))) => lower::syscall_function(cx, &self.layout),
                            Some(Role::Callee(Callee::Compiled(Helper::IcIvau))) => lower::ic_ivau_function(cx, &self.layout),
                            Some(Role::Callee(Callee::ClockGettime)) => lower::clock_gettime_function(cx, &self.layout),
                            _ => lower::unknown_function(cx),
                        },
                    },
                }
            }
        }
    }

    /// Guest code delivers signals itself (`lower::signal`): a handler is entered by changing
    /// the registers, which only the function that holds them can do.
    fn takes_signal_poll(&self, index: DefinedFuncIndex) -> bool {
        match self.native_role(index) {
            Some(role) => role == Role::Callee(Callee::Compiled(Helper::Poll)),
            None => index.index() >= SYNTHETIC_FUNCS as usize,
        }
    }

    fn machine_code(&self, index: DefinedFuncIndex, cx: &ForeignMachineCx<'_>) -> WasmResult<Option<ForeignMachineCode>> {
        match self.native_role(index) {
            Some(Role::Callee(Callee::Compiled(_) | Callee::ClockGettime)) => Ok(None),
            None => self.unreached(index, cx),
            Some(role) => {
                let first = index.as_u32().saturating_sub(Funcs::ordinal(role));
                let srcloc = |pc: u64| self.layout.srcloc_bias.map(|_| self.layout.srcloc(pc)).filter(|&loc| loc != u32::MAX);
                let code_directory = self.layout.native.and_then(|funcs| funcs.code_directory);
                crate::machine::body(self.native(cx)?, role, first, code_directory, &srcloc, cx).map(Some)
            }
        }
    }

    fn srcloc_range(&self, index: DefinedFuncIndex) -> Option<(u32, u32)> {
        self.layout.srcloc_bias?;
        // The native code has locations of every function of the program.
        if self.native_role(index) == Some(Role::Callee(Callee::Code)) {
            let (start, end) = self.program.image.text_span();
            return Some((self.layout.srcloc(start), self.layout.srcloc(end))).filter(|&(start, end)| start <= end && end != u32::MAX);
        }
        let guest = index.index().checked_sub(SYNTHETIC_FUNCS as usize);
        let func = guest.and_then(|guest| {
            self.program.functions.get(guest).or_else(|| {
                let ordinal = guest.checked_sub(self.program.functions.len())?;
                let &twin = self.program.twins.get(ordinal)?;
                self.program.functions.get(twin)
            })
        });
        match func {
            Some(func) => Some((self.layout.srcloc(func.start), self.layout.srcloc(func.end))),
            // A function that exists only in the module (the entry glue) takes one
            // location from the top of the 32-bit space, which no executable's code reaches.
            // The engine's DWARF writer needs every function to have one.
            None => {
                let at = (u32::MAX - 2).checked_sub(index.as_u32())?;
                Some((at, at.saturating_add(1)))
            }
        }
    }
}

/// Translates a `linux/aarch64` executable, statically linked or one that names a dynamic
/// linker. No native code is generated here: that happens when the engine compiles the
/// result.
pub fn translate(elf: &[u8]) -> Result<Translation, Error> {
    translate_as(elf, Kind::Executable, Options::default(), None)
}

/// [`translate`], with `options`.
pub fn translate_with(elf: &[u8], options: Options) -> Result<Translation, Error> {
    translate_as(elf, Kind::Executable, options, None)
}

/// Translates what a dynamic linker maps: a shared library, or the linker itself. The module
/// has the file's code and none of its data, runs wherever the file is mapped, and uses the
/// register file of the executable it is bound to (`docs/abi.md` §18.10).
pub fn translate_object(elf: &[u8]) -> Result<Translation, Error> {
    translate_as(elf, Kind::Object, Options::default(), None)
}

/// [`translate_object`], with `options`. With [`Options::native`] the module is for the file
/// mapped with its address 0 at `at` and nowhere else: its code is built for that address,
/// and its `a64.bias` is to be zero.
pub fn translate_object_with(elf: &[u8], options: Options, at: u64) -> Result<Translation, Error> {
    translate_as(elf, Kind::Object, options, options.native.then_some(at))
}

/// The machine code [`translate_with`] has the engine take for the executable `elf` on
/// `host`, when it is asked for the code built from the guest's own instructions. No engine
/// is needed for it, and no arm64 host: it is bytes.
pub fn native_code(elf: &[u8], host: native::Host) -> Result<Native, Error> {
    let program = Program::new(Image::parse(elf, Kind::Executable)?)?;
    Ok(native::build(&program, host))
}

/// [`native_code`] for an object mapped with its address 0 at `at` ([`translate_object_with`]).
pub fn native_object_code(elf: &[u8], at: u64, host: native::Host) -> Result<Native, Error> {
    let program = Program::new(Image::parse_at(elf, Kind::Object, Some(at))?)?;
    Ok(native::build(&program, host))
}

/// Builds and verifies native own code for the executable `elf` on `host` and returns its
/// structured report without invoking Wasmtime.
pub fn native_report(elf: &[u8], host: native::Host) -> Result<NativeReport, Error> {
    let program = Program::new(Image::parse(elf, Kind::Executable)?)?;
    let total_functions = u32::try_from(program.functions.len()).unwrap_or(u32::MAX);
    Ok(native::build(&program, host).report(total_functions))
}

/// [`native_report`] for a shared object or dynamic linker mapped with its address 0 at `at`.
pub fn native_object_report(elf: &[u8], at: u64, host: native::Host) -> Result<NativeReport, Error> {
    let program = Program::new(Image::parse_at(elf, Kind::Object, Some(at))?)?;
    let total_functions = u32::try_from(program.functions.len()).unwrap_or(u32::MAX);
    Ok(native::build(&program, host).report(total_functions))
}

/// `at`: an object's address 0, for one whose code is built for where it is mapped.
fn translate_as(elf: &[u8], kind: Kind, options: Options, at: Option<u64>) -> Result<Translation, Error> {
    let program = Program::new(Image::parse_at(elf, kind, at)?)?;
    let tables = Tables::plan(&program.image.exec_ranges)?;
    // An object's code is built only for one address.
    let request = if !options.native {
        NativeRequest::Disabled
    } else if kind == Kind::Object && at.is_none() {
        NativeRequest::ObjectWithoutAddress
    } else {
        NativeRequest::Requested
    };
    let native = request == NativeRequest::Requested;
    let envelope = envelope::build(&program, &tables, native);
    let code = Arc::new(GuestCode {
        program,
        layout: envelope.layout,
        segments: envelope.segments,
        request,
        native: OnceLock::new(),
        plain: OnceLock::new(),
    });
    let state = Arc::clone(&code);
    let source: Arc<dyn ForeignFunctionSource> = code;
    Ok(Translation { envelope: envelope.wasm, code: Box::new(ForeignCode(source)), state })
}

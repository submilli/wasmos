//! ELF in; a module description and a source of its function bodies out.

use std::sync::Arc;

use wasmtime_environ::{DefinedFuncIndex, EntityRef, WasmResult};
use wasmtime_internal_cranelift::{ForeignCode, ForeignCx, ForeignFunctionSource};

use crate::elf::{Image, Kind};
use crate::envelope::{self, SYNTHETIC_FUNCS};
use crate::lower::{self, Layout};
use crate::program::Program;
use crate::tables::Tables;
use crate::Error;

/// Identifies this translator's output. It changes whenever anything that decides the
/// generated code changes (see `build.rs`), with nothing to bump by hand. Whoever caches a
/// compiled module makes this part of the key.
pub const FINGERPRINT: &str = env!("WASMOS_RV64_AOT_FINGERPRINT");

/// A translated executable, ready for the engine to compile.
pub struct Translation {
    /// The module's description: an ABI v2 WebAssembly binary with placeholder function
    /// bodies. Valid input for anything that reads a module's header, imports or sections.
    pub envelope: Vec<u8>,
    /// What `CodeBuilder::compile_module_with_foreign_code` takes: the body of each function
    /// of `envelope`, as Cranelift IR.
    pub code: Box<dyn std::any::Any + Send + Sync>,
}

/// Supplies each function body of a translated module as Cranelift IR.
struct GuestCode {
    program: Program,
    layout: Layout,
    segments: Vec<(u64, u32)>,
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

impl ForeignFunctionSource for GuestCode {
    fn translate(&self, index: DefinedFuncIndex, cx: &mut ForeignCx<'_, '_, '_>) -> WasmResult<()> {
        match index.index() {
            0 => self.of_executable(cx, |cx| lower::start_function(cx, &self.layout, &self.segments)),
            1 => self.of_executable(cx, |cx| lower::enter_function(cx, &self.layout)),
            2 => lower::unknown_function(cx),
            3 => lower::deliver_function(cx, &self.layout),
            4 => lower::sigreturn_function(cx, &self.layout),
            5 => lower::sigaction_function(cx, &self.layout),
            6 => lower::thread_clone_function(cx, &self.layout),
            7 => self.of_executable(cx, |cx| lower::thread_start_function(cx, &self.layout)),
            8 => lower::route_function(cx, &self.layout),
            9 => lower::arrive_function(cx, &self.layout),
            n => {
                let guest = n.saturating_sub(SYNTHETIC_FUNCS as usize);
                match guest.checked_sub(self.program.functions.len()) {
                    None => lower::guest_function(cx, &self.program, &self.layout, guest, false),
                    Some(ordinal) => match self.program.twins.get(ordinal) {
                        Some(&twin) => lower::guest_function(cx, &self.program, &self.layout, twin, true),
                        None => lower::unknown_function(cx),
                    },
                }
            }
        }
    }

    /// Guest code delivers signals itself (`lower::signal`): a handler is entered by changing
    /// the registers, which only the function that holds them can do.
    fn takes_signal_poll(&self, index: DefinedFuncIndex) -> bool {
        index.index() >= SYNTHETIC_FUNCS as usize
    }

    fn srcloc_range(&self, index: DefinedFuncIndex) -> Option<(u32, u32)> {
        self.layout.srcloc_bias?;
        let guest = index.index().checked_sub(SYNTHETIC_FUNCS as usize);
        match guest.and_then(|guest| self.program.functions.get(guest)) {
            Some(func) => Some((self.layout.srcloc(func.start), self.layout.srcloc(func.end))),
            // A function that exists only in the module (the entry glue, a twin) takes one
            // location from the top of the 32-bit space, which no executable's code reaches.
            // The engine's DWARF writer needs every function to have one.
            None => {
                let at = (u32::MAX - 2).checked_sub(index.as_u32())?;
                Some((at, at.saturating_add(1)))
            }
        }
    }
}

/// Translates a `linux/riscv64` executable, statically linked or one that names a dynamic
/// linker. No native code is generated here: that happens when the engine compiles the
/// result.
pub fn translate(elf: &[u8]) -> Result<Translation, Error> {
    translate_as(elf, Kind::Executable)
}

/// Translates what a dynamic linker maps: a shared library, or the linker itself. The module
/// has the file's code and none of its data, runs wherever the file is mapped, and uses the
/// register file of the executable it is bound to (`docs/abi.md` §16.10).
pub fn translate_object(elf: &[u8]) -> Result<Translation, Error> {
    translate_as(elf, Kind::Object)
}

fn translate_as(elf: &[u8], kind: Kind) -> Result<Translation, Error> {
    let program = Program::new(Image::parse(elf, kind)?)?;
    let tables = Tables::plan(&program.image.exec_ranges)?;
    let envelope = envelope::build(&program, &tables);
    let code = GuestCode { program, layout: envelope.layout, segments: envelope.segments };
    Ok(Translation { envelope: envelope.wasm, code: Box::new(ForeignCode(Arc::new(code))) })
}

//! Compiles `linux/aarch64` ELF executables (`docs/abi.md` §18, `docs/arch.md` §8.15).
//!
//! The translator (`wasmos-aarch64-aot`) turns the executable into an ABI v2 module
//! description and a source of Cranelift IR for its functions; the engine compiles the two
//! into a module like any other, as it does for RISC-V (`rv64`). What both have in common is
//! in `elf_image`.

#![forbid(unsafe_code)]

use wasmos_abi::TargetHeader;
use wasmtime::{CodeBuilder, Engine, Module};

use crate::error::GuestFault;
use crate::fault::{VmResult, classify_compile_error};

/// The target header of every translated module. It is a property of the translator, so a
/// module loaded from the disk cache needs no translation to know it.
pub(crate) const TARGET_HEADER: TargetHeader = wasmos_aarch64_aot::TARGET_HEADER;

/// What goes into the cache key of an executable besides its bytes: the translator.
pub(crate) const CACHE_KEY: (&[u8], &str) = (b"\0wasmos-aarch64-aot\0", wasmos_aarch64_aot::FINGERPRINT);

/// Translates and compiles `elf`: as an executable, or with `object` as what a dynamic
/// linker maps, a shared library or the linker itself (`elf_link`). A file the translator
/// refuses is `ENOEXEC`.
pub(crate) fn compile(engine: &Engine, elf: &[u8], object: bool) -> VmResult<Module> {
    let translation = match object {
        true => wasmos_aarch64_aot::translate_object(elf),
        false => wasmos_aarch64_aot::translate(elf),
    };
    let translation = translation.map_err(|e| GuestFault::enoexec(e.to_string()))?;
    let mut builder = CodeBuilder::new(engine);
    builder
        .wasm_binary(&translation.envelope, None)
        .map_err(classify_compile_error)?;
    builder
        .compile_module_with_foreign_code(&*translation.code)
        .map_err(classify_compile_error)
}

//! Compiles `linux/riscv64` ELF executables (`docs/abi.md` §16, `docs/arch.md` §8.12).
//!
//! The translator (`wasmos-rv64-aot`) turns the executable into an ABI v2 module description
//! and a source of Cranelift IR for its functions; the engine compiles the two into a module
//! like any other. From there on nothing in the kernel or the VM knows the process started
//! life as RISC-V: it is cached, validated, instantiated, forked and scheduled as a module.

#![forbid(unsafe_code)]

use sha2::{Digest, Sha256};
use wasmos_abi::image::ImageFormat;
use wasmos_abi::TargetHeader;
use wasmtime::{CodeBuilder, Engine, Module};

use crate::error::GuestFault;
use crate::fault::{VmResult, classify_compile_error};

/// The target header of every translated module. It is a property of the translator, so a
/// module loaded from the disk cache needs no translation to know it.
pub(crate) const TARGET_HEADER: TargetHeader = wasmos_rv64_aot::TARGET_HEADER;

/// Whether `bytes` is an executable this file compiles.
#[must_use]
pub(crate) fn is_image(bytes: &[u8]) -> bool {
    ImageFormat::sniff(bytes) == Some(ImageFormat::Riscv64Elf)
}

/// Adds to a cache key for `bytes` what decides the compiled code besides the bytes: the
/// translator that turns them into it. A changed translator therefore misses every cache, in
/// memory and on disk, with no version to bump. Adds nothing for a WebAssembly module, whose
/// key is unchanged.
pub(crate) fn mix_cache_key(hasher: &mut Sha256, bytes: &[u8]) {
    if is_image(bytes) {
        hasher.update(b"\0wasmos-rv64-aot\0");
        hasher.update(wasmos_rv64_aot::FINGERPRINT.as_bytes());
    }
}

/// Translates and compiles `elf`. An executable the translator refuses is `ENOEXEC`.
pub(crate) fn compile(engine: &Engine, elf: &[u8]) -> VmResult<Module> {
    compile_translation(engine, wasmos_rv64_aot::translate(elf))
}

/// Translates and compiles `elf` as what a dynamic linker maps: a shared library, or the
/// linker itself (`rv64_link`).
pub(crate) fn compile_object(engine: &Engine, elf: &[u8]) -> VmResult<Module> {
    compile_translation(engine, wasmos_rv64_aot::translate_object(elf))
}

fn compile_translation(
    engine: &Engine,
    translation: Result<wasmos_rv64_aot::Translation, wasmos_rv64_aot::Error>,
) -> VmResult<Module> {
    let translation = translation.map_err(|e| GuestFault::enoexec(e.to_string()))?;
    let mut builder = CodeBuilder::new(engine);
    builder
        .wasm_binary(&translation.envelope, None)
        .map_err(classify_compile_error)?;
    builder
        .compile_module_with_foreign_code(&*translation.code)
        .map_err(classify_compile_error)
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::{is_image, mix_cache_key};

    fn key(bytes: &[u8]) -> Vec<u8> {
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        mix_cache_key(&mut hasher, bytes);
        hasher.finalize().to_vec()
    }

    #[test]
    fn only_a_riscv_executable_has_the_translator_in_its_cache_key() {
        let mut elf = b"\x7fELF\x02\x01\x01".to_vec();
        elf.resize(16, 0);
        elf.extend(2_u16.to_le_bytes());
        elf.extend(243_u16.to_le_bytes());
        elf.resize(64, 0);
        assert!(is_image(&elf));
        assert_ne!(key(&elf), Sha256::digest(&elf).to_vec());

        // A WebAssembly module keeps the key it always had, so existing caches stay valid.
        let wasm = b"\0asm\x01\0\0\0";
        assert!(!is_image(wasm));
        assert_eq!(key(wasm), Sha256::digest(wasm).to_vec());
    }
}

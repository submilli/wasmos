//! Compiles `linux/aarch64` ELF executables (`docs/abi.md` §18, `docs/arch.md` §8.15).
//!
//! The translator (`wasmos-aarch64-aot`) turns the executable into an ABI v2 module
//! description and a source of Cranelift IR for its functions; the engine compiles the two
//! into a module like any other, as it does for RISC-V (`rv64`). What both have in common is
//! in `elf_image`.

#![forbid(unsafe_code)]

use std::sync::OnceLock;

use sha2::{Digest, Sha256};
use wasmos_aarch64_aot::Options;
use wasmos_abi::TargetHeader;
use wasmtime::{CodeBuilder, Engine, Module};

use crate::error::GuestFault;
use crate::fault::{VmResult, classify_compile_error};

/// The target header of every translated module. It is a property of the translator, so a
/// module loaded from the disk cache needs no translation to know it.
pub(crate) const TARGET_HEADER: TargetHeader = wasmos_aarch64_aot::TARGET_HEADER;

/// The environment variable that says whether an executable's code is also built from
/// its own instructions, on a host that can run them (`docs/arch.md` §8.17): `1` for yes.
pub const A64_NATIVE_ENV: &str = "WASMOS_A64_NATIVE";

/// Whether executables are translated so in this process: [`A64_NATIVE_ENV`] asks for it,
/// and the host is arm64 with the atomic instructions of Armv8.1, which such code uses
/// where the guest does.
#[must_use]
pub fn a64_native() -> bool {
    static NATIVE: OnceLock<bool> = OnceLock::new();
    *NATIVE.get_or_init(|| {
        let asked = std::env::var(A64_NATIVE_ENV).is_ok_and(|value| value.trim() == "1");
        asked && host_runs_a64()
    })
}

#[cfg(target_arch = "aarch64")]
fn host_runs_a64() -> bool {
    std::arch::is_aarch64_feature_detected!("lse")
}

#[cfg(not(target_arch = "aarch64"))]
fn host_runs_a64() -> bool {
    false
}

/// Adds to a cache key what decides the compiled code of an executable besides its bytes:
/// the translator, and how it was asked to translate.
pub(crate) fn mix_cache_key(hasher: &mut Sha256) {
    hasher.update(b"\0wasmos-aarch64-aot\0");
    hasher.update(wasmos_aarch64_aot::FINGERPRINT.as_bytes());
    if a64_native() {
        hasher.update(b"\0native\0");
    }
}

/// Translates and compiles `elf`: as an executable, or with `object` as what a dynamic
/// linker maps, a shared library or the linker itself (`elf_link`). A file the translator
/// refuses is `ENOEXEC`.
pub(crate) fn compile(engine: &Engine, elf: &[u8], object: bool) -> VmResult<Module> {
    let translation = match object {
        true => wasmos_aarch64_aot::translate_object(elf),
        false => wasmos_aarch64_aot::translate_with(elf, Options { native: a64_native() }),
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

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::{a64_native, mix_cache_key};

    /// A module with native code is other code than the same file compiled without, and
    /// has functions only an arm64 host can take: the two never share a cache entry.
    #[test]
    fn native_code_is_part_of_the_cache_key() {
        let mut hasher = Sha256::new();
        mix_cache_key(&mut hasher);
        let mut plain = Sha256::new();
        plain.update(b"\0wasmos-aarch64-aot\0");
        plain.update(wasmos_aarch64_aot::FINGERPRINT.as_bytes());
        assert_eq!(hasher.finalize() != plain.finalize(), a64_native());
        // Nothing asks for it in a process that was not told to.
        assert_eq!(a64_native(), std::env::var(super::A64_NATIVE_ENV).is_ok_and(|v| v.trim() == "1") && super::host_runs_a64());
    }
}

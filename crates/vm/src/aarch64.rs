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
use wasmos_aarch64_aot::native::{Callee, Role, meta};
use wasmos_abi::TargetHeader;
use wasmtime::{CodeBuilder, Engine, Module};

use crate::aarch64_report::{A64HostReason, A64NativeInfo, A64NativeInspection};
use crate::elf_image::ElfAs;
use crate::error::GuestFault;
use crate::fault::{VmResult, classify_compile_error};

/// The target header of every translated module. It is a property of the translator, so a
/// module loaded from the disk cache needs no translation to know it.
pub(crate) const TARGET_HEADER: TargetHeader = wasmos_aarch64_aot::TARGET_HEADER;

/// The environment variable that turns off building an executable's code from its own
/// instructions (`docs/arch.md` §8.17): with `0`, every executable is compiled code
/// (§8.15), as on a host that cannot run the instructions.
pub const A64_NATIVE_ENV: &str = "WASMOS_A64_NATIVE";

/// Why this host does not run AArch64 executables as own code, or `None` when it does.
#[must_use]
pub fn a64_host_reason() -> Option<A64HostReason> {
    static REASON: OnceLock<Option<A64HostReason>> = OnceLock::new();
    *REASON.get_or_init(|| {
        if turned_off(std::env::var(A64_NATIVE_ENV).ok().as_deref()) {
            Some(A64HostReason::DisabledByEnv)
        } else {
            host_unsupported_reason()
        }
    })
}

/// Whether executables are translated so in this process: the host is arm64 and
/// [`A64_NATIVE_ENV`] does not say no. On an arm64 host without Armv8.1 LSE atomics,
/// blocks that contain LSE instructions are left to compiled code while the rest of the
/// program runs as own code (`docs/arch.md` §8.17). Every module of a dynamically linked
/// process is then made so, each object for the address it is mapped at (`ElfAs::Object`).
#[must_use]
pub fn a64_native() -> bool {
    a64_host_reason().is_none()
}

/// Whether this host is an arm64 processor with the atomic instructions of Armv8.1 (`FEAT_LSE`).
#[must_use]
pub fn a64_host_lse() -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("lse")
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        false
    }
}

/// `AT_HWCAP` reported to AArch64 executables and dynamic-code guests (`docs/abi.md` §18.4,
/// `docs/arch.md` §8.17).
///
/// When own code is active on an arm64 host without Armv8.1 LSE atomics, `HWCAP_ATOMICS`
/// is cleared so programs built with outline atomics select their Armv8.0 LL/SC path and
/// stay in own code instead of bouncing through compiled fallback blocks.
#[must_use]
pub fn a64_hwcap() -> u64 {
    a64_hwcap_for(a64_native(), a64_host_lse())
}

const fn a64_hwcap_for(native: bool, lse: bool) -> u64 {
    if native && !lse {
        wasmos_abi::AT_HWCAP_AARCH64 & !wasmos_abi::AT_HWCAP_AARCH64_ATOMICS
    } else {
        wasmos_abi::AT_HWCAP_AARCH64
    }
}

/// Whether `value`, what [`A64_NATIVE_ENV`] is set to, says no.
fn turned_off(value: Option<&str>) -> bool {
    value.is_some_and(|value| value.trim() == "0")
}

#[cfg(target_arch = "aarch64")]
fn host_unsupported_reason() -> Option<A64HostReason> {
    None
}

#[cfg(not(target_arch = "aarch64"))]
fn host_unsupported_reason() -> Option<A64HostReason> {
    Some(A64HostReason::NotArm64)
}

/// Adds to a cache key what decides the compiled code of an executable besides its bytes:
/// the translator, how it was asked to translate, and whether the host has Armv8.1 LSE.
pub(crate) fn mix_cache_key(hasher: &mut Sha256) {
    mix_cache_key_for(hasher, a64_native(), a64_host_lse());
}

fn mix_cache_key_for(hasher: &mut Sha256, native: bool, lse: bool) {
    hasher.update(b"\0wasmos-aarch64-aot\0");
    hasher.update(wasmos_aarch64_aot::FINGERPRINT.as_bytes());
    if native {
        hasher.update(if lse { b"\0native:lse\0" as &[u8] } else { b"\0native:nolse\0" });
    }
}

/// Translates and compiles `elf`: as an executable, or as what a dynamic linker maps, a
/// shared library or the linker itself (`elf_link`). A file the translator refuses is
/// `ENOEXEC`. Returns the compiled module and its own-code report (`docs/arch.md` §8.17).
pub(crate) fn compile(engine: &Engine, elf: &[u8], what: ElfAs) -> VmResult<(Module, A64NativeInfo)> {
    let options = Options { native: a64_native() };
    let translation = match what {
        ElfAs::Executable => wasmos_aarch64_aot::translate_with(elf, options),
        ElfAs::Object { at: Some(at) } => wasmos_aarch64_aot::translate_object_with(elf, options, at),
        ElfAs::Object { at: None } => wasmos_aarch64_aot::translate_object(elf),
    };
    let translation = translation.map_err(|e| GuestFault::enoexec(e.to_string()))?;
    let mut builder = CodeBuilder::new(engine);
    builder
        .wasm_binary(&translation.envelope, None)
        .map_err(classify_compile_error)?;
    let module = builder
        .compile_module_with_foreign_code(&*translation.code)
        .map_err(classify_compile_error)?;
    let info = A64NativeInfo::from_report(translation.native_report(), a64_host_reason());
    register_safepoints(&module);
    Ok((module, info))
}

/// Registers any hardware safepoint PC redirects embedded in `module`'s native own-code body
/// (`Callee::Code`, `docs/arch.md` §8.17). Idempotent and safe on both cold compiles and warm
/// `.cwasm` disk-cache loads.
pub(crate) fn register_safepoints(module: &Module) {
    if module.has_trap_redirects() {
        return;
    }
    let Some(code_func) = module
        .functions()
        .find(|f| f.name.as_deref().and_then(Role::named) == Some(Role::Callee(Callee::Code)))
    else {
        return;
    };
    let Some(end) = code_func.offset.checked_add(code_func.len) else {
        return;
    };
    let Some(bytes) = module.text().get(code_func.offset..end) else {
        return;
    };
    let Some(reg_map) = meta::decode(bytes) else {
        return;
    };
    if reg_map.safepoints.is_empty() {
        return;
    }
    let Ok(base) = u32::try_from(code_func.offset) else {
        return;
    };
    let Some(pairs) = reg_map
        .safepoints
        .iter()
        .map(|&(site, stub)| Some((base.checked_add(site)?, base.checked_add(stub)?)))
        .collect::<Option<Vec<_>>>()
    else {
        return;
    };
    let _ = module.register_trap_redirects(pairs);
}

/// Computes the [`A64NativeInfo`] for `elf` without invoking Wasmtime (used on a warm disk-cache
/// hit whose metadata sidecar is missing when `WASMOS_A64_NATIVE_LOG` is active).
pub(crate) fn analyze(elf: &[u8], what: ElfAs, task_size: u64) -> Option<A64NativeInfo> {
    let host_reason = a64_host_reason();
    if host_reason.is_some() {
        let translation = match what {
            ElfAs::Executable => wasmos_aarch64_aot::translate_with(elf, Options { native: false }),
            ElfAs::Object { .. } => wasmos_aarch64_aot::translate_object(elf),
        }
        .ok()?;
        return Some(A64NativeInfo::from_report(translation.native_report(), host_reason));
    }
    let host = wasmos_aarch64_aot::native::Host {
        address_bits: task_size.trailing_zeros(),
        lse: a64_host_lse(),
    };
    let report = match what {
        ElfAs::Executable => wasmos_aarch64_aot::native_report(elf, host).ok()?,
        ElfAs::Object { at: Some(at) } => wasmos_aarch64_aot::native_object_report(elf, at, host).ok()?,
        ElfAs::Object { at: None } => wasmos_aarch64_aot::translate_object(elf).ok()?.native_report(),
    };
    Some(A64NativeInfo::from_report(report, None))
}

/// Inspects an AArch64 ELF executable: combines this host's eligibility with the translator's
/// arm64 own-code build and verifier report (which runs on any host).
pub(crate) fn inspect(elf: &[u8], task_size: u64) -> Result<A64NativeInspection, GuestFault> {
    let lse = if cfg!(target_arch = "aarch64") { a64_host_lse() } else { true };
    let host = wasmos_aarch64_aot::native::Host { address_bits: task_size.trailing_zeros(), lse };
    let report = wasmos_aarch64_aot::native_report(elf, host)
        .map_err(|e| GuestFault::enoexec(e.to_string()))?;
    Ok(A64NativeInspection { host_reason: a64_host_reason(), report })
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::{a64_hwcap_for, a64_native, mix_cache_key, mix_cache_key_for};

    /// A module with native code is other code than the same file compiled without, and
    /// arm64 hosts with and without LSE never share a cache entry.
    #[test]
    fn native_code_is_part_of_the_cache_key() {
        let mut hasher = Sha256::new();
        mix_cache_key(&mut hasher);
        let mut plain = Sha256::new();
        mix_cache_key_for(&mut plain, false, false);
        assert_eq!(hasher.finalize() != plain.finalize(), a64_native());
        // It is what runs where it can, unless the process was told not to.
        let off = super::turned_off(std::env::var(super::A64_NATIVE_ENV).ok().as_deref());
        assert_eq!(a64_native(), !off && super::host_unsupported_reason().is_none());

        let key = |native, lse| {
            let mut h = Sha256::new();
            mix_cache_key_for(&mut h, native, lse);
            h.finalize()
        };
        assert_eq!(key(false, false), key(false, true));
        assert_ne!(key(true, true), key(false, true));
        assert_ne!(key(true, false), key(false, false));
        assert_ne!(key(true, true), key(true, false));
    }

    #[test]
    fn hwcap_clears_atomics_only_for_own_code_without_lse() {
        let all = wasmos_abi::AT_HWCAP_AARCH64;
        let no_lse = all & !wasmos_abi::AT_HWCAP_AARCH64_ATOMICS;
        assert_eq!(a64_hwcap_for(false, false), all);
        assert_eq!(a64_hwcap_for(false, true), all);
        assert_eq!(a64_hwcap_for(true, true), all);
        assert_eq!(a64_hwcap_for(true, false), no_lse);
        assert_eq!(no_lse, 0x083);
    }

    #[test]
    fn only_a_zero_turns_native_code_off() {
        for (value, off) in [(None, false), (Some("0"), true), (Some(" 0\n"), true), (Some("1"), false), (Some(""), false), (Some("no"), false)] {
            assert_eq!(super::turned_off(value), off, "{value:?}");
        }
    }
}

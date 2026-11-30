//! Minimal audited `unsafe` boundary for zero-copy `mmap` deserialization of host-trusted
//! `.cwasm` compilation cache artifacts (`docs/arch.md` §3.4, §16).
//!
//! Kept isolated from `wasmos-vm` so `wasmos-vm` remains `#![forbid(unsafe_code)]`.

#![deny(unsafe_code)]

use std::path::Path;

use wasmtime::{Engine, Module};

/// Deserializes a precompiled `.cwasm` artifact from a host-trusted cache file via
/// memory-mapping ([`Module::deserialize_file`]).
///
/// # Trust Boundary
/// Callers must only pass paths inside the host-owned, non-guest-accessible compilation cache
/// directory (`0700` on Unix) written atomically by [`Module::serialize`] (`docs/arch.md` §3.4,
/// §16).
#[allow(unsafe_code)]
pub fn deserialize_trusted_cwasm_file(
    engine: &Engine,
    path: &Path,
) -> wasmtime::Result<Module> {
    // SAFETY: `path` is an atomically published `.cwasm` file inside a host-owned cache
    // directory that is never writable by guests or exposed to guest mounts. Wasmtime maps the
    // file read-only/private and validates its `ELF_WASM_ENGINE` header (`module_version`,
    // target ISA, features, and tunables) before exposing the `Module`.
    unsafe { Module::deserialize_file(engine, path) }
}

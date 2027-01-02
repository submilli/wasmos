//! Ahead-of-time translation of `linux/aarch64` executables and of the objects their dynamic
//! linker maps.
//!
//! [`translate`] and [`translate_object`] turn an ELF file into the two things the engine
//! compiles a module from:
//!
//! - a **description**: what the module declares (its imports, exports, tables, globals and
//!   data), an ordinary ABI v2 module in every respect;
//! - the **code**: a source of the body of each of its functions, as Cranelift IR produced
//!   directly from the A64 instructions, or as machine code made of them (`native`). No guest
//!   instruction is ever expressed as WebAssembly.
//!
//! The caller hands both to the engine (`Module::from_desc`) and gets a module that loads,
//! caches and runs like one compiled from WebAssembly. See `docs/arch.md` §8.12 for the
//! design and §8.15 for what is particular to AArch64.

#![forbid(unsafe_code)]

mod compile;
mod describe;
mod elf;
mod flow;
mod jumptable;
mod lower;
mod machine;
pub mod native;
mod program;
pub mod link;
pub mod region;
mod tables;

// The instruction set is defined once, for this translator and for the reference executor.
use wasmos_aarch64::decode;

pub use compile::{
    native_code, native_object_code, native_object_report, native_report, translate, translate_object, translate_object_with,
    translate_with, Options, Translation, FINGERPRINT,
};
pub use elf::{object_layout, Kind, Load, ObjectLayout};
pub use describe::TARGET_HEADER;
pub use tables::{DIRECTORY_BYTES, DIRECTORY_SHIFT};

/// What building a function body gives: the engine's error, which a body can also raise
/// itself (`CompileError::Body`).
pub(crate) type Build<T> = Result<T, wasmos_wasm_compile::CompileError>;

/// Why an executable was not translated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// Not a 64-bit little-endian AArch64 ELF executable.
    NotAarch64,
    /// An AArch64 executable of a kind this translator does not handle.
    Unsupported(&'static str),
    /// The file contradicts itself.
    Malformed(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAarch64 => f.write_str("not a 64-bit little-endian AArch64 ELF executable"),
            Self::Unsupported(what) => write!(f, "unsupported AArch64 executable: {what}"),
            Self::Malformed(why) => write!(f, "malformed AArch64 executable: {why}"),
        }
    }
}

impl std::error::Error for Error {}

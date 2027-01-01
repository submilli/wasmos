//! `wasmos-wasm-compile`: the compile half of the Wasm engine (`docs/wasm-engine.md`).
//!
//! This crate turns a Wasm binary into an [`Artifact`]: a description of the module and
//! machine code for its functions, linked but not yet at an address. It validates with
//! `wasmparser`, translates to Cranelift IR and compiles with Cranelift. It has no `unsafe`
//! code and never runs what it produces; [`wasmos-wasm-engine`] does that.
//!
//! The two halves agree on one thing, the contract of [`layout`]: where compiled code finds
//! its memories, globals, tables and the state of its thread.
//!
//! [`wasmos-wasm-engine`]: ../wasmos_wasm_engine/index.html

mod artifact;
mod compiler;
mod error;
pub mod layout;
mod link;
mod module;
mod parse;
mod trampoline;
mod translate;
mod trap;
mod types;

pub use artifact::{Artifact, Code, Libcall, LibcallSite, Trampolines, TrapSite};
pub use compiler::{Compiler, Options};
pub use error::CompileError;
pub use module::{
    ConstExpr, ConstOp, DataKind, DataSegment, ElementItems, ElementKind, ElementSegment, Export,
    ExternKind, Import, ImportKind, ModuleDesc,
};
pub use parse::FEATURES;
pub use trap::TrapCode;
pub use types::{
    AddrType, ExternType, FuncType, GlobalType, Limits, MemoryType, RefType, TableType, ValType,
    MAX_PAGES, MAX_PAGES64, PAGE_SIZE,
};

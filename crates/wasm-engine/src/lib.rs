//! `wasmos-wasm-engine`: a small WebAssembly engine (`docs/wasm-engine.md`).
//!
//! This crate is the runtime half and the embedding API. It takes what
//! `wasmos-wasm-compile` compiled, puts it into executable memory and runs it: instances
//! in a [`Store`], on [`Thread`]s that each have a stack of their own.
//!
//! ```text
//! Engine ── compiles ──> Module ── Instance::new ──> Instance (in a Store)
//!                                                       │ exports
//! Thread (of the Store) ── call ──────────────────────> Func
//! ```
//!
//! It has the names of the WebAssembly specification and no others, and depends on no
//! other crate of this workspace but its compile half.
//!
//! # `unsafe`
//!
//! Running machine code that was generated a moment ago cannot be safe Rust. The `unsafe`
//! of this crate is in three places, and each gives the rest a safe interface that checks
//! what it is given (`docs/wasm-engine.md` §8):
//!
//! | Module | Why |
//! |---|---|
//! | `sys` | The host's virtual memory, its signal or exception handler, the instruction cache |
//! | `stack` | A stack of the engine's own, the switch to it, and the jump to a handler on it |
//! | `entry` | Calling compiled code, and being called by it |
//!
//! `unsafe_code` is denied for the crate and allowed for those modules by name; the list
//! is checked by `crates/vm/tests/architecture_guards_engine.rs`. Every block has a
//! `// SAFETY:` comment and holds one unsafe operation.

mod cache;
mod caller;
mod capture;
mod cells;
mod code;
mod config;
mod context;
mod engine;
#[allow(unsafe_code)]
mod entry;
mod error;
mod exception;
mod func;
mod global;
mod instance;
mod instantiate;
mod lazy;
mod libcalls;
mod locations;
mod memory;
mod module;
mod provider;
mod registry;
mod safepoint;
#[allow(unsafe_code)]
mod stack;
mod store;
mod stored;
#[allow(unsafe_code)]
mod sys;
mod table;
mod tag;
mod thread;
mod thread_state;
mod trap;
mod traphandler;
mod unwind;
mod val;

pub use caller::Caller;
pub use capture::{code_at, CodePlace, Frame, Registers, GPRS, VECTORS};
pub use config::{Capture, Config, MIN_HOST_STACK};
pub use engine::Engine;
pub use error::Error;
pub use exception::Exception;
pub use func::{Func, HostFn, RawHostFn, SharedFunc};
pub use global::{Global, ThreadCell};
pub use instance::{Extern, Instance};
pub use memory::Memory;
pub use module::{ExportType, ImportType, Module};
pub use provider::{
    Allocation, Limiter, LinearMemory, MemoryLayout, MemoryProvider, StoreOptions,
};
pub use safepoint::ThreadHandle;
pub use store::Store;
pub use table::Table;
pub use tag::Tag;
pub use thread::{Progress, Thread};
pub use trap::Trap;
pub use val::{ExternRef, RawVal, Val};
pub use wasmos_wasm_compile::{
    AddrType, CompileError, ExternType, FuncType, GlobalType, Limits, MemoryType, RefType,
    TableType, TrapCode, ValType, MAX_PAGES, MAX_PAGES64, PAGE_SIZE,
};
/// What a module that is not a Wasm binary is made of: its description, and who writes
/// the bodies of its functions (`docs/wasm-engine.md` §5.5).
pub use wasmos_wasm_compile::{
    cranelift_codegen, cranelift_frontend, layout, BodyCx, ConstExpr, ConstOp, DataKind,
    DataSegment, ElementItems, ElementKind, ElementSegment, Export, Extensions, ExternKind,
    FunctionSource, Handler, Import, ImportKind, Location, MachineCode, MachineCx, MachineReloc,
    ModuleDesc, ModuleOptions, Redirect, RelocKind, TrapSite,
};

//! What compilation produces: code that is linked but not yet at an address
//! (`docs/wasm-engine.md` §5).
//!
//! The text of a [`Code`] is position independent but for the places listed in
//! [`Code::libcalls`], each of which wants the address of a function of the runtime. Whoever
//! publishes the code writes those, and that is all it has to know about the text.

use crate::layout::InstanceLayout;
use crate::module::ModuleDesc;
use crate::trap::TrapCode;
use crate::types::FuncType;

/// A place in the text where execution can stop with a trap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrapSite {
    /// The offset of the instruction that faults.
    pub offset: u32,
    /// The trap a fault there stands for.
    pub code: TrapCode,
}

/// A function of the runtime that generated code calls by address, where the host has no
/// instruction for the operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Libcall {
    /// `f32.ceil`.
    CeilF32,
    /// `f64.ceil`.
    CeilF64,
    /// `f32.floor`.
    FloorF32,
    /// `f64.floor`.
    FloorF64,
    /// `f32.trunc`.
    TruncF32,
    /// `f64.trunc`.
    TruncF64,
    /// `f32.nearest`.
    NearestF32,
    /// `f64.nearest`.
    NearestF64,
}

/// A place in the text that holds the 8-byte address of a libcall.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LibcallSite {
    /// The offset of the 8 bytes.
    pub offset: u32,
    /// The function whose address goes there.
    pub libcall: Libcall,
}

/// A fault that is not a trap: execution continues somewhere else, with nothing unwound
/// (`docs/wasm-engine.md` §7.5). Only a body given as machine code has any.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Redirect {
    /// The offset of the instruction that faults.
    pub from: u32,
    /// The offset execution continues at.
    pub to: u32,
}

/// The source location of a range of code, as its body recorded it: for a Wasm body the
/// offset of the instruction in the binary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Location {
    /// The offset of the first byte of the range.
    pub start: u32,
    /// The offset after its last byte.
    pub end: u32,
    /// The location.
    pub loc: u32,
}

/// A call of compiled code that has a handler: where the thread continues when an
/// exception reaches the frame that made the call (`docs/wasm-engine.md` §7.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Handler {
    /// The offset the call returns to, which is what the frame below it has as its return
    /// address.
    pub ret: u32,
    /// How far below the frame pointer of the function that made the call its stack
    /// pointer is while the handler runs.
    pub frame: u32,
    /// The offset of the handler.
    pub handler: u32,
}

/// Machine code, linked within itself.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Code {
    /// The bytes.
    pub text: Vec<u8>,
    /// Every trap site, sorted by offset.
    pub traps: Vec<TrapSite>,
    /// Every place that needs the address of a libcall.
    pub libcalls: Vec<LibcallSite>,
    /// The alignment the text has to be loaded at, a power of two.
    pub align: u32,
    /// Every redirection, sorted by the offset of the fault.
    pub redirects: Vec<Redirect>,
    /// Every source location that was recorded, sorted by offset.
    pub locations: Vec<Location>,
    /// Every call that has a handler, sorted by the offset it returns to.
    pub handlers: Vec<Handler>,
}

/// A compiled module.
#[derive(Clone, Debug)]
pub struct Artifact {
    /// What the module declares.
    pub desc: ModuleDesc,
    /// Where the parts of its instance context are.
    pub layout: InstanceLayout,
    /// The code of its functions.
    pub code: Code,
    /// The offset in the text of each function the module defines, in order.
    pub funcs: Vec<u32>,
}

/// Which of the two trampolines of a function type (`docs/wasm-engine.md` §3.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrampolineKind {
    /// What the host calls to run a compiled function:
    /// `fn(code, context, thread context, values) -> status` in the host's C convention.
    Entry,
    /// The code of a host function's record.
    Host,
}

/// Which code of an engine's own a trampoline is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrampolineOf {
    /// One of the two trampolines of a function type.
    Type(FuncType, TrampolineKind),
    /// What compiled code calls for the slow half of a safepoint
    /// (`docs/wasm-engine.md` §3.7).
    SafepointCall,
}

/// A trampoline: one of a function type, or the one of safepoints.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trampoline {
    /// Its code.
    pub code: Code,
    /// The offset of its first instruction.
    pub at: u32,
}

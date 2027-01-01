//! The Wasm engine against upstream Wasmtime (`docs/wasm-engine.md` §9.2).
//!
//! Bytes become a module of what the engine has ([`generate`]: WebAssembly 1.0, the small
//! proposals, `memory64`, tail calls, the atomic instructions, fixed-width 128-bit SIMD, and
//! exception handling), which is compiled, instantiated and called in `wasmos-wasm-engine`
//! ([`ours`]) and in Wasmtime as it is published ([`upstream`]). The two have to agree on
//! everything an embedder can see: whether the module compiles and instantiates, what each
//! call returns bit for bit, which trap it ends in or which exception it throws with which
//! values, and afterwards the memory, the tables and the globals.
//!
//! Of exception handling the engine has a part: a reference to an exception stays in the
//! function that caught it (`docs/wasm-engine.md` §2.3). A module that lets one out is
//! refused by this engine, by an error that says so, and taken by upstream. That is no
//! difference, and such inputs are counted ([`Compared::restricted`]).
//!
//! Where the two may differ without either being wrong is how deep a stack is. A call that
//! exhausts the stack in either ends the comparison of that module, because what the module
//! wrote on the way down differs too. A chain of tail calls exhausts it in neither.
//!
//! They differ in one more place, where upstream is not what the specification says
//! ([`same_outcome`]).

mod generate;
mod ours;
mod upstream;

pub(crate) use generate::{plan, Host, Plan};

/// A value, with a float as its bits and a reference as whether it is non-null.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Value {
    I32(i32),
    I64(i64),
    F32(u32),
    F64(u64),
    V128(u128),
    FuncRef(bool),
    ExternRef(bool),
}

/// A trap, by the specification's name for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Trap {
    Unreachable,
    MemoryOutOfBounds,
    IntegerDivideByZero,
    IntegerOverflow,
    InvalidConversionToInteger,
    UndefinedElement,
    UninitializedElement,
    IndirectCallTypeMismatch,
    StackExhausted,
    UnalignedAtomic,
    ExpectedSharedMemory,
    NullException,
}

/// How many traps there are.
const TRAPS: usize = 12;

/// How a call ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Returned(Vec<Value>),
    Trapped(Trap),
    /// Nothing caught an exception: which of the module's tags it has, by the tag's index
    /// in the module, and its values.
    Threw(usize, Vec<Value>),
}

/// How instantiation ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Instantiated {
    Yes,
    /// An active segment or the start function trapped.
    StartTrapped(Trap),
    /// The start function threw, with these values. There is no instance to ask which of
    /// its tags it was.
    StartThrew(Vec<Value>),
}

/// Why an engine did not take a module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    /// A reference to an exception leaves its function in it, which this engine does not
    /// have. Told by the kind of the error, not by its text.
    Restriction,
    Other(String),
}

/// Everything one engine did with a plan.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct Trace {
    /// Why the module was refused, if it was.
    pub(crate) refused: Option<Refused>,
    pub(crate) instantiated: Option<Instantiated>,
    pub(crate) calls: Vec<Outcome>,
    /// The bytes of the memory after the calls, if there is one.
    pub(crate) memory: Option<Vec<u8>>,
    /// For each exported table, whether each slot is non-null after the calls.
    pub(crate) tables: Vec<Vec<bool>>,
    /// The exported globals after the calls, in the plan's order.
    pub(crate) globals: Vec<Value>,
}

/// The value of the global both engines import as `host.k`.
pub(crate) const K: i64 = 0x0123_4567_89ab_cdef;

/// What a host function does, the same in both engines. `None` is a trap.
pub(crate) fn host(which: Host, args: &[Value]) -> Option<Vec<Value>> {
    match (which, args) {
        (Host::Add, [Value::I32(a), Value::I32(b)]) => Some(vec![Value::I32(a.wrapping_add(*b))]),
        (Host::Mix, [Value::I64(a), Value::F64(b)]) => Some(vec![Value::F64(a.cast_unsigned() ^ b)]),
        (Host::Fail, [Value::I32(a)]) if a & 1 == 0 => Some(Vec::new()),
        _ => None,
    }
}

/// What came of one input.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Compared {
    /// The bytes made a module.
    pub module: bool,
    /// Both engines instantiated it.
    pub instantiated: bool,
    /// Calls both engines made and agreed on.
    pub calls: usize,
    /// How many of those ended in a trap.
    pub traps: usize,
    /// The same by trap, in the order of the specification's list (`Trap`).
    pub by_trap: [usize; TRAPS],
    /// How many ended in an exception that nothing caught.
    pub exceptions: usize,
    /// The comparison ended at a call that exhausted the stack.
    pub stack_exhausted: bool,
    /// This engine refused the module because a reference to an exception leaves its
    /// function in it, and upstream took it. Nothing of it was run.
    pub restricted: bool,
}

fn differ<T: std::fmt::Debug>(what: &str, ours: &T, upstream: &T) -> String {
    format!("{what}: this engine {ours:?}, upstream {upstream:?}")
}

/// Whether a call ended the same way. A `memory.atomic.wait` or `notify` whose index and
/// offset together pass the end of what the index type holds, and are not aligned, is the
/// one place they may not: the specification tests the alignment of the sum before anything
/// else, and so does this engine, while upstream adds the two in the index type first and
/// says a sum that overflows is out of bounds. (For the atomic accesses upstream tests the
/// alignment first as well.) Either is a trap before anything is done, so the two are in
/// the same state after it. The comparison does not see which instruction trapped, so it
/// allows the pair of traps wherever it comes up.
fn same_outcome(ours: &Outcome, upstream: &Outcome) -> bool {
    let unaligned = Outcome::Trapped(Trap::UnalignedAtomic);
    let outside = Outcome::Trapped(Trap::MemoryOutOfBounds);
    ours == upstream || (*ours == unaligned && *upstream == outside)
}

fn compare(ours: &Trace, upstream: &Trace) -> Result<Compared, String> {
    let mut compared = Compared { module: true, ..Compared::default() };
    // The one refusal that is no difference: upstream has the whole of exception handling.
    if ours.refused == Some(Refused::Restriction) && upstream.refused.is_none() {
        compared.restricted = true;
        return Ok(compared);
    }
    // Otherwise the module is of what both engines have by construction: both have to
    // take it.
    if ours.refused.is_some() || upstream.refused.is_some() {
        return Err(differ("compiling", &ours.refused, &upstream.refused));
    }
    let exhausted = |how: &Option<Instantiated>| {
        *how == Some(Instantiated::StartTrapped(Trap::StackExhausted))
    };
    if exhausted(&ours.instantiated) || exhausted(&upstream.instantiated) {
        compared.stack_exhausted = true;
        return Ok(compared);
    }
    match (&ours.instantiated, &upstream.instantiated) {
        (Some(Instantiated::Yes), Some(Instantiated::Yes)) => compared.instantiated = true,
        (Some(a), Some(b)) if a == b => return Ok(compared),
        (a, b) => return Err(differ("instantiating", &a, &b)),
    }
    if ours.calls.len() != upstream.calls.len() {
        return Err(differ("the number of calls", &ours.calls.len(), &upstream.calls.len()));
    }
    for (index, (a, b)) in ours.calls.iter().zip(&upstream.calls).enumerate() {
        let exhausted = Outcome::Trapped(Trap::StackExhausted);
        if *a == exhausted || *b == exhausted {
            compared.stack_exhausted = true;
            return Ok(compared);
        }
        if !same_outcome(a, b) {
            return Err(differ(&format!("call {index}"), a, b));
        }
        compared.calls = compared.calls.saturating_add(1);
        match a {
            Outcome::Trapped(trap) => {
                compared.traps = compared.traps.saturating_add(1);
                if let Some(count) = compared.by_trap.get_mut(*trap as usize) {
                    *count = count.saturating_add(1);
                }
            }
            Outcome::Threw(..) => compared.exceptions = compared.exceptions.saturating_add(1),
            Outcome::Returned(_) => {}
        }
    }
    if ours.globals != upstream.globals {
        return Err(differ("the globals", &ours.globals, &upstream.globals));
    }
    if ours.tables != upstream.tables {
        return Err(differ("the tables", &ours.tables, &upstream.tables));
    }
    if ours.memory != upstream.memory {
        let sizes = (ours.memory.as_ref().map(Vec::len), upstream.memory.as_ref().map(Vec::len));
        let at = match (&ours.memory, &upstream.memory) {
            (Some(a), Some(b)) => a.iter().zip(b).position(|(a, b)| a != b),
            _ => None,
        };
        return Err(format!("the memory: sizes {sizes:?}, first difference at {at:?}"));
    }
    Ok(compared)
}

/// Runs one input through both engines. `Err` says how they differ.
pub fn compare_wasm_engines(data: &[u8]) -> Result<Compared, String> {
    compare_linked(data, false)
}

/// The same, with every call this engine makes between two functions through a veneer if
/// `force_veneers` says so.
fn compare_linked(data: &[u8], force_veneers: bool) -> Result<Compared, String> {
    let Some(plan) = plan(data) else { return Ok(Compared::default()) };
    let ours = ours::run(&plan, force_veneers).map_err(|why| format!("this engine: {why}"))?;
    // What this engine refuses for its restriction, upstream has only to take: there is
    // nothing here to compare a run of it with.
    let upstream = match ours.refused {
        Some(Refused::Restriction) => Ok(upstream::compile(&plan)),
        _ => upstream::run(&plan),
    };
    let upstream = upstream.map_err(|why| format!("upstream: {why}"))?;
    compare(&ours, &upstream).map_err(|why| format!("{why}\nmodule: {}", hex(&plan.wasm)))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The fuzz target: the two engines agree on what `data` makes.
pub fn fuzz_wasm_diff(data: &[u8]) {
    if let Err(why) = compare_wasm_engines(data) {
        crate::check(false, &why);
    }
}

#[cfg(test)]
mod exception_tests;
#[cfg(test)]
mod tests;

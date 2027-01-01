//! Where the host calls compiled code and compiled code calls the host
//! (`docs/wasm-engine.md` §3.5, §8).
//!
//! One function calls out: [`invoke`], through a type's entry trampoline. Two are called:
//! the shim of every host function, and the builtin for `memory.grow`. Each receives
//! addresses from compiled code and turns them back into what the runtime put there, which
//! is the `unsafe` of this file.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::Ordering;

use crate::context::Pair;
use crate::error::Error;
use crate::func::{FuncData, HostFunc};
use crate::instance::InstanceData;
use crate::thread::{Pending, ThreadState};
use crate::val::Slot;

/// An entry trampoline: `fn(code, context, thread context, values) -> status`.
type Entry = unsafe extern "C" fn(usize, usize, usize, *mut Slot) -> i32;

/// Runs a function of the store on the current stack, which is the thread's. The arguments
/// are in `slots` and the results are left there.
pub(crate) fn invoke(thread: &ThreadState, func: &FuncData, slots: &mut [Slot]) -> Result<(), Error> {
    let ty = &func.ty.ty;
    if slots.len() < ty.params().len().max(ty.results().len()) {
        return Err(Error::Internal("too few values for a call"));
    }
    if !thread.running() {
        // Compiled code compares the stack pointer with the thread's limit, which is only
        // meaningful on the thread's own stack.
        return Err(Error::Internal("a call from outside the thread's stack"));
    }
    let entry = thread.store().engine().trampolines(&func.ty)?.entry;
    // An entry inside a host function leaves the outer entry's frame as it found it.
    let outer = thread.entry();
    // SAFETY: `entry` is the address of the entry trampoline the engine published for this
    // function's type, whose code stays mapped for as long as the type's record, which
    // `func` holds. The compiler gave it exactly this signature in the C convention.
    let entry = unsafe { std::mem::transmute::<usize, Entry>(entry) };
    // SAFETY: `func.code` is code of the type the trampoline is for and `func.context` the
    // context that code runs with, both kept by the thread's store (`FuncData`). The thread
    // context is the start of `thread`. `slots` holds the arguments and has room for the
    // results, checked above. Compiled code cannot reach outside the store's memories
    // (`docs/wasm-engine.md` §3.4), and a trap comes back as the status.
    let status = unsafe { entry(func.code, func.context, thread.address(), slots.as_mut_ptr()) };
    thread.set_entry(outer);
    if status == 0 {
        Ok(())
    } else {
        Err(thread.take_trap())
    }
}

/// What a host function's record has for its host context's first word.
pub(crate) fn host_shim_address() -> usize {
    type Shim = extern "C" fn(*const HostFunc, *const ThreadState, *mut Slot) -> i32;
    host_shim as Shim as usize
}

/// What a host trampoline calls. Returns 0, or 1 when the host function did not return
/// normally; what it raised is then in the thread, and the trampoline traps.
extern "C" fn host_shim(host: *const HostFunc, thread: *const ThreadState, values: *mut Slot) -> i32 {
    // SAFETY: a host trampoline is the code of host functions' records only, and passes the
    // context word of the record it was called through: the address of the `HostFunc`
    // (`Func::new`), which the store keeps for as long as any code of the store can run.
    let host = unsafe { &*host };
    // SAFETY: compiled code passes on the thread context it was entered with, which
    // `invoke` made from a `&ThreadState` that outlives the call; `ThreadState` starts with
    // the context (`#[repr(C)]`).
    let thread = unsafe { &*thread };
    // SAFETY: the host trampoline of this function's type passes the address of a stack
    // slot of `max(params, results, 1)` values, aligned to 16 bytes, that nothing else
    // refers to until the shim returns.
    let slots = unsafe { std::slice::from_raw_parts_mut(values, host.slots()) };
    // A panic cannot unwind through compiled code, which has no unwind tables. It is
    // carried past it as a trap and continues where the thread was entered.
    match catch_unwind(AssertUnwindSafe(|| host.invoke(thread, slots))) {
        Ok(Ok(())) => 0,
        Ok(Err(error)) => {
            thread.fail(Pending::Error(error));
            1
        }
        Err(panic) => {
            thread.fail(Pending::Panic(panic));
            1
        }
    }
}

/// The table of builtins that every instance context points at, in the order of
/// `layout::builtin`.
#[repr(C)]
pub(crate) struct Builtins {
    memory_grow: extern "C" fn(*const Pair, *const ThreadState, u32, u64) -> u64,
}

static BUILTINS: Builtins = Builtins { memory_grow };

/// The address of the table of builtins.
pub(crate) fn builtins_address() -> usize {
    (&raw const BUILTINS) as usize
}

/// `memory.grow`: the size before in pages, or all ones.
extern "C" fn memory_grow(
    context: *const Pair,
    _thread: *const ThreadState,
    memory: u32,
    delta: u64,
) -> u64 {
    // SAFETY: compiled code passes the instance context it runs with, which starts with
    // the two words of the header and is kept by the store while its code runs.
    let header = unsafe { &*context };
    let [_, owner] = &header.0;
    let owner = owner.load(Ordering::Acquire) as usize as *const InstanceData;
    // SAFETY: instantiation wrote the address of the `InstanceData` that owns the context
    // into this word (`layout::instance::RESERVED`) before any code of the instance ran,
    // and the store keeps that instance until the store is dropped.
    let instance = unsafe { &*owner };
    instance.grow_memory(memory, delta)
}

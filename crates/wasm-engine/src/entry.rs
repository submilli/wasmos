//! Where the host calls compiled code and compiled code calls the host
//! (`docs/wasm-engine.md` §3.5, §8).
//!
//! One function calls out: [`invoke`], through a type's entry trampoline. Compiled code calls
//! back into the shim of every host function and the runtime builtins (`layout::builtin`).
//! Each receives addresses from compiled code and turns them back into what the runtime put
//! there, which is the `unsafe` of this file. Two of them can leave without returning, to
//! the handler of an exception ([`land`]).

use std::mem::offset_of;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::Ordering;

use wasmos_wasm_compile::layout::builtin;
use wasmos_wasm_compile::TrampolineKind;

use crate::context::Pair;
use crate::error::Error;
use crate::func::{FuncData, HostFunc};
use crate::instance::InstanceData;
use crate::stack;
use crate::thread_state::{Pending, ThreadState};
use crate::unwind::Landing;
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
    let entry = thread.store().engine().trampoline(&func.ty, TrampolineKind::Entry)?;
    // An entry inside a host function is one more inside the others, up to the limit.
    thread.enter()?;
    // It leaves the outer entry's frame as it found it.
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
    // Before the outer entry's words are put back: it frees by this entry's.
    thread.returned();
    thread.set_entry(outer);
    thread.leave();
    if status == 0 {
        Ok(())
    } else {
        Err(thread.take_trap())
    }
}

/// Continues the thread in the handler at `to`, which the walk of the thread's own frames
/// found (`unwind.rs`). The caller's frame and every frame of compiled code between it and
/// the handler's are left as they are.
///
/// # Safety
///
/// The caller is a function compiled code called on the thread's stack, `to` is what
/// [`ThreadState::unwind`] or [`ThreadState::raise`] answered for that thread just now,
/// and the caller holds nothing that has to be dropped or unlocked.
unsafe fn land(to: Landing) -> ! {
    // SAFETY: `to` names a handler the engine's tables have for a return address found on
    // this stack, or the entry trampoline the thread was entered through, each with the
    // stack and frame pointers of its own frame, which is above the caller's (the walk
    // only goes up). Compiled code keeps nothing in a register across a call that has a
    // handler, and the caller holds nothing, which is its contract.
    unsafe { stack::jump(to.pc, to.sp, to.fp, to.payload) }
}

/// What a host function's record has for its host context's first word.
pub(crate) fn host_shim_address() -> usize {
    type Shim = extern "C" fn(*const HostFunc, *const ThreadState, *mut Slot, usize) -> i32;
    host_shim as Shim as usize
}

/// What a host trampoline calls, with the frame pointer of the trampoline. Returns 0, or 1
/// when the host function raised a trap; the trap is then in the thread, and the trampoline
/// traps. For anything else a host function raises it does not return: with an exception
/// the thread continues in the handler of whoever called the host function, and with an
/// error or a panic in the entry trampoline it was entered through.
extern "C" fn host_shim(
    host: *const HostFunc,
    thread: *const ThreadState,
    values: *mut Slot,
    fp: usize,
) -> i32 {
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
    let failed = match catch_unwind(AssertUnwindSafe(|| host.invoke(thread, slots, fp))) {
        Ok(Ok(())) => return 0,
        // The host function throws, or passes on what the code it called threw.
        Ok(Err(Error::Exception(exception))) => match thread.raise(&exception, fp) {
            Ok(to) => {
                drop(exception);
                // SAFETY: compiled code called this function on the thread's stack, `to`
                // is what `raise` just answered for `fp`, the frame of the trampoline
                // that called, and nothing is alive here but references and `to`.
                unsafe { land(to) }
            }
            Err(error) => Pending::Error(error),
        },
        Ok(Err(error)) => Pending::Error(error),
        Err(panic) => Pending::Panic(panic),
    };
    // What is not a trap needs nothing of where it happened, so the thread goes straight to
    // where it was entered; a trap gets there through a fault in the trampoline, which
    // records it.
    match thread.failed(failed) {
        // SAFETY: compiled code called this function on the thread's stack, `to` is the
        // entry trampoline `failed` just answered for this thread, and nothing is alive
        // here but references and `to`: what the host function raised is in the thread.
        Ok(to) => unsafe { land(to) },
        Err(failed) => thread.fail(failed),
    }
    1
}

/// The table of builtins that every instance context points at, in the order of
/// `layout::builtin`.
#[repr(C)]
pub(crate) struct Builtins {
    memory_grow: extern "C" fn(*const Pair, *const ThreadState, u32, u64) -> u64,
    memory_copy: extern "C" fn(*const Pair, *const ThreadState, u32, u32, u64, u64, u64) -> i32,
    memory_fill: extern "C" fn(*const Pair, *const ThreadState, u32, u64, u32, u64) -> i32,
    memory_init: extern "C" fn(*const Pair, *const ThreadState, u32, u32, u64, u32, u32) -> i32,
    data_drop: extern "C" fn(*const Pair, *const ThreadState, u32),
    table_grow: extern "C" fn(*const Pair, *const ThreadState, u32, u64, u64) -> u64,
    table_fill: extern "C" fn(*const Pair, *const ThreadState, u32, u64, u64, u64) -> i32,
    table_copy: extern "C" fn(*const Pair, *const ThreadState, u32, u32, u64, u64, u64) -> i32,
    table_init: extern "C" fn(*const Pair, *const ThreadState, u32, u32, u64, u32, u32) -> i32,
    elem_drop: extern "C" fn(*const Pair, *const ThreadState, u32),
    safepoint: extern "C" fn(*const Pair, *const ThreadState, i32) -> i32,
    exception_new: extern "C" fn(*const Pair, *const ThreadState, u64, usize) -> usize,
    exception_hold: extern "C" fn(*const Pair, *const ThreadState, usize, usize, usize, i32),
    exception_unwind: extern "C" fn(*const Pair, *const ThreadState, usize, usize),
    table_element: extern "C" fn(*const Pair, *const ThreadState, u32, u64) -> u64,
}

const _: () = assert!(size_of::<Builtins>() == builtin::COUNT * size_of::<usize>());
const _: () = assert!(offset_of!(Builtins, memory_grow) == builtin::MEMORY_GROW as usize * 8);
const _: () = assert!(offset_of!(Builtins, memory_copy) == builtin::MEMORY_COPY as usize * 8);
const _: () = assert!(offset_of!(Builtins, memory_fill) == builtin::MEMORY_FILL as usize * 8);
const _: () = assert!(offset_of!(Builtins, memory_init) == builtin::MEMORY_INIT as usize * 8);
const _: () = assert!(offset_of!(Builtins, data_drop) == builtin::DATA_DROP as usize * 8);
const _: () = assert!(offset_of!(Builtins, table_grow) == builtin::TABLE_GROW as usize * 8);
const _: () = assert!(offset_of!(Builtins, table_fill) == builtin::TABLE_FILL as usize * 8);
const _: () = assert!(offset_of!(Builtins, table_copy) == builtin::TABLE_COPY as usize * 8);
const _: () = assert!(offset_of!(Builtins, table_init) == builtin::TABLE_INIT as usize * 8);
const _: () = assert!(offset_of!(Builtins, elem_drop) == builtin::ELEM_DROP as usize * 8);
const _: () = assert!(offset_of!(Builtins, safepoint) == builtin::SAFEPOINT as usize * 8);
const _: () = assert!(offset_of!(Builtins, exception_new) == builtin::EXCEPTION_NEW as usize * 8);
const _: () = assert!(offset_of!(Builtins, exception_hold) == builtin::EXCEPTION_HOLD as usize * 8);
const _: () =
    assert!(offset_of!(Builtins, exception_unwind) == builtin::EXCEPTION_UNWIND as usize * 8);
const _: () = assert!(offset_of!(Builtins, table_element) == builtin::TABLE_ELEMENT as usize * 8);

static BUILTINS: Builtins = Builtins {
    memory_grow,
    memory_copy,
    memory_fill,
    memory_init,
    data_drop,
    table_grow,
    table_fill,
    table_copy,
    table_init,
    elem_drop,
    safepoint,
    exception_new,
    exception_hold,
    exception_unwind,
    table_element,
};

/// The address of the table of builtins.
pub(crate) fn builtins_address() -> usize {
    (&raw const BUILTINS) as usize
}

/// Recovers the owning `InstanceData` from the instance context header passed by compiled
/// code.
///
/// # Safety
///
/// `context` must be the instance context of a live instance in the running store, whose
/// `layout::instance::RESERVED` word holds the address of its `InstanceData`.
unsafe fn instance_of<'a>(context: *const Pair) -> &'a InstanceData {
    // SAFETY: caller guarantees `context` points to the live instance context header.
    let header = unsafe { &*context };
    let [_, owner] = &header.0;
    let owner = owner.load(Ordering::Acquire) as usize as *const InstanceData;
    // SAFETY: instantiation wrote the address of the owning `InstanceData` into
    // `layout::instance::RESERVED` before any code of the instance ran, and the store keeps
    // it alive while any code of the store runs.
    unsafe { &*owner }
}

fn status(ok: bool) -> i32 {
    if ok {
        0
    } else {
        1
    }
}

extern "C" fn memory_grow(
    context: *const Pair,
    _thread: *const ThreadState,
    memory: u32,
    delta: u64,
) -> u64 {
    // SAFETY: compiled code passes its live instance context.
    unsafe { instance_of(context) }.grow_memory(memory, delta)
}

extern "C" fn memory_copy(
    context: *const Pair,
    _thread: *const ThreadState,
    dst_mem: u32,
    src_mem: u32,
    dst: u64,
    src: u64,
    len: u64,
) -> i32 {
    // SAFETY: compiled code passes its live instance context.
    status(unsafe { instance_of(context) }.copy_memory(dst_mem, src_mem, dst, src, len))
}

extern "C" fn memory_fill(
    context: *const Pair,
    _thread: *const ThreadState,
    mem: u32,
    dst: u64,
    val: u32,
    len: u64,
) -> i32 {
    // SAFETY: compiled code passes its live instance context.
    status(unsafe { instance_of(context) }.fill_memory(mem, dst, val, len))
}

extern "C" fn memory_init(
    context: *const Pair,
    _thread: *const ThreadState,
    mem: u32,
    seg: u32,
    dst: u64,
    src: u32,
    len: u32,
) -> i32 {
    // SAFETY: compiled code passes its live instance context.
    status(unsafe { instance_of(context) }.init_memory(mem, seg, dst, src, len))
}

extern "C" fn data_drop(context: *const Pair, _thread: *const ThreadState, seg: u32) {
    // SAFETY: compiled code passes its live instance context.
    unsafe { instance_of(context) }.drop_data(seg);
}

extern "C" fn table_grow(
    context: *const Pair,
    _thread: *const ThreadState,
    table: u32,
    delta: u64,
    init: u64,
) -> u64 {
    // SAFETY: compiled code passes its live instance context.
    unsafe { instance_of(context) }.grow_table(table, delta, init)
}

extern "C" fn table_element(context: *const Pair, _thread: *const ThreadState, table: u32, index: u64) -> u64 {
    // SAFETY: compiled code passes its live instance context.
    unsafe { instance_of(context) }.apply_to(table, index)
}

extern "C" fn table_fill(
    context: *const Pair,
    _thread: *const ThreadState,
    table: u32,
    dst: u64,
    val: u64,
    len: u64,
) -> i32 {
    // SAFETY: compiled code passes its live instance context.
    status(unsafe { instance_of(context) }.fill_table(table, dst, val, len))
}

extern "C" fn table_copy(
    context: *const Pair,
    _thread: *const ThreadState,
    dst_table: u32,
    src_table: u32,
    dst: u64,
    src: u64,
    len: u64,
) -> i32 {
    // SAFETY: compiled code passes its live instance context.
    status(unsafe { instance_of(context) }.copy_table(dst_table, src_table, dst, src, len))
}

extern "C" fn table_init(
    context: *const Pair,
    _thread: *const ThreadState,
    table: u32,
    seg: u32,
    dst: u64,
    src: u32,
    len: u32,
) -> i32 {
    // SAFETY: compiled code passes its live instance context.
    status(unsafe { instance_of(context) }.init_table(table, seg, dst, src, len))
}

extern "C" fn elem_drop(context: *const Pair, _thread: *const ThreadState, seg: u32) {
    // SAFETY: compiled code passes its live instance context.
    unsafe { instance_of(context) }.drop_elem(seg);
}

/// The slow half of a safepoint (`docs/wasm-engine.md` §3.7). The thread may switch off
/// its stack in here and come back on another host thread.
extern "C" fn safepoint(_context: *const Pair, thread: *const ThreadState, can_poll: i32) -> i32 {
    // SAFETY: compiled code passes on the thread context it was entered with, which
    // `invoke` made from a `&ThreadState` that outlives the call; `ThreadState` starts with
    // the context (`#[repr(C)]`).
    let thread = unsafe { &*thread };
    thread.at_safepoint(can_poll != 0)
}

/// `throw`, up to where the exception exists (`docs/wasm-engine.md` §7.6).
extern "C" fn exception_new(
    _context: *const Pair,
    thread: *const ThreadState,
    tag: u64,
    fp: usize,
) -> usize {
    // SAFETY: compiled code passes on the thread context it was entered with, which
    // `invoke` made from a `&ThreadState` that outlives the call; `ThreadState` starts with
    // the context (`#[repr(C)]`).
    let thread = unsafe { &*thread };
    thread.exception_new(tag, fp)
}

/// A clause of a `try_table` gave the frame at `fp` a reference to an exception.
extern "C" fn exception_hold(
    _context: *const Pair,
    thread: *const ThreadState,
    exception: usize,
    fp: usize,
    roots: usize,
    count: i32,
) {
    // SAFETY: compiled code passes on the thread context it was entered with, which
    // `invoke` made from a `&ThreadState` that outlives the call; `ThreadState` starts with
    // the context (`#[repr(C)]`).
    let thread = unsafe { &*thread };
    thread.exception_hold(exception, fp, roots, count);
}

/// An exception leaves the frame at `fp`. Returns only if the engine found no way on,
/// which is then in the thread, and the caller traps.
extern "C" fn exception_unwind(
    _context: *const Pair,
    thread: *const ThreadState,
    exception: usize,
    fp: usize,
) {
    // SAFETY: compiled code passes on the thread context it was entered with, which
    // `invoke` made from a `&ThreadState` that outlives the call; `ThreadState` starts with
    // the context (`#[repr(C)]`).
    let thread = unsafe { &*thread };
    if let Some(to) = thread.unwind(exception, fp) {
        // SAFETY: compiled code called this function on the thread's stack, `to` is what
        // `unwind` just answered for `fp`, the frame of the function that called, and
        // nothing is alive here but a reference and `to`.
        unsafe { land(to) }
    }
}

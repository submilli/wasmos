//! Helpers for nested calls from dynamic code to WebAssembly functions (`docs/abi.md` §12.3).

#![forbid(unsafe_code)]

use wasmtime::{Caller, Extern, Func, Global, Ref, Table, Val};

use crate::fault::HostTrap;
use crate::os::Os;
use crate::state::StoreData;

/// The table a statically linked module exports (`docs/abi.md` §2.5). A position-independent
/// module imports its table, so its gate imports are bound with the table instead.
const TABLE_EXPORT: &str = "__indirect_function_table";

/// The function in slot `index` of the caller's function table, if the slot holds one.
pub(super) fn table_entry(caller: &mut Caller<'_, StoreData>, table: Option<Table>, index: u64) -> Option<Func> {
    let table = table.or_else(|| match caller.get_export(TABLE_EXPORT) {
        Some(Extern::Table(table)) => Some(table),
        _ => None,
    })?;
    match table.get(&mut *caller, index) {
        Some(Ref::Func(func)) => func,
        _ => None,
    }
}

/// The `__stack_pointer` of a thread while a function runs below dynamic code. WebAssembly
/// code and dynamic code share one C stack: the callee's frames go below the code's own, and
/// the caller of the dynamic code gets its `__stack_pointer` back unchanged.
pub(super) struct Below {
    global: Global,
    /// What the WebAssembly caller of the dynamic code left in the global.
    pub(super) callers: u64,
}

impl Below {
    fn global(os: &Os, tid: i32) -> wasmtime::Result<Global> {
        let lost = || HostTrap::KernelBug(format!("thread {tid} has no __stack_pointer"));
        Ok(os.thread_stack_pointer(tid).ok_or_else(lost)?)
    }

    /// Moves `__stack_pointer` to `sp` rounded down to 16, for code whose stack pointer is `sp`.
    pub(super) fn enter(caller: &mut Caller<'_, StoreData>, os: &Os, tid: i32, sp: u64) -> wasmtime::Result<Self> {
        let global = Self::global(os, tid)?;
        let callers = global.get(&mut *caller).i64().map(i64::cast_unsigned);
        let callers =
            callers.ok_or_else(|| HostTrap::KernelBug(format!("__stack_pointer of thread {tid} is no i64")))?;
        global.set(&mut *caller, Val::I64((sp & !15).cast_signed()))?;
        Ok(Self { global, callers })
    }

    /// The same for a call that is made again while its thread rewinds. Nothing touches
    /// `__stack_pointer` between a `fork` and its return: it is what it was at the call of
    /// `fork`, far below `sp`, and stays so. `callers` comes from the saved hart.
    pub(super) fn again(os: &Os, tid: i32, callers: u64) -> wasmtime::Result<Self> {
        Ok(Self { global: Self::global(os, tid)?, callers })
    }

    /// Gives the caller of the dynamic code its `__stack_pointer` back.
    pub(super) fn leave(self, caller: &mut Caller<'_, StoreData>) -> wasmtime::Result<()> {
        self.global.set(&mut *caller, Val::I64(self.callers.cast_signed()))
    }
}

/// Calls `func` as a nested entry into WebAssembly on the same fiber, for dynamic code whose
/// stack pointer is `sp`, with `__stack_pointer` below that stack for the duration ([`Below`]).
///
/// The global is put back on an error too. The error may be an exception on its way to a
/// `try_table` above the code, and that function is then entered with the value it had.
pub(super) fn call_below(
    caller: &mut Caller<'_, StoreData>,
    os: &Os,
    tid: i32,
    sp: u64,
    func: Func,
    args: &[Val],
    results: &mut [Val],
) -> wasmtime::Result<()> {
    let below = Below::enter(caller, os, tid, sp)?;
    let outcome = func.call_on_fiber(&mut *caller, args, results);
    below.leave(caller)?;
    outcome
}

//! Calls from RV64 code to WebAssembly functions (`docs/abi.md` §12.3, `docs/arch.md` §8.5).
//!
//! RV64 code calls a function-table entry by jumping to its index, which is below `DYN_BASE`.
//! The interpreter stops there, and this file makes the call: the arguments come out of the
//! registers and the stack according to the function's own type, the function runs as a
//! nested entry into WebAssembly, and the code continues at the address in `ra` with the
//! result in `a0` or `fa0`, as if the function had executed `ret`.
//!
//! A function that forks comes back with its thread unwinding (`docs/arch.md` §8.7). The call
//! is then not over: [`call`] says so, the hart is saved, and the same call is made again when
//! the thread rewinds.

#![forbid(unsafe_code)]

use wasmos_abi::DYN_BASE;
use wasmos_kernel::signal::{SIGILL, SIGSEGV};
use wasmos_rv64::{Bus, Cpu};
use wasmtime::{Caller, Extern, Func, Global, Ref, Table, Val};

use super::bridge::{RA, SP, Signature};
use super::bus::GuestBus;
use super::fork::{self, Exit};
use super::record::Pending;
use super::{Task, bits_of, fault, proc_mem, scalars, val_of};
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

/// The `__stack_pointer` of a thread while a function runs below RV64 code. WebAssembly code
/// and RV64 code share one C stack: the callee's frames go below the code's own, and the
/// caller of the RV64 code gets its `__stack_pointer` back unchanged.
pub(super) struct Below {
    global: Global,
    /// What the WebAssembly caller of the RV64 code left in the global.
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

    /// Gives the caller of the RV64 code its `__stack_pointer` back.
    pub(super) fn leave(self, caller: &mut Caller<'_, StoreData>) -> wasmtime::Result<()> {
        self.global.set(&mut *caller, Val::I64(self.callers.cast_signed()))
    }
}

/// Calls `func` as a nested entry into WebAssembly on the same fiber, for RV64 code whose stack
/// pointer is `sp`, with `__stack_pointer` below that stack for the duration ([`Below`]).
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

/// Where `ret` goes with `ra` in the register: RISC-V clears the low bit of an address, and a
/// value below `DYN_BASE` is not one (`docs/abi.md` §12.3).
const fn return_target(ra: u64) -> u64 {
    if ra >= DYN_BASE { ra & !1 } else { ra }
}

/// Calls table entry `index` for the hart `cpu`, which jumped to it, and leaves the hart as
/// the callee's `ret` would: at the address in `ra`, with the result in its register.
///
/// `sp` and the callee-saved registers are what they were, because nothing here writes them.
/// A trap in the callee, its process ending, or an exception it does not catch comes back as
/// the error, after `__stack_pointer` is the caller's again.
///
/// A callee that comes back with its thread unwinding has not returned: the hart is left as
/// it was, and the answer is the call to make again, with `again` what [`Pending::Call`] then
/// holds. `__stack_pointer` is left alone too, as every unwinding function leaves it.
pub(super) fn call(
    caller: &mut Caller<'_, StoreData>,
    os: &Os,
    task: Task,
    table: Option<Table>,
    cpu: &mut Cpu,
    index: u64,
    again: Option<u64>,
) -> wasmtime::Result<Exit> {
    let Task { pid, tid, .. } = task;
    let ra = cpu.x(RA);
    let Some(func) = table_entry(caller, table, index) else {
        let what = format!("call of table entry {index}, which holds no function; return address {ra:#x}");
        return Err(fault(SIGSEGV, Some(index), what).into());
    };
    let Some(sig) = scalars(&func.ty(&*caller)).map(|(params, result)| Signature::new(&params, result))
    else {
        let what = format!("call of table entry {index}, whose signature has no bridge; return address {ra:#x}");
        return Err(fault(SIGILL, None, what).into());
    };

    let sp = cpu.x(SP);
    let mut stack = vec![0_u8; sig.stack_len()];
    if !stack.is_empty() {
        let mut bus = GuestBus::new(proc_mem(caller, os, pid)?, &*os.clock);
        bus.load(sp, &mut stack).map_err(|refused| {
            let what = format!("no stack at {:#x} with the parameters of table entry {index}", refused.addr);
            fault(SIGSEGV, Some(refused.addr), what)
        })?;
    }
    let args: Vec<Val> = sig
        .params()
        .zip(sig.arguments(cpu, &stack))
        .map(|(scalar, bits)| val_of(scalar, bits))
        .collect();
    let mut results: Vec<Val> = sig.result().map(|scalar| val_of(scalar, 0)).into_iter().collect();

    // The arguments of a call made again are the original ones here, because the hart and its
    // stack are. The callee does not look: it takes its parameters from its own frame.
    let below = match again {
        Some(callers) => Below::again(os, tid, callers)?,
        None => Below::enter(caller, os, tid, sp)?,
    };
    let outcome = func.call_on_fiber(&mut *caller, &args, &mut results);
    if outcome.is_ok() && fork::unwinding(caller, os, task)? {
        return Ok(Exit::Unwinding(Pending::Call { index, callers: below.callers }));
    }
    below.leave(caller)?;
    outcome?;

    if let Some(result) = results.first() {
        sig.set_result(cpu, bits_of(result));
    }
    cpu.set_pc(return_target(ra));
    Ok(Exit::Done)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_return_address_loses_its_low_bit_and_a_table_index_does_not() {
        assert_eq!(return_target(DYN_BASE + 0x101), DYN_BASE + 0x100);
        assert_eq!(return_target(DYN_BASE), DYN_BASE);
        // The sentinel, and an odd table index: a tail call returns to whatever `ra` names.
        assert_eq!(return_target(1), 1);
        assert_eq!(return_target(DYN_BASE - 1), DYN_BASE - 1);
    }
}

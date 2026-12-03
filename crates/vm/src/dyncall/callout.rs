//! Calls from RV64 code to WebAssembly functions (`docs/abi.md` §12.3, `docs/arch.md` §8.5).
//!
//! RV64 code calls a function-table entry by jumping to its index, which is below `DYN_BASE`.
//! The interpreter stops there, and this file makes the call: the arguments come out of the
//! registers and the stack according to the function's own type, the function runs as a
//! nested entry into WebAssembly, and the code continues at the address in `ra` with the
//! result in `a0` or `fa0`, as if the function had executed `ret`.

#![forbid(unsafe_code)]

use wasmos_abi::DYN_BASE;
use wasmos_kernel::signal::{SIGILL, SIGSEGV};
use wasmos_rv64::{Bus, Cpu};
use wasmtime::{Caller, Extern, Func, Ref, Table, Val};

use super::bridge::{RA, SP, Signature};
use super::bus::GuestBus;
use super::{bits_of, fault, proc_mem, scalars, val_of};
use crate::fault::HostTrap;
use crate::os::Os;
use crate::state::StoreData;

/// The table a statically linked module exports (`docs/abi.md` §2.5). A position-independent
/// module imports its table, so its gate imports are bound with the table instead.
const TABLE_EXPORT: &str = "__indirect_function_table";

/// The function in slot `index` of the caller's function table, if the slot holds one.
fn table_entry(caller: &mut Caller<'_, StoreData>, table: Option<Table>, index: u64) -> Option<Func> {
    let table = table.or_else(|| match caller.get_export(TABLE_EXPORT) {
        Some(Extern::Table(table)) => Some(table),
        _ => None,
    })?;
    match table.get(&mut *caller, index) {
        Some(Ref::Func(func)) => func,
        _ => None,
    }
}

/// Calls `func` as a nested entry into WebAssembly on the same fiber, for RV64 code whose stack
/// pointer is `sp`. WebAssembly code and RV64 code share one C stack: the callee's frames go
/// below the code's own, at `sp` rounded down to 16, and the caller of the RV64 code gets its
/// `__stack_pointer` back unchanged.
pub(super) fn call_below(
    caller: &mut Caller<'_, StoreData>,
    os: &Os,
    tid: i32,
    sp: u64,
    func: Func,
    args: &[Val],
    results: &mut [Val],
) -> wasmtime::Result<()> {
    let stack_pointer = os
        .thread_stack_pointer(tid)
        .ok_or_else(|| HostTrap::KernelBug(format!("thread {tid} has no __stack_pointer")))?;
    let callers = stack_pointer.get(&mut *caller);
    stack_pointer.set(&mut *caller, Val::I64((sp & !15).cast_signed()))?;
    let outcome = func.call_on_fiber(&mut *caller, args, results);
    stack_pointer.set(&mut *caller, callers)?;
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
/// A trap in the callee, or its process ending, comes back as the error.
pub(super) fn call(
    caller: &mut Caller<'_, StoreData>,
    os: &Os,
    (pid, tid): (i32, i32),
    table: Option<Table>,
    cpu: &mut Cpu,
    index: u64,
) -> wasmtime::Result<()> {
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

    call_below(caller, os, tid, sp, func, &args, &mut results)?;

    if let Some(result) = results.first() {
        sig.set_result(cpu, bits_of(result));
    }
    cpu.set_pc(return_target(ra));
    Ok(())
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

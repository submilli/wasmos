//! Calls from AArch64 code to WebAssembly functions (`docs/abi.md` §12.9).
//!
//! AArch64 code calls a function-table entry by branching to its index, which is below
//! `DYN_BASE`. The interpreter stops there, and this file makes the call: the arguments come
//! out of the registers and the stack according to the function's own type, the function
//! runs as a nested entry into WebAssembly, and the code continues at the address in the
//! link register with the result in `x0` or `v0`, as if the function had executed `ret`.
//!
//! A function that forks comes back with its thread unwinding (`docs/arch.md` §8.7). The call
//! is then not over: [`call`] says so, the hart is saved, and the same call is made again when
//! the thread rewinds.

#![forbid(unsafe_code)]

use wasmos_aarch64::decode::{LR, SP};
use wasmos_aarch64::{Bus, Cpu};
use wasmos_kernel::signal::{SIGILL, SIGSEGV};
use wasmtime::{Caller, Table, Val};

use super::super::bus::GuestBus;
use super::super::callout::{Below, table_entry};
use super::super::fork::{Exit, unwinding};
use super::super::record::Pending;
use super::super::{Task, bits_of, proc_mem, scalars, val_of};
use super::bridge::Signature;
use super::fault;
use crate::os::Os;
use crate::state::StoreData;

/// Calls table entry `index` for the hart `cpu`, which branched to it, and leaves the hart as
/// the callee's `ret` would: at the address in `x30`, with the result in its register.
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
    let lr = cpu.x(LR);
    let Some(func) = table_entry(caller, table, index) else {
        let what = format!("call of table entry {index}, which holds no function; return address {lr:#x}");
        return Err(fault(SIGSEGV, Some(index), what).into());
    };
    let Some(sig) = scalars(&func.ty(&*caller)).map(|(params, result)| Signature::new(&params, result)) else {
        let what = format!("call of table entry {index}, whose signature has no bridge; return address {lr:#x}");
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
    let args: Vec<Val> =
        sig.params().zip(sig.arguments(cpu, &stack)).map(|(scalar, bits)| val_of(scalar, bits)).collect();
    let mut results: Vec<Val> = sig.result().map(|scalar| val_of(scalar, 0)).into_iter().collect();

    // The arguments of a call made again are the original ones here, because the hart and its
    // stack are. The callee does not look: it takes its parameters from its own frame.
    let below = match again {
        Some(callers) => Below::again(os, tid, callers)?,
        None => Below::enter(caller, os, tid, sp)?,
    };
    let outcome = func.call_on_fiber(&mut *caller, &args, &mut results);
    if outcome.is_ok() && unwinding(caller, os, task)? {
        return Ok(Exit::Unwinding(Pending::Call { index, callers: below.callers }));
    }
    below.leave(caller)?;
    outcome?;

    if let Some(result) = results.first() {
        sig.set_result(cpu, bits_of(result));
    }
    cpu.set_pc(lr);
    Ok(Exit::Done)
}

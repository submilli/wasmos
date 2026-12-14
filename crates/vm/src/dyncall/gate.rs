//! The gate import: `submilli.dyncall_<sig>` (`docs/abi.md` §12.1, §12.9).
//!
//! A gate sends a call whose target is at or above `DYN_BASE` here. The code there is in the
//! instruction set its process said it generates, RV64 unless it said otherwise, and the
//! call runs in that one's interpreter: `dyncall` for RV64 code, `dyncall::a64` for AArch64
//! code. The two share nothing of a call but what is here: the count of interpreter frames
//! the kernel keeps for the thread, and what the process is told the code did.

#![forbid(unsafe_code)]

use wasmos_kernel::dyncall_counts::DyncallCounts;
use wasmos_kernel::mm::CodeArch;
use wasmos_kernel::signal::{SIGILL, SIGSEGV};
use wasmtime::{Caller, Func, FuncType, Store, Table, Val};

use super::bridge::{Scalar, Signature};
use super::{Task, a64, bits_of, enter, fault, fork, scalars, val_of};
use crate::dyn_code::{a64_tier_of_mut, tier_of_mut};
use crate::fault::HostTrap;
use crate::linker::lock_caller_kernel;
use crate::os::Os;
use crate::process_vm::MAX_HOST_TO_WASM_ENTRY_DEPTH;
use crate::state::{StoreData, caller_task};

/// What a gate bridges: its signature under the convention of each instruction set.
#[derive(Debug, PartialEq, Eq)]
struct Gate {
    rv64: Signature,
    a64: a64::Signature,
}

/// The gate an import of type `ty` is: its parameters without the target, which is the last
/// one, and its result. `None` if the bridge cannot carry it.
fn gate_of(ty: &FuncType) -> Option<Gate> {
    let (mut params, result) = scalars(ty)?;
    if params.pop()? != Scalar::I64 {
        return None;
    }
    Some(Gate { rv64: Signature::new(&params, result), a64: a64::Signature::new(&params, result) })
}

/// The function a `submilli.dyncall_<sig>` import of type `ty` resolves to. The type decides
/// the bridge, not the name. An import whose type has no bridge ends the process with
/// `SIGILL` when called; `postlink` writes no such import.
///
/// `table` is the function table the code called through this import calls out to. A module
/// that imports its table is bound with it; `None` is the table the calling module exports.
pub(crate) fn bind(store: &mut Store<StoreData>, ty: FuncType, table: Option<Table>) -> Func {
    match gate_of(&ty) {
        Some(gate) => {
            Func::new(store, ty, move |mut caller, args, results| call(&mut caller, &gate, table, args, results))
        }
        None => Func::new(store, ty, |_caller, _args, _results| Err(HostTrap::FaultSignal(SIGILL).into())),
    }
}

/// Runs the call in the interpreter of the instruction set the code is in, and returns the
/// bits of its result, if it has one and the thread is not unwinding.
///
/// That is the one the process generates, `arch`. A thread that rewinds goes on with the
/// frame it left instead, whichever instruction set that was in: the record on top of its
/// frame buffer says.
#[allow(clippy::too_many_arguments)]
fn run(
    caller: &mut Caller<'_, StoreData>,
    os: &Os,
    task: Task,
    gate: &Gate,
    arch: CodeArch,
    table: Option<Table>,
    args: &[u64],
    target: u64,
    counts: &mut DyncallCounts,
) -> wasmtime::Result<Option<u64>> {
    let a64 = if fork::rewinding(caller, os, task)? {
        a64::resumes(caller, os, task)?
    } else {
        arch == CodeArch::Aarch64
    };
    if a64 {
        return a64::enter(caller, os, task, &gate.a64, table, args, target, counts);
    }
    let cpu = enter(caller, os, task, &gate.rv64, table, args, target, counts)?;
    Ok(cpu.as_ref().and_then(|cpu| gate.rv64.leave(cpu)))
}

/// One call through a gate: `args` are the callee's arguments followed by the target.
fn call(
    caller: &mut Caller<'_, StoreData>,
    gate: &Gate,
    table: Option<Table>,
    args: &[Val],
    results: &mut [Val],
) -> wasmtime::Result<()> {
    let (os, pid, tid) = caller_task(caller);
    let Some((target, args)) = args.split_last() else {
        return Err(HostTrap::KernelBug("a gate import was called without a target".to_string()).into());
    };
    if pid <= 0 || args.len() != gate.rv64.param_count() {
        return Err(HostTrap::FaultSignal(SIGILL).into());
    }
    let args: Vec<u64> = args.iter().map(bits_of).collect();

    // The kernel knows how many interpreter frames a thread has: `fork` asks (`docs/arch.md`
    // §8.7), and their number is bounded like every nesting of host frames (§3.6). It also
    // knows which instruction set the process generates.
    let (depth, kb, arch) = {
        let mut kernel = lock_caller_kernel(&os)?;
        let depth = kernel
            .enter_dyncall_frame(tid)
            .map_err(|e| HostTrap::KernelBug(format!("dynamic call on unknown thread {tid}: {e:?}")))?;
        let arch = kernel.processes.get(&pid).map_or(CodeArch::Rv64, |process| process.mm.code_arch());
        (depth, kernel.threads.get(&tid).map_or(0, |thread| thread.kb_addr), arch)
    };
    let task = Task { pid, tid, kb };
    let mut counts = DyncallCounts::default();
    let outcome = if usize::try_from(depth).is_ok_and(|d| d <= MAX_HOST_TO_WASM_ENTRY_DEPTH) {
        run(caller, &os, task, gate, arch, table, &args, bits_of(target), &mut counts)
    } else {
        Err(fault(SIGSEGV, None, format!("{depth} nested calls into generated code")).into())
    };
    // On every way out, a thread that unwinds included: it has no interpreter frame until it
    // comes back in. What the code did is added to its process here, under the lock this takes
    // anyway (`/proc/<pid>/dyncall`, `docs/abi.md` §12.7).
    for tier in [tier_of_mut(caller).take_counts(), a64_tier_of_mut(caller).take_counts()] {
        counts.regions = counts.regions.saturating_add(tier.compiled).saturating_add(tier.shared);
        counts.translate_us = counts.translate_us.saturating_add(tier.compile_micros);
    }
    let _ = lock_caller_kernel(&os)?.leave_dyncall_frame(pid, tid, &counts);

    // The caller of an unwinding thread does not look at the result, which is zero.
    let bits = outcome?;
    if let (Some(slot), Some(scalar)) = (results.first_mut(), gate.rv64.result()) {
        *slot = val_of(scalar, bits.unwrap_or(0));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use wasmtime::{Engine, ValType};

    use super::*;

    fn bridged(params: &[ValType], results: &[ValType]) -> Option<Gate> {
        let ty = FuncType::new(&Engine::default(), params.iter().cloned(), results.iter().cloned());
        gate_of(&ty)
    }

    fn gate(params: &[Scalar], result: Option<Scalar>) -> Option<Gate> {
        Some(Gate { rv64: Signature::new(params, result), a64: a64::Signature::new(params, result) })
    }

    #[test]
    fn a_gate_import_bridges_its_type_without_the_target() {
        use ValType::{F32, F64, I32, I64};
        assert_eq!(bridged(&[I64], &[]), gate(&[], None));
        assert_eq!(
            bridged(&[I64, I64, I32, I64], &[I32]),
            gate(&[Scalar::I64, Scalar::I64, Scalar::I32], Some(Scalar::I32))
        );
        assert_eq!(bridged(&[F32, F64, I64], &[F64]), gate(&[Scalar::F32, Scalar::F64], Some(Scalar::F64)));
    }

    #[test]
    fn a_type_the_bridge_cannot_carry_has_no_signature() {
        use ValType::{I32, I64, V128};
        assert_eq!(bridged(&[], &[]), None, "no target");
        assert_eq!(bridged(&[I64, I32], &[]), None, "the target is not an i64");
        assert_eq!(bridged(&[V128, I64], &[]), None);
        assert_eq!(bridged(&[ValType::EXTERNREF, I64], &[]), None);
        assert_eq!(bridged(&[I64], &[V128]), None);
        assert_eq!(bridged(&[I64], &[I64, I64]), None, "two results");
    }
}

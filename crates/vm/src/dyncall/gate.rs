//! The gate import: `submilli.dyncall_<sig>` (`docs/abi.md` §12.1).
//!
//! A gate sends a call whose target is at or above `DYN_BASE` here, where it runs in the
//! AArch64 dynamic-code interpreter and hot-region tier ([`super::a64`]).

#![forbid(unsafe_code)]

use wasmos_kernel::dyncall_counts::DyncallCounts;
use wasmos_kernel::signal::{SIGILL, SIGSEGV};
use wasmos_wasm_engine::{Func, FuncType, Table, Val};
use crate::proc_store::{Caller, Store, host_func};

use super::bridge::Scalar;
use super::{Task, a64, bits_of, scalars, val_of};
use crate::dyn_code::with_a64_tier;
use crate::fault::{HostTrap, VmResult, classify_resource_error};
use crate::linker::lock_caller_kernel;
use crate::host::MAX_HOST_TO_WASM_ENTRY_DEPTH;
use crate::proc_store::caller_task;

/// What a gate bridges: its signature under AAPCS64.
#[derive(Debug, PartialEq, Eq)]
struct Gate {
    a64: a64::Signature,
}

/// The module whose code calls through a gate. Its frames are below the code, and `fork`
/// can unwind them only if the module has `DYNCALL_MAY_FORK` (`docs/abi.md` §8.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GateModule {
    /// The only module of a statically linked process: the process's header decides.
    Only,
    /// A module of a dynamically linked process, with the flag or without it.
    Loaded { may_fork: bool },
}

impl GateModule {
    /// The module of a dynamically linked process whose header has `flags`.
    pub(crate) const fn loaded(flags: u32) -> Self {
        Self::Loaded { may_fork: flags & wasmos_abi::TargetHeader::FLAG_DYNCALL_MAY_FORK != 0 }
    }
}

/// The gate an import of type `ty` is: its parameters without the target, which is the last
/// one, and its result. `None` if the bridge cannot carry it.
fn gate_of(ty: &FuncType) -> Option<Gate> {
    let (mut params, result) = scalars(ty)?;
    if params.pop()? != Scalar::I64 {
        return None;
    }
    Some(Gate { a64: a64::Signature::new(&params, result) })
}

/// The function a `submilli.dyncall_<sig>` import of type `ty` resolves to. The type decides
/// the bridge, not the name. An import whose type has no bridge ends the process with
/// `SIGILL` when called; `postlink` writes no such import.
///
/// `table` is the function table the code called through this import calls out to. A module
/// that imports its table is bound with it; `None` is the table the calling module exports.
/// `module` is the module that imports the gate.
pub(crate) fn bind(store: &Store, ty: &FuncType, table: Option<Table>, module: GateModule) -> VmResult<Func> {
    let func = match gate_of(ty) {
        Some(gate) => host_func(store, ty.clone(), move |caller, args, results| {
            call(caller, &gate, table, module, args, results)
        }),
        None => host_func(store, ty.clone(), |_caller, _args, _results| Err(HostTrap::FaultSignal(SIGILL).into())),
    };
    func.map_err(classify_resource_error)
}

/// One call through a gate: `args` are the callee's arguments followed by the target.
fn call(
    caller: &mut Caller<'_, '_>,
    gate: &Gate,
    table: Option<Table>,
    module: GateModule,
    args: &[Val],
    results: &mut [Val],
) -> crate::fault::ExecResult<()> {
    let (os, pid, tid) = caller_task(caller);
    let Some((target, args)) = args.split_last() else {
        return Err(HostTrap::KernelBug("a gate import was called without a target".to_string()).into());
    };
    if pid <= 0 || args.len() != gate.a64.params().count() {
        return Err(HostTrap::FaultSignal(SIGILL).into());
    }
    let args: Vec<u64> = args.iter().map(bits_of).collect();

    // The kernel knows how many interpreter frames a thread has, and which of them a module
    // whose frames cannot unwind called: `fork` asks (`docs/arch.md` §8.7). Their number is
    // bounded like every nesting of host frames (§3.6).
    let (depth, kb, may_fork) = {
        let mut kernel = lock_caller_kernel(&os)?;
        let may_fork = match module {
            GateModule::Loaded { may_fork } => may_fork,
            GateModule::Only => kernel.processes.get(&pid).is_some_and(|p| p.fork_info.all_dyncall_may_fork),
        };
        let depth = kernel
            .enter_dyncall_frame(tid, may_fork)
            .map_err(|e| HostTrap::KernelBug(format!("dynamic call on unknown thread {tid}: {e:?}")))?;
        (depth, kernel.threads.get(&tid).map_or(0, |thread| thread.kb_addr), may_fork)
    };
    let task = Task { pid, tid, kb };
    let mut counts = DyncallCounts::default();
    let outcome = if depth <= MAX_HOST_TO_WASM_ENTRY_DEPTH {
        a64::enter(caller, &os, task, &gate.a64, table, &args, bits_of(target), &mut counts)
    } else {
        Err(HostTrap::A64Fault {
            sig: SIGSEGV,
            addr: None,
            what: format!("{depth} nested calls into generated code"),
        }
        .into())
    };
    // On every way out, a thread that unwinds included: it has no interpreter frame until it
    // comes back in. What the code did is added to its process here, under the lock this takes
    // anyway (`/proc/<pid>/dyncall`, `docs/abi.md` §12.7).
    let tier = with_a64_tier(caller, |tier| tier.take_counts());
    counts.regions = counts.regions.saturating_add(tier.compiled).saturating_add(tier.shared);
    counts.translate_us = counts.translate_us.saturating_add(tier.compile_micros);
    let _ = lock_caller_kernel(&os)?.leave_dyncall_frame(pid, tid, may_fork, &counts);

    // The caller of an unwinding thread does not look at the result, which is zero.
    let bits = outcome?;
    if let (Some(slot), Some(scalar)) = (results.first_mut(), gate.a64.result()) {
        *slot = val_of(scalar, bits.unwrap_or(0));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use wasmos_wasm_engine::ValType;

    use super::*;

    fn bridged(params: &[ValType], results: &[ValType]) -> Option<Gate> {
        let ty = FuncType::new(params.iter().copied(), results.iter().copied());
        gate_of(&ty)
    }

    fn gate(params: &[Scalar], result: Option<Scalar>) -> Option<Gate> {
        Some(Gate { a64: a64::Signature::new(params, result) })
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
        assert_eq!(bridged(&[ValType::ExternRef, I64], &[]), None);
        assert_eq!(bridged(&[I64], &[V128]), None);
        assert_eq!(bridged(&[I64], &[I64, I64]), None, "two results");
    }
}

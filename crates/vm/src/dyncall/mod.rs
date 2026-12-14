//! Calls from WebAssembly into RV64 code: the kernel side of `submilli.dyncall_<sig>`
//! (`docs/abi.md` §12.1–§12.3, `docs/arch.md` §8.3, §8.4).
//!
//! A gate sends a call whose target is at or above `DYN_BASE` here. The call becomes a hart
//! with the arguments in its registers ([`bridge`]), which the interpreter runs against the
//! process memory ([`bus`]), with the process's decode cache (§8.8), until the code returns to
//! the sentinel in `ra`. Anything else the
//! code does that the interpreter stops for is handled here, between two calls of `run`: a
//! call to a function-table entry ([`callout`]), and an `ecall`, which is a system call
//! (§12.4, `docs/arch.md` §8.5). Signal handlers run at the same places ([`signals`]): after
//! an `ecall`, and when the code gives up the CPU at the end of a time slice (§8.6). A fault
//! of the code goes to a handler too, which may change the registers it goes on with
//! ([`trap`], §12.8).
//!
//! A `fork` under the code, by a function it called or by its own `ecall`, takes the thread
//! out through this frame and back in again ([`fork`], §8.7): the hart is saved to the fork
//! frame buffer as a [`record`], and the gate import, called again while the thread rewinds,
//! goes on from the record instead of starting the code.
//!
//! A WebAssembly exception that a function below the code throws, a `longjmp` or a C++
//! `throw`, needs nothing of its own here (`docs/abi.md` §11, §12.3). The engine keeps the
//! exception in the Store and gives the nested call an error for it, and when that error is
//! what a host function returns, the engine goes on looking for a `try_table` in the
//! WebAssembly frames above it. So everything between the call out and the gate import only
//! has to pass the error on unchanged and leave as on any other way out: `__stack_pointer`
//! goes back to the caller of the code ([`callout`]), the frame is no longer counted
//! ([`call`]), and the hart is dropped. The same holds for a signal handler that leaves
//! through `siglongjmp` ([`signals`]).

#![forbid(unsafe_code)]

mod a64_exec;
mod bridge;
mod bus;
mod callout;
mod fork;
mod record;
mod signals;
mod tier;
mod trap;
mod vector;

use wasmos_abi::{DYN_BASE, DYN_RETURN_SENTINEL};
use wasmos_kernel::dyncall_counts::DyncallCounts;
use wasmos_kernel::mem::GuestMem;
use wasmos_kernel::signal::{SIGBUS, SIGILL, SIGSEGV, SIGTRAP};
use wasmos_rv64::{Cpu, Event, Fault};
use wasmtime::{Caller, Func, FuncType, Store, Table, Val, ValType};

use self::bridge::{SP, Scalar, Signature};
#[cfg(not(test))]
use self::bus::GuestBus;
#[cfg(test)]
pub(crate) use self::bus::GuestBus;
use self::fork::Exit;
use self::record::Pending;
use crate::epoch::HostYieldOutcome;
use crate::fault::HostTrap;
use crate::guest_mem::ProcMem;
use crate::linker::{host_yield_if_expired, lock_caller_kernel};
use crate::os::Os;
use crate::process_vm::MAX_HOST_TO_WASM_ENTRY_DEPTH;
use crate::state::{StoreData, caller_task, tier_of_mut};

/// Instructions the interpreter runs before this file looks at the time slice again. Small
/// enough that a slice ends on time, large enough that looking costs nothing.
const SLICE_BUDGET: u64 = 16_384;

/// What a call out or a system call takes from that budget. They cost far more time than an
/// instruction, and code that does nothing else must still come to the end of a budget: a
/// loop around an `ecall` is preempted like any other (`docs/arch.md` §8.6).
const EXIT_COST: u64 = 256;

/// The thread a gate was called on. Its kernel block does not move while it lives.
#[derive(Clone, Copy)]
struct Task {
    pid: i32,
    tid: i32,
    /// The address of the kernel block, or 0 for a thread without one.
    kb: u64,
}

const fn scalar_of(ty: &ValType) -> Option<Scalar> {
    match ty {
        ValType::I32 => Some(Scalar::I32),
        ValType::I64 => Some(Scalar::I64),
        ValType::F32 => Some(Scalar::F32),
        ValType::F64 => Some(Scalar::F64),
        _ => None,
    }
}

/// The parameters and the result of a function of type `ty`, if the bridge can carry them:
/// scalars, and at most one result.
fn scalars(ty: &FuncType) -> Option<(Vec<Scalar>, Option<Scalar>)> {
    let params = ty.params().map(|p| scalar_of(&p)).collect::<Option<Vec<_>>>()?;
    let mut results = ty.results();
    let result = match (results.next(), results.next()) {
        (None, _) => None,
        (Some(only), None) => Some(scalar_of(&only)?),
        (Some(_), Some(_)) => return None,
    };
    Some((params, result))
}

/// The signature a gate import of type `ty` bridges: its parameters without the target, which
/// is the last one, and its result. `None` if the bridge cannot carry it.
fn signature_of(ty: &FuncType) -> Option<Signature> {
    let (mut params, result) = scalars(ty)?;
    if params.pop()? != Scalar::I64 {
        return None;
    }
    Some(Signature::new(&params, result))
}

/// The function a `submilli.dyncall_<sig>` import of type `ty` resolves to. The type decides
/// the bridge, not the name. An import whose type has no bridge ends the process with
/// `SIGILL` when called; `postlink` writes no such import.
///
/// `table` is the function table RV64 code called through this import calls out to. A module
/// that imports its table is bound with it; `None` is the table the calling module exports.
pub(crate) use self::a64_exec::bind as bind_a64_exec;
pub(crate) use self::vector::bind as bind_vector;

pub(crate) fn bind(store: &mut Store<StoreData>, ty: FuncType, table: Option<Table>) -> Func {
    match signature_of(&ty) {
        Some(sig) => Func::new(store, ty, move |mut caller, args, results| {
            call(&mut caller, &sig, table, args, results)
        }),
        None => Func::new(store, ty, |_caller, _args, _results| {
            Err(HostTrap::FaultSignal(SIGILL).into())
        }),
    }
}

/// The bits of a WebAssembly value, in the low end of a `u64`.
fn bits_of(val: &Val) -> u64 {
    match val {
        Val::I32(v) => u64::from(v.cast_unsigned()),
        Val::I64(v) => v.cast_unsigned(),
        Val::F32(bits) => u64::from(*bits),
        Val::F64(bits) => *bits,
        _ => 0,
    }
}

fn val_of(scalar: Scalar, bits: u64) -> Val {
    // The bridge leaves a 32-bit result in the low half and nothing above it.
    let low = u32::try_from(bits & 0xffff_ffff).unwrap_or(0);
    match scalar {
        Scalar::I32 => Val::I32(low.cast_signed()),
        Scalar::I64 => Val::I64(bits.cast_signed()),
        Scalar::F32 => Val::F32(low),
        Scalar::F64 => Val::F64(bits),
    }
}

fn fault(sig: u8, addr: Option<u64>, what: String) -> HostTrap {
    HostTrap::Rv64Fault { sig, addr, what }
}

/// What ends the process when the interpreter stops for `event` and no handler takes it
/// (`docs/abi.md` §12.3, §12.8).
fn stop(cpu: &Cpu, event: Event) -> HostTrap {
    let pc = cpu.pc();
    let refused = |sig, verb: &str, addr: u64| {
        fault(sig, Some(addr), format!("{verb} at {addr:#x} refused, pc {pc:#x}"))
    };
    match event {
        Event::Fault(Fault::Illegal) => fault(SIGILL, None, format!("illegal instruction, pc {pc:#x}")),
        Event::Fault(Fault::Fetch { addr }) => refused(SIGSEGV, "fetch", addr),
        Event::Fault(Fault::Load { addr }) => refused(SIGSEGV, "load", addr),
        Event::Fault(Fault::Store { addr }) => refused(SIGSEGV, "store", addr),
        Event::Fault(Fault::Misaligned { addr }) => refused(SIGBUS, "misaligned atomic", addr),
        Event::Ebreak => fault(SIGTRAP, None, format!("ebreak, pc {pc:#x}")),
        Event::Outside { target: 0 } => fault(SIGSEGV, Some(0), "jump to address 0".to_string()),
        // `interpret` deals with these; none of them ends the process.
        Event::Outside { .. } | Event::Ecall | Event::Budget | Event::Hot => {
            HostTrap::KernelBug(format!("the interpreter's {event:?} is not a fault"))
        }
    }
}

fn proc_mem<'a>(
    caller: &'a mut Caller<'_, StoreData>,
    os: &Os,
    pid: i32,
) -> Result<ProcMem<'a>, HostTrap> {
    let mem = os
        .process_memory(pid)
        .ok_or_else(|| HostTrap::KernelBug(format!("missing active memory for pid {pid}")))?;
    ProcMem::for_caller(caller, mem)
}

/// Saves the hart if `exit` says the thread is unwinding, and says whether it is.
fn unwinds(
    caller: &mut Caller<'_, StoreData>,
    os: &Os,
    task: Task,
    cpu: &Cpu,
    exit: Exit,
) -> wasmtime::Result<bool> {
    match exit {
        Exit::Done => Ok(false),
        Exit::Unwinding(pending) => fork::save(caller, os, task, cpu, pending).map(|()| true),
    }
}

/// Runs the hart until its code returns to the sentinel, and returns it as the code left it.
/// `pending` is what a hart that was saved for a `fork` has to finish first.
///
/// `None` is a thread that unwinds for a `fork`: the hart is in the frame buffer, and the
/// WebAssembly caller of the code has to save itself and return too.
///
/// What the code does is added to `counts`. A call made again from `pending` was counted when
/// it was first made.
fn interpret(
    caller: &mut Caller<'_, StoreData>,
    os: &Os,
    task: Task,
    table: Option<Table>,
    mut cpu: Cpu,
    pending: Option<Pending>,
    counts: &mut DyncallCounts,
) -> wasmtime::Result<Option<Cpu>> {
    let Task { pid, .. } = task;
    let mut budget = SLICE_BUDGET;
    match pending {
        Some(Pending::Call { index, callers }) => {
            let exit = callout::call(caller, os, task, table, &mut cpu, index, Some(callers))?;
            if unwinds(caller, os, task, &cpu, exit)? {
                return Ok(None);
            }
        }
        Some(Pending::Fork) => signals::forked(caller, os, task, &mut cpu)?,
        None => {}
    }
    loop {
        let before = cpu.instret();
        let stopped = tier::run_code(caller, os, pid, &mut cpu, budget, counts)?;
        let executed = cpu.instret().wrapping_sub(before);
        counts.instructions = counts.instructions.saturating_add(executed);
        budget = budget.saturating_sub(executed);
        let exit = match stopped {
            // A region left for a signal: the handlers run as they do at the end of a budget.
            tier::Stop::Poll => {
                signals::deliver(caller, os, task, &cpu)?;
                Some(Exit::Done)
            }
            tier::Stop::Event(Event::Budget) => None,
            tier::Stop::Event(Event::Outside { target }) if target == DYN_RETURN_SENTINEL => return Ok(Some(cpu)),
            tier::Stop::Event(Event::Outside { target }) if target != 0 => {
                counts.callouts = counts.callouts.saturating_add(1);
                Some(callout::call(caller, os, task, table, &mut cpu, target, None)?)
            }
            tier::Stop::Event(Event::Ecall) => {
                counts.ecalls = counts.ecalls.saturating_add(1);
                Some(signals::ecall(caller, os, task, &mut cpu)?)
            }
            tier::Stop::Event(Event::Fault(why)) if trap::raise(caller, os, task, &mut cpu, why)? => Some(Exit::Done),
            tier::Stop::Event(other) => return Err(stop(&cpu, other).into()),
        };
        if let Some(exit) = exit {
            if unwinds(caller, os, task, &cpu, exit)? {
                return Ok(None);
            }
            budget = budget.saturating_sub(EXIT_COST);
        }
        // The code goes on when the thread is scheduled again, or never if it was killed. A
        // signal that came meanwhile is handled first, as at an engine safepoint.
        if budget == 0 {
            if let HostYieldOutcome::Yielded { signal_pending: true } = host_yield_if_expired(caller)? {
                signals::deliver(caller, os, task, &cpu)?;
            }
            budget = SLICE_BUDGET;
        }
    }
}

/// Runs `target` with `args`, or goes on with the code the thread left for a `fork`.
///
/// A gate that is entered while its thread rewinds is the call the thread unwound through,
/// made again by the instrumented function above it. Only its target is the original one
/// (`docs/abi.md` §8.1): the arguments are not looked at, and the hart comes from the frame
/// buffer. Such a gate is not counted as an entry: the call it goes on with already was.
#[allow(clippy::too_many_arguments)]
fn enter(
    caller: &mut Caller<'_, StoreData>,
    os: &Os,
    task: Task,
    sig: &Signature,
    table: Option<Table>,
    args: &[u64],
    target: u64,
    counts: &mut DyncallCounts,
) -> wasmtime::Result<Option<Cpu>> {
    if fork::rewinding(caller, os, task)? {
        let (cpu, pending) = fork::restore(caller, os, task)?;
        return interpret(caller, os, task, table, cpu, Some(pending), counts);
    }
    counts.entries = counts.entries.saturating_add(1);
    // A gate sends only targets at or above `DYN_BASE` here. Nothing below it is executable.
    if target < DYN_BASE {
        let what = format!("call of {target:#x}, which is below DYN_BASE");
        return Err(fault(SIGSEGV, Some(target), what).into());
    }
    // RV64 code runs on the caller's C stack (`docs/abi.md` §12.2).
    let sp = os
        .thread_stack_pointer(task.tid)
        .and_then(|global| global.get(&mut *caller).i64())
        .map(i64::cast_unsigned)
        .ok_or_else(|| HostTrap::KernelBug(format!("thread {} has no __stack_pointer", task.tid)))?;
    let (cpu, stack) = sig.enter(args, target, sp);
    if !stack.is_empty() {
        let at = cpu.x(SP);
        proc_mem(caller, os, task.pid)?.write_bytes(at, &stack).map_err(|_| {
            fault(SIGSEGV, Some(at), format!("no stack at {at:#x} for the parameters of {target:#x}"))
        })?;
    }
    interpret(caller, os, task, table, cpu, None, counts)
}

/// One call through a gate: `args` are the callee's arguments followed by the target.
fn call(
    caller: &mut Caller<'_, StoreData>,
    sig: &Signature,
    table: Option<Table>,
    args: &[Val],
    results: &mut [Val],
) -> wasmtime::Result<()> {
    let (os, pid, tid) = caller_task(caller);
    let Some((target, args)) = args.split_last() else {
        return Err(HostTrap::KernelBug("a gate import was called without a target".to_string()).into());
    };
    if pid <= 0 || args.len() != sig.param_count() {
        return Err(HostTrap::FaultSignal(SIGILL).into());
    }
    let args: Vec<u64> = args.iter().map(bits_of).collect();

    // The kernel knows how many interpreter frames a thread has: `fork` asks (`docs/arch.md`
    // §8.7), and their number is bounded like every nesting of host frames (§3.6).
    let (depth, kb) = {
        let mut kernel = lock_caller_kernel(&os)?;
        let depth = kernel
            .enter_dyncall_frame(tid)
            .map_err(|e| HostTrap::KernelBug(format!("dynamic call on unknown thread {tid}: {e:?}")))?;
        (depth, kernel.threads.get(&tid).map_or(0, |thread| thread.kb_addr))
    };
    let task = Task { pid, tid, kb };
    let mut counts = DyncallCounts::default();
    let outcome = if usize::try_from(depth).is_ok_and(|d| d <= MAX_HOST_TO_WASM_ENTRY_DEPTH) {
        enter(caller, &os, task, sig, table, &args, bits_of(target), &mut counts)
    } else {
        Err(fault(SIGSEGV, None, format!("{depth} nested calls into RV64 code")).into())
    };
    // On every way out, a thread that unwinds included: it has no interpreter frame until it
    // comes back in. What the code did is added to its process here, under the lock this takes
    // anyway (`/proc/<pid>/dyncall`, `docs/abi.md` §12.7).
    let tier = tier_of_mut(caller).take_counts();
    counts.regions = tier.compiled.saturating_add(tier.shared);
    counts.translate_us = tier.compile_micros;
    let _ = lock_caller_kernel(&os)?.leave_dyncall_frame(pid, tid, &counts);

    // The caller of an unwinding thread does not look at the result, which is zero.
    let cpu = outcome?;
    if let (Some(slot), Some(scalar)) = (results.first_mut(), sig.result()) {
        let bits = cpu.as_ref().and_then(|cpu| sig.leave(cpu)).unwrap_or(0);
        *slot = val_of(scalar, bits);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use wasmtime::Engine;

    use super::*;

    fn bridged(params: &[ValType], results: &[ValType]) -> Option<Signature> {
        let ty = FuncType::new(&Engine::default(), params.iter().cloned(), results.iter().cloned());
        signature_of(&ty)
    }

    #[test]
    fn a_gate_import_bridges_its_type_without_the_target() {
        use ValType::{F32, F64, I32, I64};
        assert_eq!(bridged(&[I64], &[]), Some(Signature::new(&[], None)));
        assert_eq!(
            bridged(&[I64, I64, I32, I64], &[I32]),
            Some(Signature::new(&[Scalar::I64, Scalar::I64, Scalar::I32], Some(Scalar::I32)))
        );
        assert_eq!(
            bridged(&[F32, F64, I64], &[F64]),
            Some(Signature::new(&[Scalar::F32, Scalar::F64], Some(Scalar::F64)))
        );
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

    #[test]
    fn each_way_of_stopping_has_its_signal() {
        let mut cpu = Cpu::new(DYN_BASE);
        cpu.set_pc(DYN_BASE);
        let signal = |event| match stop(&cpu, event) {
            HostTrap::Rv64Fault { sig, addr, .. } => Some((sig, addr)),
            _ => None,
        };
        assert_eq!(signal(Event::Fault(Fault::Illegal)), Some((SIGILL, None)));
        assert_eq!(signal(Event::Fault(Fault::Fetch { addr: 8 })), Some((SIGSEGV, Some(8))));
        assert_eq!(signal(Event::Fault(Fault::Load { addr: 9 })), Some((SIGSEGV, Some(9))));
        assert_eq!(signal(Event::Fault(Fault::Store { addr: 10 })), Some((SIGSEGV, Some(10))));
        assert_eq!(signal(Event::Fault(Fault::Misaligned { addr: 11 })), Some((SIGBUS, Some(11))));
        assert_eq!(signal(Event::Ebreak), Some((SIGTRAP, None)));
        assert_eq!(signal(Event::Outside { target: 0 }), Some((SIGSEGV, Some(0))));
        // A call out, a system call and the end of a budget do not end the process.
        for event in [Event::Outside { target: 2 }, Event::Ecall, Event::Budget] {
            assert_eq!(signal(event), None, "{event:?}");
            assert!(matches!(stop(&cpu, event), HostTrap::KernelBug(_)), "{event:?}");
        }
    }

    #[test]
    fn a_function_is_bridged_if_it_takes_scalars_and_returns_at_most_one() {
        use ValType::{F32, F64, I32, I64, V128};
        let ty = |params: &[ValType], results: &[ValType]| {
            FuncType::new(&Engine::default(), params.iter().cloned(), results.iter().cloned())
        };
        assert_eq!(scalars(&ty(&[], &[])), Some((Vec::new(), None)));
        assert_eq!(
            scalars(&ty(&[I32, F64, I64, F32], &[F32])),
            Some((vec![Scalar::I32, Scalar::F64, Scalar::I64, Scalar::F32], Some(Scalar::F32)))
        );
        assert_eq!(scalars(&ty(&[V128], &[])), None);
        assert_eq!(scalars(&ty(&[ValType::FUNCREF], &[])), None);
        assert_eq!(scalars(&ty(&[], &[I64, I64])), None);
    }
}

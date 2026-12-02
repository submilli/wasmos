//! Calls from WebAssembly into RV64 code: the kernel side of `submilli.dyncall_<sig>`
//! (`docs/abi.md` §12.1–§12.3, `docs/arch.md` §8.3, §8.4).
//!
//! A gate sends a call whose target is at or above `DYN_BASE` here. The call becomes a hart
//! with the arguments in its registers ([`bridge`]), which the interpreter runs against the
//! process memory ([`bus`]) until the code returns to the sentinel in `ra`. Anything else the
//! code does that the interpreter stops for is handled here, between two calls of `run`.
//!
//! Not here yet (`docs/arch-plan.md` M4-08 to M4-11): calls out to table entries and `ecall`,
//! which end the process with `SIGILL`, signal delivery at a yield, and `fork` and exceptions
//! under an interpreter frame.

#![forbid(unsafe_code)]

mod bridge;
mod bus;

use wasmos_abi::{DYN_BASE, DYN_RETURN_SENTINEL};
use wasmos_kernel::mem::GuestMem;
use wasmos_kernel::signal::{SIGBUS, SIGILL, SIGSEGV, SIGTRAP};
use wasmos_rv64::{Cpu, Event, Fault, run};
use wasmtime::{Caller, Func, FuncType, Store, Val, ValType};

use self::bridge::{SP, Scalar, Signature};
use self::bus::GuestBus;
use crate::fault::HostTrap;
use crate::guest_mem::ProcMem;
use crate::linker::{host_yield_if_expired, lock_caller_kernel};
use crate::os::Os;
use crate::process_vm::MAX_HOST_TO_WASM_ENTRY_DEPTH;
use crate::state::{StoreData, caller_task};

/// Instructions the interpreter runs before this file looks at the time slice again. Small
/// enough that a slice ends on time, large enough that looking costs nothing.
const SLICE_BUDGET: u64 = 16_384;

const fn scalar_of(ty: &ValType) -> Option<Scalar> {
    match ty {
        ValType::I32 => Some(Scalar::I32),
        ValType::I64 => Some(Scalar::I64),
        ValType::F32 => Some(Scalar::F32),
        ValType::F64 => Some(Scalar::F64),
        _ => None,
    }
}

/// The signature a gate import of type `ty` bridges: its parameters without the target, which
/// is the last one, and its result. `None` if the bridge cannot carry it.
fn signature_of(ty: &FuncType) -> Option<Signature> {
    let mut params = ty.params().map(|p| scalar_of(&p)).collect::<Option<Vec<_>>>()?;
    if params.pop()? != Scalar::I64 {
        return None;
    }
    let mut results = ty.results();
    let result = match (results.next(), results.next()) {
        (None, _) => None,
        (Some(only), None) => Some(scalar_of(&only)?),
        (Some(_), Some(_)) => return None,
    };
    Some(Signature::new(&params, result))
}

/// The function a `submilli.dyncall_<sig>` import of type `ty` resolves to. The type decides
/// the bridge, not the name. An import whose type has no bridge ends the process with
/// `SIGILL` when called; `postlink` writes no such import.
pub(crate) fn bind(store: &mut Store<StoreData>, ty: FuncType) -> Func {
    match signature_of(&ty) {
        Some(sig) => Func::new(store, ty, move |mut caller, args, results| {
            call(&mut caller, &sig, args, results)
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

/// What ends the process when the interpreter stops for `event` (`docs/abi.md` §12.3).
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
        // M4-08 calls the table entry and routes the system call.
        Event::Outside { target } => {
            fault(SIGILL, None, format!("call to table entry {target}: calls out of RV64 code are not supported"))
        }
        Event::Ecall => {
            let nr = cpu.x(17);
            fault(SIGILL, None, format!("ecall {nr} before pc {pc:#x}: system calls from RV64 code are not supported"))
        }
        Event::Budget => HostTrap::KernelBug("the interpreter's budget is not a fault".to_string()),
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

/// Runs `target` with `args` until it returns to the sentinel, and returns the hart as the
/// code left it.
fn interpret(
    caller: &mut Caller<'_, StoreData>,
    os: &Os,
    (pid, tid): (i32, i32),
    sig: &Signature,
    args: &[u64],
    target: u64,
) -> wasmtime::Result<Cpu> {
    // A gate sends only targets at or above `DYN_BASE` here. Nothing below it is executable.
    if target < DYN_BASE {
        let what = format!("call of {target:#x}, which is below DYN_BASE");
        return Err(fault(SIGSEGV, Some(target), what).into());
    }
    // RV64 code runs on the caller's C stack (`docs/abi.md` §12.2).
    let sp = os
        .thread_stack_pointer(tid)
        .and_then(|global| global.get(&mut *caller).i64())
        .map(i64::cast_unsigned)
        .ok_or_else(|| HostTrap::KernelBug(format!("thread {tid} has no __stack_pointer")))?;
    let (mut cpu, stack) = sig.enter(args, target, sp);
    if !stack.is_empty() {
        let at = cpu.x(SP);
        proc_mem(caller, os, pid)?.write_bytes(at, &stack).map_err(|_| {
            fault(SIGSEGV, Some(at), format!("no stack at {at:#x} for the parameters of {target:#x}"))
        })?;
    }
    loop {
        let event = {
            let mut bus = GuestBus::new(proc_mem(caller, os, pid)?, &*os.clock);
            run(&mut cpu, &mut bus, SLICE_BUDGET)
        };
        match event {
            // Nothing is borrowed from the process here, so its fiber may be suspended. The
            // code goes on when the thread is scheduled again, or never if it was killed.
            Event::Budget => {
                let _ = host_yield_if_expired(caller)?;
            }
            Event::Outside { target } if target == DYN_RETURN_SENTINEL => return Ok(cpu),
            other => return Err(stop(&cpu, other).into()),
        }
    }
}

/// One call through a gate: `args` are the callee's arguments followed by the target.
fn call(
    caller: &mut Caller<'_, StoreData>,
    sig: &Signature,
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
    let depth = lock_caller_kernel(&os)?
        .enter_dyncall_frame(tid)
        .map_err(|e| HostTrap::KernelBug(format!("dynamic call on unknown thread {tid}: {e:?}")))?;
    let outcome = if usize::try_from(depth).is_ok_and(|d| d <= MAX_HOST_TO_WASM_ENTRY_DEPTH) {
        interpret(caller, &os, (pid, tid), sig, &args, bits_of(target))
    } else {
        Err(fault(SIGSEGV, None, format!("{depth} nested calls into RV64 code")).into())
    };
    let _ = lock_caller_kernel(&os)?.leave_dyncall_frame(tid);

    let cpu = outcome?;
    if let (Some(slot), Some(scalar), Some(bits)) = (results.first_mut(), sig.result(), sig.leave(&cpu)) {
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
        assert_eq!(signal(Event::Outside { target: 2 }), Some((SIGILL, None)));
        assert_eq!(signal(Event::Ecall), Some((SIGILL, None)));
    }
}

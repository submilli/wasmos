//! Calls from WebAssembly into AArch64 code (`docs/abi.md` §12.9, `docs/arch.md` §8.16).
//!
//! A gate sends a call whose target is at or above `DYN_BASE` here when its process
//! generates AArch64 code. Everything is as `dyncall` has it for RV64 code, with the
//! procedure call standard of AArch64 ([`bridge`]), its interpreter and its translating tier
//! ([`tier`]): the call becomes a hart that runs until the code returns to the sentinel in
//! the link register, and what the interpreter stops for is handled between two runs: a
//! call of a function-table entry ([`callout`]), an `svc` and signal handlers ([`signals`]),
//! a fault a handler may take ([`trap`]), and a `fork` under the code ([`fork`], with the
//! hart saved as a [`record`]).
//!
//! A process of translated AArch64 code runs the code it generates on the same interpreter
//! and tier, entered from its code directory instead of a gate ([`elf`]).
//!
//! What does not depend on the instruction set is the parent module's: the thread, the
//! process memory, the budget of a time slice, and the calls below the code's stack.

#![forbid(unsafe_code)]

mod bridge;
mod callout;
mod elf;
mod fork;
mod record;
mod regfile;
mod resume;
mod signals;
mod tier;
mod trap;

use wasmos_aarch64::decode::SP;
use wasmos_aarch64::{Cpu, Event, Fault};
use wasmos_abi::{DYN_BASE, DYN_RETURN_SENTINEL};
use wasmos_kernel::dyncall_counts::DyncallCounts;
use wasmos_kernel::mem::GuestMem;
use wasmos_kernel::signal::{SIGBUS, SIGILL, SIGSEGV, SIGTRAP};
use wasmos_wasm_engine::Table;
use crate::proc_store::Caller;

pub(super) use self::bridge::Signature;
pub(crate) use self::elf::bind as bind_elf;
pub(crate) use self::resume::bind as bind_resume;
use super::fork::{Exit, rewinding};
use super::record::Pending;
use super::{EXIT_COST, SLICE_BUDGET, Task, proc_mem};
use crate::epoch::HostYieldOutcome;
use crate::fault::HostTrap;
use crate::linker::host_yield_if_expired;
use crate::os::Os;

pub(super) fn fault(sig: u8, addr: Option<u64>, what: String) -> HostTrap {
    HostTrap::A64Fault { sig, addr, what }
}

/// What ends the process when the interpreter stops for `event` and no handler takes it.
fn stop(cpu: &Cpu, event: Event) -> HostTrap {
    let pc = cpu.pc();
    let refused =
        |sig, verb: &str, addr: u64| fault(sig, Some(addr), format!("{verb} at {addr:#x} refused, pc {pc:#x}"));
    match event {
        Event::Fault(Fault::Illegal) => fault(SIGILL, None, format!("illegal instruction, pc {pc:#x}")),
        Event::Fault(Fault::Fetch { addr }) => refused(SIGSEGV, "fetch", addr),
        Event::Fault(Fault::Load { addr }) => refused(SIGSEGV, "load", addr),
        Event::Fault(Fault::Store { addr }) => refused(SIGSEGV, "store", addr),
        Event::Fault(Fault::Misaligned { addr }) => refused(SIGBUS, "misaligned access", addr),
        Event::Brk => fault(SIGTRAP, None, format!("brk, pc {pc:#x}")),
        Event::Outside { target: 0 } => fault(SIGSEGV, Some(0), "branch to address 0".to_string()),
        // `interpret` deals with these; none of them ends the process.
        Event::Outside { .. } | Event::Svc | Event::Budget | Event::Hot => {
            HostTrap::KernelBug(format!("the interpreter's {event:?} is not a fault"))
        }
    }
}

/// Saves the hart if `exit` says the thread is unwinding, and says whether it is.
fn unwinds(caller: &mut Caller<'_, '_>, os: &Os, task: Task, cpu: &Cpu, exit: Exit) -> crate::fault::ExecResult<bool> {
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
    caller: &mut Caller<'_, '_>,
    os: &Os,
    task: Task,
    table: Option<Table>,
    mut cpu: Cpu,
    pending: Option<Pending>,
    counts: &mut DyncallCounts,
) -> crate::fault::ExecResult<Option<Cpu>> {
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
            // A region left because the engine's clock reached the thread's word: the thread
            // looks (and yields there if the engine says so), the fiber yields if its slice
            // is over, and a waiting signal is delivered.
            tier::Stop::Poll => {
                caller.safepoint()?;
                host_yield_if_expired(caller)?;
                signals::deliver(caller, os, task, &cpu)?;
                budget = SLICE_BUDGET;
                None
            }
            tier::Stop::Event(Event::Budget) => None,
            tier::Stop::Event(Event::Outside { target }) if target == DYN_RETURN_SENTINEL => return Ok(Some(cpu)),
            tier::Stop::Event(Event::Outside { target }) if target != 0 => {
                counts.callouts = counts.callouts.saturating_add(1);
                Some(callout::call(caller, os, task, table, &mut cpu, target, None)?)
            }
            tier::Stop::Event(Event::Svc) => {
                counts.ecalls = counts.ecalls.saturating_add(1);
                Some(signals::svc(caller, os, task, &mut cpu)?)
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

/// Runs `target` with `args`, or goes on with the code the thread left for a `fork`, and
/// returns the bits of the result: `None` for a signature without one, and for a thread that
/// unwinds, whose caller does not look.
///
/// A gate that is entered while its thread rewinds is the call the thread unwound through,
/// made again. Its arguments are not looked at, the hart comes from the frame buffer, and the
/// call is not counted as an entry: the one it goes on with already was.
#[allow(clippy::too_many_arguments)]
pub(super) fn enter(
    caller: &mut Caller<'_, '_>,
    os: &Os,
    task: Task,
    sig: &Signature,
    table: Option<Table>,
    args: &[u64],
    target: u64,
    counts: &mut DyncallCounts,
) -> crate::fault::ExecResult<Option<u64>> {
    let left = |cpu: Option<Cpu>| cpu.as_ref().and_then(|cpu| sig.leave(cpu));
    if rewinding(caller, os, task)? {
        let (cpu, pending) = fork::restore(caller, os, task)?;
        return interpret(caller, os, task, table, cpu, Some(pending), counts).map(left);
    }
    counts.entries = counts.entries.saturating_add(1);
    // A gate sends only targets at or above `DYN_BASE` here. Nothing below it is executable.
    if target < DYN_BASE {
        let what = format!("call of {target:#x}, which is below DYN_BASE");
        return Err(fault(SIGSEGV, Some(target), what).into());
    }
    // The code runs on the caller's C stack.
    let sp = os
        .thread_stack_pointer(task.tid)
        .and_then(|global| caller.global(global).ok()?.i64())
        .map(i64::cast_unsigned)
        .ok_or_else(|| HostTrap::KernelBug(format!("thread {} has no __stack_pointer", task.tid)))?;
    let (cpu, stack) = sig.enter(args, target, sp);
    if !stack.is_empty() {
        let at = cpu.x(SP);
        proc_mem(caller, os, task.pid)?.write_bytes(at, &stack).map_err(|_| {
            fault(SIGSEGV, Some(at), format!("no stack at {at:#x} for the parameters of {target:#x}"))
        })?;
    }
    interpret(caller, os, task, table, cpu, None, counts).map(left)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_way_of_stopping_has_its_signal() {
        let mut cpu = Cpu::new(DYN_BASE);
        cpu.set_pc(DYN_BASE);
        let signal = |event| match stop(&cpu, event) {
            HostTrap::A64Fault { sig, addr, .. } => Some((sig, addr)),
            _ => None,
        };
        assert_eq!(signal(Event::Fault(Fault::Illegal)), Some((SIGILL, None)));
        assert_eq!(signal(Event::Fault(Fault::Fetch { addr: 8 })), Some((SIGSEGV, Some(8))));
        assert_eq!(signal(Event::Fault(Fault::Load { addr: 9 })), Some((SIGSEGV, Some(9))));
        assert_eq!(signal(Event::Fault(Fault::Store { addr: 10 })), Some((SIGSEGV, Some(10))));
        assert_eq!(signal(Event::Fault(Fault::Misaligned { addr: 11 })), Some((SIGBUS, Some(11))));
        assert_eq!(signal(Event::Brk), Some((SIGTRAP, None)));
        assert_eq!(signal(Event::Outside { target: 0 }), Some((SIGSEGV, Some(0))));
        // A call out, a system call and the end of a budget do not end the process.
        for event in [Event::Outside { target: 2 }, Event::Svc, Event::Budget, Event::Hot] {
            assert_eq!(signal(event), None, "{event:?}");
            assert!(matches!(stop(&cpu, event), HostTrap::KernelBug(_)), "{event:?}");
        }
    }
}

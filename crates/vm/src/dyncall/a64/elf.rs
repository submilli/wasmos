//! Generated code in a process of translated AArch64 code (`docs/arch.md` §8.16).
//!
//! Such a process is one address space of translated modules (`elf_link`), whose code jumps
//! to an address it does not know through the directory. Where the process has executable
//! pages that are no module's code, the directory holds the function made here
//! (`elf_dyn`). It is a guest function like a module's, `(pc) -> pc`, with the registers in
//! the executable's globals: it loads them into a hart, runs the code at `pc` on the
//! interpreter and the tier that a WebAssembly program's generated code runs on, and when
//! the code goes to an address a module has code for, stores them back and returns that
//! address. Its caller goes on there, as after any call that came back elsewhere.
//!
//! A statically linked executable is a process of one module, without a directory: its
//! tables send an address they do not have here, through `submilli.__a64_generated`. Each of
//! its threads has an instance of its own, whose globals are that thread's registers
//! (`regfile`).
//!
//! So a call from generated code into translated code leaves no frame of this function
//! behind, and neither does a signal handler: a signal for the thread, and a fault of the
//! generated code, is delivered by the executable's own `__a64_signal`, which writes the
//! frame an arm64 handler expects, every register of the generated code in it, and returns
//! the handler's address. The handler's return loads the registers from that frame, and the
//! address it continues at leads back here.
//!
//! Neither does a system call that translated code makes around its own frames: `clone`, which
//! makes a thread from the registers in the globals or starts a `fork` that unwinds the stack
//! to `_start`, and `rt_sigreturn`, which loads every register from the frame. For those the
//! registers go back to the globals, with the `svc`'s address in `a64.pc`, and this function
//! returns the address of the executable's `__a64_svc` (`link::SVC`), which makes the call as
//! the `svc` of translated code does and goes on after it.

#![forbid(unsafe_code)]

use wasmos_aarch64::decode::SP;
use wasmos_aarch64::{Cpu, Event, Fault};
use wasmos_abi::syscalls::nr;
use wasmos_abi::RESTART_SYSCALL;
use wasmos_kernel::dyncall_counts::DyncallCounts;
use wasmos_kernel::signal::{SIGILL, SIGSEGV, SIGTRAP};
use wasmos_kernel::syscall::dispatch::lookup_nr_handler;
use wasmtime::{Caller, Func, FuncType, Ref, Store, Val, ValType};

use super::super::signals::signal_pending;
use super::super::{EXIT_COST, SLICE_BUDGET, Task, fork};
use super::bridge::{X0, X8};
use super::regfile::{RegisterFile, signal_of, svc_of};
use super::{fault, stop, tier, trap};
use crate::dyn_code::{a64_tier_of_mut, elf_of};
use crate::elf_dyn::ElfDynamic;
use crate::elf_image::DIRECTORY_SHIFT;
use crate::epoch::HostYieldOutcome;
use crate::fault::HostTrap;
use crate::linker::{host_yield_if_expired, lock_caller_kernel, run_syscall};
use crate::os::Os;
use crate::process_vm::MAX_HOST_TO_WASM_ENTRY_DEPTH;
use crate::state::{StoreData, caller_task};

/// The function the directory of a process holds for generated code.
pub(crate) fn bind(store: &mut Store<StoreData>) -> Func {
    let ty = FuncType::new(store.engine(), [ValType::I64], [ValType::I64]);
    Func::new(store, ty, |mut caller, args, results| {
        let pc = args.first().and_then(Val::i64).map_or(0, i64::cast_unsigned);
        let next = enter(&mut caller, pc)?;
        if let Some(slot) = results.first_mut() {
            *slot = Val::I64(next.cast_signed());
        }
        Ok(())
    })
}

fn lost(what: &str) -> HostTrap {
    HostTrap::KernelBug(format!("generated code of a translated process: {what}"))
}

/// The register file and the signal function of the thread that entered generated code, and
/// the address its executable makes an `svc` at.
struct Thread {
    registers: RegisterFile,
    signal: Func,
    svc: u64,
}

/// Has the executable deliver a signal that waits for the thread, with the hart as the
/// interrupted state: afterwards the hart is at the handler with the registers a handler
/// starts with, or unchanged if no signal was waiting.
fn deliver(caller: &mut Caller<'_, StoreData>, thread: &Thread, cpu: &mut Cpu) -> wasmtime::Result<()> {
    thread.registers.store(caller, cpu)?;
    let mut next = [Val::I64(0)];
    thread.signal.call_on_fiber(&mut *caller, &[Val::I64(cpu.pc().cast_signed())], &mut next)?;
    thread.registers.load(caller, cpu)?;
    cpu.set_pc(next.first().and_then(Val::i64).map_or(0, i64::cast_unsigned));
    Ok(())
}

/// Raises `sig` at `addr` for the instruction the hart stopped at. With a handler the hart
/// is at it afterwards; without one the fault ends the process, which is the error.
fn raise(
    caller: &mut Caller<'_, StoreData>,
    os: &Os,
    task: Task,
    thread: &Thread,
    cpu: &mut Cpu,
    event: Event,
) -> wasmtime::Result<()> {
    let (sig, addr) = match event {
        Event::Fault(why) => trap::signal_of(why, cpu.pc()),
        _ => (SIGTRAP, cpu.pc()),
    };
    let queued = {
        let mut kernel = lock_caller_kernel(os)?;
        let code = kernel.fault_code(task.pid, sig, addr);
        kernel.queue_fault(task.pid, task.tid, sig, code, addr)
    };
    if !queued {
        return Err(stop(cpu, event).into());
    }
    deliver(caller, thread, cpu)
}

/// One `svc` of generated code, the hart after it: the kernel's own call, as translated code
/// makes it. A call a signal interrupted is made again after its handler, as on Linux: the
/// hart goes back to the `svc`, and that is the address the handler returns to.
///
/// `clone`, `clone3` and `rt_sigreturn` are what a translated module does itself around its
/// own frames, and the executable makes them: the hart is stored for it and the address to go
/// on at is returned.
fn svc(
    caller: &mut Caller<'_, StoreData>,
    os: &Os,
    task: Task,
    thread: &Thread,
    cpu: &mut Cpu,
) -> wasmtime::Result<Option<u64>> {
    let number = u32::try_from(cpu.x(X8)).unwrap_or(u32::MAX);
    if matches!(number, nr::CLONE | nr::CLONE3 | nr::RT_SIGRETURN) {
        thread.registers.store(caller, cpu)?;
        thread.registers.set_pc(caller, cpu.pc().wrapping_sub(4))?;
        return Ok(Some(thread.svc));
    }
    let args = [0_u8, 1, 2, 3, 4, 5].map(|arg| cpu.x(X0.saturating_add(arg)));
    let ret = run_syscall(caller, cpu.x(SP), lookup_nr_handler(number), &args)?;
    if fork::unwinding(caller, os, task)? {
        // Only `clone` and `clone3` create a process, and the executable makes those.
        let what = format!("system call {number} of generated code forked from the host");
        return Err(fault(SIGILL, None, what).into());
    }
    if ret == RESTART_SYSCALL {
        cpu.set_pc(cpu.pc().wrapping_sub(4));
        deliver(caller, thread, cpu)?;
        return Ok(None);
    }
    cpu.set_x(X0, ret.cast_unsigned());
    if signal_pending(caller, os, task)? {
        deliver(caller, thread, cpu)?;
    }
    Ok(None)
}

/// Whether a module has code for `addr`: the address is in a module's code, and, in a process
/// with a directory, its slot holds a function, which is that module's entry. A statically
/// linked executable is the only module of its process, and its tables reach as far as its
/// code.
fn translated(caller: &mut Caller<'_, StoreData>, elf: &ElfDynamic, addr: u64) -> bool {
    let module = elf_of(&*caller).is_some_and(|now| now.code().in_module(addr));
    module
        && elf.directory.is_none_or(|directory| {
            matches!(directory.get(&mut *caller, addr >> DIRECTORY_SHIFT), Some(Ref::Func(Some(_))))
        })
}

/// Runs the generated code at `pc` until it goes to translated code, and returns where.
fn run(
    caller: &mut Caller<'_, StoreData>,
    os: &Os,
    task: Task,
    elf: &ElfDynamic,
    pc: u64,
    counts: &mut DyncallCounts,
) -> wasmtime::Result<u64> {
    let thread = Thread { registers: RegisterFile::of(caller)?, signal: signal_of(caller, elf)?, svc: svc_of(caller, elf)? };
    let thread = &thread;
    // Every address is the code's own: where it may run is decided by where it is fetched.
    let mut cpu = Cpu::new(0);
    thread.registers.load(caller, &mut cpu)?;
    cpu.set_pc(pc);
    if translated(caller, elf, pc) {
        // A module's code that the module in its slot of the directory does not have: another
        // module's, in the same 64 KiB. Going back there would come here again, so it is a
        // jump to no code, as it was before generated code could share a slot.
        raise(caller, os, task, thread, &mut cpu, Event::Fault(Fault::Fetch { addr: pc }))?;
    }
    let mut budget = SLICE_BUDGET;
    loop {
        let before = cpu.instret();
        let stopped = tier::run_code(caller, os, task.pid, &mut cpu, budget, counts)?;
        let executed = cpu.instret().wrapping_sub(before);
        counts.instructions = counts.instructions.saturating_add(executed);
        budget = budget.saturating_sub(executed);
        match stopped {
            tier::Stop::Poll => {
                host_yield_if_expired(caller)?;
                deliver(caller, thread, &mut cpu)?;
                budget = SLICE_BUDGET;
            }
            tier::Stop::Event(Event::Budget) => {}
            tier::Stop::Event(Event::Svc) => {
                counts.ecalls = counts.ecalls.saturating_add(1);
                if let Some(next) = svc(caller, os, task, thread, &mut cpu)? {
                    return Ok(next);
                }
                budget = budget.saturating_sub(EXIT_COST);
            }
            tier::Stop::Event(Event::Fault(Fault::Fetch { addr }))
                if addr == cpu.pc() && translated(caller, elf, addr) =>
            {
                thread.registers.store(caller, &cpu)?;
                return Ok(addr);
            }
            tier::Stop::Event(event @ (Event::Fault(_) | Event::Brk)) => {
                raise(caller, os, task, thread, &mut cpu, event)?;
            }
            tier::Stop::Event(other) => return Err(stop(&cpu, other).into()),
        }
        if budget == 0 {
            if let HostYieldOutcome::Yielded { signal_pending: true } = host_yield_if_expired(caller)? {
                deliver(caller, thread, &mut cpu)?;
            }
            budget = SLICE_BUDGET;
        }
    }
}

/// One entry from translated code: counted as an interpreter frame of the thread that a module
/// without `DYNCALL_MAY_FORK` called, so the kernel knows the thread cannot fork from in here,
/// and with what the code did added to the counts of the process (`/proc/<pid>/dyncall`).
fn enter(caller: &mut Caller<'_, StoreData>, pc: u64) -> wasmtime::Result<u64> {
    let (os, pid, tid) = caller_task(caller);
    let Some(elf) = elf_of(&*caller).cloned() else {
        // An executable that runs no generated code asked for an address it has no code for:
        // a jump to no code.
        return Err(fault(SIGSEGV, Some(pc), format!("no code at {pc:#x}")).into());
    };
    let (depth, kb) = {
        let mut kernel = lock_caller_kernel(&os)?;
        let depth = kernel.enter_dyncall_frame(tid, false).map_err(|e| lost(&format!("unknown thread {tid}: {e:?}")))?;
        (depth, kernel.threads.get(&tid).map_or(0, |thread| thread.kb_addr))
    };
    let mut counts = DyncallCounts { entries: 1, ..DyncallCounts::default() };
    let outcome = if usize::try_from(depth).is_ok_and(|d| d <= MAX_HOST_TO_WASM_ENTRY_DEPTH) {
        run(caller, &os, Task { pid, tid, kb }, &elf, pc, &mut counts)
    } else {
        Err(fault(SIGSEGV, None, format!("{depth} nested entries into generated code")).into())
    };
    let tier = a64_tier_of_mut(caller).take_counts();
    counts.regions = tier.compiled.saturating_add(tier.shared);
    counts.translate_us = tier.compile_micros;
    let _ = lock_caller_kernel(&os)?.leave_dyncall_frame(pid, tid, false, &counts);
    outcome
}

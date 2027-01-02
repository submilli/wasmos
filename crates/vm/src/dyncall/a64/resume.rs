//! Resuming translated AArch64 code at an address that is not a block start
//! (`docs/abi.md` §18.6).
//!
//! Translated functions can be entered only at basic-block leaders. When control arrives at
//! another address inside a function — most commonly because a `SIGSEGV` handler returned to
//! the faulting instruction or advanced `pc` to the instruction after it — the module's
//! `__a64_resume` calls `submilli.__a64_resume(pc)` here.
//!
//! This loads the thread's registers from the module's globals into a [`Cpu`], steps
//! instructions on the reference executor until a control-flow terminator completes or an
//! `svc`/`brk`/illegal block leader is reached, stores the registers back, and returns the
//! next address for translated code to enter. If a stepped instruction faults or traps and a
//! handler can take it, the signal is queued, the interrupted `pc` is stored in `a64.pc`,
//! and [`DELIVER_SIGNAL`] (bit 0 set) is returned so `__a64_resume` enters `__a64_signal`.

#![forbid(unsafe_code)]

use wasmos_aarch64::decode::sysreg::ICACHE_LINE;
use wasmos_aarch64::decode::{Op, decode_word};
use wasmos_aarch64::{Cpu, Event, Fault};
use wasmos_kernel::mem::GuestMem;
use wasmos_kernel::signal::SIGTRAP;
use wasmos_wasm_engine::{Func, FuncType, ValType};

use super::super::{GuestBus, SLICE_BUDGET, proc_mem};
use super::regfile::RegisterFile;
use super::{stop, trap};
use crate::dyn_code::{elf_of, with_code};
use crate::epoch::HostYieldOutcome;
use crate::fault::{ExecResult, HostTrap, VmResult, classify_resource_error};
use crate::linker::{host_yield_if_expired, lock_caller_kernel};
use crate::os::Os;
use crate::proc_store::{Caller, Store, caller_task, host_func_raw, raw_words};

/// Returned to `__a64_resume` when a signal is queued for the address in `a64.pc`.
/// Every normal return address is 4-byte aligned, so the low two bits carry host outcomes.
const DELIVER_SIGNAL: i64 = 1;
/// Returned to `__a64_resume` when an `svc` is reached at `a64.pc`, so `__a64_resume`
/// tail-calls `__a64_svc` without requiring native own code to re-enter.
const MAKE_SYSCALL: i64 = 2;

/// The function `submilli.__a64_resume` is bound to in `store`.
pub(crate) fn bind(store: &Store) -> VmResult<Func> {
    let ty = FuncType::new([ValType::I64], [ValType::I64]);
    host_func_raw(store, ty, |caller, slots| {
        let [start_pc] = raw_words(slots);
        let next = resume(caller, start_pc)?;
        if let Some(slot) = slots.first_mut() {
            slot.set_u64(next.cast_unsigned());
        }
        Ok(())
    })
    .map_err(classify_resource_error)
}

/// Control-flow instructions whose target (and fall-through) are block starts in translated code.
const fn is_terminator(op: Op) -> bool {
    matches!(
        op,
        Op::B | Op::Bcond | Op::Cbz | Op::Cbnz | Op::Tbz | Op::Tbnz | Op::Bl | Op::Blr | Op::Ret | Op::Br
    )
}

/// Fetches the 4-byte instruction word at `pc` from process memory.
///
/// The initial image of an AArch64 executable is mapped `RW` (not `RWX`), while the dynamic
/// linker and shared libraries are mapped `RX`, so readable memory is checked here; callers
/// reach `resume` only from inside a module's code table.
fn fetch_word(caller: &mut Caller<'_, '_>, os: &Os, pid: i32, pc: u64) -> Result<Result<u32, Fault>, HostTrap> {
    let mem = proc_mem(caller, os, pid)?;
    let mut bytes = [0_u8; 4];
    if mem.read_into(pc, &mut bytes).is_ok() {
        return Ok(Ok(u32::from_le_bytes(bytes)));
    }
    let bad = (0..4_u64)
        .filter_map(|i| pc.checked_add(i))
        .find(|&byte| mem.check_access(byte, 1, false).is_err())
        .unwrap_or(pc);
    Ok(Err(Fault::Fetch { addr: bad }))
}

/// Queues `event` for a signal handler if one can take it; otherwise ends the process.
fn handle_fault(
    caller: &mut Caller<'_, '_>,
    os: &Os,
    (pid, tid): (i32, i32),
    regs: &RegisterFile,
    cpu: &Cpu,
    event: Event,
) -> ExecResult<i64> {
    let (sig, addr) = match event {
        Event::Fault(why) => trap::signal_of(why, cpu.pc()),
        _ => (SIGTRAP, cpu.pc()),
    };
    let queued = {
        let mut kernel = lock_caller_kernel(os)?;
        let code = kernel.fault_code(pid, sig, addr);
        kernel.queue_fault(pid, tid, sig, code, addr)
    };
    if !queued {
        return Err(stop(cpu, event).into());
    }
    regs.store(caller, cpu)?;
    regs.set_pc(caller, cpu.pc())?;
    Ok(DELIVER_SIGNAL)
}

fn resume(caller: &mut Caller<'_, '_>, start_pc: u64) -> ExecResult<i64> {
    let (os, pid, tid) = caller_task(caller);
    let regs = RegisterFile::of(caller)?;
    let mut cpu = Cpu::new(0);
    regs.load(caller, &mut cpu)?;
    cpu.set_pc(start_pc);

    let mut steps = 0_u64;
    let mut budget = SLICE_BUDGET;
    loop {
        let pc = cpu.pc();
        if pc & 3 != 0 {
            let event = Event::Fault(Fault::Misaligned { addr: pc });
            return handle_fault(caller, &os, (pid, tid), &regs, &cpu, event);
        }
        // Never step generated code here: return so the code directory hands it to `elf.rs`.
        if elf_of(caller, |elf| elf.holds(pc)).unwrap_or(false) {
            regs.store(caller, &cpu)?;
            return Ok(pc.cast_signed());
        }
        let word = match fetch_word(caller, &os, pid, pc)? {
            Ok(word) => word,
            Err(why) => return handle_fault(caller, &os, (pid, tid), &regs, &cpu, Event::Fault(why)),
        };
        let inst = decode_word(word);
        if inst.op == Op::Svc {
            regs.store(caller, &cpu)?;
            regs.set_pc(caller, pc)?;
            return Ok(MAKE_SYSCALL);
        }
        // `brk` and illegal instructions are always block starts in translated code.
        // Once we have stepped at least one instruction, hand them back to translated code.
        if steps > 0 && matches!(inst.op, Op::Brk | Op::Illegal) {
            regs.store(caller, &cpu)?;
            return Ok(pc.cast_signed());
        }
        if inst.op == Op::IcIvau {
            let line = cpu.x(inst.rd) & !(ICACHE_LINE.wrapping_sub(1));
            with_code(caller, |code| code.line_changed(line, line.saturating_add(ICACHE_LINE)));
        }
        let outcome = {
            let mut bus = GuestBus::new(proc_mem(caller, &os, pid)?, &*os.clock);
            wasmos_aarch64::step(&mut cpu, &mut bus, word)
        };
        match outcome {
            Ok(()) => {
                steps = steps.saturating_add(1);
                budget = budget.saturating_sub(1);
                if is_terminator(inst.op) && cpu.pc() & 3 == 0 {
                    regs.store(caller, &cpu)?;
                    return Ok(cpu.pc().cast_signed());
                }
            }
            Err(event @ (Event::Fault(_) | Event::Brk)) => {
                return handle_fault(caller, &os, (pid, tid), &regs, &cpu, event);
            }
            Err(other) => return Err(stop(&cpu, other).into()),
        }
        if budget == 0 {
            if let HostYieldOutcome::Yielded { signal_pending: true } = host_yield_if_expired(caller)? {
                regs.store(caller, &cpu)?;
                regs.set_pc(caller, cpu.pc())?;
                return Ok(DELIVER_SIGNAL);
            }
            budget = SLICE_BUDGET;
        }
    }
}

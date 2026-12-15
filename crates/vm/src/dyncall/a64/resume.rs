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

use std::sync::Arc;

use wasmos_aarch64::decode::sysreg::ICACHE_LINE;
use wasmos_aarch64::decode::{Op, SP, decode_word};
use wasmos_aarch64::{Cpu, Event, Fault};
use wasmos_aarch64_aot::link;
use wasmos_kernel::mem::GuestMem;
use wasmos_kernel::signal::{SIGILL, SIGTRAP};
use wasmtime::{Caller, Extern, Func, Global, Store};

use super::super::{GuestBus, SLICE_BUDGET, proc_mem};
use super::{fault, stop, trap};
use crate::dyn_code::{elf_of, with_code};
use crate::elf_image::RegisterKind;
use crate::epoch::HostYieldOutcome;
use crate::fault::HostTrap;
use crate::linker::{host_yield_if_expired, lock_caller_kernel};
use crate::os::Os;
use crate::state::{StoreData, caller_task};

/// Returned to `__a64_resume` when a signal is queued for the address in `a64.pc`.
/// Every normal return address is 4-byte aligned, so bit 0 unambiguously distinguishes this.
const DELIVER_SIGNAL: i64 = 1;

/// The function `submilli.__a64_resume` is bound to in `store`.
pub(crate) fn bind(store: &mut Store<StoreData>) -> Func {
    Func::wrap(store, resume)
}

/// The calling thread's AArch64 register-file globals.
enum RegisterFile {
    /// Dynamically linked process: shared globals held by `ElfDynamic`.
    Dynamic(Arc<[Global]>),
    /// Statically linked process: globals exported by the calling thread's instance.
    Static(Vec<Global>),
}

impl RegisterFile {
    fn of(caller: &mut Caller<'_, StoreData>) -> Result<Self, HostTrap> {
        if let Some(elf) = elf_of(&*caller) {
            return Ok(Self::Dynamic(Arc::clone(&elf.registers)));
        }
        let mut regs = Vec::with_capacity(link::REGISTERS.len());
        for global in link::REGISTERS {
            let name = format!("{}.{}", link::MODULE, link::register_name(global));
            let Some(Extern::Global(reg)) = caller.get_export(&name) else {
                return Err(fault(SIGILL, None, format!("a64 resume: missing register export `{name}`")));
            };
            regs.push(reg);
        }
        Ok(Self::Static(regs))
    }

    fn get(&self, global: u32) -> Result<&Global, HostTrap> {
        let found = match self {
            Self::Dynamic(regs) => usize::try_from(global).ok().and_then(|i| regs.get(i)),
            Self::Static(regs) => global
                .checked_sub(link::REGISTERS.start)
                .and_then(|i| usize::try_from(i).ok())
                .and_then(|i| regs.get(i)),
        };
        found.ok_or_else(|| fault(SIGILL, None, format!("a64 resume: missing register global {global}")))
    }

    fn load(&self, caller: &mut Caller<'_, StoreData>, cpu: &mut Cpu) -> Result<(), HostTrap> {
        let mut read = |global: u32| -> Result<u128, HostTrap> {
            let reg = self.get(global)?;
            Ok(RegisterKind::bits(&reg.get(&mut *caller)))
        };
        let low = |bits: u128| u64::try_from(bits & u128::from(u64::MAX)).unwrap_or(0);
        for reg in (0..31_u8).chain([SP]) {
            cpu.set_x(reg, low(read(link::x(reg))?));
        }
        cpu.set_nzcv(low(read(link::NZCV)?));
        cpu.set_fpcr(low(read(link::FPCR)?));
        cpu.set_fpsr(low(read(link::FPSR)?));
        cpu.set_tpidr(low(read(link::TPIDR)?));
        for reg in 0..32_u8 {
            cpu.vregs_mut().set(reg, read(link::v(reg))?);
        }
        Ok(())
    }

    fn store(&self, caller: &mut Caller<'_, StoreData>, cpu: &Cpu) -> Result<(), HostTrap> {
        let mut write = |global: u32, kind: RegisterKind, bits: u128| -> Result<(), HostTrap> {
            let reg = self.get(global)?;
            reg.set(&mut *caller, kind.val(bits))
                .map_err(|_| fault(SIGILL, None, format!("a64 resume: register global {global} type mismatch")))
        };
        for reg in (0..31_u8).chain([SP]) {
            write(link::x(reg), RegisterKind::I64, u128::from(cpu.x(reg)))?;
        }
        write(link::NZCV, RegisterKind::I64, u128::from(cpu.nzcv()))?;
        write(link::FPCR, RegisterKind::I64, u128::from(cpu.fpcr()))?;
        write(link::FPSR, RegisterKind::I64, u128::from(cpu.fpsr()))?;
        write(link::TPIDR, RegisterKind::I64, u128::from(cpu.tpidr()))?;
        write(link::RESERVED_ADDR, RegisterKind::I64, u128::from(u64::MAX))?;
        for reg in 0..32_u8 {
            write(link::v(reg), RegisterKind::V128, cpu.vregs().get(reg))?;
        }
        Ok(())
    }

    fn set_pc(&self, caller: &mut Caller<'_, StoreData>, pc: u64) -> Result<(), HostTrap> {
        let reg = self.get(link::PC)?;
        reg.set(&mut *caller, RegisterKind::I64.val(u128::from(pc)))
            .map_err(|_| fault(SIGILL, None, "a64 resume: pc global type mismatch".to_string()))
    }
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
fn fetch_word(caller: &mut Caller<'_, StoreData>, os: &Os, pid: i32, pc: u64) -> Result<Result<u32, Fault>, HostTrap> {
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
    caller: &mut Caller<'_, StoreData>,
    os: &Os,
    (pid, tid): (i32, i32),
    regs: &RegisterFile,
    cpu: &Cpu,
    event: Event,
) -> wasmtime::Result<i64> {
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

fn resume(mut caller: Caller<'_, StoreData>, start_pc: i64) -> wasmtime::Result<i64> {
    let (os, pid, tid) = caller_task(&caller);
    let regs = RegisterFile::of(&mut caller)?;
    let mut cpu = Cpu::new(0);
    regs.load(&mut caller, &mut cpu)?;
    cpu.set_pc(start_pc.cast_unsigned());

    let mut steps = 0_u64;
    let mut budget = SLICE_BUDGET;
    loop {
        let pc = cpu.pc();
        if pc & 3 != 0 {
            let event = Event::Fault(Fault::Misaligned { addr: pc });
            return handle_fault(&mut caller, &os, (pid, tid), &regs, &cpu, event);
        }
        // Never step generated code here: return so the code directory hands it to `elf.rs`.
        if elf_of(&caller).is_some_and(|elf| elf.holds(pc)) {
            regs.store(&mut caller, &cpu)?;
            return Ok(pc.cast_signed());
        }
        let word = match fetch_word(&mut caller, &os, pid, pc)? {
            Ok(word) => word,
            Err(why) => return handle_fault(&mut caller, &os, (pid, tid), &regs, &cpu, Event::Fault(why)),
        };
        let inst = decode_word(word);
        // `svc`, `brk` and illegal instructions are always block starts in translated code.
        // Once we have stepped at least one instruction, hand them back to translated code.
        if steps > 0 && matches!(inst.op, Op::Svc | Op::Brk | Op::Illegal) {
            regs.store(&mut caller, &cpu)?;
            return Ok(pc.cast_signed());
        }
        if inst.op == Op::Svc {
            return Err(fault(SIGILL, Some(pc), format!("cannot resume at svc, pc {pc:#x}")).into());
        }
        if inst.op == Op::IcIvau {
            let line = cpu.x(inst.rd) & !(ICACHE_LINE.wrapping_sub(1));
            with_code(&mut caller, |code| code.line_changed(line, line.saturating_add(ICACHE_LINE)));
        }
        let outcome = {
            let mut bus = GuestBus::new(proc_mem(&mut caller, &os, pid)?, &*os.clock);
            wasmos_aarch64::step(&mut cpu, &mut bus, word)
        };
        match outcome {
            Ok(()) => {
                steps = steps.saturating_add(1);
                budget = budget.saturating_sub(1);
                if is_terminator(inst.op) && cpu.pc() & 3 == 0 {
                    regs.store(&mut caller, &cpu)?;
                    return Ok(cpu.pc().cast_signed());
                }
            }
            Err(event @ (Event::Fault(_) | Event::Brk)) => {
                return handle_fault(&mut caller, &os, (pid, tid), &regs, &cpu, event);
            }
            Err(other) => return Err(stop(&cpu, other).into()),
        }
        if budget == 0 {
            if let HostYieldOutcome::Yielded { signal_pending: true } = host_yield_if_expired(&mut caller)? {
                regs.store(&mut caller, &cpu)?;
                regs.set_pc(&mut caller, cpu.pc())?;
                return Ok(DELIVER_SIGNAL);
            }
            budget = SLICE_BUDGET;
        }
    }
}

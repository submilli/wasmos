//! Instructions of a translated AArch64 executable that the reference executor runs for it
//! (`docs/abi.md` §18.9).
//!
//! Translated code compiles most instructions itself. The rest (Advanced SIMD, and a few
//! rare scalar ones) it executes with a call of `submilli.__a64_exec(state, word, x1, x2)`:
//! the address of the page its SIMD registers travel in, the instruction, and the general
//! registers the instruction's `Rn` and `Rm` fields name. This executes the instruction on
//! the executor of `wasmos_aarch64`, over the process memory with its permissions, and
//! returns what it wrote to the general register its `Rd` field names.
//!
//! `ic ivau` is the one instruction that is not executed: translated code passes the address
//! in its register as `x1`, and what the host translated from code the process generated in
//! that cache line is dropped (`docs/arch.md` §8.16).
//!
//! Only the SIMD registers the decoder says the instruction reads are taken from the page,
//! and only the ones it writes are put back, which is what the caller stored and loads.

#![forbid(unsafe_code)]

use wasmos_aarch64::decode::sysreg::ICACHE_LINE;
use wasmos_aarch64::decode::{Op, decode_word, vbit, xbit};
use wasmos_aarch64::{Cpu, Event, Fault};
use wasmos_kernel::mem::GuestMem;
use wasmos_kernel::signal::{SIGILL, SIGSEGV, SIGTRAP};
use wasmos_wasm_engine::{Func, FuncType, ValType};

use crate::proc_store::{Caller, Store, host_func_raw, raw_words};

use super::bus::GuestBus;
use super::proc_mem;
use crate::dyn_code::with_code;
use crate::fault::{ExecResult, HostTrap, VmResult, classify_resource_error};
use crate::proc_store::caller_task;

/// The function `submilli.__a64_exec` is bound to in `store`.
pub(crate) fn bind(store: &Store) -> VmResult<Func> {
    let ty = FuncType::new([ValType::I64, ValType::I32, ValType::I64, ValType::I64], [ValType::I64]);
    host_func_raw(store, ty, |caller, slots| {
        let [state, word, x1, x2] = raw_words(slots);
        // An `i32` is the low half of its slot.
        let word = u32::try_from(word & 0xffff_ffff).unwrap_or(0);
        let result = exec(caller, state, word, x1, x2)?;
        if let Some(slot) = slots.first_mut() {
            slot.set_u64(result);
        }
        Ok(())
    })
    .map_err(classify_resource_error)
}

fn fault(sig: u8, addr: Option<u64>, what: String) -> HostTrap {
    HostTrap::A64Fault { sig, addr, what }
}

fn exec(caller: &mut Caller<'_, '_>, state: u64, word: u32, x1: u64, x2: u64) -> ExecResult<u64> {
    let (os, pid, _) = caller_task(caller);
    super::a64_profile::record(word);
    let inst = decode_word(word);
    if inst.op == Op::IcIvau {
        let line = x1 & !(ICACHE_LINE.wrapping_sub(1));
        with_code(caller, |code| code.line_changed(line, line.saturating_add(ICACHE_LINE)));
        return Ok(0);
    }
    let (uses, defs) = inst.uses_defs();
    let slot = |reg: u8| state.wrapping_add(u64::from(reg).wrapping_mul(16));
    let refused = |verb: &str| fault(SIGSEGV, Some(state), format!("SIMD registers at {state:#x}: {verb} refused"));

    let mut cpu = Cpu::new(0);
    {
        let mem = proc_mem(caller, &os, pid)?;
        for reg in (0..32_u8).filter(|&reg| uses & vbit(reg) != 0) {
            let mut bytes = [0_u8; 16];
            mem.read_into(slot(reg), &mut bytes).map_err(|_| refused("load"))?;
            cpu.vregs_mut().set(reg, u128::from_le_bytes(bytes));
        }
    }
    // `Rm` first: where the two fields name one register, the instruction reads `Rn`.
    cpu.set_x(inst.rm, x2);
    if uses & xbit(inst.rn) != 0 {
        cpu.set_x(inst.rn, x1);
    }
    let mut bus = GuestBus::new(proc_mem(caller, &os, pid)?, &*os.clock);
    wasmos_aarch64::step(&mut cpu, &mut bus, word).map_err(|event| match event {
        Event::Fault(Fault::Load { addr }) => fault(SIGSEGV, Some(addr), format!("load at {addr:#x} refused")),
        Event::Fault(Fault::Store { addr }) => fault(SIGSEGV, Some(addr), format!("store at {addr:#x} refused")),
        Event::Brk => fault(SIGTRAP, None, format!("brk #{}, pc {:#x}", inst.imm, x1)),
        _ => fault(SIGILL, None, format!("illegal instruction {word:#010x}")),
    })?;
    let mut mem = proc_mem(caller, &os, pid)?;
    for reg in (0..32_u8).filter(|&reg| defs & vbit(reg) != 0) {
        mem.write_bytes(slot(reg), &cpu.vregs().get(reg).to_le_bytes()).map_err(|_| refused("store"))?;
    }
    Ok(cpu.x(inst.rd))
}

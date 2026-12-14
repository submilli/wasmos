//! Loads and stores.

use super::{Event, Fault};
use crate::bus::Bus;
use crate::cpu::Cpu;
use crate::decode::{Extend, Inst, Mode, Op};

pub(super) fn load<B: Bus + ?Sized>(bus: &mut B, addr: u64, size: usize) -> Result<u128, Event> {
    let mut bytes = [0_u8; 16];
    // `size` is a power of two up to 16.
    let buf = bytes.get_mut(..size).ok_or(Event::Fault(Fault::Illegal))?;
    bus.load(addr, buf).map_err(|refused| Event::Fault(Fault::Load { addr: refused.addr }))?;
    Ok(u128::from_le_bytes(bytes))
}

pub(super) fn store<B: Bus + ?Sized>(bus: &mut B, addr: u64, value: u128, size: usize) -> Result<(), Event> {
    let bytes = value.to_le_bytes();
    let buf = bytes.get(..size).ok_or(Event::Fault(Fault::Illegal))?;
    bus.store(addr, buf).map_err(|refused| Event::Fault(Fault::Store { addr: refused.addr }))
}

/// The address an instruction accesses, and what it writes back to its base register.
pub(super) fn address(cpu: &Cpu, pc: u64, inst: &Inst) -> (u64, Option<u64>) {
    let base = cpu.x(inst.rn);
    let offset = base.wrapping_add(inst.imm as u64);
    match inst.mode {
        Mode::Imm => (offset, None),
        Mode::Shifted | Mode::Extended => {
            let index = Extend::of(inst.shift).apply(cpu.x(inst.rm));
            (base.wrapping_add(index.wrapping_shl(inst.amount.into())), None)
        }
        Mode::Pre => (offset, Some(offset)),
        Mode::Post => (base, Some(offset)),
        Mode::Literal => (pc.wrapping_add(inst.imm as u64), None),
    }
}

/// `value` of `1 << size` bytes, sign-extended to 64 bits, or to 32 for a 32-bit register.
const fn sign_extend(value: u64, size: u8, sf: bool) -> u64 {
    let unused = 64_u32.saturating_sub(8_u32.wrapping_shl(size as u32));
    let extended = (value.wrapping_shl(unused) as i64).wrapping_shr(unused) as u64;
    if sf { extended } else { extended & 0xffff_ffff }
}

/// Executes a load or store. Memory is accessed first, so that a fault changes nothing, the
/// base register is written back next and a loaded register last.
pub(super) fn execute<B: Bus + ?Sized>(cpu: &mut Cpu, bus: &mut B, pc: u64, inst: &Inst) -> Result<(), Event> {
    let (addr, writeback) = address(cpu, pc, inst);
    let bytes = 1_usize.wrapping_shl(inst.size.into());
    let second = addr.wrapping_add(bytes as u64);
    let back = |cpu: &mut Cpu| {
        if let Some(value) = writeback {
            cpu.set_x(inst.rn, value);
        }
    };
    match inst.op {
        Op::Ldr | Op::Ldrs => {
            let value = load(bus, addr, bytes)? as u64;
            back(cpu);
            let value = if matches!(inst.op, Op::Ldrs) { sign_extend(value, inst.size, inst.sf) } else { value };
            cpu.set_x(inst.rd, value);
        }
        Op::Str => {
            store(bus, addr, cpu.x(inst.rd).into(), bytes)?;
            back(cpu);
        }
        Op::Ldp | Op::Ldpsw => {
            // One access of both, so that a fault in the second leaves the first unread.
            let both = load(bus, addr, bytes.wrapping_mul(2))?;
            let mask = if bytes == 8 { u128::from(u64::MAX) } else { 0xffff_ffff };
            let (mut first, mut last) = ((both & mask) as u64, (both.wrapping_shr(8_u32.wrapping_mul(bytes as u32)) & mask) as u64);
            if matches!(inst.op, Op::Ldpsw) {
                (first, last) = (sign_extend(first, 2, true), sign_extend(last, 2, true));
            }
            back(cpu);
            cpu.set_x(inst.rd, first);
            cpu.set_x(inst.ra, last);
        }
        Op::Stp => {
            let mask = if bytes == 8 { u64::MAX } else { 0xffff_ffff };
            let both = u128::from(cpu.x(inst.rd) & mask)
                | u128::from(cpu.x(inst.ra) & mask).wrapping_shl(8_u32.wrapping_mul(bytes as u32));
            store(bus, addr, both, bytes.wrapping_mul(2))?;
            back(cpu);
        }
        Op::LdrV => {
            let value = load(bus, addr, bytes)?;
            back(cpu);
            cpu.vregs_mut().set(inst.rd, value);
        }
        Op::StrV => {
            store(bus, addr, cpu.vregs().get(inst.rd), bytes)?;
            back(cpu);
        }
        Op::LdpV => {
            let first = load(bus, addr, bytes)?;
            let last = load(bus, second, bytes)?;
            back(cpu);
            cpu.vregs_mut().set(inst.rd, first);
            cpu.vregs_mut().set(inst.ra, last);
        }
        Op::StpV => {
            // Both registers go in one access, so a fault leaves nothing written, as it
            // does in translated code.
            if bytes == 16 {
                let mut both = [0_u8; 32];
                let (low, high) = both.split_at_mut(16);
                low.copy_from_slice(&cpu.vregs().get(inst.rd).to_le_bytes());
                high.copy_from_slice(&cpu.vregs().get(inst.ra).to_le_bytes());
                bus.store(addr, &both).map_err(|refused| Event::Fault(Fault::Store { addr: refused.addr }))?;
            } else {
                let low_bits = 8_u32.wrapping_mul(bytes as u32);
                let mask = !u128::MAX.wrapping_shl(low_bits);
                let both = (cpu.vregs().get(inst.rd) & mask) | (cpu.vregs().get(inst.ra) & mask).wrapping_shl(low_bits);
                store(bus, addr, both, bytes.wrapping_mul(2))?;
            }
            back(cpu);
        }
        _ => return Err(Event::Fault(Fault::Illegal)),
    }
    Ok(())
}

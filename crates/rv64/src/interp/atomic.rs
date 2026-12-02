//! A: `lr`/`sc` and the `amo*` family, with the meaning the ahead-of-time translator gives them
//! (`wasmos-rv64-aot`, `Lower::atomic` in `lower/ops.rs`).
//!
//! - `lr` loads, and reserves the address with the value it read.
//! - `sc` succeeds if the reservation is for its address and a compare-and-exchange of the
//!   reserved value with the new one does; it drops the reservation either way. So a store in
//!   between that put the same value back is not noticed, as in translated code.
//! - `amo*` is a compare-and-exchange loop on the bus, so it is atomic against other threads
//!   with nothing but [`Bus::compare_exchange`].
//!
//! Where the reservation is dropped besides `sc` is the interpreter's version of the
//! translator's rule (`Lower::drop_reservation`, `docs/abi.md` §16.8): see `run` and the
//! control transfers in `execute`, and `docs/arch.md` §8.4 for where the two can differ.
//!
//! The address must be a multiple of the access size, or the instruction faults with
//! [`Fault::Misaligned`].

use super::int::sext32;
use super::{load, Event, Fault};
use crate::bus::Bus;
use crate::cpu::Cpu;
use crate::decode::{Inst, Op};

/// `sc`'s result when it does not store. RISC-V only says nonzero; this is what the
/// translator writes.
const SC_FAILED: u64 = 1;

/// `lr`: returns the value for `rd`.
pub(super) fn lr<B: Bus + ?Sized>(cpu: &mut Cpu, bus: &mut B, inst: &Inst) -> Result<u64, Event> {
    let (addr, size) = aligned(cpu, inst)?;
    let value = widen(inst, load(bus, addr, size)?);
    cpu.reserve(addr, value);
    Ok(value)
}

/// `sc`: returns 0 if it stored, [`SC_FAILED`] if not.
pub(super) fn sc<B: Bus + ?Sized>(cpu: &mut Cpu, bus: &mut B, inst: &Inst) -> Result<u64, Event> {
    let (addr, size) = aligned(cpu, inst)?;
    let Some(reserved) = cpu.take_reservation() else { return Ok(SC_FAILED) };
    if reserved.addr != addr {
        return Ok(SC_FAILED);
    }
    let stored = compare_exchange(bus, addr, size, reserved.value, cpu.x(inst.rs2))?.is_none();
    Ok(if stored { 0 } else { SC_FAILED })
}

/// `amoswap` .. `amomaxu`: returns the value memory held before, for `rd`.
pub(super) fn amo<B: Bus + ?Sized>(cpu: &mut Cpu, bus: &mut B, inst: &Inst) -> Result<u64, Event> {
    let (addr, size) = aligned(cpu, inst)?;
    let operand = cpu.x(inst.rs2);
    // A guess at what memory holds; each failed exchange replaces it with what it found.
    let mut old = 0;
    loop {
        let new = combine(inst, old, operand);
        match compare_exchange(bus, addr, size, old, new)? {
            None => return Ok(widen(inst, old)),
            Some(found) => old = found,
        }
    }
}

/// What an `amo*` stores, given what memory held and `rs2`.
fn combine(inst: &Inst, old: u64, operand: u64) -> u64 {
    // Signed comparisons see both sign-extended, unsigned ones both zero-extended, from the
    // width of the instruction.
    let (signed_old, signed_operand) = (widen(inst, old) as i64, widen(inst, operand) as i64);
    let mask = if inst.dbl { u64::MAX } else { u64::from(u32::MAX) };
    let (unsigned_old, unsigned_operand) = (old & mask, operand & mask);
    match inst.op {
        Op::AmoSwap => operand,
        Op::AmoAdd => old.wrapping_add(operand),
        Op::AmoXor => old ^ operand,
        Op::AmoAnd => old & operand,
        Op::AmoOr => old | operand,
        Op::AmoMin => signed_old.min(signed_operand) as u64,
        Op::AmoMax => signed_old.max(signed_operand) as u64,
        Op::AmoMinu => unsigned_old.min(unsigned_operand),
        _ => unsigned_old.max(unsigned_operand),
    }
}

/// The address in `rs1` and the access size, or `Misaligned` if the one is not a multiple of
/// the other.
fn aligned(cpu: &Cpu, inst: &Inst) -> Result<(u64, usize), Event> {
    let addr = cpu.x(inst.rs1);
    let size: u8 = if inst.dbl { 8 } else { 4 };
    if !addr.is_multiple_of(u64::from(size)) {
        return Err(Event::Fault(Fault::Misaligned { addr }));
    }
    Ok((addr, usize::from(size)))
}

/// A value of the instruction's width as it goes into a register: `.w` sign-extends.
fn widen(inst: &Inst, value: u64) -> u64 {
    if inst.dbl {
        value
    } else {
        sext32(value as u32)
    }
}

/// Exchanges the low `size` bytes of `expected` for those of `new`. `None` if it stored, or
/// what memory held instead (zero-extended). A refusal is a store fault, as for every `sc`
/// and `amo*` on RISC-V.
fn compare_exchange<B: Bus + ?Sized>(
    bus: &mut B,
    addr: u64,
    size: usize,
    expected: u64,
    new: u64,
) -> Result<Option<u64>, Event> {
    let mut old = expected.to_le_bytes();
    let new = new.to_le_bytes();
    let (old_bytes, new_bytes) = match (old.get_mut(..size), new.get(..size)) {
        (Some(old_bytes), Some(new_bytes)) => (old_bytes, new_bytes),
        _ => return Err(Event::Fault(Fault::Illegal)),
    };
    let stored = bus
        .compare_exchange(addr, old_bytes, new_bytes)
        .map_err(|refused| Event::Fault(Fault::Store { addr: refused.addr }))?;
    // Above `size`, `old` still holds bytes of `expected`.
    let mask = if size == 8 { u64::MAX } else { u64::from(u32::MAX) };
    let found = u64::from_le_bytes(old) & mask;
    Ok(if stored { None } else { Some(found) })
}

//! The exclusive loads and stores and the LSE atomics, on `Bus::compare_exchange`.
//!
//! An exclusive load remembers the address it read and the value it found there. The
//! exclusive store that follows succeeds if memory still holds that value, which it finds
//! out and acts on in one atomic step. This is the meaning translated code gives the pair
//! (`docs/abi.md` §18.2); it is weaker than the architecture's in one way that programs do
//! not observe: a store by another thread that puts the same value back does not make it
//! fail.
//!
//! A pair of 64-bit registers (`ldxp`, `stxp`, `casp`) is two such steps, the second of
//! which is not atomic with the first. Threads of a process do not run in parallel, so this
//! is visible only to another process that shares the memory.

use super::mem::load;
use super::{Event, Fault};
use crate::bus::Bus;
use crate::cpu::{Cpu, Reservation};
use crate::decode::{Inst, Op};

fn fault(refused: crate::bus::BusFault) -> Event {
    Event::Fault(Fault::Store { addr: refused.addr })
}

fn load_acquire<B: Bus + ?Sized>(bus: &mut B, addr: u64, size: usize) -> Result<u64, Event> {
    let mut bytes = [0_u8; 8];
    let buf = bytes.get_mut(..size).ok_or(Event::Fault(Fault::Illegal))?;
    bus.load_acquire(addr, buf)
        .map_err(|refused| Event::Fault(Fault::Load { addr: refused.addr }))?;
    Ok(u64::from_le_bytes(bytes))
}

fn store_release<B: Bus + ?Sized>(bus: &mut B, addr: u64, value: u64, size: usize) -> Result<(), Event> {
    let bytes = value.to_le_bytes();
    let buf = bytes.get(..size).ok_or(Event::Fault(Fault::Illegal))?;
    bus.store_release(addr, buf).map_err(fault)
}

/// Atomically replaces the `bytes` bytes at `addr` with `new` if they are `expected`.
/// Returns what was there.
fn exchange<B: Bus + ?Sized>(bus: &mut B, addr: u64, expected: u64, new: u64, bytes: usize) -> Result<u64, Event> {
    let mut old = [0_u8; 8];
    old.copy_from_slice(&expected.to_le_bytes());
    let new = new.to_le_bytes();
    let (Some(old_part), Some(new_part)) = (old.get_mut(..bytes), new.get(..bytes)) else {
        return Err(Event::Fault(Fault::Illegal));
    };
    let swapped = bus.compare_exchange(addr, old_part, new_part).map_err(fault)?;
    Ok(if swapped { expected & mask(bytes) } else { u64::from_le_bytes(old) & mask(bytes) })
}

const fn mask(bytes: usize) -> u64 {
    if bytes >= 8 { u64::MAX } else { !u64::MAX.wrapping_shl((bytes as u32).wrapping_mul(8)) }
}

const fn sign_extend(value: u64, bytes: usize) -> i64 {
    let unused = 64_u32.saturating_sub((bytes as u32).wrapping_mul(8));
    (value.wrapping_shl(unused) as i64).wrapping_shr(unused)
}

/// What an atomic memory operation stores, given what memory holds and its operand.
fn combine(op: Op, old: u64, operand: u64, bytes: usize) -> u64 {
    let (signed_old, signed_operand) = (sign_extend(old, bytes), sign_extend(operand, bytes));
    let (old, operand) = (old & mask(bytes), operand & mask(bytes));
    match op {
        Op::Swp => operand,
        Op::Ldadd => old.wrapping_add(operand),
        Op::Ldclr => old & !operand,
        Op::Ldeor => old ^ operand,
        Op::Ldset => old | operand,
        Op::Ldsmax => signed_old.max(signed_operand) as u64,
        Op::Ldsmin => signed_old.min(signed_operand) as u64,
        Op::Ldumax => old.max(operand),
        _ => old.min(operand),
    }
}

pub(super) fn execute<B: Bus + ?Sized>(cpu: &mut Cpu, bus: &mut B, inst: &Inst) -> Result<(), Event> {
    let addr = cpu.x(inst.rn);
    let bytes = 1_usize.wrapping_shl(inst.size.into());
    let pair = matches!(inst.op, Op::Ldxp | Op::Stxp | Op::Casp);
    let aligned_to = if pair { bytes.wrapping_mul(2) } else { bytes } as u64;
    if addr & aligned_to.wrapping_sub(1) != 0 {
        return Err(Event::Fault(Fault::Misaligned { addr }));
    }
    let second = addr.wrapping_add(bytes as u64);
    match inst.op {
        Op::Ldar => {
            let value = load_acquire(bus, addr, bytes)?;
            cpu.set_x(inst.rd, value);
        }
        Op::Stlr => {
            store_release(bus, addr, cpu.x(inst.rd), bytes)?;
        }
        Op::Ldxr => {
            let value = load_acquire(bus, addr, bytes)?;
            cpu.reserve(Reservation { addr, size: inst.size, pair: false, value: [value, 0] });
            cpu.set_x(inst.rd, value);
        }
        Op::Ldxp => {
            let both = load(bus, addr, bytes.wrapping_mul(2))?;
            let low = (both as u64) & mask(bytes);
            let high = (both.wrapping_shr((bytes as u32).wrapping_mul(8)) as u64) & mask(bytes);
            cpu.reserve(Reservation { addr, size: inst.size, pair: true, value: [low, high] });
            cpu.set_x(inst.rd, low);
            cpu.set_x(inst.rm, high);
        }
        Op::Stxr | Op::Stxp => {
            let held = cpu.take_reservation().filter(|held| {
                held.addr == addr && held.size == inst.size && held.pair == pair
            });
            let stored = match held {
                None => false,
                Some(held) => {
                    let [low, high] = held.value;
                    store_exclusive(bus, addr, second, bytes, pair, [low, high], [cpu.x(inst.rd), cpu.x(inst.rm)])?
                }
            };
            cpu.set_x(inst.ra, u64::from(!stored));
        }
        Op::Cas => {
            let expected = cpu.x(inst.ra) & mask(bytes);
            let old = exchange(bus, addr, expected, cpu.x(inst.rd), bytes)?;
            cpu.set_x(inst.ra, old);
        }
        Op::Casp => {
            let (rs2, rt2) = (inst.ra.saturating_add(1), inst.rd.saturating_add(1));
            let expected = [cpu.x(inst.ra) & mask(bytes), cpu.x(rs2) & mask(bytes)];
            let new = [cpu.x(inst.rd), cpu.x(rt2)];
            let both = load(bus, addr, bytes.wrapping_mul(2))?;
            let found = [(both as u64) & mask(bytes), (both.wrapping_shr((bytes as u32).wrapping_mul(8)) as u64) & mask(bytes)];
            // Needs write permission whether or not it stores.
            let [found_low, found_high] = found;
            exchange(bus, addr, found_low, found_low, bytes)?;
            if found == expected {
                let [low, high] = expected;
                store_exclusive(bus, addr, second, bytes, true, [low, high], new)?;
            }
            cpu.set_x(inst.ra, found_low);
            cpu.set_x(rs2, found_high);
        }
        _ => {
            let operand = cpu.x(inst.ra);
            let mut old = load(bus, addr, bytes)? as u64;
            loop {
                let found = exchange(bus, addr, old, combine(inst.op, old, operand, bytes), bytes)?;
                if found == old {
                    break;
                }
                old = found;
            }
            cpu.set_x(inst.rd, old);
        }
    }
    Ok(())
}

/// Stores `new` at `addr` if memory holds `expected`. For a pair of two 4-byte values that
/// is one 8-byte step; for two 8-byte values the second follows the first.
fn store_exclusive<B: Bus + ?Sized>(
    bus: &mut B,
    addr: u64,
    second: u64,
    bytes: usize,
    pair: bool,
    expected: [u64; 2],
    new: [u64; 2],
) -> Result<bool, Event> {
    let ([expected_low, expected_high], [new_low, new_high]) = (expected, new);
    if !pair {
        return Ok(exchange(bus, addr, expected_low, new_low, bytes)? == expected_low);
    }
    if bytes == 4 {
        let join = |low: u64, high: u64| (low & mask(4)) | high.wrapping_shl(32);
        let expected = join(expected_low, expected_high);
        return Ok(exchange(bus, addr, expected, join(new_low, new_high), 8)? == expected);
    }
    if load(bus, second, 8)? as u64 != expected_high {
        return Ok(false);
    }
    if exchange(bus, addr, expected_low, new_low, 8)? != expected_low {
        return Ok(false);
    }
    exchange(bus, second, expected_high, new_high, 8)?;
    Ok(true)
}

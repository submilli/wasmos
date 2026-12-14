//! Fuzz target comparing the three ways `wasmos-aarch64` runs code (`docs/arch.md` §8.16):
//! `run`, `run_cached` and `run_profiled`. They must return the same events and leave the
//! same registers and memory, with the same loads and stores in the same order, whatever the
//! code does to itself and whatever changes it or its protection between two calls.
//!
//! The programs are generated: arithmetic, branches, calls and returns, loads from and stores
//! into the program's own bytes (scalar, pair, indexed, atomic, exclusive and SIMD), `ic
//! ivau`, the counter, and arbitrary words. A second copy of some code is at an address that
//! has the same slot of the cache and of the heat table as the first.

use wasmos_aarch64::{run, run_cached, run_profiled, Bus, BusFault, Cpu, DecodeCache, Event, Heat};

use crate::{check, Cursor};

const BASE: u64 = 0x0100_0000;
/// `DecodeCache` and `Heat` have 2048 slots indexed by `(pc >> 2) & 2047`, so `BASE` and
/// `BASE + ALIAS` share one.
const ALIAS: u64 = 0x2000;
const MEM: usize = 0x2400;
/// The register the programs keep [`BASE`] in.
const X19: u32 = 19;
const RET: u32 = 0xd65f_03c0;
const BRK: u32 = 0xd420_0000;

/// One piece of memory that can be read, with a range that can be executed and one that can
/// be written, and a record of what was asked of it.
#[derive(Clone)]
struct Memory {
    bytes: Vec<u8>,
    exec: core::ops::Range<u64>,
    write: core::ops::Range<u64>,
    time: u64,
    trace: u64,
}

impl Memory {
    fn range(&self, addr: u64, len: usize) -> Result<core::ops::Range<usize>, BusFault> {
        let start = addr.checked_sub(BASE).and_then(|at| usize::try_from(at).ok()).ok_or(BusFault { addr })?;
        let end = start.checked_add(len).filter(|end| *end <= self.bytes.len()).ok_or(BusFault { addr })?;
        Ok(start..end)
    }

    fn within(range: &core::ops::Range<u64>, addr: u64, len: usize) -> bool {
        let end = addr.saturating_add(u64::try_from(len).unwrap_or(u64::MAX));
        range.start <= addr && end <= range.end
    }

    fn note(&mut self, what: u64, addr: u64, bytes: &[u8]) {
        let mut hash = self.trace.rotate_left(9) ^ what ^ addr.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        for &byte in bytes {
            hash = hash.rotate_left(5) ^ u64::from(byte);
        }
        self.trace = hash;
    }

    fn poke(&mut self, offset: u64, bytes: &[u8]) {
        if let Ok(range) = self.range(BASE.saturating_add(offset), bytes.len()) {
            if let Some(held) = self.bytes.get_mut(range) {
                held.copy_from_slice(bytes);
            }
        }
    }

    fn subrange(lo: u16, hi: u16) -> core::ops::Range<u64> {
        let (lo, hi) = (u64::from(lo.min(hi)).min(MEM as u64), u64::from(lo.max(hi)).min(MEM as u64));
        BASE.saturating_add(lo)..BASE.saturating_add(hi)
    }
}

impl Bus for Memory {
    /// Fetches are not part of the record: saving them is what the cache is for.
    fn fetch(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), BusFault> {
        let range = self.range(addr, buf.len())?;
        if !Self::within(&self.exec, addr, buf.len()) {
            return Err(BusFault { addr });
        }
        buf.copy_from_slice(self.bytes.get(range).ok_or(BusFault { addr })?);
        Ok(())
    }

    fn load(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), BusFault> {
        let range = self.range(addr, buf.len())?;
        buf.copy_from_slice(self.bytes.get(range).ok_or(BusFault { addr })?);
        self.note(1, addr, buf);
        Ok(())
    }

    fn store(&mut self, addr: u64, bytes: &[u8]) -> Result<(), BusFault> {
        let range = self.range(addr, bytes.len())?;
        if !Self::within(&self.write, addr, bytes.len()) {
            return Err(BusFault { addr });
        }
        self.bytes.get_mut(range).ok_or(BusFault { addr })?.copy_from_slice(bytes);
        self.note(2, addr, bytes);
        Ok(())
    }

    fn compare_exchange(&mut self, addr: u64, old: &mut [u8], new: &[u8]) -> Result<bool, BusFault> {
        let range = self.range(addr, old.len())?;
        if !Self::within(&self.write, addr, old.len()) {
            return Err(BusFault { addr });
        }
        let found = self.bytes.get_mut(range).ok_or(BusFault { addr })?;
        let same = found == old;
        if same {
            found.copy_from_slice(new);
        } else {
            old.copy_from_slice(found);
        }
        self.note(3, addr, new);
        Ok(same)
    }

    fn time(&mut self) -> u64 {
        self.time = self.time.wrapping_add(7);
        self.note(4, self.time, &[]);
        self.time
    }
}

/// One of the three executors, with the memory it runs against.
struct Hart {
    cpu: Cpu,
    memory: Memory,
}

/// `run_profiled` up to `budget` instructions: a block reported hot is refused or given more
/// time, as a caller without a translation does, and the run goes on.
fn profiled(hart: &mut Hart, cache: &mut DecodeCache, heat: &mut Heat, budget: u64, refuse: bool) -> Event {
    let start = hart.cpu.instret();
    // A block given more time is reported again once it has run that long: so many times.
    for _ in 0..4096_u32 {
        let left = budget.saturating_sub(hart.cpu.instret().wrapping_sub(start));
        match run_profiled(&mut hart.cpu, &mut hart.memory, cache, heat, left) {
            Event::Hot => {
                if refuse || heat.threshold() == 0 {
                    heat.refuse(hart.cpu.pc());
                } else {
                    heat.cool(hart.cpu.pc());
                }
            }
            event => return event,
        }
    }
    check(false, "run_profiled reported hot blocks without end");
    Event::Hot
}

struct Trio {
    plain: Hart,
    cached: Hart,
    counted: Hart,
    cache: DecodeCache,
    counted_cache: DecodeCache,
    heat: Heat,
}

impl Trio {
    fn new(cpu: Cpu, memory: Memory, threshold: u32) -> Self {
        let hart = || Hart { cpu: cpu.clone(), memory: memory.clone() };
        Self {
            plain: hart(),
            cached: hart(),
            counted: hart(),
            cache: DecodeCache::new(),
            counted_cache: DecodeCache::new(),
            heat: Heat::new(threshold),
        }
    }

    fn each(&mut self, mut f: impl FnMut(&mut Hart)) {
        f(&mut self.plain);
        f(&mut self.cached);
        f(&mut self.counted);
    }

    fn run(&mut self, budget: u64, refuse: bool) -> Event {
        let event = run(&mut self.plain.cpu, &mut self.plain.memory, budget);
        check(event != Event::Hot, "run reported a hot block");
        let cached = run_cached(&mut self.cached.cpu, &mut self.cached.memory, &mut self.cache, budget);
        let counted = profiled(&mut self.counted, &mut self.counted_cache, &mut self.heat, budget, refuse);
        for (name, other, got) in [("run_cached", &self.cached, cached), ("run_profiled", &self.counted, counted)] {
            if got != event || other.cpu != self.plain.cpu {
                eprintln!("{name}: {got:?} at {:#x}, run: {event:?} at {:#x}", other.cpu.pc(), self.plain.cpu.pc());
            }
            check(got == event, "another event than run's");
            check(other.cpu == self.plain.cpu, "other registers than run's");
            check(other.memory.trace == self.plain.memory.trace, "other loads and stores than run's");
            check(other.memory.bytes == self.plain.memory.bytes, "other memory than run's");
        }
        event
    }
}

fn reg(cur: &mut Cursor<'_>) -> u32 {
    u32::from(cur.u8() & 7)
}

/// One instruction of a generated program. `at` is its index.
fn instruction(cur: &mut Cursor<'_>, at: u32, count: u32) -> u32 {
    let (rd, rn, rm) = (reg(cur), reg(cur), reg(cur));
    let imm = u32::from(cur.u8());
    // An offset in instructions to somewhere in the program, never zero.
    let target = u32::from(cur.u8()).checked_rem(count).unwrap_or(0);
    let hop = if target == at { 1 } else { target.wrapping_sub(at) };
    // A byte offset into the program, for loads and stores through x19.
    let slot = u32::from(cur.u8()).checked_rem(count).unwrap_or(0).wrapping_mul(4);
    match cur.u8() % 30 {
        0 | 1 => 0x9100_0000 | imm << 10 | rn << 5 | rd,                  // add xd, xn, #imm
        2 => 0xf100_0400 | rn << 5 | rd,                                   // subs xd, xn, #1
        3 => 0x8b00_0000 | rm << 16 | rn << 5 | rd,                        // add xd, xn, xm
        4 => 0x9b00_7c00 | rm << 16 | rn << 5 | rd,                        // mul xd, xn, xm
        5 => 0xd280_0000 | imm << 5 | rd,                                  // movz xd, #imm
        6 => 0x5400_0000 | (hop & 0x7_ffff) << 5 | (imm & 15),             // b.cond
        7 => 0xb400_0000 | (hop & 0x7_ffff) << 5 | rd,                     // cbz xd
        8 => 0xb500_0000 | (hop & 0x7_ffff) << 5 | rd,                     // cbnz xd
        9 => 0x1400_0000 | (hop & 0x03ff_ffff),                            // b
        10 => 0x9400_0000 | (hop & 0x03ff_ffff),                           // bl
        11 => RET,
        12 => 0x1400_0000 | ((ALIAS as u32 / 4).wrapping_sub(at) & 0x03ff_ffff), // b to the other copy
        13 => 0xf940_0000 | (slot / 8) << 10 | X19 << 5 | rd,              // ldr xd, [x19, #slot]
        14 | 15 => 0xf900_0000 | (slot / 8) << 10 | X19 << 5 | rd,         // str xd, [x19, #slot]
        16 | 17 => 0xb900_0000 | (slot / 4) << 10 | X19 << 5 | rd,         // str wd, [x19, #slot]
        18 => 0x3900_0000 | slot << 10 | X19 << 5 | rd,                    // strb wd, [x19, #slot]
        19 => 0xf820_6800 | rm << 16 | X19 << 5 | rd,                      // str xd, [x19, xm]
        20 => 0xa900_0000 | ((slot / 8) & 0x3f) << 15 | rm << 10 | X19 << 5 | rd, // stp xd, xm, [x19, #slot]
        21 => 0xf820_0000 | rm << 16 | X19 << 5 | rd,                      // ldadd xm, xd, [x19]
        22 => 0xc85f_7c00 | X19 << 5 | rd,                                 // ldxr xd, [x19]
        23 => 0xc800_7c00 | rm << 16 | X19 << 5 | rd,                      // stxr wm, xd, [x19]
        24 => 0x4c00_7000 | X19 << 5 | rd,                                 // st1 {vd.16b}, [x19]
        25 => 0x3d80_0000 | (slot / 16) << 10 | X19 << 5 | rd,             // str qd, [x19, #slot]
        26 => 0xd50b_7520 | X19,                                           // ic ivau, x19
        27 => 0xd53b_e040 | rd,                                            // mrs xd, cntvct_el0
        28 => 0xd61f_0000 | rn << 5,                                       // br xn
        _ => cur.u32(),
    }
}

fn program(cur: &mut Cursor<'_>) -> Vec<u8> {
    let count = u32::from(cur.u8() & 31).saturating_add(8);
    let mut out = Vec::new();
    for at in 0..count {
        out.extend_from_slice(&instruction(cur, at, count).to_le_bytes());
    }
    out.extend_from_slice(&BRK.to_le_bytes());
    out
}

pub fn fuzz_a64_run_vs_cached(data: &[u8]) {
    let mut cur = Cursor::new(data);
    let whole = BASE..BASE.saturating_add(MEM as u64);
    let mut memory = Memory { bytes: vec![0; MEM], exec: whole.clone(), write: whole, time: cur.u64(), trace: 0 };
    memory.poke(0, &program(&mut cur));
    memory.poke(ALIAS, &program(&mut cur));

    let mut cpu = Cpu::new(if cur.u8() & 3 == 0 { 0 } else { BASE });
    for reg in 0..8_u8 {
        // Small numbers, addresses in the program, and anything.
        let value = match cur.u8() & 3 {
            0 => u64::from(cur.u8() & 15),
            1 => BASE.saturating_add(u64::from(cur.u8() & 0x7c)),
            2 => u64::from(cur.u8() & 0x78),
            _ => cur.u64(),
        };
        cpu.set_x(reg, value);
        cpu.vregs_mut().set(reg, u128::from(cur.u64()) | u128::from(cur.u64()) << 64);
    }
    cpu.set_x(X19 as u8, BASE);
    cpu.set_x(30, BASE.saturating_add(u64::from(cur.u8() & 0x3c)));
    cpu.set_flags(cur.u8() & 15);
    cpu.set_pc(BASE);
    let threshold = u32::from(cur.u8() & 31);
    let mut trio = Trio::new(cpu, memory, threshold);

    for _ in 0..24 {
        match cur.u8() & 7 {
            0..=4 => {
                let budget = u64::from(cur.u8() & 63);
                let refuse = cur.u8() & 1 == 0;
                if trio.run(budget, refuse) != Event::Budget {
                    // Somewhere else in either copy.
                    let alias = if cur.u8() & 1 == 0 { 0 } else { ALIAS };
                    let pc = BASE.saturating_add(alias).saturating_add(u64::from(cur.u8() & 0x7c));
                    trio.each(|hart| hart.cpu.set_pc(pc));
                }
            }
            5 => {
                // The code changes from outside, and the caches are told only sometimes: a
                // block is checked against memory whenever it is entered.
                let alias = if cur.u8() & 1 == 0 { 0 } else { ALIAS };
                let offset = alias.saturating_add(u64::from(cur.u8() & 0x7c));
                let mut patch = [0_u8; 8];
                cur.fill(&mut patch);
                trio.each(|hart| hart.memory.poke(offset, &patch));
                if cur.u8() & 1 != 0 {
                    trio.cache.invalidate(BASE.saturating_add(offset), 8);
                    trio.counted_cache.invalidate(BASE.saturating_add(offset), 8);
                }
            }
            6 => {
                let range = Memory::subrange(cur.u16(), cur.u16());
                let exec = cur.u8() & 1 == 0;
                trio.each(|hart| {
                    if exec {
                        hart.memory.exec = range.clone();
                    } else {
                        hart.memory.write = range.clone();
                    }
                });
            }
            _ => match cur.u8() & 3 {
                0 => trio.cache.clear(),
                1 => trio.counted_cache.clear(),
                2 => trio.heat.clear(),
                _ => {
                    let _ = trio.heat.take_flushed();
                }
            },
        }
    }
}

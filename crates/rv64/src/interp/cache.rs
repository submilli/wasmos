//! The decode cache (`docs/arch.md` §8.8): instructions kept decoded between calls of
//! [`run_cached`], so that code that runs again is not fetched and decoded again one
//! instruction at a time.
//!
//! - **Blocks.** A block is the instructions from one address on, up to the first that always
//!   leaves it (a jump, `ecall`, `ebreak`, `fence.i`, an illegal instruction) and at most
//!   [`MAX_INSTS`], together with the bytes they were decoded from. A branch does not end a
//!   block: one that is not taken goes on in it, one that is taken leaves it.
//! - **Self-validating.** Each time a block is entered, its bytes are fetched again, with one
//!   call of [`Bus::fetch`] for all of them, and compared with the bytes it was decoded from.
//!   If the fetch is refused or the bytes differ, the block is decoded again from memory as it
//!   is. So whatever changed the code or its protection between two blocks, the guest, the
//!   kernel or another thread, the next block sees it.
//! - **Within a block,** an instruction that may store into the block's own bytes ends it
//!   after that instruction, so the code after it is checked again before it runs. Nothing
//!   else can change memory or its protection while a block runs: the bus is the interpreter's
//!   alone until `run_cached` returns.
//!
//! So `run_cached` does exactly what [`run`](super::run) does, instruction for instruction:
//! the same events, registers and memory. The cache saves the decoding and all but one fetch
//! per block, never a check.
//!
//! Dropping blocks ([`DecodeCache::invalidate`], [`DecodeCache::clear`]) is therefore not
//! needed for correctness. It frees what was decoded from code that is gone, and keeps a block
//! of stale bytes from being fetched and compared again. `fence.i` drops the whole cache.
//!
//! The cache is direct-mapped: the start of a block selects its slot, and a new block replaces
//! whatever was there. Its size is bounded, and nothing has to be evicted.

use super::heat::Heat;
use super::{execute, fetch, Event, Fault};
use crate::bus::Bus;
use crate::cpu::Cpu;
use crate::decode::{Inst, Op};

/// The most instructions in a block.
const MAX_INSTS: usize = 32;
const MAX_BYTES: usize = 128;

/// Slots of the cache; the address of a block's first instruction, halved, picks one.
const SLOTS: usize = 2048;
const SLOT_MASK: u64 = 2047;

/// Instructions decoded from executable memory, by the address of the first of each block.
/// One belongs to one address space: blocks are found by guest address.
#[derive(Debug)]
pub struct DecodeCache {
    /// Empty until the first block is decoded, then [`SLOTS`] long.
    slots: Vec<Option<Block>>,
    /// Every block held lies in `[low, high)`; `low >= high` when there is none.
    low: u64,
    high: u64,
}

impl Default for DecodeCache {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug)]
struct Block {
    start: u64,
    /// What the instructions were decoded from, from `start` on.
    bytes: Box<[u8]>,
    insts: Box<[Inst]>,
}

const fn ends_block(op: Op) -> bool {
    matches!(op, Op::Jal | Op::Jalr | Op::Ecall | Op::Ebreak | Op::FenceI | Op::Illegal)
}

const fn stores(op: Op) -> bool {
    use Op::*;
    matches!(
        op,
        Sb | Sh | Sw | Sd | Fs | Sc | AmoSwap | AmoAdd | AmoXor | AmoAnd | AmoOr | AmoMin
            | AmoMax | AmoMinu | AmoMaxu
    )
}

impl Block {
    /// Decodes the block that starts at `start`. Only the first instruction's fetch can fail
    /// it: a later one that cannot be fetched or decoded ends the block before it, and is
    /// reported when control gets there.
    fn decode<B: Bus + ?Sized>(bus: &mut B, start: u64) -> Result<Self, Fault> {
        let mut insts = Vec::new();
        let mut bytes = Vec::new();
        let mut pc = start;
        loop {
            let (inst, raw) = match fetch(bus, pc) {
                Ok(fetched) => fetched,
                Err(fault) if insts.is_empty() => return Err(fault),
                Err(_) => break,
            };
            bytes.extend_from_slice(raw.get(..usize::from(inst.len)).unwrap_or_default());
            insts.push(inst);
            match pc.checked_add(u64::from(inst.len)) {
                Some(next) if !ends_block(inst.op) && insts.len() < MAX_INSTS => pc = next,
                _ => break,
            }
        }
        Ok(Self { start, bytes: bytes.into(), insts: insts.into() })
    }

    fn end(&self) -> u64 {
        let len = u64::try_from(self.bytes.len()).unwrap_or(u64::MAX);
        self.start.saturating_add(len)
    }

    fn overlaps(&self, addr: u64, end: u64) -> bool {
        self.start < end && addr < self.end()
    }

    /// Whether memory still holds, executable, what the block was decoded from.
    fn is_current<B: Bus + ?Sized>(&self, bus: &mut B) -> bool {
        let mut held = [0_u8; MAX_BYTES];
        let Some(held) = held.get_mut(..self.bytes.len()) else { return false };
        bus.fetch(self.start, held).is_ok() && *held == *self.bytes
    }

    /// Whether `inst`, about to run with the registers of `cpu`, may store into the block.
    /// Every scalar store is at most 8 bytes.
    fn may_rewrite(&self, cpu: &Cpu, inst: &Inst) -> bool {
        // A vector store's bytes can be anywhere: it always ends the block.
        if inst.op == Op::Vstore {
            return true;
        }
        if !stores(inst.op) {
            return false;
        }
        let addr = cpu.x(inst.rs1).wrapping_add(inst.imm as u64);
        self.overlaps(addr, addr.saturating_add(8))
    }
}

impl DecodeCache {
    pub const fn new() -> Self {
        Self { slots: Vec::new(), low: u64::MAX, high: 0 }
    }

    /// How many blocks are held.
    pub fn blocks(&self) -> usize {
        self.slots.iter().filter(|slot| slot.is_some()).count()
    }

    /// Drops every block that has an instruction byte in `[addr, addr + len)`. For a range
    /// whose protection changed or that was unmapped.
    pub fn invalidate(&mut self, addr: u64, len: u64) {
        let end = addr.saturating_add(len);
        if end <= self.low || addr >= self.high {
            return;
        }
        for slot in &mut self.slots {
            if slot.as_ref().is_some_and(|block| block.overlaps(addr, end)) {
                *slot = None;
            }
        }
    }

    /// Drops every block.
    pub fn clear(&mut self) {
        if self.low >= self.high {
            return;
        }
        self.slots.iter_mut().for_each(|slot| *slot = None);
        (self.low, self.high) = (u64::MAX, 0);
    }

    /// The block that starts at `pc`, checked against memory, or decoded again.
    fn enter<B: Bus + ?Sized>(&mut self, bus: &mut B, pc: u64) -> Result<&Block, Fault> {
        if self.slots.is_empty() {
            self.slots.resize_with(SLOTS, || None);
        }
        let index = usize::try_from((pc >> 1) & SLOT_MASK).unwrap_or(0);
        let Some(slot) = self.slots.get_mut(index) else {
            // `index` is below `SLOTS`; this is only a block that is not kept.
            return Err(Fault::Fetch { addr: pc });
        };
        let current = slot.as_ref().is_some_and(|block| block.start == pc && block.is_current(bus));
        let block = match slot.take().filter(|_| current) {
            Some(block) => block,
            None => {
                let block = Block::decode(bus, pc)?;
                self.low = self.low.min(block.start);
                self.high = self.high.max(block.end());
                block
            }
        };
        Ok(slot.insert(block))
    }
}

/// [`run`](super::run) with a decode cache: the same events and the same state, faster for code
/// that runs more than once. `cache` must not be used with another address space.
///
/// Returning drops the reservation of an `lr`, as `run` does.
pub fn run_cached<B: Bus + ?Sized>(
    cpu: &mut Cpu,
    bus: &mut B,
    cache: &mut DecodeCache,
    budget: u64,
) -> Event {
    let event = run_blocks(cpu, bus, cache, None, budget);
    cpu.drop_reservation();
    event
}

/// [`run_cached`] that also counts, in `heat`, the instructions each block runs, and returns
/// [`Event::Hot`] instead of running a block that `heat` says is hot or translated. The caller
/// answers through `heat` (a translation, a refusal, or more time) before it calls again: a
/// block that stays hot is reported again, not run.
pub fn run_profiled<B: Bus + ?Sized>(
    cpu: &mut Cpu,
    bus: &mut B,
    cache: &mut DecodeCache,
    heat: &mut Heat,
    budget: u64,
) -> Event {
    let event = run_blocks(cpu, bus, cache, Some(heat), budget);
    cpu.drop_reservation();
    event
}

fn run_blocks<B: Bus + ?Sized>(
    cpu: &mut Cpu,
    bus: &mut B,
    cache: &mut DecodeCache,
    mut heat: Option<&mut Heat>,
    budget: u64,
) -> Event {
    let mut left = budget;
    loop {
        let pc = cpu.pc();
        if pc < cpu.code_base() {
            return Event::Outside { target: pc };
        }
        if left == 0 {
            return Event::Budget;
        }
        let block = match cache.enter(bus, pc) {
            Ok(block) => block,
            Err(fault) => return Event::Fault(fault),
        };
        // Not between an `lr` and its `sc`: returning drops the reservation, and a block that
        // is translated is reported each time, so the `sc` would fail each time round.
        if let Some(heat) = heat.as_deref_mut() {
            if !cpu.has_reservation() && heat.arrive(pc, block.insts.len()) {
                return Event::Hot;
            }
        }
        match run_block(cpu, bus, block, &mut left) {
            Ok(Exit::Left) => {}
            Ok(Exit::FenceI) => {
                cache.clear();
                if let Some(heat) = heat.as_deref_mut() {
                    heat.flush();
                }
            }
            Err(event) => return event,
        }
    }
}

enum Exit {
    Left,
    /// The last instruction was `fence.i`.
    FenceI,
}

/// Runs `block` from its start until control leaves it, it may have rewritten itself, or an
/// event. Each instruction is counted against `left` before it runs, as in `run`; `left` is
/// not 0 when this is called.
fn run_block<B: Bus + ?Sized>(cpu: &mut Cpu, bus: &mut B, block: &Block, left: &mut u64) -> Result<Exit, Event> {
    let mut pc = block.start;
    for inst in &block.insts {
        if *left == 0 {
            return Err(Event::Budget);
        }
        *left = left.saturating_sub(1);
        let rewrites = block.may_rewrite(cpu, inst);
        let next = execute(cpu, bus, pc, inst)?;
        cpu.retire(next);
        if inst.op == Op::FenceI {
            return Ok(Exit::FenceI);
        }
        if rewrites || next != pc.wrapping_add(u64::from(inst.len)) {
            break;
        }
        pc = next;
    }
    Ok(Exit::Left)
}

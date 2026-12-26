//! Exclusive loads and the exclusive stores that follow them.
//!
//! The code runs both on the host's processor, whose reservation is not the one compiled
//! code keeps for the same instructions (`lower/atomic.rs`). So a load and the stores it
//! may reach are built together or left to compiled code together ([`Windows::together`]):
//! a store that never finds the reservation of its load would fail every time, and a
//! program that tries again would not end. And the processor may drop its reservation at
//! any access to memory between the two, which some do every time: the code adds none
//! there ([`Emit::spoils`]).
//!
//! Where "between the two" is, is read from the function's blocks: the places a load's
//! reservation may be held at and a store may still come after. A call, a system call and
//! a jump out of the function end it: what is on the other side is not known here, and an
//! exclusive instruction whose other half would be there is left to compiled code.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use wasmos_aarch64::encode::asm;

use super::emit::Emit;
use super::stats::Skip;
use crate::decode::{Inst, Op, RegSet, LR};
use crate::program::{Block, Term};

/// The words of a page of the smallest size a host has. The code starts at a multiple of
/// the largest (`CODE_ALIGNMENT`), so a multiple of this is where a page may start.
const PAGE_WORDS: u32 = 1024;
/// The longest run of instructions from a load to the next store that is kept in one page.
const KEPT: u64 = 16;
/// What an instruction of such a run takes at most, in words.
const WORDS_EACH: u64 = 8;

/// The place before an instruction is in a window, and the place after it.
const BEFORE: u8 = 1;
const AFTER: u8 = 2;

#[derive(Clone, Debug, Default)]
pub(super) struct Windows {
    /// The instructions with a window on either side: `BEFORE`, `AFTER` or both.
    inside: HashMap<u64, u8>,
    /// The blocks, by their addresses, that have part of the same windows.
    groups: Vec<Vec<u64>>,
    /// A load no store of the function follows, and a store no load of it comes before.
    alone: BTreeSet<u64>,
    /// From a load to the next store by address, how many instructions later it is.
    runs: BTreeMap<u64, u64>,
}

/// Whether the processor may have a reservation after an instruction, if it may before.
fn held_after(op: Op, held: bool) -> bool {
    match op {
        Op::Ldxr | Op::Ldxp => true,
        Op::Stxr | Op::Stxp | Op::Clrex => false,
        _ => held,
    }
}

/// Whether a store may come that needs the reservation there is before an instruction, if
/// one may after it.
fn wanted_before(op: Op, wanted: bool) -> bool {
    match op {
        Op::Stxr | Op::Stxp => true,
        Op::Ldxr | Op::Ldxp | Op::Clrex => false,
        _ => wanted,
    }
}

/// The blocks a reservation is carried to from the end of `block`.
fn next(block: &Block, index: &HashMap<u64, usize>) -> [Option<usize>; 2] {
    let at = |address: u64| index.get(&address).copied();
    match block.term {
        Term::Fall { next } | Term::Jump { target: next } => [at(next), None],
        Term::Branch { taken, fall } => [at(taken), at(fall)],
        Term::Call { .. } | Term::Ret | Term::IndirectJump | Term::Svc { .. } | Term::Trap => [None, None],
    }
}

impl Windows {
    pub fn of(blocks: &[Block]) -> Self {
        let index: HashMap<u64, usize> = blocks.iter().enumerate().map(|(at, block)| (block.start, at)).collect();
        let next: Vec<[Option<usize>; 2]> = blocks.iter().map(|block| next(block, &index)).collect();
        let after = |at: usize| next.get(at).into_iter().flatten().flatten().copied();
        // At the start of each block: whether a reservation may be held, and whether a
        // store may come before another load does. Both only ever become true.
        let (mut held, mut wanted) = (vec![false; blocks.len()], vec![false; blocks.len()]);
        let through = |block: &Block, held: bool| block.insts.iter().fold(held, |held, (_, inst)| held_after(inst.op, held));
        loop {
            let mut changed = false;
            for (at, block) in blocks.iter().enumerate() {
                if through(block, held.get(at).copied().unwrap_or(false)) {
                    for to in after(at) {
                        changed |= held.get_mut(to).is_some_and(|held| !std::mem::replace(held, true));
                    }
                }
                let below = after(at).any(|to| wanted.get(to).copied().unwrap_or(false));
                if block.insts.iter().rev().fold(below, |wanted, (_, inst)| wanted_before(inst.op, wanted)) {
                    changed |= wanted.get_mut(at).is_some_and(|wanted| !std::mem::replace(wanted, true));
                }
            }
            if !changed {
                break;
            }
        }
        let is = |flags: &[bool], at: usize| flags.get(at).copied().unwrap_or(false);

        let mut windows = Self::default();
        let mut group: Vec<usize> = (0..blocks.len()).collect();
        let mut marked = vec![false; blocks.len()];
        for (at, block) in blocks.iter().enumerate() {
            // What may come after each instruction, from the last one back.
            let mut wanted_after = Vec::with_capacity(block.insts.len());
            let mut later = after(at).any(|to| is(&wanted, to));
            for (_, inst) in block.insts.iter().rev() {
                wanted_after.push(later);
                later = wanted_before(inst.op, later);
            }
            let mut holds = is(&held, at);
            for (&(pc, inst), &wanted_after) in block.insts.iter().zip(wanted_after.iter().rev()) {
                let held_after = held_after(inst.op, holds);
                let before = if holds && wanted_before(inst.op, wanted_after) { BEFORE } else { 0 };
                let after = if held_after && wanted_after { AFTER } else { 0 };
                if before | after != 0 {
                    windows.inside.insert(pc, before | after);
                    marked.get_mut(at).map(|marked| *marked = true).unwrap_or_default();
                }
                match inst.op {
                    Op::Ldxr | Op::Ldxp if !wanted_after => windows.alone.insert(pc),
                    Op::Stxr | Op::Stxp if !holds => windows.alone.insert(pc),
                    _ => false,
                };
                holds = held_after;
            }
            // A block the reservation is carried to for a store is of the same windows.
            for to in after(at).filter(|&to| holds && is(&wanted, to)) {
                let (one, other) = (root(&group, at), root(&group, to));
                group.get_mut(one).map(|parent| *parent = other).unwrap_or_default();
            }
        }
        let mut groups: BTreeMap<usize, Vec<u64>> = BTreeMap::new();
        for (at, block) in blocks.iter().enumerate().filter(|&(at, _)| is(&marked, at)) {
            groups.entry(root(&group, at)).or_default().push(block.start);
        }
        windows.groups = groups.into_values().collect();
        windows.groups.sort();

        let mut load = None;
        for &(pc, inst) in blocks.iter().flat_map(|block| &block.insts) {
            match inst.op {
                Op::Ldxr | Op::Ldxp => load = Some(pc),
                Op::Stxr | Op::Stxp => windows.runs.extend(load.take().map(|from| (from, pc.saturating_sub(from) / 4))),
                _ => {}
            }
        }
        windows
    }

    /// Adds to `left`, the blocks that compiled code runs, every block that has part of a
    /// window another part of which is there.
    pub fn together(&self, left: &mut BTreeMap<u64, Skip>) {
        for group in &self.groups {
            if group.iter().any(|block| left.contains_key(block)) {
                for &block in group {
                    left.entry(block).or_insert(Skip::ExclusiveWindow);
                }
            }
        }
    }

    /// Whether a window has blocks on both sides of `inside`.
    pub fn straddle(&self, inside: impl Fn(u64) -> bool) -> bool {
        self.groups.iter().any(|group| group.iter().any(|&block| inside(block)) && !group.iter().all(|&block| inside(block)))
    }

    /// Block-start groups of every exclusive window in the function.
    pub fn groups(&self) -> &[Vec<u64>] {
        &self.groups
    }

    /// Whether an access emitted at the start of `pc` would fall inside an exclusive window.
    pub fn in_window(&self, pc: u64) -> bool {
        self.inside.get(&pc).is_some_and(|&sides| sides & BEFORE != 0)
    }

    /// General registers (`x0`..`x29`) read before an instruction with `BEFORE` or written
    /// after an instruction with `AFTER` in blocks matching `inside`. Any of these living in
    /// the frame would spoil the reservation.
    pub fn needed_regs(&self, blocks: &[Block], inside: impl Fn(u64) -> bool) -> RegSet {
        let mut regs: RegSet = 0;
        for block in blocks.iter().filter(|block| inside(block.start)) {
            for &(pc, inst) in &block.insts {
                let sides = self.inside.get(&pc).copied().unwrap_or(0);
                if sides == 0 {
                    continue;
                }
                let (uses, defs) = inst.uses_defs();
                if sides & BEFORE != 0 {
                    regs |= uses;
                }
                if sides & AFTER != 0 {
                    regs |= defs;
                }
            }
        }
        regs & ((1_u128 << LR) - 1)
    }
}

/// The block that stands for the group of `at`.
fn root(group: &[usize], mut at: usize) -> usize {
    while let Some(&parent) = group.get(at).filter(|&&parent| parent != at) {
        at = parent;
    }
    at
}

impl Emit<'_> {
    /// Whether an access to memory that the code adds, before the instruction being built
    /// or with `after` behind it, would be between an exclusive load and its store.
    pub(super) fn spoils(&self, after: bool) -> bool {
        let side = if after { AFTER } else { BEFORE };
        self.f.windows.inside.get(&self.at).is_some_and(|sides| sides & side != 0)
    }

    pub(super) fn exclusive(&mut self, pc: u64, inst: &Inst) -> Result<(), Skip> {
        if self.f.windows.alone.contains(&pc) {
            return Err(Skip::ExclusiveAlone);
        }
        if let Some(&more) = self.f.windows.runs.get(&pc) {
            self.kept_in_a_page(more);
        }
        self.access(pc, inst)
    }

    /// Goes on at the next page if a store `more` instructions after this load might not
    /// be in this one. A page of code that runs for the first time is brought in by the
    /// host's kernel, and the processor has no reservation after that: a store just over
    /// the end of a page would fail the first time for it.
    fn kept_in_a_page(&mut self, more: u64) {
        let insts = more.saturating_add(1);
        let room = PAGE_WORDS.saturating_sub(self.code.here() % PAGE_WORDS);
        if insts > KEPT || u64::from(room) >= insts.saturating_mul(WORDS_EACH) {
            return;
        }
        let next = self.code.label();
        self.code.b(next);
        for _ in 1..room {
            self.code.emit(asm::UDF);
        }
        self.code.bind(next);
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
mod tests {
    use std::collections::BTreeMap;

    use super::{Skip, Windows, AFTER, BEFORE};
    use crate::decode::decode_word as decode;
    use crate::program::{Block, Term};

    const LDXR: u32 = 0xc85f_7c20;
    const STXR: u32 = 0xc802_7c23;
    const ADD: u32 = 0x9100_0421;

    /// Blocks of the given words, one after another from address 0, each running into
    /// the next unless it is given another end.
    fn blocks(of: &[&[u32]], ends: &[(usize, Term)]) -> Vec<Block> {
        let mut pc = 0;
        let mut blocks = Vec::new();
        for words in of {
            let start = pc;
            let insts = (start..).step_by(4).zip(words.iter().map(|&word| decode(word))).collect();
            pc = start + 4 * words.len() as u64;
            blocks.push(Block { start, insts, term: Term::Fall { next: pc }, loop_header: false });
        }
        for &(at, term) in ends {
            blocks[at].term = term;
        }
        blocks
    }

    fn sides(windows: &Windows, pc: u64) -> u8 {
        windows.inside.get(&pc).copied().unwrap_or(0)
    }

    fn alone(windows: &Windows) -> Vec<u64> {
        windows.alone.iter().copied().collect()
    }

    #[test]
    fn a_window_is_from_a_load_to_its_store() {
        let windows = Windows::of(&blocks(&[&[ADD, LDXR, ADD], &[ADD, STXR, ADD]], &[]));
        let marks: Vec<u8> = (0..24).step_by(4).map(|pc| sides(&windows, pc)).collect();
        assert_eq!(marks, [0, AFTER, BEFORE | AFTER, BEFORE | AFTER, BEFORE, 0]);
        assert_eq!(windows.groups, [[0, 12]]);
        assert_eq!(alone(&windows), [] as [u64; 0]);
        assert_eq!(windows.runs.get(&4), Some(&3));
    }

    /// A lock as a C library has it: the value is loaded, and stored at once if it is zero;
    /// otherwise the code goes round a loop of its own with another load and store.
    #[test]
    fn a_window_follows_the_branches() {
        let ends = [
            (0, Term::Branch { taken: 28, fall: 8 }),
            (2, Term::Branch { taken: 32, fall: 20 }),
            (3, Term::Branch { taken: 12, fall: 28 }),
            (4, Term::Jump { target: 32 }),
            (5, Term::Ret),
        ];
        let windows = Windows::of(&blocks(&[&[LDXR, ADD], &[ADD], &[LDXR, ADD], &[STXR, ADD], &[STXR], &[ADD]], &ends));
        assert_eq!(alone(&windows), [] as [u64; 0]);
        // The first load's store is the one its branch leads to, not the next by address.
        assert_eq!(windows.groups, [[0, 28], [12, 20]]);
        // Nothing waits for the first reservation on the way to the second load.
        assert_eq!(sides(&windows, 8), 0);
        assert_eq!((sides(&windows, 4), sides(&windows, 28)), (BEFORE | AFTER, BEFORE));
        assert_eq!((sides(&windows, 16), sides(&windows, 24)), (BEFORE | AFTER, 0));
    }

    #[test]
    fn a_call_ends_a_window() {
        let call = [(1, Term::Call { target: Some(64), ret: 12 })];
        let windows = Windows::of(&blocks(&[&[LDXR], &[ADD, ADD], &[STXR]], &call));
        assert_eq!(alone(&windows), [0, 12]);
        assert!(windows.inside.is_empty() && windows.groups.is_empty());
        // And so does the end of the function.
        let windows = Windows::of(&blocks(&[&[STXR, ADD, LDXR]], &[(0, Term::Ret)]));
        assert_eq!(alone(&windows), [0, 8]);
    }

    #[test]
    fn a_window_is_left_whole() {
        let blocks = blocks(&[&[ADD], &[LDXR, ADD], &[ADD], &[STXR, LDXR], &[STXR], &[ADD]], &[(5, Term::Ret)]);
        let windows = Windows::of(&blocks);
        let left = |starts: &[u64]| {
            let mut left: BTreeMap<u64, Skip> = starts.iter().map(|&pc| (pc, Skip::SysReg)).collect();
            windows.together(&mut left);
            left.into_keys().collect::<Vec<_>>()
        };
        assert_eq!(left(&[]), [] as [u64; 0]);
        assert_eq!(left(&[0]), [0]);
        assert_eq!(left(&[28]), [28]);
        // The block between the two is of the window, and the block with its store has the
        // load of the next.
        assert_eq!(left(&[12]), [4, 12, 16, 24]);
        assert_eq!(left(&[24]), [4, 12, 16, 24]);
        assert!(windows.straddle(|block| block < 16));
        assert!(!windows.straddle(|block| block < 28) && !windows.straddle(|block| block < 4));
    }
}

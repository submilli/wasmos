//! The module's code, function by function.

use std::collections::{BTreeMap, BTreeSet, VecDeque};


use super::buffer::{Code, Helper, Label};
use super::polls;
use super::plan::{Loan, Regs};
use super::stats::{EmitError, Skip, Stats};
use super::table::TableSpan;
use super::weigh::{needs_frame, total, weigh, Weight};
use super::window::Windows;
use super::{Host, Native};
use crate::decode::{xbit, Op, Reg, RegSet};
use crate::program::{Block, Program, Term};
use crate::tables::handoffs;

/// Code of a function that is out of its way: where a test that almost never holds goes.
pub(super) enum Stub {
    /// The engine asks for the processor, or a signal waits: at the start of the block at `pc`.
    Poll { at: Label, back: Label, pc: u64 },
    /// An access by the instruction at `pc` whose base address, in host register `guest`,
    /// is none of the process's; the access adds `offset` to it.
    Fault { at: Label, pc: u64, guest: u8, offset: i64 },
    /// A branch to `target`, which is not in the function.
    Goto { at: Label, target: u64 },
    /// A jump out of a function with a frame that turned out not to be a tail call: `to` is
    /// called instead. With `register`, it is the address in `t0`.
    Nested { at: Label, to: Option<Label> },
    /// An address that has no code here was called: `range` with the address less the
    /// table's first in `t0`, `entry` with the address of its table entry in `t1`.
    CallMiss { range: Label, entry: Label, back: Label },
    /// The same for a jump.
    JumpMiss { range: Label, entry: Label },
    /// The stack pointer was moved to where no address of the process is, by an instruction
    /// before `next_pc`: leave own code at `next_pc` with the exact guest stack pointer.
    Left { at: Label, next_pc: u64 },
    /// An instruction set the stack pointer (`guest`) to a value outside the process: leave
    /// own code at `next_pc` with `guest` as `sp` so execution faults only if `sp` is used.
    BadStack { at: Label, next_pc: u64, guest: u8 },
    /// A call of code that needs a frame put under it.
    CallMid { at: Label, back: Label },
    /// A jump from a function without a frame to code that needs one.
    JumpMid { at: Label },
    /// The program goes on at the address in `t0`, which is not where this code does.
    Away { at: Label },
    /// A record found the host stack used up, on the way to `pc`: the code starts again
    /// there, with none of its records (`Shared::reset`).
    Overflow { at: Label, pc: u64 },
}

/// The function being built.
pub(super) struct Func {
    pub index: usize,
    pub start: u64,
    pub end: u64,
    /// Index of the table span containing `start` (used for the inlined hot lookup).
    pub span: usize,
    /// Whether it keeps a record on the host stack: the host's return address and the guest
    /// address its caller expects it to return to.
    pub framed: bool,
    /// Where a call enters it.
    pub entry: Label,
    /// Returns `t0` to the caller.
    pub exit: Label,
    /// Runs compiled code at `t0` and returns what it returns.
    pub leave: Label,
    /// Its loops that have registers in places of their own.
    pub regions: Vec<Region>,
    /// The one whose code is being built, if it is one's.
    pub region: Option<usize>,
    /// With the region each is built for, and the guest instruction.
    pub stubs: VecDeque<(Option<usize>, Option<u64>, Stub)>,
    /// Whether a conditional branch reaches anywhere in the function, and a bit test.
    pub near: bool,
    pub very_near: bool,
    pub windows: Windows,
    /// Whether the block being built has an access to memory of this code's own in one.
    pub spoiled: bool,
    /// The blocks left to compiled code, with the reason each was left.
    pub skipped: Vec<(u64, Skip)>,
}

/// Blocks that have guest registers in other places than the program has them: a loop
/// that stays in this code (`weigh::Loop`), with what it uses most in host registers.
/// Whatever comes into it takes those registers, and whatever leaves gives them back
/// (`lend`).
#[derive(Clone)]
pub(super) struct Region {
    pub from: u64,
    pub to: u64,
    pub regs: Regs,
    pub loans: Vec<Loan>,
}

/// Places every function uses.
#[derive(Clone, Copy)]
pub(super) struct Shared {
    /// Puts a frame under code that needs one, then jumps to it.
    pub mid: Label,
    /// Calls compiled code at `t0`, as a function of this code would be called.
    pub call_out: Label,
    /// Drops every record on the host stack and returns to the function that entered the
    /// code, which goes on at the address in `t0` (`slot::RETURN`). A program that leaves
    /// calls without returning from them (`longjmp`, a handler's `siglongjmp`, a `catch`)
    /// leaves their records behind, and this is where they go.
    pub reset: Label,
    /// Drops every record on the host stack and returns to the entry thunk's bailout path
    /// (`slot::BAIL`) with the exact out-of-range guest `sp` in `slot::ADDR` and the next
    /// guest address in `t0`. Split by record state so framed and unframed callers do not
    /// merge in the verifier.
    pub bail_framed: Label,
    pub bail_unframed: Label,
    /// The first of the helpers' stubs (`header`).
    pub helpers: Label,
    /// Multi-span dispatch targets (for `spans.len() > 1`): `ways_*` search every span of
    /// this module and fall back; `multi_*` (when `linked`) also check the code directory.
    pub ways_jump: Label,
    pub ways_framed_jump: Label,
    pub ways_call: Label,
    pub multi_jump: Label,
    pub multi_framed_jump: Label,
    pub multi_call: Label,
}

pub(super) struct Emit<'a> {
    pub program: &'a Program,
    /// Whether the program is one module of several (`far`).
    pub linked: bool,
    /// Where the registers are in the function being built.
    pub regs: Regs,
    /// Where the program has them: between functions, and in everything outside this code.
    pub canon: Regs,
    /// For each function, its regions.
    lent: Vec<Vec<Region>>,
    pub host: Host,
    pub code: Code,
    /// Disjoint table spans covering the module's executable code, in ascending address order.
    pub spans: Vec<TableSpan>,
    /// Where a call enters each function.
    pub entries: Vec<Label>,
    pub framed: Vec<bool>,
    /// The blocks of each function that compiled code runs, as `measure` found them.
    left: Vec<BTreeMap<u64, Skip>>,
    /// Words of each function's code, when every branch is the long form.
    sizes: Vec<u32>,
    /// Where the functions start whose first block has the preemption check (`polls`).
    polled: BTreeSet<u64>,
    pub shared: Shared,
    pub f: Func,
    /// Guest registers whose value was tested as a base address since the block began.
    pub checked: u64,
    /// The address of the instruction being built from.
    pub at: u64,
    /// How far the stack pointer may be outside the address space: what was added to it
    /// and taken from it since it was last known to be inside (`Emit::stack_moved`).
    pub drift: u32,
    /// The guest address whose host address `t0` holds, from the last access, and how far
    /// its base register has moved from it since (`memory`).
    pub held: Option<(Held, i64)>,
}

/// A guest address, by the registers an access makes it of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Held {
    /// The value of a register.
    Base(Reg),
    /// `rn` plus `rm`, extended and shifted as an access says.
    Indexed { rn: Reg, rm: Reg, extend: u8, amount: u8 },
}

impl Held {
    /// The registers it is no longer the same address without.
    pub fn regs(self) -> RegSet {
        match self {
            Self::Base(reg) => xbit(reg),
            Self::Indexed { rn, rm, .. } => xbit(rn) | xbit(rm),
        }
    }
}

/// The most the stack pointer is moved without a test that it is still in the address
/// space: the largest constant an instruction adds.
pub(super) const DRIFT: u32 = 4095;
/// How often `measure` builds a function at most: once more after each time it finds more
/// blocks to leave, which it does once.
const ROUNDS: usize = 4;

/// What an address is to the function being built.
pub(super) enum Target {
    /// A block of this function.
    Local(Label),
    /// A block of another: `entry` if it is where that function starts.
    Other { body: Label, framed: bool, entry: Option<Label> },
    /// No block starts there.
    Nowhere,
}

impl<'a> Emit<'a> {
    pub fn run(program: &'a Program, host: Host, specs: &[super::table::SpanSpec]) -> Result<Native, EmitError> {
        let all: Vec<Vec<Block>> = (0..program.functions.len()).map(|index| program.blocks(index, false)).collect();
        let weights: Vec<_> = all.iter().map(|function| weigh(function)).collect();
        let linked = super::linked(program);
        // The modules of a process go to each other's code with the registers where they are.
        let canon = if linked { Regs::linked() } else { Regs::assign(&total(&weights)) };
        let lent: Vec<Vec<Region>> = weights.iter().zip(&all).map(|(weight, function)| regions(&canon, weight, function)).collect();
        let mut code = Code::default();
        let shared = Shared {
            mid: code.label(),
            call_out: code.label(),
            reset: code.label(),
            bail_framed: code.label(),
            bail_unframed: code.label(),
            helpers: code.label(),
            ways_jump: code.label(),
            ways_framed_jump: code.label(),
            ways_call: code.label(),
            multi_jump: code.label(),
            multi_framed_jump: code.label(),
            multi_call: code.label(),
        };
        let mut spans: Vec<TableSpan> = specs
            .iter()
            .map(|spec| TableSpan {
                base: spec.base,
                words: spec.words,
                bits: spec.bits,
                label: code.label(),
                blocks: vec![None; spec.words as usize],
                outer: vec![None; spec.words as usize],
            })
            .collect();
        let mut entries = Vec::with_capacity(all.len());
        for (function, regions) in all.iter().zip(&lent) {
            entries.push(code.label());
            for block in function {
                let si = spans
                    .partition_point(|s| s.base <= block.start)
                    .checked_sub(1)
                    .ok_or(EmitError::BlockOutOfSpan)?;
                let span = spans.get_mut(si).ok_or(EmitError::BlockOutOfSpan)?;
                let index = usize::try_from(block.start.checked_sub(span.base).ok_or(EmitError::BlockOutOfSpan)? / 4)
                    .map_err(|_| EmitError::BlockOutOfSpan)?;
                let inner = code.label();
                let own = regions.iter().any(|region| region.from <= block.start && block.start <= region.to);
                *span.blocks.get_mut(index).ok_or(EmitError::BlockOutOfSpan)? = Some(inner);
                *span.outer.get_mut(index).ok_or(EmitError::BlockOutOfSpan)? = Some(if own { code.label() } else { inner });
            }
        }
        let none = code.label();
        let f = Func::new(&mut code, 0, 0, 0, 0, false, none);
        let framed = all.iter().map(|function| needs_frame(function)).collect();
        let sizes = vec![u32::MAX; all.len()];
        let polled = polls::polled(program, &all);
        let regs = canon.clone();
        let mut emit = Self {
            program,
            linked,
            regs,
            canon,
            lent,
            host,
            code,
            spans,
            entries,
            framed,
            left: vec![BTreeMap::new(); all.len()],
            sizes,
            polled,
            shared,
            f,
            checked: 0,
            at: 0,
            drift: 0,
            held: None,
        };
        emit.measure(&all);
        emit.regs = emit.canon.clone();
        let none = emit.code.label();
        emit.f = Func::new(&mut emit.code, 0, 0, 0, 0, false, none);
        (emit.f.near, emit.f.very_near) = (true, true);
        let entries = emit.header();
        emit.code.bind(entries.entry);
        emit.preamble().ok_or(EmitError::LookupEncode)?;
        let mut stats = Stats { functions: all.len() as u32, ..Stats::default() };
        for (index, function) in all.iter().enumerate() {
            let skipped = emit.function(index, function);
            // What `measure` found does not change: a block is left now if it was then.
            let expected = emit.left.get(index).ok_or(EmitError::MeasureMismatch)?;
            if !expected.keys().copied().eq(emit.f.skipped.iter().map(|&(pc, _)| pc)) || (skipped != 0 && !emit.f.framed) {
                return Err(EmitError::MeasureMismatch);
            }
            stats.framed = stats.framed.saturating_add(u32::from(emit.f.framed));
            stats.borrowing = stats.borrowing.saturating_add(emit.f.regions.len() as u32);
            stats.blocks = stats.blocks.saturating_add(function.len() as u32);
            stats.skipped = stats.skipped.saturating_add(skipped);
            for &(_, why) in &emit.f.skipped {
                stats.skip_reasons.record(why);
            }
        }
        let none = emit.code.label();
        emit.enter(None);
        emit.code.at(None);
        emit.f = Func::new(&mut emit.code, 0, 0, 0, 0, false, none);
        (emit.f.near, emit.f.very_near) = (true, true);
        emit.ways_in(entries).ok_or(EmitError::LookupEncode)?;
        if emit.linked && emit.spans.len() > 1 {
            emit.multi_far_ways().ok_or(EmitError::LookupEncode)?;
        }
        emit.shared();
        emit.table(&all);
        let Self { canon, code, left, lent, .. } = emit;
        let left = left.iter().enumerate().filter(|(_, blocks)| !blocks.is_empty()).map(|(index, _)| index);
        let mut blob = code.finish().map_err(|_| EmitError::Fixup)?;
        blob.meta = super::meta::encode(&canon, &lent);
        Ok(Native { regs: canon, blob, host, stats, compiled: Some(compiled(program, left)), not_built: None })
    }

    /// Builds every function into nothing, to learn which of its blocks compiled code runs
    /// (a function that has one needs a frame, and a block of a window that has one is
    /// another: `Windows::together`), and how long it is.
    fn measure(&mut self, all: &[Vec<Block>]) {
        let real = std::mem::take(&mut self.code);
        for (index, function) in all.iter().enumerate() {
            for _ in 0..ROUNDS {
                self.code = Code::default();
                self.function(index, function);
                if let Some(size) = self.sizes.get_mut(index) {
                    *size = self.code.here();
                }
                let mut left: BTreeMap<u64, Skip> = self.f.skipped.iter().copied().collect();
                let found = left.len();
                self.f.windows.together(&mut left);
                let framed = self.framed.get(index).copied().unwrap_or(true);
                let settled = left.len() == found && (framed || left.is_empty());
                if let Some(framed) = self.framed.get_mut(index) {
                    *framed |= !left.is_empty();
                }
                if let Some(was) = self.left.get_mut(index) {
                    *was = left;
                }
                if settled {
                    break;
                }
            }
        }
        self.code = real;
    }

    /// Builds function `index`. Says how many blocks of it were left to compiled code.
    fn function(&mut self, index: usize, blocks: &[Block]) -> u32 {
        let Some(func) = self.program.functions.get(index) else { return 0 };
        let framed = self.framed.get(index).copied().unwrap_or(true);
        let entry = self.entries.get(index).copied().unwrap_or(self.f.entry);
        let span = self.span_of(func.start).unwrap_or(0);
        self.f = Func::new(&mut self.code, index, func.start, func.end, span, framed, entry);
        self.f.regions = self.lent.get(index).cloned().unwrap_or_default();
        self.enter(None);
        // Twice the measured size: what a jump to another function takes depends on
        // whether that one has a frame, which was not yet known for all of them then.
        let bytes = u64::from(self.sizes.get(index).copied().unwrap_or(u32::MAX)).saturating_mul(8);
        self.f.near = bytes < 1 << 20;
        self.f.very_near = bytes < 1 << 15;
        self.f.windows = Windows::of(blocks);
        self.code.at(Some(func.start));
        self.code.bind(entry);
        if framed {
            let full = self.code.label();
            self.push_record(full);
            self.later(Stub::Overflow { at: full, pc: func.start });
        }
        let mut skipped = 0_u32;
        for (n, block) in blocks.iter().enumerate() {
            let region = self.region_of(block.start);
            self.enter(region);
            if n == 0 {
                // What calls the function comes into its first block here.
                self.borrow();
            }
            if let Some(label) = self.block_label(block.start) {
                self.code.bind(label);
            }
            self.checked = 0;
            self.held = None;
            self.drift = 0;
            let following = blocks.get(n.saturating_add(1)).map(|next| next.start);
            let mark = (self.code.mark(), self.f.stubs.len());
            let left = self.left.get(index).and_then(|left| left.get(&block.start).copied());
            let skipped_why = match left {
                Some(why) => Some(why),
                None => self.block(block, following).err(),
            };
            if let Some(why) = skipped_why {
                self.code.rollback(mark.0);
                self.f.stubs.truncate(mark.1);
                skipped = skipped.saturating_add(1);
                self.f.skipped.push((block.start, why));
                self.enter(region);
                self.code.at(Some(block.start));
                self.mov(self.regs.t0, block.start);
                self.give_back();
                self.code.b(self.f.leave);
            }
        }
        self.cold(blocks);
        skipped
    }

    fn block(&mut self, block: &Block, following: Option<u64>) -> Result<(), Skip> {
        self.f.spoiled = false;
        self.built(block, following)?;
        if self.f.spoiled { Err(Skip::ExclusiveWindow) } else { Ok(()) }
    }

    fn built(&mut self, block: &Block, following: Option<u64>) -> Result<(), Skip> {
        self.at = block.start;
        self.code.at(Some(block.start));
        if polls::polls(block, (self.f.start, self.f.end), &self.polled) {
            // It reads the engine's epoch.
            if self.spoils(false) {
                return Err(Skip::ExclusiveWindow);
            }
            self.poll(block.start);
        }
        let (body, last) = match block.term {
            Term::Fall { .. } => (block.insts.as_slice(), None),
            _ => match block.insts.split_last() {
                Some((last, body)) => (body, Some(last)),
                None => return Err(Skip::Control),
            },
        };
        for (pc, inst) in body {
            self.inst(*pc, inst)?;
        }
        let next_pc = match (block.term, last) {
            (Term::Fall { next }, _) => next,
            (_, Some((pc, _))) => *pc,
            _ => return Err(Skip::Control),
        };
        self.stack_settled(next_pc);
        match (block.term, last) {
            (Term::Fall { next }, _) => self.fall(next, following),
            (Term::Trap, Some((pc, inst))) => {
                self.code.at(Some(*pc));
                self.mov(self.regs.t0, if inst.op == Op::Brk { u64::from(inst.word) } else { 0 });
                self.raise(Helper::Trap, *pc);
                Ok(())
            }
            (term, Some((pc, inst))) => self.terminator(*pc, inst, term, following),
            _ => Err(Skip::Control),
        }
    }
}

impl Func {
    fn new(code: &mut Code, index: usize, start: u64, end: u64, span: usize, framed: bool, entry: Label) -> Self {
        Self {
            index,
            start,
            end,
            span,
            framed,
            entry,
            exit: code.label(),
            leave: code.label(),
            regions: Vec::new(),
            region: None,
            stubs: VecDeque::new(),
            near: false,
            very_near: false,
            windows: Windows::default(),
            spoiled: false,
            skipped: Vec::new(),
        }
    }
}

/// The guest functions compiled code runs part of, given the ones that have a block the
/// code left to it. A function with an enter-anywhere copy is one: an address that starts
/// no block of it goes to that copy. And so is the function a table slot holds for the
/// first bytes of another that is (`tables::handoffs`), which is how an address gets there.
fn compiled(program: &Program, left: impl Iterator<Item = usize>) -> BTreeSet<usize> {
    let mut compiled: BTreeSet<usize> = left.chain(program.twins.iter().copied()).collect();
    let passes_on = |index: &usize| handoffs(&program.functions, *index).iter().any(|handoff| compiled.contains(&handoff.to));
    let holders: Vec<usize> = (0..program.functions.len()).filter(passes_on).collect();
    compiled.extend(holders);
    compiled
}

/// The loops of a function that are worth registers of their own.
fn regions(canon: &Regs, weight: &Weight, function: &[Block]) -> Vec<Region> {
    let windows = Windows::of(function);
    let mut regions = Vec::new();
    for found in &weight.loops {
        // Registers change places by way of the frame, which nothing between an exclusive
        // load and its store may touch: such a window is inside the loop or outside it.
        if windows.straddle(|block| found.from <= block && block <= found.to) {
            continue;
        }
        let (regs, loans) = canon.lend(&found.uses, found.crossing);
        if !loans.is_empty() {
            regions.push(Region { from: found.from, to: found.to, regs, loans });
        }
    }
    regions
}

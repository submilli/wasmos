//! The module's code, function by function.

use std::collections::{BTreeMap, BTreeSet, VecDeque};


use super::buffer::{Code, Helper, Label};
use super::call_plan::{self, LimitPlan};
use super::checked::{self, FuncChecks};
use super::lend::regions;
use super::memory::{HeldState, RangeState};
use super::polls;
use super::plan::{Loan, Regs};
use super::stats::{EmitError, Skip, Stats};
use super::table::{is_small_blob, plan_local_tables, LocalTable, TableSpan};
use super::weigh::{base_register, needs_frame, total, weigh};
use super::window::Windows;
use super::{Host, Native};
use crate::decode::Op;
use crate::program::{Block, Program, Term};

pub(super) use super::cold::Stub;

/// The function being built.
pub(super) struct Func {
    pub index: usize,
    pub start: u64,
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
    /// Start PC of the block currently being emitted.
    pub block_start: u64,
    /// Loop headers with hoisted prechecks mapped to their post-precheck `H_inner` label.
    pub inner_labels: BTreeMap<u64, Label>,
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
    /// Puts a frame under a framed target already in `t0` (`slot::ARG` holds the guest PC).
    pub mid: Label,
    /// Framed miss target for every empty / excluded slot in span tables (`slot::ARG` holds the guest PC).
    pub miss_framed: Label,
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
    pub bail_base_framed: Label,
    pub bail_base_unframed: Label,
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
    /// For each function, the block start PCs that check for preemption (`polls`).
    polled: Vec<BTreeSet<u64>>,
    /// For each function, loop-hoisted memory address checks (`checked`).
    pub checked_loops: Vec<FuncChecks>,
    /// Per-function local dispatch tables (`checked_dispatch`).
    pub local_tables: Vec<Option<LocalTable>>,
    /// `true` when the finished blob fits well inside `adr`'s ±1 MiB range (zero page padding).
    pub small_blob: bool,
    /// Block start PCs omitted from the indirect dispatch table (`bounded`, `checked`).
    pub table_excluded: BTreeSet<u64>,
    /// Per-function host-stack limit-check placement (`call_plan`).
    limits: Vec<LimitPlan>,
    /// Block start PCs excluded from the dispatch table to propagate SP `hi_drift < 0`.
    sp_excluded: BTreeSet<u64>,
    pub shared: Shared,
    pub f: Func,
    /// Guest registers whose value was tested as a base address since the block began.
    pub checked: u64,
    /// Intra-block value bounds and `sp`-derived address offsets (`memory`).
    pub range: RangeState,
    /// The address of the instruction being built from.
    pub at: u64,
    /// Signed lower/upper slack on `stack` (`stack >= mem + NULL_PAGE - lo_drift`,
    /// `stack < mem + 2^bits + hi_drift`; settled iff both `<= 0`).
    pub lo_drift: i32,
    pub hi_drift: i32,
    /// The guest address whose offset or host address `t0` holds, from the last access (`memory`).
    pub held: Option<HeldState>,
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
        let canon = if linked {
            Regs::linked()
        } else {
            Regs::assign_with_base(&total(&weights), base_register(&weights))
        };
        let lent: Vec<Vec<Region>> = weights.iter().zip(&all).map(|(weight, function)| regions(&canon, weight, function)).collect();
        let mut code = Code::default();
        let shared = Shared {
            mid: code.label(),
            miss_framed: code.label(),
            call_out: code.label(),
            reset: code.label(),
            bail_framed: code.label(),
            bail_unframed: code.label(),
            bail_base_framed: code.label(),
            bail_base_unframed: code.label(),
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
        let f = Func::new(&mut code, 0, 0, 0, false, none);
        let framed: Vec<bool> = all.iter().map(|function| needs_frame(function)).collect();
        let sizes = vec![u32::MAX; all.len()];
        let cross_targets = polls::cross_function_targets(program, &all);
        let poll_plan = polls::plan(program, &all);
        let has_regions: Vec<bool> = lent.iter().map(|r| !r.is_empty()).collect();
        let check_plan = checked::plan(program, &all, &has_regions);
        let mut table_excluded = poll_plan.table_excluded;
        table_excluded.extend(check_plan.table_excluded);
        let call = call_plan::plan(program, &all, &framed, &lent, &cross_targets, &poll_plan.polled, &table_excluded);
        let local_tables = plan_local_tables(&check_plan.funcs, &mut code);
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
            polled: poll_plan.polled,
            checked_loops: check_plan.funcs,
            local_tables,
            small_blob: false,
            table_excluded,
            limits: call.limits,
            sp_excluded: call.sp_excluded,
            shared,
            f,
            checked: 0,
            range: RangeState::default(),
            at: 0,
            lo_drift: 0,
            hi_drift: 0,
            held: None,
        };
        emit.measure(&all);
        emit.table_excluded.extend(emit.sp_excluded.iter().copied());
        emit.small_blob = is_small_blob(&emit.sizes, &emit.spans, &emit.local_tables);
        emit.regs = emit.canon.clone();
        let none = emit.code.label();
        emit.f = Func::new(&mut emit.code, 0, 0, 0, false, none);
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
        emit.f = Func::new(&mut emit.code, 0, 0, 0, false, none);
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
        blob.meta = super::meta::encode(&canon, &lent, &blob.safepoints);
        Ok(Native { regs: canon, blob, host, stats, compiled: Some(call_plan::compiled(program, left)), not_built: None })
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
                if !left.is_empty() {
                    if let Some(framed) = self.framed.get_mut(index) {
                        *framed = true;
                    }
                    if let Some(limit) = self.limits.get_mut(index) {
                        *limit = LimitPlan::AtEntry;
                    }
                    for b in function {
                        self.sp_excluded.remove(&b.start);
                    }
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
        self.f = Func::new(&mut self.code, index, func.start, span, framed, entry);
        self.f.regions = self.lent.get(index).cloned().unwrap_or_default();
        self.enter(None);
        // Twice the measured size: what a jump to another function takes depends on
        // whether that one has a frame, which was not yet known for all of them then.
        let bytes = u64::from(self.sizes.get(index).copied().unwrap_or(u32::MAX)).saturating_mul(8);
        self.f.near = bytes < 1 << 20;
        self.f.very_near = bytes < 1 << 15;
        self.f.windows = Windows::of(blocks);
        if let Some(checks) = self.checked_loops.get(index) {
            for &header in checks.headers.keys() {
                let inner = self.code.label();
                self.f.inner_labels.insert(header, inner);
            }
        }
        self.code.at(Some(func.start));
        self.code.bind(entry);
        if framed {
            if matches!(self.limits.get(index), Some(LimitPlan::AtBlocks(_))) {
                self.push_record_only();
            } else {
                let full = self.code.label();
                self.push_record(full);
                self.later(Stub::Overflow { at: full, pc: func.start });
            }
        }
        let has_sp_carry = blocks.iter().any(|b| self.sp_excluded.contains(&b.start));
        let block_preds = if has_sp_carry { call_plan::preds(blocks) } else { Vec::new() };
        let mut exit_hi: Vec<Option<i32>> = if has_sp_carry { vec![None; blocks.len()] } else { Vec::new() };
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
            self.f.block_start = block.start;
            self.checked = 0;
            self.range = RangeState::default();
            if let Some(bc) = self.checked_loops.get(index).and_then(|c| c.blocks.get(&block.start)) {
                self.range.seed_derived(&bc.derived);
            }
            self.held = None;
            self.lo_drift = 0;
            self.hi_drift = if has_sp_carry && self.sp_excluded.contains(&block.start) {
                block_preds
                    .get(n)
                    .filter(|ps| !ps.is_empty() && ps.iter().all(|&p| exit_hi.get(p).copied().flatten().is_some()))
                    .map_or(0, |ps| ps.iter().filter_map(|&p| exit_hi.get(p).copied().flatten()).max().unwrap_or(0))
            } else {
                0
            };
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
                if let Some(&inner) = self.f.inner_labels.get(&block.start) {
                    self.code.bind(inner);
                }
                skipped = skipped.saturating_add(1);
                self.f.skipped.push((block.start, why));
                self.enter(region);
                self.code.at(Some(block.start));
                self.mov(self.regs.t0, block.start);
                self.give_back();
                self.code.b(self.f.leave);
            } else if has_sp_carry
                && !matches!(block.term, Term::Call { .. } | Term::Svc { .. } | Term::IndirectJump | Term::Trap | Term::Ret)
            {
                if let Some(slot) = exit_hi.get_mut(n) {
                    *slot = Some(self.hi_drift.min(0));
                }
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
        if matches!(self.limits.get(self.f.index), Some(LimitPlan::AtBlocks(set)) if set.contains(&block.start)) {
            let full = self.code.label();
            self.check_limit(full);
            self.later(Stub::Overflow { at: full, pc: block.start });
        }
        self.emit_loop_precheck(block.start);
        if self.polled.get(self.f.index).is_some_and(|set| set.contains(&block.start)) {
            // It reads the safepoint page.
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
    fn new(code: &mut Code, index: usize, start: u64, span: usize, framed: bool, entry: Label) -> Self {
        Self {
            index,
            start,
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
            block_start: 0,
            inner_labels: BTreeMap::new(),
        }
    }
}

//! Per-function call-path and stack-drift planning for arm64 own code (`docs/arch.md` §8.17).
//!
//! Two lightweight intra-function CFG analyses:
//!
//! 1. **Deferred host-stack limit checks (`LimitPlan`)**: a framed function with a call-free
//!    fast path (such as Go's `fib` base case or `sort.Slice`'s comparator closure) pushes its
//!    16-byte record at entry without checking `slot::LIMIT`, and checks `slot::LIMIT` once on
//!    paths that actually reach a call, syscall, or cross-function jump.
//! 2. **Forward `hi_drift` propagation (`sp_excluded`)**: non-entry blocks on a strictly
//!    forward, call-free path from a prologue `sub sp, sp, #N` to an epilogue `add sp, sp, #N`
//!    are omitted from the indirect dispatch table so the verifier preserves the `-N` upper-
//!    bound headroom across blocks and elides the epilogue's `stack_settled` check.

use std::collections::BTreeSet;

use wasmos_aarch64::encode::{self, After};

use super::emit::{Region, DRIFT};
use super::window::Windows;
use crate::decode::{xbit, Mode, Op, SP};
use crate::program::{Block, Function, Program, Term};
use crate::tables::handoffs;

/// The guest functions compiled code runs part of, given the ones that have a block the
/// code left to it.
pub(super) fn compiled(program: &Program, left: impl Iterator<Item = usize>) -> BTreeSet<usize> {
    let mut compiled: BTreeSet<usize> = left.chain(program.twins.iter().copied()).collect();
    let passes_on = |index: &usize| handoffs(&program.functions, *index).iter().any(|handoff| compiled.contains(&handoff.to));
    let holders: Vec<usize> = (0..program.functions.len()).filter(passes_on).collect();
    compiled.extend(holders);
    compiled
}

/// Where a framed function checks `sp >= slot::LIMIT`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum LimitPlan {
    /// No check (unframed function).
    None,
    /// Check immediately after `stp` at function entry.
    AtEntry,
    /// Push `stp` only at entry; check at the start of these block PCs before any call.
    AtBlocks(BTreeSet<u64>),
}

/// Combined call/SP plan for the whole module.
pub(super) struct Plan {
    pub limits: Vec<LimitPlan>,
    /// Block start PCs excluded from the global dispatch table for SP `hi_drift` propagation.
    pub sp_excluded: BTreeSet<u64>,
}

/// Computes deferred host-stack limit checks and forward SP `hi_drift` exclusions for every
/// function of `program`.
pub(super) fn plan(
    program: &Program,
    all: &[Vec<Block>],
    framed: &[bool],
    lent: &[Vec<Region>],
    cross_targets: &BTreeSet<u64>,
    polled: &[BTreeSet<u64>],
    existing_excluded: &BTreeSet<u64>,
) -> Plan {
    let mut limits = Vec::with_capacity(all.len());
    let mut sp_excluded = BTreeSet::new();
    for (index, blocks) in all.iter().enumerate() {
        let Some(func) = program.functions.get(index) else {
            limits.push(LimitPlan::None);
            continue;
        };
        let is_framed = framed.get(index).copied().unwrap_or(true);
        let regions = lent.get(index).map(Vec::as_slice).unwrap_or(&[]);
        let windows = Windows::of(blocks);
        let limit = plan_limits(func, blocks, is_framed, cross_targets, existing_excluded, &windows);
        let empty = BTreeSet::new();
        let limit_blocks = match &limit {
            LimitPlan::AtBlocks(set) => set,
            _ => &empty,
        };
        let fn_polled = polled.get(index).unwrap_or(&empty);
        plan_sp_excluded(blocks, regions, cross_targets, fn_polled, existing_excluded, limit_blocks, &mut sp_excluded);
        limits.push(limit);
    }
    Plan { limits, sp_excluded }
}

/// Intra-function predecessor indices for `blocks`.
pub(super) fn preds(blocks: &[Block]) -> Vec<Vec<usize>> {
    cfg(blocks).0
}

/// Builds intra-function predecessor and successor index lists for `blocks`.
fn cfg(blocks: &[Block]) -> (Vec<Vec<usize>>, Vec<Vec<usize>>) {
    let n = blocks.len();
    let index_of = |pc: u64| blocks.binary_search_by_key(&pc, |b| b.start).ok();
    let mut succs = vec![Vec::new(); n];
    let mut preds = vec![Vec::new(); n];
    let add = |u: usize, pc: u64, succs: &mut [Vec<usize>], preds: &mut [Vec<usize>]| {
        if let Some(v) = index_of(pc) {
            if let Some(s) = succs.get_mut(u) {
                if !s.contains(&v) {
                    s.push(v);
                }
            }
            if let Some(p) = preds.get_mut(v) {
                if !p.contains(&u) {
                    p.push(u);
                }
            }
        }
    };
    for (u, block) in blocks.iter().enumerate() {
        match block.term {
            Term::Fall { next } | Term::Svc { next } | Term::Jump { target: next } => add(u, next, &mut succs, &mut preds),
            Term::Branch { taken, fall } => {
                add(u, taken, &mut succs, &mut preds);
                add(u, fall, &mut succs, &mut preds);
            }
            Term::Call { target, ret } => {
                if let Some(t) = target {
                    add(u, t, &mut succs, &mut preds);
                }
                add(u, ret, &mut succs, &mut preds);
            }
            Term::Ret | Term::IndirectJump | Term::Trap => {}
        }
    }
    (preds, succs)
}

/// Whether `block` can push another host-stack record (via a call, syscall, indirect jump,
/// or cross-function tail jump that may take `Stub::Nested`).
fn block_pushes(func: &Function, block: &Block) -> bool {
    let outside = |pc: u64| !(func.start <= pc && pc < func.end);
    match block.term {
        Term::Call { .. } | Term::Svc { .. } | Term::IndirectJump => true,
        Term::Jump { target } => outside(target),
        Term::Branch { taken, fall } => outside(taken) || outside(fall),
        Term::Fall { next } => outside(next),
        Term::Ret | Term::Trap => false,
    }
}

fn plan_limits(
    func: &Function,
    blocks: &[Block],
    framed: bool,
    cross_targets: &BTreeSet<u64>,
    existing_excluded: &BTreeSet<u64>,
    windows: &Windows,
) -> LimitPlan {
    if !framed {
        return LimitPlan::None;
    }
    let n = blocks.len();
    if n == 0 {
        return LimitPlan::AtEntry;
    }
    let pushes: Vec<bool> = blocks.iter().map(|b| block_pushes(func, b)).collect();
    if pushes.first().copied().unwrap_or(true) {
        return LimitPlan::AtEntry;
    }
    let (preds, succs) = cfg(blocks);
    // Only defer when a call-free path from entry to `ret` actually exists.
    let mut visited = vec![false; n];
    let mut stack = vec![0_usize];
    let mut has_call_free_ret = false;
    while let Some(u) = stack.pop() {
        if visited.get(u).copied().unwrap_or(true) || pushes.get(u).copied().unwrap_or(true) {
            continue;
        }
        if let Some(slot) = visited.get_mut(u) {
            *slot = true;
        }
        if matches!(blocks.get(u).map(|b| b.term), Some(Term::Ret)) {
            has_call_free_ret = true;
            break;
        }
        if let Some(nexts) = succs.get(u) {
            stack.extend(nexts.iter().copied());
        }
    }
    if !has_call_free_ret {
        return LimitPlan::AtEntry;
    }

    // Minimal dominating placement: `checked_in[i]` holds iff every path into `i` has already
    // checked `slot::LIMIT` within this activation.
    let mut checked_in = vec![false; n];
    let mut checked_out = vec![false; n];
    let mut check_at = vec![false; n];
    let mut changed = true;
    while changed {
        changed = false;
        for i in 0..n {
            let new_in = if i == 0 || blocks.get(i).is_some_and(|b| cross_targets.contains(&b.start)) {
                false
            } else {
                let ps = preds.get(i).map(Vec::as_slice).unwrap_or(&[]);
                !ps.is_empty() && ps.iter().all(|&p| checked_out.get(p).copied().unwrap_or(false))
            };
            let new_check = pushes.get(i).copied().unwrap_or(false) && !new_in;
            let new_out = new_in || new_check;
            if checked_in.get(i) != Some(&new_in)
                || check_at.get(i) != Some(&new_check)
                || checked_out.get(i) != Some(&new_out)
            {
                if let Some(s) = checked_in.get_mut(i) {
                    *s = new_in;
                }
                if let Some(s) = check_at.get_mut(i) {
                    *s = new_check;
                }
                if let Some(s) = checked_out.get_mut(i) {
                    *s = new_out;
                }
                changed = true;
            }
        }
    }
    if check_at.first().copied().unwrap_or(false) {
        return LimitPlan::AtEntry;
    }
    let mut chosen = BTreeSet::new();
    for (i, &yes) in check_at.iter().enumerate() {
        if !yes {
            continue;
        }
        let Some(block) = blocks.get(i) else { return LimitPlan::AtEntry };
        // `Stub::Overflow` re-enters `block.start` via the dispatch table, and a limit check
        // reads `[x29, #slot::LIMIT]`, which must not land inside an exclusive window.
        if existing_excluded.contains(&block.start) || windows.in_window(block.start) {
            return LimitPlan::AtEntry;
        }
        chosen.insert(block.start);
    }
    LimitPlan::AtBlocks(chosen)
}

/// Identifies non-entry blocks on a strictly forward, call-free path from a prologue `sub sp`
/// to an epilogue `add sp` so `hi_drift < 0` flows into them and elides `stack_settled`.
fn plan_sp_excluded(
    blocks: &[Block],
    regions: &[Region],
    cross_targets: &BTreeSet<u64>,
    polled: &BTreeSet<u64>,
    existing_excluded: &BTreeSet<u64>,
    limit_blocks: &BTreeSet<u64>,
    sp_excluded: &mut BTreeSet<u64>,
) {
    let n = blocks.len();
    if n < 2 {
        return;
    }
    let region_of = |pc: u64| regions.iter().position(|r| r.from <= pc && pc <= r.to);
    let (preds, succs) = cfg(blocks);

    // Forward pass: simulate conservative `hi_drift` (`<= 0` at every block exit after settle).
    let mut hi_in = vec![0_i32; n];
    let mut hi_out = vec![0_i32; n];
    let mut has_sp_add = vec![false; n];
    let mut eligible = vec![false; n];

    for (i, block) in blocks.iter().enumerate() {
        let ps = preds.get(i).map(Vec::as_slice).unwrap_or(&[]);
        let can_carry = i > 0
            && !block.loop_header
            && !cross_targets.contains(&block.start)
            && !polled.contains(&block.start)
            && !existing_excluded.contains(&block.start)
            && !limit_blocks.contains(&block.start)
            && !ps.is_empty()
            && ps.iter().all(|&p| {
                p < i
                    && blocks.get(p).is_some_and(|pb| {
                        region_of(pb.start) == region_of(block.start)
                            && !matches!(pb.term, Term::Call { .. } | Term::Svc { .. } | Term::IndirectJump | Term::Trap | Term::Ret)
                    })
            });
        let incoming = if can_carry {
            ps.iter().map(|&p| hi_out.get(p).copied().unwrap_or(0)).max().unwrap_or(0)
        } else {
            0
        };
        if let Some(slot) = hi_in.get_mut(i) {
            *slot = incoming;
        }
        if let Some(slot) = eligible.get_mut(i) {
            *slot = can_carry && incoming < 0;
        }
        let (out, saw_add) = simulate_block_hi(block, incoming);
        if let Some(slot) = hi_out.get_mut(i) {
            *slot = out;
        }
        if let Some(slot) = has_sp_add.get_mut(i) {
            *slot = saw_add;
        }
    }

    // Backward pass: only exclude eligible blocks that actually lead to an `add sp, sp, #d`.
    let mut useful = vec![false; n];
    for i in (1..n).rev() {
        if !eligible.get(i).copied().unwrap_or(false) {
            continue;
        }
        let reaches = has_sp_add.get(i).copied().unwrap_or(false)
            || succs
                .get(i)
                .is_some_and(|ss| ss.iter().any(|&v| v > i && useful.get(v).copied().unwrap_or(false)));
        if reaches {
            if let Some(slot) = useful.get_mut(i) {
                *slot = true;
            }
            if let Some(b) = blocks.get(i) {
                sp_excluded.insert(b.start);
            }
        }
    }
}

/// Conservative upper-bound slack `hi_out <= 0` at block exit, and whether the block adds a
/// positive constant to `sp` (which benefits from `hi_in < 0`).
fn simulate_block_hi(block: &Block, mut hi: i32) -> (i32, bool) {
    let body = match block.term {
        Term::Fall { .. } => block.insts.as_slice(),
        _ => block.insts.split_last().map_or(&[][..], |(_, head)| head),
    };
    let drift = DRIFT as i32;
    let neg_drift = drift.saturating_neg();
    let mut saw_add = false;
    for (_, inst) in body {
        let (_, defs) = inst.uses_defs();
        if defs & xbit(SP) == 0 {
            continue;
        }
        match inst.op {
            Op::Add | Op::Sub if inst.sf && inst.rd == SP && inst.rn == SP && inst.mode == Mode::Imm && (0..=i64::from(DRIFT)).contains(&inst.imm) => {
                let d = inst.imm as i32;
                if inst.op == Op::Sub {
                    hi = hi.saturating_sub(d).max(neg_drift);
                } else if d > 0 {
                    saw_add = true;
                    hi = hi.saturating_add(d);
                    if hi > 0 {
                        hi = 0;
                    }
                }
            }
            _ if inst.rn == SP => match encode::access(inst) {
                Some((_, After::Add(by), _)) if by.unsigned_abs() <= u64::from(DRIFT) => {
                    let d = by.unsigned_abs() as i32;
                    if by < 0 {
                        hi = hi.saturating_sub(d).max(neg_drift);
                    } else if d > 0 {
                        saw_add = true;
                        hi = hi.saturating_add(d);
                        if hi > 0 {
                            hi = 0;
                        }
                    }
                }
                _ => hi = 0,
            },
            _ => hi = 0,
        }
    }
    if matches!(block.term, Term::Call { .. } | Term::Svc { .. } | Term::Trap) {
        hi = 0;
    }
    (hi.min(0), saw_add)
}

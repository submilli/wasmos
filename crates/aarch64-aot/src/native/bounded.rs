//! Provably bounded innermost loops (`native/polls`): simple loops whose induction variable
//! guarantees termination within a small fixed instruction budget (well under a single time
//! slice) so they do not need a preemption check on every iteration.
//!
//! Two classes are recognized:
//! - [`Bounded::AnyEntry`]: unsigned inequality exit (`cmp r, #bound; b.lo`/`b.ls` or
//!   `b.hi`/`b.hs` exit) with positive constant step on every path through the loop. Terminates
//!   in `<= MAX_TRIPS` iterations from **any** initial value of `r`, even if entered indirectly.
//! - [`Bounded::PreheaderOnly`]: exact-step `b.ne`/`cbnz` exit where every outside predecessor
//!   initializes `r` to a matching constant `init`. To prevent adversarial indirect jumps from
//!   bypassing the preheader with a bad `r`, blocks of such loops are omitted from the dispatch
//!   table (`table_excluded`), routing any indirect entry to `__a64_resume` (which checks the
//!   time slice).

use std::collections::BTreeSet;

use crate::decode::{xbit, Inst, Mode, Op, Reg, LR, ZR};
use crate::program::{Block, Term};

/// Maximum guest instructions across all blocks of a bounded loop body.
const MAX_INSTS: usize = 64;
/// Maximum blocks in a bounded loop SCC.
const MAX_BLOCKS: usize = 8;
/// Maximum iterations allowed without a preemption check inside the loop.
const MAX_TRIPS: u64 = 4096;
/// Maximum total guest instructions executed across one full invocation of the loop (~7 µs).
const MAX_WORK: u64 = 65_536;

/// How a simple loop is guaranteed to terminate without an internal preemption check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Bounded {
    /// Terminates within budget for any initial register value (unsigned inequality exit).
    AnyEntry,
    /// Terminates within budget when entered via its preheader(s) (`b.ne`/`cbnz`); the loop's
    /// blocks must be omitted from the indirect dispatch table so no indirect jump bypasses
    /// preheader initialization.
    PreheaderOnly,
}

/// Checks whether `scc` is a provably bounded innermost loop with no external direct entries.
pub(super) fn classify(
    blocks: &[Block],
    adj: &[Vec<usize>],
    scc: &[usize],
    cross_func_targets: &BTreeSet<u64>,
) -> Option<Bounded> {
    if scc.is_empty() || scc.len() > MAX_BLOCKS {
        return None;
    }
    let in_scc = |u: usize| scc.contains(&u);
    let mut total_insts = 0_usize;
    for &u in scc {
        let block = blocks.get(u)?;
        if cross_func_targets.contains(&block.start) {
            return None;
        }
        match block.term {
            Term::Fall { .. } | Term::Jump { .. } | Term::Branch { .. } => {}
            _ => return None,
        }
        total_insts = total_insts.saturating_add(block.insts.len());
    }
    if total_insts == 0 || total_insts > MAX_INSTS {
        return None;
    }

    // Find entry nodes (predecessors outside `scc`, or function entry `0`).
    let mut entries = Vec::new();
    let mut outside_preds = Vec::new();
    for &u in scc {
        let mut is_entry = u == 0;
        for (p, succs) in adj.iter().enumerate() {
            if !in_scc(p) && succs.contains(&u) {
                is_entry = true;
                outside_preds.push(p);
            }
        }
        if is_entry {
            entries.push(u);
        }
    }
    let &header = entries.first()?;
    if entries.len() != 1 || header == 0 || outside_preds.is_empty() {
        return None;
    }

    // `scc \ {header}` must be a DAG (no nested cycles inside the loop).
    if has_cycle_without(scc, adj, header) {
        return None;
    }

    // Collect candidate induction registers (written by constant Add/Adds/Sub/Subs in `scc`).
    let mut candidates = Vec::new();
    for &u in scc {
        let block = blocks.get(u)?;
        for (_, inst) in &block.insts {
            if let Some((reg, _, _)) = step_of(inst) {
                if !candidates.contains(&reg) {
                    candidates.push(reg);
                }
            }
        }
    }

    let mut preheader_only = false;
    for reg in candidates {
        let Some(ind) = induction_of(blocks, adj, scc, header, reg) else { continue };
        for &b in scc {
            if !postdominates_backedges(scc, adj, header, b) {
                continue;
            }
            let Some(kind) = check_exit(blocks, scc, b, &ind, &outside_preds, total_insts) else {
                continue;
            };
            match kind {
                Bounded::AnyEntry => return Some(Bounded::AnyEntry),
                Bounded::PreheaderOnly => preheader_only = true,
            }
        }
    }
    preheader_only.then_some(Bounded::PreheaderOnly)
}

/// Summary of an induction variable `reg` across all cycles in `scc`.
struct Induction {
    reg: Reg,
    sf: bool,
    /// Positive for upward (`+step`), negative for downward (`-step`).
    upward: bool,
    min_step: u64,
    max_step: u64,
    /// `Some(step)` when every path from `header` back to `header` changes `reg` by the exact
    /// same magnitude `step`.
    exact_step: Option<u64>,
}

/// If `inst` is `add/adds/sub/subs r, r, #imm` (`imm > 0`, `r < 31`), returns `(r, sf, delta)`.
fn step_of(inst: &Inst) -> Option<(Reg, bool, i64)> {
    if inst.mode != Mode::Imm || inst.rd >= LR || inst.rd != inst.rn {
        return None;
    }
    let mag = u64::try_from(inst.imm).ok().filter(|&v| v > 0 && v <= 4096)?;
    let delta = match inst.op {
        Op::Add | Op::Adds => i64::try_from(mag).ok()?,
        Op::Sub | Op::Subs => i64::try_from(mag).ok()?.checked_neg()?,
        _ => return None,
    };
    Some((inst.rd, inst.sf, delta))
}

/// Verifies `reg` is modified ONLY by same-width, same-direction immediate add/sub in `scc`,
/// and computes `(min_step, max_step, exact_step)` across all cycles from `header` to `header`.
fn induction_of(
    blocks: &[Block],
    adj: &[Vec<usize>],
    scc: &[usize],
    header: usize,
    reg: Reg,
) -> Option<Induction> {
    let mut sf_opt: Option<bool> = None;
    let mut upward_opt: Option<bool> = None;
    let mut block_delta: Vec<(usize, u64)> = Vec::with_capacity(scc.len());
    let bit = xbit(reg);
    for &u in scc {
        let block = blocks.get(u)?;
        let mut delta = 0_u64;
        for (_, inst) in &block.insts {
            let (_, defs) = inst.uses_defs();
            if defs & bit == 0 {
                continue;
            }
            let (r, sf, step) = step_of(inst)?;
            if r != reg {
                return None;
            }
            let up = step > 0;
            if sf_opt.is_some_and(|prev| prev != sf) || upward_opt.is_some_and(|prev| prev != up) {
                return None;
            }
            sf_opt = Some(sf);
            upward_opt = Some(up);
            delta = delta.checked_add(step.unsigned_abs())?;
        }
        block_delta.push((u, delta));
    }
    let (sf, upward) = (sf_opt?, upward_opt?);
    // Compute min/max total step over all paths from `header` back to `header` inside `scc`
    // (safe because `scc \ {header}` is a DAG).
    let delta_of = |u: usize| block_delta.iter().find(|&&(x, _)| x == u).map_or(0, |&(_, d)| d);
    let mut min_to = vec![u64::MAX; scc.len()];
    let mut max_to = vec![0_u64; scc.len()];
    let pos_of = |u: usize| scc.iter().position(|&x| x == u);
    let h_pos = pos_of(header)?;
    *min_to.get_mut(h_pos)? = delta_of(header);
    *max_to.get_mut(h_pos)? = delta_of(header);

    // Relax along DAG edges (at most `scc.len()` rounds).
    let mut cycle_min = u64::MAX;
    let mut cycle_max = 0_u64;
    for _ in 0..scc.len() {
        for (i, &u) in scc.iter().enumerate() {
            let min_i = min_to.get(i).copied().unwrap_or(u64::MAX);
            if min_i == u64::MAX {
                continue;
            }
            let max_i = max_to.get(i).copied().unwrap_or(0);
            let Some(succs) = adj.get(u) else { continue };
            for &v in succs {
                if v == header {
                    cycle_min = cycle_min.min(min_i);
                    cycle_max = cycle_max.max(max_i);
                } else if let Some(j) = pos_of(v) {
                    let d = delta_of(v);
                    if let Some(slot) = min_to.get_mut(j) {
                        *slot = (*slot).min(min_i.saturating_add(d));
                    }
                    if let Some(slot) = max_to.get_mut(j) {
                        *slot = (*slot).max(max_i.saturating_add(d));
                    }
                }
            }
        }
    }
    if cycle_min == 0 || cycle_min == u64::MAX || cycle_max > 4096 {
        return None;
    }
    let exact_step = (cycle_min == cycle_max).then_some(cycle_min);
    Some(Induction { reg, sf, upward, min_step: cycle_min, max_step: cycle_max, exact_step })
}

/// Whether every path inside `scc` from `header` back to `header` passes through `target`.
pub(super) fn postdominates_backedges(scc: &[usize], adj: &[Vec<usize>], header: usize, target: usize) -> bool {
    if target == header {
        return true;
    }
    // Check if `header` can reach `header` inside `scc` without visiting `target`.
    let mut visited = vec![false; scc.len()];
    let mut stack = vec![header];
    while let Some(u) = stack.pop() {
        let Some(succs) = adj.get(u) else { continue };
        for &v in succs {
            if v == header {
                return false;
            }
            if v == target {
                continue;
            }
            if let Some(pos) = scc.iter().position(|&x| x == v) {
                if !visited.get(pos).copied().unwrap_or(true) {
                    if let Some(slot) = visited.get_mut(pos) {
                        *slot = true;
                    }
                    stack.push(v);
                }
            }
        }
    }
    true
}

/// Checks if `scc \ {skip}` contains a cycle.
pub(super) fn has_cycle_without(scc: &[usize], adj: &[Vec<usize>], skip: usize) -> bool {
    let mut state = vec![0_u8; scc.len()];
    let pos_of = |u: usize| scc.iter().position(|&x| x == u);
    for (root_i, &root) in scc.iter().enumerate() {
        if root == skip || state.get(root_i).copied().unwrap_or(2) != 0 {
            continue;
        }
        let mut path = vec![(root_i, 0_usize)];
        while let Some(&mut (idx, ref mut ei)) = path.last_mut() {
            if *ei == 0 {
                if state.get(idx).copied().unwrap_or(2) == 2 {
                    path.pop();
                    continue;
                }
                if let Some(slot) = state.get_mut(idx) {
                    *slot = 1;
                }
            }
            let Some(&u) = scc.get(idx) else {
                path.pop();
                continue;
            };
            match adj.get(u).and_then(|s| s.get(*ei).copied()) {
                Some(v) => {
                    *ei = ei.saturating_add(1);
                    if v == skip {
                        continue;
                    }
                    if let Some(vi) = pos_of(v) {
                        match state.get(vi).copied().unwrap_or(2) {
                            1 => return true,
                            0 => path.push((vi, 0)),
                            _ => {}
                        }
                    }
                }
                None => {
                    if let Some(slot) = state.get_mut(idx) {
                        *slot = 2;
                    }
                    path.pop();
                }
            }
        }
    }
    false
}

/// Checks whether block `b`'s conditional exit proves `scc` terminates within budget.
fn check_exit(
    blocks: &[Block],
    scc: &[usize],
    b: usize,
    ind: &Induction,
    outside_preds: &[usize],
    total_insts: usize,
) -> Option<Bounded> {
    let block = blocks.get(b)?;
    let Term::Branch { taken, fall } = block.term else { return None };
    let in_scc_pc = |pc: u64| scc.iter().any(|&u| blocks.get(u).is_some_and(|blk| blk.start == pc));
    let stay_on_taken = match (in_scc_pc(taken), in_scc_pc(fall)) {
        (true, false) => true,
        (false, true) => false,
        _ => return None,
    };
    let (_, br) = block.insts.last()?;
    let body = block.insts.get(..block.insts.len().saturating_sub(1))?;

    // Find the comparison / test feeding `br`.
    let (stay_cond, bound, test_idx) = match br.op {
        Op::Cbz | Op::Cbnz if br.rd == ind.reg && br.sf == ind.sf => {
            let stay_nz = (br.op == Op::Cbnz) == stay_on_taken;
            if !stay_nz {
                return None;
            }
            (1_u8, 0_u64, body.len())
        }
        Op::Bcond => {
            let cond = if stay_on_taken { br.cond } else { br.cond ^ 1 };
            let (idx, bound) = find_cmp(body, ind.reg, ind.sf)?;
            (cond, bound, idx)
        }
        _ => return None,
    };

    // Case 1: wrap-immune unsigned upward inequality (`stay_cond` is LO=3 or LS=9).
    if ind.upward && matches!(stay_cond, 3 | 9) {
        let width = if ind.sf { 64_u32 } else { 32_u32 };
        let max_val = if width == 64 { u64::MAX } else { u64::from(u32::MAX) };
        if bound.checked_add(ind.max_step).is_some_and(|s| s < max_val) {
            let trips = bound.checked_div(ind.min_step)?.saturating_add(2);
            if trips <= MAX_TRIPS && trips.saturating_mul(total_insts as u64) <= MAX_WORK {
                return Some(Bounded::AnyEntry);
            }
        }
    }

    // Case 2: exact-step `b.ne` / `cbnz` (`stay_cond == 1`) with matching constant preheader init.
    if stay_cond == 1 {
        let step = ind.exact_step?;
        let init = common_preheader_init(blocks, outside_preds, ind.reg, ind.sf)?;
        let stepped_before_test = body
            .get(..test_idx)
            .unwrap_or_default()
            .iter()
            .any(|(_, inst)| step_of(inst).is_some_and(|(r, _, _)| r == ind.reg));
        // For `subs r, r, #step` itself at `test_idx`, the step happened AT the test.
        let stepped_at_test = body
            .get(test_idx)
            .is_some_and(|(_, inst)| step_of(inst).is_some_and(|(r, _, _)| r == ind.reg));
        let after_step = stepped_before_test || stepped_at_test;
        let diff = if ind.upward { bound.checked_sub(init)? } else { init.checked_sub(bound)? };
        if (diff == 0 && after_step) || diff.checked_rem(step)? != 0 {
            return None;
        }
        let trips = diff.checked_div(step)?;
        if trips <= MAX_TRIPS && trips.saturating_mul(total_insts as u64) <= MAX_WORK {
            return Some(Bounded::PreheaderOnly);
        }
    }
    None
}

/// Scans backward in `body` for the last NZCV-writing instruction; succeeds if it compares `reg`
/// (`cmp reg, #bound` or `subs reg, reg, #step`) and `reg` is not modified after it.
pub(super) fn find_cmp(body: &[(u64, Inst)], reg: Reg, sf: bool) -> Option<(usize, u64)> {
    let bit = xbit(reg);
    for (idx, (_, inst)) in body.iter().enumerate().rev() {
        let (_, defs) = inst.uses_defs();
        let writes_flags = matches!(
            inst.op,
            Op::Adds | Op::Subs | Op::Adcs | Op::Sbcs | Op::Ands | Op::Bics | Op::Ccmp | Op::Ccmn | Op::Fcmp | Op::Fccmp
        );
        if writes_flags {
            if inst.op == Op::Subs && inst.sf == sf && inst.mode == Mode::Imm && inst.rn == reg {
                if inst.rd == ZR {
                    let bound = u64::try_from(inst.imm).ok()?;
                    return Some((idx, bound));
                }
                if inst.rd == reg {
                    return Some((idx, 0));
                }
            }
            return None;
        }
        if defs & bit != 0 {
            return None;
        }
    }
    None
}

/// If every outside predecessor block initializes `reg` to the same constant value, returns it.
pub(super) fn common_preheader_init(blocks: &[Block], preds: &[usize], reg: Reg, sf: bool) -> Option<u64> {
    let mut common: Option<u64> = None;
    for &p in preds {
        let val = block_const_def(blocks.get(p)?, reg, sf)?;
        if common.is_some_and(|prev| prev != val) {
            return None;
        }
        common = Some(val);
    }
    common
}

/// Scans backward in `block` for a constant assignment to `reg` (`movz`/`movn`/`mov reg, wzr`).
fn block_const_def(block: &Block, reg: Reg, sf: bool) -> Option<u64> {
    let bit = xbit(reg);
    let mask = if sf { u64::MAX } else { u64::from(u32::MAX) };
    for (_, inst) in block.insts.iter().rev() {
        let (_, defs) = inst.uses_defs();
        if defs & bit == 0 {
            continue;
        }
        match inst.op {
            Op::MovImm if inst.rd == reg => return Some(inst.imm.cast_unsigned() & mask),
            Op::Orr if inst.rd == reg && inst.rn == ZR && inst.rm == ZR && inst.mode == Mode::Shifted => {
                return Some(0);
            }
            Op::Orr if inst.rd == reg && inst.rn == ZR && inst.mode == Mode::Imm => {
                return Some(inst.imm.cast_unsigned() & mask);
            }
            Op::Add if inst.rd == reg && inst.rn == ZR && inst.mode == Mode::Imm => {
                return Some(inst.imm.cast_unsigned() & mask);
            }
            _ => return None,
        }
    }
    None
}

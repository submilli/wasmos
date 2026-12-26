//! Threaded-dispatch (`br`-loop) address-check hoisting (`docs/arch.md` §8.17).
//!
//! Recognises small functions whose body is an internal indirect-branch loop (such as a
//! computed-`goto` bytecode interpreter) with no calls, syscalls, traps, or exclusive
//! instructions:
//!
//! - `blocks[0]` (function entry) runs with normal per-access checks and, before its
//!   indirect jump, prechecks every body-invariant base and guarded stepping pointer
//!   (bailing to `f.leave` at the jump target if any is out of range).
//! - `blocks[1..]` are omitted from the global dispatch table (`table_excluded`) and placed
//!   in a small power-of-two function-local table used only by `br` inside this function.
//!   Any external `br` or signal return targeting `blocks[1..]` misses the global table and
//!   runs safely through `__a64_resume`.

use std::collections::{BTreeMap, BTreeSet};

use super::checked::{
    BlockCheck, FuncChecks, LocalTableSpec, Precheck, MAX_NEG_OFF, MAX_POS_OFF, MAX_STEP,
    is_mem_op,
};
use super::NULL_PAGE;
use crate::decode::{xbit, Mode, Op, Reg, RegSet, LR, ZR};
use crate::program::{Block, Function, Term};

/// Maximum blocks in a threaded-dispatch function eligible for a local dispatch table.
const MAX_DISPATCH_BLOCKS: usize = 64;
/// Maximum power-of-two local table slots (`256` entries = 1 KiB).
const MAX_LOCAL_SLOTS: u64 = 256;
/// Maximum slots when rounding the table base down to a 64 KiB boundary (`16 KiB` table)
/// so `sub_const` uses a single `movz` + `sub` instead of `movz` + `movk` + `sub`.
const MAX_ALIGNED_SLOTS: u64 = 4096;

/// Analyses `func`/`blocks` for threaded-dispatch check hoisting. Returns `true` if hoisted
/// (populating `out` and `table_excluded`).
pub(super) fn analyse_dispatch(
    func: &Function,
    blocks: &[Block],
    cross_targets: &BTreeSet<u64>,
    has_regions: bool,
    out: &mut FuncChecks,
    table_excluded: &mut BTreeSet<u64>,
) -> bool {
    if has_regions || blocks.len() < 2 || blocks.len() > MAX_DISPATCH_BLOCKS {
        return false;
    }
    let Some(entry) = blocks.first() else { return false };
    let body = blocks.get(1..).unwrap_or_default();
    if entry.term != Term::IndirectJump {
        return false;
    }
    let span_bytes = func.end.saturating_sub(func.start);
    let words = span_bytes / 4;
    if span_bytes == 0 || span_bytes & 3 != 0 || words > MAX_LOCAL_SLOTS {
        return false;
    }
    let aligned_base = func.start & !0xffff;
    let aligned_words = func.end.saturating_sub(aligned_base) / 4;
    let (table_base, slots) = if aligned_base != 0
        && aligned_base <= func.start
        && aligned_words <= MAX_ALIGNED_SLOTS
        && aligned_words.max(2).next_power_of_two() <= MAX_ALIGNED_SLOTS
    {
        (aligned_base, aligned_words.max(2).next_power_of_two())
    } else {
        let s = words.max(2).next_power_of_two();
        if s > MAX_LOCAL_SLOTS {
            return false;
        }
        (func.start, s)
    };
    let bits = slots.trailing_zeros();

    // Every block in the function must be free of calls, syscalls, traps, and exclusive ops,
    // and no block in `body` may be a cross-function target or branch back to `entry`.
    let mut has_body_br = false;
    for (i, block) in blocks.iter().enumerate() {
        if i > 0 && cross_targets.contains(&block.start) {
            return false;
        }
        match block.term {
            Term::IndirectJump => {
                if i > 0 {
                    has_body_br = true;
                }
            }
            Term::Ret | Term::Fall { .. } | Term::Jump { .. } | Term::Branch { .. } => {}
            Term::Call { .. } | Term::Svc { .. } | Term::Trap => return false,
        }
        if block.insts.iter().any(|(_, inst)| matches!(inst.op, Op::Ldxr | Op::Stxr | Op::Ldxp | Op::Stxp)) {
            return false;
        }
        let targets_entry = match block.term {
            Term::Fall { next } | Term::Jump { target: next } => next == entry.start,
            Term::Branch { taken, fall } => taken == entry.start || fall == entry.start,
            _ => false,
        };
        if targets_entry {
            return false;
        }
    }
    if !has_body_br {
        return false;
    }

    // Require direct edges among `body` to be acyclic (each dispatch step passes through `br`).
    if body_has_direct_cycle(body) {
        return false;
    }

    // Compute registers written by blocks that stay in `body` (blocks ending in `Ret` exit
    // the function and cannot feed back into another dispatch), plus all accesses in `body`.
    let mut written: RegSet = 0;
    let mut direct: BTreeMap<Reg, Vec<(usize, i64)>> = BTreeMap::new();
    let mut indexed: Vec<(Reg, Reg, u8, u8)> = Vec::new();
    for (bi, block) in body.iter().enumerate() {
        let exits = block.term == Term::Ret;
        for (_, inst) in &block.insts {
            if !exits {
                written |= inst.uses_defs().1;
            }
            if !is_mem_op(inst.op) {
                continue;
            }
            match inst.mode {
                Mode::Extended if inst.rn < LR && inst.rm < LR => {
                    indexed.push((inst.rn, inst.rm, inst.shift & 7, inst.amount));
                }
                Mode::Imm | Mode::Pre | Mode::Post if inst.rn < LR => {
                    let off = if inst.mode == Mode::Post { 0 } else { inst.imm };
                    direct.entry(inst.rn).or_default().push((bi, off));
                }
                _ => {}
            }
        }
    }

    // Registers initialized in `entry` to a known valid in-module `adr`/`adrp` address.
    let entry_adr = entry_adr_regs(entry);
    let mut prechecks: Vec<Precheck> = Vec::new();
    let mut push_check = |c: Precheck| {
        if !prechecks.contains(&c) {
            prechecks.push(c);
        }
    };
    let mut block_check = BlockCheck::default();

    // 1. Body-invariant direct bases and guarded stepping pointers (stepping <= MAX_STEP per
    //    dispatch, with every `IndirectJump`-ending block in `body` dereferencing the pointer).
    for (&rn, sites) in &direct {
        if written & xbit(rn) == 0 {
            let has_nonneg = sites.iter().any(|&(_, off)| off >= 0);
            let max_neg = sites
                .iter()
                .filter_map(|&(_, off)| (-MAX_NEG_OFF..0).contains(&off).then_some(off.unsigned_abs() as u16))
                .max()
                .unwrap_or(0);
            if has_nonneg && !entry_adr.contains(&rn) {
                push_check(Precheck::Base { reg: rn, neg: 0 });
            }
            if max_neg > 0 && !entry_adr.contains(&rn) {
                push_check(Precheck::Base { reg: rn, neg: max_neg });
            }
            if has_nonneg || max_neg > 0 {
                block_check.bases.push((
                    rn,
                    i64::from(max_neg).wrapping_neg(),
                    if has_nonneg { i64::MAX } else { -1 },
                ));
            }
        } else if let Some((lo, hi, resets)) = dispatch_stepping_pointer(body, written, rn, sites) {
            if lo < 0 {
                push_check(Precheck::Base { reg: rn, neg: lo.unsigned_abs() as u16 });
            }
            push_check(Precheck::Base { reg: rn, neg: 0 });
            for inv in resets {
                if !entry_adr.contains(&inv) {
                    if lo < 0 {
                        push_check(Precheck::Base { reg: inv, neg: lo.unsigned_abs() as u16 });
                    }
                    push_check(Precheck::Base { reg: inv, neg: 0 });
                }
            }
            block_check.bases.push((rn, lo, hi));
        }
    }

    // 2. Body-invariant bases used in indexed loads `[rn, rm, uxtw/uxtx #amt]` (seed `rn` into
    //    `BlockCheck::derived` so intra-block `max[rm]` from e.g. `ldurb` elides the test!).
    for &(rn, _, ext, _) in &indexed {
        if written & xbit(rn) != 0 || !matches!(ext, 2 | 3) {
            continue;
        }
        if !entry_adr.contains(&rn) {
            push_check(Precheck::Base { reg: rn, neg: 0 });
        }
        if !block_check.derived.contains(&rn) {
            block_check.derived.push(rn);
        }
    }

    if block_check.bases.is_empty() && block_check.derived.is_empty() {
        return false;
    }

    let mut body_pcs = BTreeSet::new();
    for block in body {
        body_pcs.insert(block.start);
        table_excluded.insert(block.start);
        out.blocks.insert(block.start, block_check.clone());
    }
    let mut br_reg: Option<Reg> = None;
    let mut uniform_br = true;
    for block in blocks {
        if block.term == Term::IndirectJump {
            if let Some((_, inst)) = block.insts.last() {
                match br_reg {
                    None => br_reg = Some(inst.rn),
                    Some(prev) if prev == inst.rn => {}
                    Some(_) => uniform_br = false,
                }
            }
        }
    }
    out.dispatch = Some(LocalTableSpec {
        entry_pc: entry.start,
        base: table_base,
        bits,
        members: body_pcs,
        prechecks,
        br_reg: uniform_br.then_some(br_reg).flatten(),
    });
    true
}

/// Checks that `rn` is modified in `body` only by upward constant adds (`<= MAX_STEP` per block)
/// or `csel`/`mov` from a body-invariant register, and that every `IndirectJump`-ending block in
/// `body` dereferences `rn` at an offset in `-MAX_NEG_OFF..=MAX_POS_OFF`.
fn dispatch_stepping_pointer(
    body: &[Block],
    written: RegSet,
    rn: Reg,
    sites: &[(usize, i64)],
) -> Option<(i64, i64, Vec<Reg>)> {
    let bit = xbit(rn);
    let mut resets = Vec::new();
    let mut total_step = 0_u64;
    for (bi, block) in body.iter().enumerate() {
        if block.term == Term::Ret {
            continue;
        }
        // Every `br` block in `body` must guard `rn` with an in-range dereference.
        if block.term == Term::IndirectJump {
            let guarded = sites.iter().any(|&(u, off)| u == bi && (-MAX_NEG_OFF..=MAX_POS_OFF).contains(&off));
            if !guarded {
                return None;
            }
        }
        let mut step_sum = 0_u64;
        for (_, inst) in &block.insts {
            if inst.uses_defs().1 & bit == 0 {
                continue;
            }
            if inst.sf && inst.mode == Mode::Imm && inst.rd == rn && inst.rn == rn && matches!(inst.op, Op::Add | Op::Adds) {
                let step = u64::try_from(inst.imm).ok().filter(|&v| v > 0 && v <= MAX_STEP)?;
                step_sum = step_sum.checked_add(step)?;
                continue;
            }
            if inst.sf && inst.op == Op::Csel && inst.rd == rn {
                let other = if inst.rn == rn {
                    inst.rm
                } else if inst.rm == rn {
                    inst.rn
                } else {
                    return None;
                };
                if other < LR && written & xbit(other) == 0 {
                    if !resets.contains(&other) {
                        resets.push(other);
                    }
                    continue;
                }
            }
            if inst.sf && inst.op == Op::Orr && inst.mode == Mode::Shifted && inst.shift == 0 && inst.amount == 0 && inst.rd == rn && inst.rn == ZR && inst.rm < LR && written & xbit(inst.rm) == 0 {
                if !resets.contains(&inst.rm) {
                    resets.push(inst.rm);
                }
                continue;
            }
            return None;
        }
        total_step = total_step.checked_add(step_sum)?;
        if total_step > MAX_STEP {
            return None;
        }
    }
    let (mut lo, mut hi) = (i64::MAX, i64::MIN);
    for &(_, off) in sites {
        if (-MAX_NEG_OFF..=MAX_POS_OFF).contains(&off) {
            lo = lo.min(off);
            hi = hi.max(off);
        }
    }
    (lo <= hi).then_some((lo, hi, resets))
}

/// Registers set in `entry` by `adr`/`adrp` to a constant inside `[NULL_PAGE, 2^32 - NULL_PAGE)`
/// and never modified later in `entry`.
fn entry_adr_regs(entry: &Block) -> Vec<Reg> {
    let mut regs = Vec::new();
    for &(pc, inst) in &entry.insts {
        let (_, defs) = inst.uses_defs();
        regs.retain(|&r| defs & xbit(r) == 0);
        if matches!(inst.op, Op::Adr | Op::Adrp) && inst.rd < LR {
            let base = if inst.op == Op::Adrp { pc & !0xfff } else { pc };
            let target = base.wrapping_add(inst.imm as u64);
            // Any valid address space is at least 32 bits (`NotBuilt::AddressSpace`).
            if target >= NULL_PAGE && target.checked_add(NULL_PAGE).is_some_and(|e| e <= (1_u64 << 32)) {
                regs.push(inst.rd);
            }
        }
    }
    regs
}

fn body_has_direct_cycle(body: &[Block]) -> bool {
    let n = body.len();
    let idx = |pc: u64| body.binary_search_by_key(&pc, |b| b.start).ok();
    let mut state = vec![0_u8; n];
    for start in 0..n {
        if state.get(start).copied().unwrap_or(2) != 0 {
            continue;
        }
        let mut stack = vec![(start, 0_u8)];
        while let Some(&mut (u, ref mut edge)) = stack.last_mut() {
            if *edge == 0 {
                if state.get(u).copied().unwrap_or(2) == 2 {
                    stack.pop();
                    continue;
                }
                if let Some(slot) = state.get_mut(u) {
                    *slot = 1;
                }
            }
            let term = body.get(u).map(|b| b.term);
            let next_pc = match (term, *edge) {
                (Some(Term::Fall { next } | Term::Jump { target: next }), 0) => Some(next),
                (Some(Term::Branch { taken, .. }), 0) => Some(taken),
                (Some(Term::Branch { fall, .. }), 1) => Some(fall),
                _ => None,
            };
            *edge = edge.saturating_add(1);
            match next_pc {
                Some(pc) => {
                    if let Some(v) = idx(pc) {
                        match state.get(v).copied().unwrap_or(2) {
                            1 => return true,
                            0 => stack.push((v, 0)),
                            _ => {}
                        }
                    }
                }
                None => {
                    if let Some(slot) = state.get_mut(u) {
                        *slot = 2;
                    }
                    stack.pop();
                }
            }
        }
    }
    false
}

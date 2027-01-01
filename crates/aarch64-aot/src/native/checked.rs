//! Loop-hoisted memory address-check analysis (`docs/arch.md` §8.17).
//!
//! Identifies disjoint single-entry natural loops whose memory base addresses can be checked
//! once on entry to the loop header (bailing out to `f.leave` on an out-of-range value so zero-trip
//! loops never fault falsely and faulting loops report the exact guest PC and registers):
//!
//! - **Loop-invariant bases** (`[rn, #off]` or `[rn, rm, uxtx/uxtw #amt]` with a bounded or
//!   64-bit stepping index `rm`).
//! - **Upward pointer induction variables** (`r += step`, `0 < step <= 4096`) dereferenced on
//!   every cycle through the loop, so any crossing of `2^address_bits` lands in `[0, NULL_PAGE)`
//!   (`PROT_NONE`) and traps before it can wrap into mapped memory.
//!
//! Every block of a loop that hoists checks is added to `table_excluded` so no indirect jump or
//! signal return can enter the loop body bypassing its header precheck.

use std::collections::{BTreeMap, BTreeSet};

use super::bounded::postdominates_backedges;
use super::checked_ind::{guarded_stepping_pointer, index_bounded_below_null, upward_induction};
use super::polls::cross_function_targets;
use super::window::Windows;
use crate::decode::{xbit, Mode, Op, Reg, RegSet, LR};
use crate::program::{Block, Program, Term};

/// Maximum blocks in one function analysed for loop check hoisting.
const MAX_FUNC_BLOCKS: usize = 2048;
/// Maximum blocks in one hoisted loop.
const MAX_LOOP_BLOCKS: usize = 32;
/// Maximum per-cycle upward step (bytes) for an induction pointer or stepping index.
pub(super) const MAX_STEP: u64 = 4096;
/// Maximum negative offset supported for hoisted accesses.
pub(super) const MAX_NEG_OFF: i64 = 1024;
/// Maximum positive offset allowed on a stepping pointer induction variable (`MAX_STEP + MAX_POS_OFF < NULL_PAGE`).
pub(super) const MAX_POS_OFF: i64 = 4096;

/// Result of loop-hoisted address-check planning for a whole program.
pub(super) struct CheckPlan {
    pub funcs: Vec<FuncChecks>,
    pub table_excluded: BTreeSet<u64>,
}

/// One check emitted at a loop header's external entry (`H_precheck`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Precheck {
    /// Check `(reg - neg) < 2^address_bits`.
    Base { reg: Reg, neg: u16 },
    /// Check `(rn + ext(rm, shift, amount)) < 2^address_bits`.
    Indexed { rn: Reg, rm: Reg, shift: u8, amount: u8 },
}

/// Hoisted checks for one loop header.
#[derive(Clone, Debug)]
pub(super) struct HeaderCheck {
    /// Block start PCs in this loop (edges from inside jump to `H_inner`, skipping `H_precheck`).
    pub members: BTreeSet<u64>,
    pub checks: Vec<Precheck>,
}

/// Local dispatch table metadata for a threaded-dispatch (`br`-loop) function.
#[derive(Clone, Debug)]
pub(super) struct LocalTableSpec {
    pub entry_pc: u64,
    pub base: u64,
    pub bits: u32,
    pub members: BTreeSet<u64>,
    pub prechecks: Vec<Precheck>,
    /// If every `br` in this function jumps through the same guest register, its register number.
    pub br_reg: Option<Reg>,
}

/// Accesses inside one block whose bounds test was hoisted to its loop header.
#[derive(Clone, Debug, Default)]
pub(super) struct BlockCheck {
    /// `(reg, min_off, max_off)` inclusive offset range for `[reg, #off]` accesses.
    pub bases: Vec<(Reg, i64, i64)>,
    /// `(rn, rm, shift, amount)` for `Mode::Extended` accesses (`offset == 0`).
    pub indexed: Vec<(Reg, Reg, u8, u8)>,
    /// Loop/body-invariant registers known to lie in `[0, 2^bits)` (seeded into `RangeState::derived`
    /// so indexed loads `[rn, rm, uxtx/uxtw #amt]` with small `rm` need no bounds test).
    pub derived: Vec<Reg>,
}

impl BlockCheck {
    pub(super) fn has_base(&self, reg: Reg, offset: i64) -> bool {
        self.bases.iter().any(|&(r, lo, hi)| r == reg && lo <= offset && offset <= hi)
    }

    pub(super) fn has_indexed(&self, rn: Reg, rm: Reg, shift: u8, amount: u8) -> bool {
        self.indexed.iter().any(|&(a, b, s, am)| a == rn && b == rm && s == shift && am == amount)
    }
}

/// Loop-hoisted check plan for one function.
#[derive(Clone, Debug, Default)]
pub(super) struct FuncChecks {
    pub headers: BTreeMap<u64, HeaderCheck>,
    pub blocks: BTreeMap<u64, BlockCheck>,
    pub dispatch: Option<LocalTableSpec>,
}

impl FuncChecks {
    /// Whether `from_pc -> target_pc` is an intra-loop edge to a hoisted header (skipping `H_precheck`).
    pub(super) fn is_backedge(&self, from_pc: u64, target_pc: u64) -> bool {
        self.headers.get(&target_pc).is_some_and(|h| h.members.contains(&from_pc))
    }
}

/// Computes loop-hoisted address checks for every function in `program`.
pub(super) fn plan(program: &Program, all: &[Vec<Block>], has_regions: &[bool]) -> CheckPlan {
    let cross_targets = cross_function_targets(program, all);
    let mut table_excluded = BTreeSet::new();
    let funcs = program
        .functions
        .iter()
        .zip(all)
        .enumerate()
        .map(|(idx, (func, blocks))| {
            let mut fc = analyse_function(blocks, &cross_targets, &mut table_excluded);
            if fc.headers.is_empty() {
                let reg_flag = has_regions.get(idx).copied().unwrap_or(true);
                super::checked_dispatch::analyse_dispatch(
                    func,
                    blocks,
                    &cross_targets,
                    reg_flag,
                    &mut fc,
                    &mut table_excluded,
                );
            }
            fc
        })
        .collect();
    CheckPlan { funcs, table_excluded }
}

fn build_cfg(blocks: &[Block]) -> (Vec<Vec<usize>>, Vec<Vec<usize>>) {
    let n = blocks.len();
    let index_of = |pc: u64| blocks.binary_search_by_key(&pc, |b| b.start).ok();
    let mut adj = Vec::with_capacity(n);
    let mut preds = vec![Vec::new(); n];
    for (u, block) in blocks.iter().enumerate() {
        let mut next = Vec::new();
        let mut push = |pc: u64| {
            if let Some(v) = index_of(pc) {
                if !next.contains(&v) {
                    next.push(v);
                }
            }
        };
        match block.term {
            Term::Fall { next: to } | Term::Svc { next: to } | Term::Jump { target: to } => push(to),
            Term::Branch { taken, fall } => {
                push(taken);
                push(fall);
            }
            Term::Call { target, ret } => {
                if let Some(t) = target {
                    push(t);
                }
                push(ret);
            }
            Term::Ret | Term::IndirectJump | Term::Trap => {}
        }
        for &v in &next {
            if let Some(p) = preds.get_mut(v) {
                p.push(u);
            }
        }
        adj.push(next);
    }
    (adj, preds)
}

pub(super) fn analyse_function(
    blocks: &[Block],
    cross_targets: &BTreeSet<u64>,
    table_excluded: &mut BTreeSet<u64>,
) -> FuncChecks {
    let n = blocks.len();
    if n == 0 || n > MAX_FUNC_BLOCKS {
        return FuncChecks::default();
    }
    let (adj, preds) = build_cfg(blocks);
    let mut by_header: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (u, succs) in adj.iter().enumerate() {
        for &h in succs {
            if h <= u {
                by_header.entry(h).or_default().push(u);
            }
        }
    }
    if by_header.is_empty() {
        return FuncChecks::default();
    }
    let windows = Windows::of(blocks);
    let mut candidates = Vec::new();
    for (h, tails) in by_header {
        if h == 0 {
            continue;
        }
        let Some((members, outside_preds)) = collect_loop(blocks, &adj, &preds, &windows, cross_targets, h, tails) else {
            continue;
        };
        candidates.push((h, members, outside_preds));
    }
    // Innermost loops first; keep chosen loops strictly disjoint.
    candidates.sort_by_key(|&(h, ref m, _)| (m.len(), h));
    let mut claimed = vec![false; n];
    let mut result = FuncChecks::default();
    for (h, members, outside_preds) in candidates {
        if members.iter().any(|&u| claimed.get(u).copied().unwrap_or(true)) {
            continue;
        }
        let Some((checks, block_check)) = analyse_loop(blocks, &adj, &members, h, &outside_preds) else {
            continue;
        };
        if checks.is_empty() || (block_check.bases.is_empty() && block_check.indexed.is_empty()) {
            continue;
        }
        let mut member_pcs = BTreeSet::new();
        for &u in &members {
            if let Some(slot) = claimed.get_mut(u) {
                *slot = true;
            }
            if let Some(block) = blocks.get(u) {
                member_pcs.insert(block.start);
                table_excluded.insert(block.start);
                result.blocks.insert(block.start, block_check.clone());
            }
        }
        if let Some(header_block) = blocks.get(h) {
            result.headers.insert(header_block.start, HeaderCheck { members: member_pcs, checks });
        }
    }
    result
}

fn collect_loop(
    blocks: &[Block],
    adj: &[Vec<usize>],
    preds: &[Vec<usize>],
    windows: &Windows,
    cross_targets: &BTreeSet<u64>,
    h: usize,
    mut stack: Vec<usize>,
) -> Option<(Vec<usize>, Vec<usize>)> {
    let mut members = vec![h];
    while let Some(node) = stack.pop() {
        if members.contains(&node) {
            continue;
        }
        members.push(node);
        if members.len() > MAX_LOOP_BLOCKS {
            return None;
        }
        for &p in preds.get(node).into_iter().flatten() {
            if !members.contains(&p) {
                stack.push(p);
            }
        }
    }
    members.sort_unstable();
    if members.first().copied() != Some(h) {
        return None;
    }
    let in_loop = |x: usize| members.binary_search(&x).is_ok();
    // Every member must be forward-reachable from `h` inside `members` via direct edges
    // (excludes jump-table targets whose direct predecessors are absent).
    let mut fwd = vec![false; members.len()];
    if let Some(slot) = fwd.first_mut() {
        *slot = true;
    }
    let mut work = vec![h];
    while let Some(u) = work.pop() {
        for &v in adj.get(u).into_iter().flatten() {
            if let Ok(pos) = members.binary_search(&v) {
                if !fwd.get(pos).copied().unwrap_or(true) {
                    if let Some(slot) = fwd.get_mut(pos) {
                        *slot = true;
                    }
                    work.push(v);
                }
            }
        }
    }
    if fwd.iter().any(|&seen| !seen) {
        return None;
    }
    let mut outside_preds = Vec::new();
    for &u in &members {
        let block = blocks.get(u)?;
        if cross_targets.contains(&block.start) {
            return None;
        }
        if !matches!(block.term, Term::Fall { .. } | Term::Jump { .. } | Term::Branch { .. }) {
            return None;
        }
        if block.insts.iter().any(|(_, i)| matches!(i.op, Op::Ldxr | Op::Stxr | Op::Ldxp | Op::Stxp)) {
            return None;
        }
        let ps = preds.get(u)?;
        if u != h && ps.is_empty() {
            return None;
        }
        for &p in ps {
            if !in_loop(p) {
                if u != h {
                    return None;
                }
                outside_preds.push(p);
            }
        }
    }
    if outside_preds.is_empty() {
        return None;
    }
    let loop_pcs: BTreeSet<u64> = members.iter().filter_map(|&u| blocks.get(u).map(|b| b.start)).collect();
    if windows.straddle(|pc| loop_pcs.contains(&pc)) {
        return None;
    }
    Some((members, outside_preds))
}

fn analyse_loop(
    blocks: &[Block],
    adj: &[Vec<usize>],
    members: &[usize],
    header: usize,
    outside_preds: &[usize],
) -> Option<(Vec<Precheck>, BlockCheck)> {
    let mut written: RegSet = 0;
    let mut direct: BTreeMap<Reg, Vec<(usize, i64)>> = BTreeMap::new();
    let mut indexed: Vec<(usize, Reg, Reg, u8, u8)> = Vec::new();
    for &u in members {
        let block = blocks.get(u)?;
        for (_, inst) in &block.insts {
            written |= inst.uses_defs().1;
            if !is_mem_op(inst.op) {
                continue;
            }
            match inst.mode {
                Mode::Extended if inst.rn < LR && inst.rm < LR => {
                    indexed.push((u, inst.rn, inst.rm, inst.shift & 7, inst.amount));
                }
                Mode::Imm | Mode::Pre | Mode::Post if inst.rn < LR => {
                    let off = if inst.mode == Mode::Post { 0 } else { inst.imm };
                    direct.entry(inst.rn).or_default().push((u, off));
                }
                _ => {}
            }
        }
    }

    let mut checks = Vec::new();
    let mut push_check = |c: Precheck| {
        if !checks.contains(&c) {
            checks.push(c);
        }
    };
    let mut out = BlockCheck::default();

    for (&rn, sites) in &direct {
        if written & xbit(rn) == 0 {
            let has_nonneg = sites.iter().any(|&(_, off)| off >= 0);
            let max_neg = sites
                .iter()
                .filter_map(|&(_, off)| (-MAX_NEG_OFF..0).contains(&off).then_some(off.unsigned_abs() as u16))
                .max()
                .unwrap_or(0);
            if has_nonneg {
                push_check(Precheck::Base { reg: rn, neg: 0 });
            }
            if max_neg > 0 {
                push_check(Precheck::Base { reg: rn, neg: max_neg });
            }
            if has_nonneg || max_neg > 0 {
                let lo = i64::from(max_neg).wrapping_neg();
                out.bases.push((rn, lo, if has_nonneg { i64::MAX } else { -1 }));
            }
        } else if let Some((lo, hi, resets)) =
            guarded_stepping_pointer(blocks, adj, members, header, written, rn, sites)
        {
            if lo < 0 {
                push_check(Precheck::Base { reg: rn, neg: lo.unsigned_abs() as u16 });
            }
            push_check(Precheck::Base { reg: rn, neg: 0 });
            for inv in resets {
                if lo < 0 {
                    push_check(Precheck::Base { reg: inv, neg: lo.unsigned_abs() as u16 });
                }
                push_check(Precheck::Base { reg: inv, neg: 0 });
            }
            out.bases.push((rn, lo, hi));
        }
    }

    let mut seen_idx = BTreeSet::new();
    for &(u, rn, rm, ext, amt) in &indexed {
        if written & xbit(rn) != 0 || !matches!(ext, 2 | 3) || !seen_idx.insert((rn, rm, ext, amt)) {
            continue;
        }
        if index_bounded_below_null(blocks, adj, members, header, outside_preds, rm, ext == 3, amt) {
            push_check(Precheck::Base { reg: rn, neg: 0 });
            out.indexed.push((rn, rm, ext, amt));
        } else if ext == 3 && postdominates_backedges(members, adj, header, u) {
            if let Some(ind) = upward_induction(blocks, adj, members, header, rm, false) {
                if ind.sf && ind.max_step.checked_shl(u32::from(amt)).is_some_and(|s| s <= MAX_STEP) {
                    push_check(Precheck::Indexed { rn, rm, shift: ext, amount: amt });
                    out.indexed.push((rn, rm, ext, amt));
                }
            }
        }
    }
    Some((checks, out))
}

pub(super) fn is_mem_op(op: Op) -> bool {
    matches!(
        op,
        Op::Ldr | Op::Ldrs | Op::Str | Op::Ldp | Op::Ldpsw | Op::Stp | Op::LdrV | Op::StrV
            | Op::LdpV | Op::StpV | Op::Ldar | Op::Stlr | Op::SimdLoad | Op::SimdStore | Op::Cas | Op::Casp
            | Op::Swp | Op::Ldadd | Op::Ldclr | Op::Ldeor | Op::Ldset | Op::Ldsmax | Op::Ldsmin | Op::Ldumax
            | Op::Ldumin
    )
}

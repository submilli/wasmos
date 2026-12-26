//! Induction-variable and stepping-pointer analysis for loop address-check hoisting.

use super::bounded::{common_preheader_init, find_cmp, has_cycle_without, postdominates_backedges};
use super::checked::{is_mem_op, MAX_NEG_OFF, MAX_POS_OFF, MAX_STEP};
use super::NULL_PAGE;
use crate::decode::{xbit, Inst, Mode, Op, Reg, RegSet, LR, ZR};
use crate::program::{Block, Term};

/// Upward-stepping induction variable summary for one loop register.
pub(super) struct UpwardInd {
    pub sf: bool,
    pub max_step: u64,
    pub exact_step: Option<u64>,
}

/// Checks whether `rn` is a guarded stepping pointer in `members` (allowing nested cycles,
/// temporary `add tmp, rn, #step; mov rn, tmp` copies, and `csel`/`mov` resets to loop-invariant
/// registers): every cycle in `members` passes through at least one dereference of `rn`, and the
/// total upward step across all blocks of `members` stays `<= MAX_STEP`.
pub(super) fn guarded_stepping_pointer(
    blocks: &[Block],
    adj: &[Vec<usize>],
    members: &[usize],
    header: usize,
    written: RegSet,
    rn: Reg,
    sites: &[(usize, i64)],
) -> Option<(i64, i64, Vec<Reg>)> {
    let mut guards = Vec::new();
    let (mut lo, mut hi) = (i64::MAX, i64::MIN);
    for &(u, off) in sites {
        if (-MAX_NEG_OFF..=MAX_POS_OFF).contains(&off) {
            lo = lo.min(off);
            hi = hi.max(off);
            if !guards.contains(&u) {
                guards.push(u);
            }
        }
    }
    if guards.is_empty() || lo > hi || has_cycle_without_set(members, adj, &guards) {
        return None;
    }
    // Helper: is `tmp` written in `members` ONLY by `add tmp, rn, #step` (0 < step <= MAX_STEP),
    // and defined before `use_block` on every path from `header` inside `members`?
    let tmp_step = |tmp: Reg, use_block: usize| -> Option<u64> {
        let bit = xbit(tmp);
        if tmp >= LR || tmp == rn || written & bit == 0 {
            return None;
        }
        let mut max_s = 0_u64;
        let mut defs_tmp = Vec::new();
        for &u in members {
            let mut saw_def = false;
            for (_, inst) in &blocks.get(u)?.insts {
                if inst.uses_defs().1 & bit == 0 {
                    continue;
                }
                if inst.sf
                    && inst.mode == Mode::Imm
                    && inst.rd == tmp
                    && inst.rn == rn
                    && matches!(inst.op, Op::Add | Op::Adds)
                {
                    let step = u64::try_from(inst.imm).ok().filter(|&v| v > 0 && v <= MAX_STEP)?;
                    max_s = max_s.max(step);
                    saw_def = true;
                } else {
                    return None;
                }
            }
            if saw_def {
                defs_tmp.push(u);
            }
        }
        if max_s == 0 || can_reach_without(members, adj, header, use_block, &defs_tmp) {
            return None;
        }
        Some(max_s)
    };

    let bit = xbit(rn);
    let mut resets = Vec::new();
    let mut total_step = 0_u64;
    for &u in members {
        let block = blocks.get(u)?;
        let mut block_step = 0_u64;
        for (_, inst) in &block.insts {
            if inst.uses_defs().1 & bit == 0 {
                continue;
            }
            if let Some((true, step)) = upward_step_of(inst, rn, true) {
                block_step = block_step.checked_add(step)?;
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
            if inst.sf
                && inst.op == Op::Orr
                && inst.mode == Mode::Shifted
                && inst.shift == 0
                && inst.amount == 0
                && inst.rd == rn
                && inst.rn == ZR
                && inst.rm < LR
            {
                if written & xbit(inst.rm) == 0 {
                    if !resets.contains(&inst.rm) {
                        resets.push(inst.rm);
                    }
                    continue;
                }
                if let Some(step) = tmp_step(inst.rm, u) {
                    block_step = block_step.checked_add(step)?;
                    continue;
                }
            }
            return None;
        }
        total_step = total_step.checked_add(block_step)?;
        if total_step > MAX_STEP {
            return None;
        }
    }
    Some((lo, hi, resets))
}

fn can_reach_without(members: &[usize], adj: &[Vec<usize>], start: usize, target: usize, stop: &[usize]) -> bool {
    if start == target {
        return true;
    }
    if stop.contains(&start) {
        return false;
    }
    let mut seen = vec![false; members.len()];
    let mut stack = vec![start];
    while let Some(u) = stack.pop() {
        for &v in adj.get(u).into_iter().flatten() {
            if v == target {
                return true;
            }
            if stop.contains(&v) {
                continue;
            }
            if let Ok(pos) = members.binary_search(&v) {
                if !seen.get(pos).copied().unwrap_or(true) {
                    if let Some(slot) = seen.get_mut(pos) {
                        *slot = true;
                    }
                    stack.push(v);
                }
            }
        }
    }
    false
}

fn has_cycle_without_set(members: &[usize], adj: &[Vec<usize>], skip: &[usize]) -> bool {
    let mut state = vec![0_u8; members.len()];
    for (root_i, &root) in members.iter().enumerate() {
        if skip.contains(&root) || state.get(root_i).copied().unwrap_or(2) != 0 {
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
            let Some(&u) = members.get(idx) else {
                path.pop();
                continue;
            };
            match adj.get(u).and_then(|s| s.get(*ei).copied()) {
                Some(v) => {
                    *ei = ei.saturating_add(1);
                    if skip.contains(&v) {
                        continue;
                    }
                    if let Ok(vi) = members.binary_search(&v) {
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

fn upward_step_of(inst: &Inst, reg: Reg, allow_writeback: bool) -> Option<(bool, u64)> {
    if inst.mode == Mode::Imm && inst.rd == reg && inst.rn == reg && matches!(inst.op, Op::Add | Op::Adds) {
        let step = u64::try_from(inst.imm).ok().filter(|&v| v > 0 && v <= MAX_STEP)?;
        return Some((inst.sf, step));
    }
    if allow_writeback && matches!(inst.mode, Mode::Pre | Mode::Post) && inst.rn == reg && is_mem_op(inst.op) {
        if matches!(inst.op, Op::SimdLoad | Op::SimdStore) && inst.rm != ZR {
            return None;
        }
        let bit = xbit(reg);
        let loads_reg = matches!(inst.op, Op::Ldr | Op::Ldrs | Op::Ldp | Op::Ldpsw)
            && (xbit(inst.rd) | xbit(inst.ra)) & bit != 0;
        if loads_reg {
            return None;
        }
        let step = u64::try_from(inst.imm).ok().filter(|&v| v > 0 && v <= MAX_STEP)?;
        return Some((true, step));
    }
    None
}

pub(super) fn upward_induction(
    blocks: &[Block],
    adj: &[Vec<usize>],
    members: &[usize],
    header: usize,
    reg: Reg,
    allow_writeback: bool,
) -> Option<UpwardInd> {
    if has_cycle_without(members, adj, header) {
        return None;
    }
    let bit = xbit(reg);
    let mut sf_opt: Option<bool> = None;
    let mut block_delta = Vec::with_capacity(members.len());
    for &u in members {
        let block = blocks.get(u)?;
        let mut delta = 0_u64;
        for (_, inst) in &block.insts {
            if inst.uses_defs().1 & bit == 0 {
                continue;
            }
            let (sf, step) = upward_step_of(inst, reg, allow_writeback)?;
            if sf_opt.is_some_and(|prev| prev != sf) {
                return None;
            }
            sf_opt = Some(sf);
            delta = delta.checked_add(step)?;
        }
        block_delta.push((u, delta));
    }
    let sf = sf_opt?;
    let pos_of = |u: usize| members.binary_search(&u).ok();
    let delta_of = |u: usize| block_delta.iter().find(|&&(x, _)| x == u).map_or(0, |&(_, d)| d);
    let h_pos = pos_of(header)?;
    let mut min_to = vec![u64::MAX; members.len()];
    let mut max_to = vec![0_u64; members.len()];
    *min_to.get_mut(h_pos)? = delta_of(header);
    *max_to.get_mut(h_pos)? = delta_of(header);
    let (mut cycle_min, mut cycle_max) = (u64::MAX, 0_u64);
    for _ in 0..members.len() {
        for (i, &u) in members.iter().enumerate() {
            let min_i = min_to.get(i).copied().unwrap_or(u64::MAX);
            if min_i == u64::MAX {
                continue;
            }
            let max_i = max_to.get(i).copied().unwrap_or(0);
            for &v in adj.get(u).into_iter().flatten() {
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
    if cycle_min == 0 || cycle_min == u64::MAX {
        return None;
    }
    Some(UpwardInd { sf, max_step: cycle_max, exact_step: (cycle_min == cycle_max).then_some(cycle_min) })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn index_bounded_below_null(
    blocks: &[Block],
    adj: &[Vec<usize>],
    members: &[usize],
    header: usize,
    outside_preds: &[usize],
    rm: Reg,
    want_sf: bool,
    amt: u8,
) -> bool {
    let Some(ind) = upward_induction(blocks, adj, members, header, rm, false) else {
        return false;
    };
    if ind.sf != want_sf {
        return false;
    }
    let Some(init) = common_preheader_init(blocks, outside_preds, rm, ind.sf) else {
        return false;
    };
    if init.checked_shl(u32::from(amt)).is_none_or(|v| v >= NULL_PAGE) {
        return false;
    }
    for &b in members {
        if !postdominates_backedges(members, adj, header, b) {
            continue;
        }
        let Some(block) = blocks.get(b) else { continue };
        let Term::Branch { taken, fall } = block.term else { continue };
        let in_loop_pc = |pc: u64| members.iter().any(|&u| blocks.get(u).is_some_and(|blk| blk.start == pc));
        let stay_on_taken = match (in_loop_pc(taken), in_loop_pc(fall)) {
            (true, false) => true,
            (false, true) => false,
            _ => continue,
        };
        let Some((_, br)) = block.insts.last() else { continue };
        if br.op != Op::Bcond {
            continue;
        }
        let stay_cond = if stay_on_taken { br.cond } else { br.cond ^ 1 };
        let body = block.insts.get(..block.insts.len().saturating_sub(1)).unwrap_or_default();
        let Some((_, bound)) = find_cmp(body, rm, ind.sf) else { continue };
        let max_val = match stay_cond {
            // `b.lo` or `b.ls`
            3 | 9 => bound.saturating_add(ind.max_step),
            // `b.ne` with exact step dividing `bound - init`
            1 => {
                let Some(step) = ind.exact_step else { continue };
                let Some(diff) = bound.checked_sub(init) else { continue };
                if diff == 0 || diff.checked_rem(step) != Some(0) {
                    continue;
                }
                bound.saturating_add(ind.max_step)
            }
            _ => continue,
        };
        if max_val.checked_shl(u32::from(amt)).is_some_and(|v| v < NULL_PAGE) {
            return true;
        }
    }
    false
}

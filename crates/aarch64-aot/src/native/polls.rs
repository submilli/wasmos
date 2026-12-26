//! Where the code checks for preemption (`docs/arch.md` §8.17): on every way the program
//! can go round without end, with as few checks per cycle as possible.

use std::collections::BTreeSet;

use super::bounded::{self, Bounded};
use crate::program::{Block, Function, Program, Term};

#[cfg(test)]
#[path = "polls_tests.rs"]
mod tests;

/// Result of preemption-check planning for a whole program.
pub(super) struct Plan {
    /// For each function, the block start PCs that emit a preemption check.
    pub polled: Vec<BTreeSet<u64>>,
    /// Block start PCs of preheader-bounded `b.ne`/`cbnz` loops that must be omitted from the
    /// indirect dispatch table so no indirect jump can enter them with an arbitrary counter.
    pub table_excluded: BTreeSet<u64>,
}

/// Computes, for every function of `program`, the set of block start PCs that must check for
/// preemption so that every unbounded cycle through branches and calls passes at least one check.
///
/// Cold blocks that already call or make a system call (such as Go's `morestack` prologue
/// slow path) are preferred as cycle-breakers over hot entry blocks, high-in-degree loop
/// headers (such as a `switch` hub) are preferred over single-predecessor branch targets, and
/// provably bounded innermost loops (`<= 4096` iterations, `<= 65,536` guest instructions) are
/// left unchecked so tight compute loops pay zero per-iteration poll overhead.
pub(super) fn plan(program: &Program, all: &[Vec<Block>]) -> Plan {
    plan_with(program, all, true)
}

fn plan_with(program: &Program, all: &[Vec<Block>], allow_bounded: bool) -> Plan {
    let cross_targets = cross_function_targets(program, all);
    let empty = BTreeSet::new();
    let mut unused_excluded = BTreeSet::new();
    let pass1: Vec<BTreeSet<u64>> = program
        .functions
        .iter()
        .zip(all)
        .map(|(func, blocks)| {
            choose_function(func, blocks, &empty, false, &cross_targets, allow_bounded, &mut unused_excluded)
        })
        .collect();
    let polled_entries: BTreeSet<u64> = program
        .functions
        .iter()
        .zip(&pass1)
        .filter(|(func, chosen)| chosen.contains(&func.start))
        .map(|(func, _)| func.start)
        .collect();
    let mut table_excluded = BTreeSet::new();
    let polled = program
        .functions
        .iter()
        .zip(all)
        .map(|(func, blocks)| {
            choose_function(
                func,
                blocks,
                &polled_entries,
                polled_entries.contains(&func.start),
                &cross_targets,
                allow_bounded,
                &mut table_excluded,
            )
        })
        .collect();
    Plan { polled, table_excluded }
}

/// Collects every direct branch/jump/call target that crosses from one function into another.
pub(super) fn cross_function_targets(program: &Program, all: &[Vec<Block>]) -> BTreeSet<u64> {
    let mut targets = BTreeSet::new();
    for (func, blocks) in program.functions.iter().zip(all) {
        let mut record = |pc: u64| {
            if !(func.start <= pc && pc < func.end) {
                targets.insert(pc);
            }
        };
        for block in blocks {
            match block.term {
                Term::Fall { next } | Term::Svc { next } | Term::Jump { target: next } => record(next),
                Term::Branch { taken, fall } => {
                    record(taken);
                    record(fall);
                }
                Term::Call { target, ret } => {
                    if let Some(t) = target {
                        record(t);
                    }
                    record(ret);
                }
                Term::Ret | Term::IndirectJump | Term::Trap => {}
            }
        }
    }
    targets
}

/// Chooses the polling blocks of one function so that every mandatory exit/indirect/back-call
/// block polls and no unbounded intra-function cycle remains among the unchecked blocks.
fn choose_function(
    func: &Function,
    blocks: &[Block],
    polled: &BTreeSet<u64>,
    force_entry: bool,
    cross_targets: &BTreeSet<u64>,
    allow_bounded: bool,
    table_excluded: &mut BTreeSet<u64>,
) -> BTreeSet<u64> {
    let n = blocks.len();
    let mut chosen = vec![false; n];
    let mut has_loop_header = false;
    for (i, block) in blocks.iter().enumerate() {
        has_loop_header |= block.loop_header;
        if force_entry && i == 0 && block.start == func.start {
            if let Some(slot) = chosen.get_mut(i) {
                *slot = true;
            }
            continue;
        }
        let at = block.insts.last().map_or(block.start, |&(pc, _)| pc);
        let back = |target: u64| target <= at && !polled.contains(&target);
        let leaves_back = |target: u64| back(target) && !(target >= func.start && target < func.end);
        let mandatory = match block.term {
            Term::IndirectJump | Term::Call { target: None, .. } => true,
            Term::Call { target: Some(target), .. } => back(target),
            Term::Jump { target } => leaves_back(target),
            Term::Branch { taken, .. } => leaves_back(taken),
            Term::Fall { .. } | Term::Ret | Term::Svc { .. } | Term::Trap => false,
        };
        if mandatory {
            if let Some(slot) = chosen.get_mut(i) {
                *slot = true;
            }
        }
    }

    if has_loop_header {
        let index_of = |pc: u64| blocks.binary_search_by_key(&pc, |b| b.start).ok();
        let mut adj: Vec<Vec<usize>> = Vec::with_capacity(n);
        for block in blocks {
            let mut next = Vec::new();
            match block.term {
                Term::Fall { next: to } | Term::Svc { next: to } | Term::Jump { target: to } => {
                    if let Some(j) = index_of(to) {
                        next.push(j);
                    }
                }
                Term::Branch { taken, fall } => {
                    if let Some(j) = index_of(taken) {
                        next.push(j);
                    }
                    if let Some(j) = index_of(fall) {
                        if !next.contains(&j) {
                            next.push(j);
                        }
                    }
                }
                Term::Call { target, ret } => {
                    if let Some(j) = target.and_then(index_of) {
                        next.push(j);
                    }
                    if let Some(j) = index_of(ret) {
                        if !next.contains(&j) {
                            next.push(j);
                        }
                    }
                }
                Term::Ret | Term::IndirectJump | Term::Trap => {}
            }
            adj.push(next);
        }
        break_cycles(blocks, &adj, &mut chosen, cross_targets, allow_bounded, table_excluded);
    }

    blocks
        .iter()
        .enumerate()
        .filter(|&(i, _)| chosen.get(i).copied().unwrap_or(false))
        .map(|(_, b)| b.start)
        .collect()
}

/// Repeatedly finds non-trivial SCCs in the unchecked subgraph and marks one best vertex per
/// unbounded cyclic SCC until no unbounded intra-function cycle remains.
fn break_cycles(
    blocks: &[Block],
    adj: &[Vec<usize>],
    chosen: &mut [bool],
    cross_targets: &BTreeSet<u64>,
    allow_bounded: bool,
    table_excluded: &mut BTreeSet<u64>,
) {
    let n = blocks.len();
    let mut in_scc = vec![false; n];
    // Nodes removed from the working graph: either polled (`chosen`) or part of a provably
    // bounded innermost loop (which needs no internal poll, while any outer loop still polls).
    let mut removed = chosen.to_vec();
    loop {
        let sccs = cyclic_sccs(adj, &removed);
        if sccs.is_empty() {
            return;
        }
        for scc in sccs {
            if allow_bounded {
                if let Some(kind) = bounded::classify(blocks, adj, &scc, cross_targets) {
                    if kind == Bounded::PreheaderOnly {
                        for &u in &scc {
                            if let Some(b) = blocks.get(u) {
                                table_excluded.insert(b.start);
                            }
                        }
                    }
                    for &u in &scc {
                        if let Some(slot) = removed.get_mut(u) {
                            *slot = true;
                        }
                    }
                    continue;
                }
            }
            for &u in &scc {
                if let Some(flag) = in_scc.get_mut(u) {
                    *flag = true;
                }
            }
            // Count intra-SCC in-degree for each node in the SCC.
            type PickKey = (bool, usize, bool, std::cmp::Reverse<usize>);
            let mut best: Option<(usize, PickKey)> = None;
            let mut indeg = vec![0_usize; scc.len()];
            for &u in &scc {
                if let Some(succs) = adj.get(u) {
                    for &v in succs {
                        if in_scc.get(v).copied().unwrap_or(false) {
                            if let Some(pos) = scc.iter().position(|&x| x == v) {
                                if let Some(d) = indeg.get_mut(pos) {
                                    *d = d.saturating_add(1);
                                }
                            }
                        }
                    }
                }
            }
            for (pos, &u) in scc.iter().enumerate() {
                let Some(block) = blocks.get(u) else { continue };
                let cold = matches!(block.term, Term::Call { .. } | Term::Svc { .. });
                let deg = indeg.get(pos).copied().unwrap_or(0);
                // Prefer cold call/svc blocks, then highest in-degree hub, then outermost
                // (lowest index) loop header so inner loops can be recognized as bounded.
                let key = (cold, deg, block.loop_header, std::cmp::Reverse(u));
                if best.is_none_or(|(_, best_key)| key > best_key) {
                    best = Some((u, key));
                }
            }
            if let Some((pick, _)) = best {
                if let Some(slot) = chosen.get_mut(pick) {
                    *slot = true;
                }
                if let Some(slot) = removed.get_mut(pick) {
                    *slot = true;
                }
            }
            for &u in &scc {
                if let Some(flag) = in_scc.get_mut(u) {
                    *flag = false;
                }
            }
        }
    }
}

/// Iterative Tarjan's SCC over nodes where `!chosen[u]`, returning only cyclic SCCs (size >= 2
/// or a self-loop).
fn cyclic_sccs(adj: &[Vec<usize>], chosen: &[bool]) -> Vec<Vec<usize>> {
    let n = adj.len();
    let mut index = vec![u32::MAX; n];
    let mut low = vec![0_u32; n];
    let mut on_stack = vec![false; n];
    let mut stack: Vec<usize> = Vec::new();
    let mut call_stack: Vec<(usize, usize)> = Vec::new();
    let mut next_index = 0_u32;
    let mut out = Vec::new();

    for root in 0..n {
        if chosen.get(root).copied().unwrap_or(true) || index.get(root).copied().unwrap_or(0) != u32::MAX {
            continue;
        }
        call_stack.push((root, 0));
        while let Some(&mut (u, ref mut ei)) = call_stack.last_mut() {
            if *ei == 0 && index.get(u).copied().unwrap_or(0) == u32::MAX {
                let idx = next_index;
                next_index = next_index.saturating_add(1);
                if let Some(slot) = index.get_mut(u) {
                    *slot = idx;
                }
                if let Some(slot) = low.get_mut(u) {
                    *slot = idx;
                }
                stack.push(u);
                if let Some(slot) = on_stack.get_mut(u) {
                    *slot = true;
                }
            }
            let succ = adj.get(u).and_then(|s| s.get(*ei).copied());
            if let Some(v) = succ {
                *ei = ei.saturating_add(1);
                if chosen.get(v).copied().unwrap_or(true) {
                    continue;
                }
                let v_idx = index.get(v).copied().unwrap_or(u32::MAX);
                if v_idx == u32::MAX {
                    call_stack.push((v, 0));
                } else if on_stack.get(v).copied().unwrap_or(false) {
                    let cur_low = low.get(u).copied().unwrap_or(0).min(v_idx);
                    if let Some(slot) = low.get_mut(u) {
                        *slot = cur_low;
                    }
                }
            } else {
                let u_low = low.get(u).copied().unwrap_or(0);
                let u_idx = index.get(u).copied().unwrap_or(0);
                if u_low == u_idx {
                    let mut scc = Vec::new();
                    while let Some(w) = stack.pop() {
                        if let Some(slot) = on_stack.get_mut(w) {
                            *slot = false;
                        }
                        scc.push(w);
                        if w == u {
                            break;
                        }
                    }
                    let has_self = scc.len() == 1 && adj.get(u).is_some_and(|s| s.contains(&u));
                    if scc.len() > 1 || has_self {
                        out.push(scc);
                    }
                }
                call_stack.pop();
                if let Some(&(parent, _)) = call_stack.last() {
                    let p_low = low.get(parent).copied().unwrap_or(0).min(u_low);
                    if let Some(slot) = low.get_mut(parent) {
                        *slot = p_low;
                    }
                }
            }
        }
    }
    out
}

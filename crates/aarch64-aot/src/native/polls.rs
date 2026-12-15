//! Where the code checks for preemption (`docs/arch.md` §8.17): on every way the program
//! can go round without end, and not twice on the same way.

use std::collections::BTreeSet;

use crate::program::{Block, Program, Term};

#[cfg(test)]
#[path = "polls_tests.rs"]
mod tests;

/// Where the functions start whose first block checks: a loop header, as every Go
/// function's is (its stack check branches back to it). `all` is the blocks of each.
pub(super) fn polled(program: &Program, all: &[Vec<Block>]) -> BTreeSet<u64> {
    let first_checks = |(func, blocks): &(&crate::program::Function, &Vec<Block>)| {
        blocks.first().is_some_and(|first| first.start == func.start && first.loop_header)
    };
    program.functions.iter().zip(all).filter(first_checks).map(|(func, _)| func.start).collect()
}

/// Whether `block`, of the function from `start` to `end`, is on every path that can go
/// round without end: it is the target of a branch back, or ends by going back or by going
/// where only the program knows. Going back to the start of a function in `polled` is not
/// such an end: that function's first block is on the way round and checks, and compiled
/// code checks there too (`flow`). So a recursive Go function checks once a call, not twice.
pub(super) fn polls(block: &Block, (start, end): (u64, u64), polled: &BTreeSet<u64>) -> bool {
    let at = block.insts.last().map_or(block.start, |&(pc, _)| pc);
    let back = |target: u64| target <= at && !polled.contains(&target);
    let leaves_back = |target: u64| back(target) && !(target >= start && target < end);
    block.loop_header
        || match block.term {
            Term::IndirectJump | Term::Call { target: None, .. } => true,
            Term::Call { target: Some(target), .. } => back(target),
            Term::Jump { target } => leaves_back(target),
            Term::Branch { taken, .. } => leaves_back(taken),
            Term::Fall { .. } | Term::Ret | Term::Svc { .. } | Term::Trap => false,
        }
}

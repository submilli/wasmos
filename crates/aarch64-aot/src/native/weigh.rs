//! What a program does with its general registers, counted.
//!
//! Two things are decided from it: which registers the program has in host registers
//! (`Regs::assign`), and which of the others a loop borrows one for (`Regs::lend`).
//! The unit is a quarter of an instruction run once.

use crate::decode::{xbit, Inst, Op, Reg, LR, SP};
use crate::program::{Block, Term};

/// A use of a register by an instruction that computes with it: what one more instruction
/// beside it costs.
const COMPUTED: u64 = 4;
/// How much more an instruction in a loop counts, for each loop around it up to [`DEEPEST`].
const IN_LOOP: u64 = 8;
const DEEPEST: u32 = 3;
/// The instructions it takes to give a borrowed register back and take it again.
const THERE_AND_BACK: u64 = 4;

/// How one function uses the registers.
pub(super) struct Weight {
    /// How often it names each of `x0`..`x30`.
    pub uses: [u64; 31],
    pub loops: Vec<Loop>,
}

/// A loop that stays in this code while it runs: nothing in it calls, jumps where only the
/// program knows, or asks the kernel. Its blocks are the ones that start from `from` to `to`.
pub(super) struct Loop {
    pub from: u64,
    pub to: u64,
    /// How often its blocks name each register.
    pub uses: [u64; 31],
    /// What it costs to have a register in another place inside than outside: it changes
    /// places on the way in and on the way out.
    pub crossing: u64,
}

pub(super) fn weigh(function: &[Block]) -> Weight {
    let mut uses = [0_u64; 31];
    // A branch back makes a loop of everything from its target to itself.
    let mut spans: Vec<(u64, u64)> = function
        .iter()
        .filter_map(|block| {
            let &(at, _) = block.insts.last()?;
            match block.term {
                Term::Branch { taken: target, .. } | Term::Jump { target } if target <= at => Some((target, at)),
                _ => None,
            }
        })
        .collect();
    let within = |&(from, to): &(u64, u64), block: &Block| from <= block.start && block.start <= to;
    let weight = |block: &Block| {
        let depth = spans.iter().filter(|span| within(span, block)).count();
        IN_LOOP.pow((depth as u32).min(DEEPEST)).saturating_mul(COMPUTED)
    };
    let add = |uses: &mut [u64; 31], block: &Block, weight: u64| {
        for (_, inst) in &block.insts {
            let (used, defined) = inst.uses_defs();
            // Kept on the stack and taken back, as a function does with the registers it
            // must not change: one more instruction there, and nothing waits for it.
            let kept = inst.rn == SP && matches!(inst.op, Op::Stp | Op::Ldp | Op::Str | Op::Ldr);
            let weight = if kept { 1 } else { weight };
            for (reg, count) in uses.iter_mut().enumerate() {
                if (used | defined) & xbit(reg as Reg) != 0 {
                    *count = count.saturating_add(weight);
                }
            }
        }
    };
    for block in function {
        add(&mut uses, block, weight(block));
    }
    // The widest loops that stay here, none inside or across another.
    let stays = |span: &(u64, u64)| {
        let leaves = |block: &Block| matches!(block.term, Term::Call { .. } | Term::IndirectJump | Term::Svc { .. });
        !function.iter().any(|block| within(span, block) && leaves(block))
    };
    let mut staying: Vec<(u64, u64)> = spans.iter().copied().filter(stays).collect();
    staying.sort_by_key(|&(from, to)| (from, std::cmp::Reverse(to)));
    let mut loops: Vec<Loop> = Vec::new();
    for span in staying {
        if loops.last().is_some_and(|last| span.0 <= last.to) {
            continue;
        }
        let mut inside = [0_u64; 31];
        let mut outside = u64::MAX;
        for block in function.iter().filter(|block| within(&span, block)) {
            add(&mut inside, block, weight(block));
            outside = outside.min(weight(block) / IN_LOOP);
        }
        // Entered and left once for every time round the loops it is in, and it goes
        // round itself a few times at least.
        let crossing = outside.saturating_mul(THERE_AND_BACK).saturating_mul(2);
        loops.push(Loop { from: span.0, to: span.1, uses: inside, crossing });
    }
    spans.clear();
    Weight { uses, loops }
}

/// How often the whole program names each register.
pub(super) fn total(weights: &[Weight]) -> [u64; 31] {
    let mut sum = [0_u64; 31];
    for weight in weights {
        for (sum, uses) in sum.iter_mut().zip(weight.uses) {
            *sum = sum.saturating_add(uses);
        }
    }
    sum
}

/// Whether a function keeps a record on the host stack whatever its blocks turn out to
/// be: it calls, so the link register is not its caller's any more, or it changes the
/// guest's link register, which a function without a record returns by.
pub(super) fn needs_frame(blocks: &[Block]) -> bool {
    blocks.iter().any(|block| {
        matches!(block.term, Term::Call { .. } | Term::Svc { .. })
            || block.insts.iter().any(|(_, inst): &(u64, Inst)| inst.uses_defs().1 & xbit(LR) != 0)
    })
}

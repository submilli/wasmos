//! What a program does with its general registers, counted.
//!
//! Two things are decided from it: which registers the program has in host registers
//! (`Regs::assign`), and which of the others a loop borrows one for (`Regs::lend`).
//! The unit is a quarter of an instruction run once.

use wasmos_aarch64::encode::{self, After};

use crate::decode::{xbit, Inst, Mode, Op, Reg, LR, SP};
use crate::program::{Block, Term};

/// A use of a register by an instruction that computes with it: what one more instruction
/// beside it costs.
const COMPUTED: u64 = 4;
/// How much more an instruction in a loop counts, for each loop around it up to [`DEEPEST`].
const IN_LOOP: u64 = 8;
const DEEPEST: u32 = 3;
/// The instructions it takes to give a borrowed register back and take it again.
const THERE_AND_BACK: u64 = 4;
/// Minimum non-negative base-register accesses to promote a read-mostly pointer register
/// (such as Go's `g` register `x28`) to [`Home::Base`](super::Home::Base).
const MIN_BASE_READS: u64 = 500;
/// Minimum ratio of non-negative base accesses to all other uses/writes for [`Home::Base`].
const BASE_RATIO: u64 = 8;

/// The architectural frame pointer (`x29`), saved and restored in every non-leaf Go
/// prologue/epilogue and in frame-pointer C code.
const FP: Reg = 29;

/// How one function uses the registers.
pub(super) struct Weight {
    /// How often it names each of `x0`..`x30`.
    pub uses: [u64; 31],
    /// Count of non-negative immediate memory accesses using each register as base (no writeback).
    pub base_reads: [u64; 31],
    /// Count of all other reads or writes of each register.
    pub other_uses: [u64; 31],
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
    let mut base_reads = [0_u64; 31];
    let mut other_uses = [0_u64; 31];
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
            let fp_frame = inst.rn == SP
                && (kept || matches!(inst.op, Op::Add | Op::Sub))
                && (used | defined) & xbit(FP) != 0;
            let base_weight = if kept { 1 } else { weight };
            for (reg, count) in uses.iter_mut().enumerate() {
                if (used | defined) & xbit(reg as Reg) != 0 {
                    // Frame-pointer prologues/epilogues run on every call and cannot borrow
                    // via `lend`, so weigh them like a loop rather than demoting them.
                    let w = if reg as Reg == FP && fp_frame {
                        weight.max(IN_LOOP.saturating_mul(COMPUTED))
                    } else {
                        base_weight
                    };
                    *count = count.saturating_add(w);
                }
            }
        }
    };
    for block in function {
        add(&mut uses, block, weight(block));
        for (_, inst) in &block.insts {
            let (used, defined) = inst.uses_defs();
            let base_reg = if !matches!(inst.mode, Mode::Literal | Mode::Extended) && inst.rn < 31 {
                encode::access(inst).and_then(|(plain, after, _)| {
                    (after == After::Nothing && plain.imm >= 0 && (defined & xbit(inst.rn) == 0))
                        .then_some(inst.rn)
                })
            } else {
                None
            };
            for r in 0..31_u8 {
                if (used | defined) & xbit(r) == 0 {
                    continue;
                }
                if base_reg == Some(r) && ((used & !xbit(r)) | defined) & xbit(r) == 0 && inst.rd != r && inst.ra != r {
                    if let Some(c) = base_reads.get_mut(usize::from(r)) {
                        *c = c.saturating_add(1);
                    }
                } else if let Some(c) = other_uses.get_mut(usize::from(r)) {
                    *c = c.saturating_add(1);
                }
            }
        }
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
    Weight { uses, base_reads, other_uses, loops }
}

/// Picks at most one read-mostly base pointer register (such as Go's `g` register `x28`)
/// to keep as a host address (`Home::Base`), when it is overwhelmingly dereferenced at
/// non-negative immediate offsets and rarely written or read as a number.
pub(super) fn base_register(weights: &[Weight]) -> Option<Reg> {
    let mut reads = [0_u64; 31];
    let mut other = [0_u64; 31];
    for w in weights {
        for (sum, count) in reads.iter_mut().zip(w.base_reads) {
            *sum = sum.saturating_add(count);
        }
        for (sum, count) in other.iter_mut().zip(w.other_uses) {
            *sum = sum.saturating_add(count);
        }
    }
    (0..31_u8)
        .filter(|&r| r != LR && r != FP)
        .filter(|&r| {
            let rd = reads.get(usize::from(r)).copied().unwrap_or(0);
            let ot = other.get(usize::from(r)).copied().unwrap_or(0);
            rd >= MIN_BASE_READS && rd >= ot.saturating_mul(BASE_RATIO)
        })
        .max_by_key(|&r| reads.get(usize::from(r)).copied().unwrap_or(0))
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

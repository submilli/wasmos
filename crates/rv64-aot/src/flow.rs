//! Which guest registers a function must write back, and which it must read, at each point
//! where its view of the registers and the module's register file have to agree.
//!
//! Inside a function a guest register is an SSA value. The register file (one Wasm global per
//! register) is only brought up to date at a *sync point*: a call, an `ecall`, any way out of
//! the function, and a signal poll at a loop header, which is a way out that is taken only
//! when a signal is waiting. Two dataflow problems keep those points cheap:
//!
//! - **dirty** (forward, may): registers possibly written since the last sync point. Only these
//!   are stored at a sync point.
//! - **live** (backward, may): registers possibly read before being written. Only these are
//!   loaded at function entry and after a call returns. A store at a sync point is a read.

use std::collections::BTreeMap;

use crate::decode::{RegSet, A0};
use crate::program::{Block, Term};

pub struct Flow {
    /// Registers to store when a signal poll leaves from the start of block `i`.
    dirty_in: Vec<RegSet>,
    /// Registers to store before block `i`'s terminator leaves or syncs.
    dirty_at_end: Vec<RegSet>,
    /// Registers that must hold a value on entry to block `i`.
    live_in: Vec<RegSet>,
    /// Registers that must hold a value at the dispatch block (entry at any block).
    pub live_dispatch: RegSet,
}

impl Flow {
    pub fn dirty_in(&self, block: usize) -> RegSet {
        set_at(&self.dirty_in, block)
    }

    pub fn dirty_at_end(&self, block: usize) -> RegSet {
        set_at(&self.dirty_at_end, block)
    }

    pub fn live_in(&self, block: usize) -> RegSet {
        set_at(&self.live_in, block)
    }
}

/// What the analysis needs to know about one block.
struct Node {
    /// Read before written inside the block (the terminator's operands included).
    uses: RegSet,
    /// Written before the terminator's sync.
    defs: RegSet,
    /// In-function successors that inherit this block's SSA values.
    succs: Vec<usize>,
    /// The block can leave the function, which stores the dirty registers.
    leaves: bool,
    /// Ends in an indirect jump, which can land on any block.
    indirect: bool,
    ecall: bool,
    /// A loop header: a signal poll there stores what is dirty on entry to the block.
    poll: bool,
}

fn node(block: &Block, index: &BTreeMap<u64, usize>) -> Node {
    let ecall = matches!(block.term, Term::Ecall { .. });
    let (mut uses, mut defs) = (0, 0);
    let mut insts = block.insts.iter().peekable();
    while let Some((_, inst)) = insts.next() {
        let (u, mut d) = inst.uses_defs();
        if ecall && insts.peek().is_none() {
            // `a0` is written after the sync, not before it.
            d = 0;
        }
        uses |= u & !defs;
        defs |= d;
    }

    let mut node =
        Node { uses, defs, succs: Vec::new(), leaves: false, indirect: false, ecall, poll: block.loop_header };
    let mut edge = |addr: u64| match index.get(&addr) {
        Some(&to) => node.succs.push(to),
        None => node.leaves = true,
    };
    match block.term {
        Term::Fall { next } | Term::Ecall { next } => edge(next),
        Term::Jump { target, .. } => edge(target),
        Term::Branch { taken, fall } => {
            edge(taken);
            edge(fall);
        }
        Term::IndirectJump { .. } => {
            node.indirect = true;
            node.leaves = true;
        }
        Term::Call { .. } | Term::Ret | Term::Trap => node.leaves = true,
    }
    node
}

fn set_at(sets: &[RegSet], at: usize) -> RegSet {
    sets.get(at).copied().unwrap_or(0)
}

pub fn analyze(blocks: &[Block]) -> Flow {
    let index: BTreeMap<u64, usize> = blocks.iter().enumerate().map(|(i, b)| (b.start, i)).collect();
    let nodes: Vec<Node> = blocks.iter().map(|block| node(block, &index)).collect();
    let n = nodes.len();

    // Forward: dirty registers at the end of each block, before its terminator syncs.
    //
    // An indirect jump stores its dirty registers before it dispatches, so the blocks it can
    // land on (any of them) inherit nothing dirty from it. Without that, one `switch` would
    // make every register it has seen written count as dirty at every call in the function.
    let mut dirty_in: Vec<RegSet> = vec![0; n];
    let mut dirty_at_end: Vec<RegSet> = vec![0; n];
    loop {
        let mut changed = false;
        for (i, node) in nodes.iter().enumerate() {
            let at_end = set_at(&dirty_in, i) | node.defs;
            if let Some(slot) = dirty_at_end.get_mut(i) {
                *slot = at_end;
            }
            // Everything was stored before an `ecall`; its result is written after.
            let out = if node.ecall { A0 } else { at_end };
            for &to in &node.succs {
                if let Some(slot) = dirty_in.get_mut(to).filter(|slot| **slot | out != **slot) {
                    *slot |= out;
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }

    // Backward: live registers on entry to each block.
    let mut live_in: Vec<RegSet> = vec![0; n];
    let mut live_dispatch: RegSet = 0;
    loop {
        let mut changed = false;
        for (i, node) in nodes.iter().enumerate().rev() {
            let mut out = node.succs.iter().fold(0, |acc, &to| acc | set_at(&live_in, to));
            if node.ecall {
                // The result register is written after the sync.
                out &= !A0;
            }
            if node.indirect {
                out |= live_dispatch;
            }
            if node.leaves || node.ecall {
                out |= set_at(&dirty_at_end, i);
            }
            let mut new = node.uses | (out & !node.defs);
            if node.poll {
                // The poll's store reads each of them, so each must hold a value on every path
                // to the loop, including the ones that never wrote it.
                new |= set_at(&dirty_in, i);
            }
            if let Some(slot) = live_in.get_mut(i).filter(|slot| **slot != new) {
                *slot = new;
                changed = true;
            }
        }
        let all = live_in.iter().fold(0, |acc, &l| acc | l);
        if all != live_dispatch {
            live_dispatch = all;
            changed = true;
        }
        if !changed {
            break;
        }
    }

    Flow { dirty_in, dirty_at_end, live_in, live_dispatch }
}

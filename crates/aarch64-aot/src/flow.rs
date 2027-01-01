//! Which guest registers a function must write back, and which it must read, at each point
//! where its view of the registers and the module's register file have to agree.
//!
//! Inside a function a guest register is an SSA value. The register file (one Wasm global per
//! register, or the interpreter's hart in a region) is brought up to date at every *sync point*:
//! a call, an `svc`, any way out of the function, a signal poll at a loop header, and every
//! memory access (`accesses`). Syncing dirty registers before every memory access ensures that
//! any hardware memory fault (`SIGSEGV` / `SIGBUS`) leaves the exact pre-instruction register
//! state in the register file so a signal handler can inspect, edit, skip, or retry it
//! (`docs/abi.md` §18.6). Two dataflow problems keep those points cheap:
//!
//! - **dirty** (forward, may): registers possibly written since the last sync point. Only these
//!   are stored at a sync point.
//! - **live** (backward, may): registers possibly read before being written. Only these are
//!   loaded at function entry and after a call returns. A store at a sync point is a read.

use std::collections::{BTreeMap, BTreeSet};

use crate::decode::{xbit, Inst, Op, RegSet};
use crate::program::{Block, Term};

/// The register a system call's result is written to.
const X0: RegSet = xbit(0);

/// Whether `inst` reads or writes memory: every one of them is a sync point so a fault at
/// any address leaves the exact register state in the register file (`docs/abi.md` §18.6).
pub fn accesses(inst: &Inst) -> bool {
    use Op::*;
    matches!(
        inst.op,
        Ldr | Ldrs | Str | Ldp | Ldpsw | Stp | LdrV | StrV | LdpV | StpV | Ldar | Stlr | Ldxr | Stxr | Ldxp
            | Stxp | Cas | Casp | Swp | Ldadd | Ldclr | Ldeor | Ldset | Ldsmax | Ldsmin | Ldumax | Ldumin
            | DcZva | SimdLoad | SimdStore
    )
}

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

/// One instruction, as the analysis sees it.
struct Step {
    pc: u64,
    uses: RegSet,
    defs: RegSet,
    /// A memory access: flushes every dirty register before executing.
    site: bool,
}

/// What the analysis needs to know about one block.
struct Node {
    steps: Vec<Step>,
    /// In-function successors that inherit this block's SSA values.
    succs: Vec<usize>,
    /// The block can leave the function, which stores the dirty registers.
    leaves: bool,
    /// Ends in an indirect jump, which can land on any block.
    indirect: bool,
    /// Ends in an `svc`.
    ecall: bool,
    /// A loop header: a signal poll there stores what is dirty on entry to the block.
    poll: bool,
}

impl Node {
    /// The dirty registers at the end of the block, given those on entry, and before each
    /// fault site in `sites` (if given). A site in `syncs` empties the set.
    fn dirty(&self, dirty_in: RegSet, syncs: &BTreeSet<u64>, mut sites: Option<&mut Vec<(u64, RegSet)>>) -> RegSet {
        let mut dirty = dirty_in;
        for step in &self.steps {
            if step.site {
                if let Some(sites) = sites.as_deref_mut() {
                    sites.push((step.pc, dirty));
                }
                if syncs.contains(&step.pc) {
                    dirty = 0;
                }
            }
            dirty |= step.defs;
        }
        dirty
    }
}

fn node(block: &Block, index: &BTreeMap<u64, usize>, local_edges: Option<(Option<usize>, &[usize])>) -> Node {
    let ecall = matches!(block.term, Term::Svc { .. });
    let mut steps = Vec::with_capacity(block.insts.len());
    let mut insts = block.insts.iter().peekable();
    while let Some(&(pc, ref inst)) = insts.next() {
        let (uses, mut defs) = inst.uses_defs();
        if ecall && insts.peek().is_none() {
            // `x0` is written after the sync, not before it.
            defs = 0;
        }
        let site = accesses(inst);
        steps.push(Step { pc, uses, defs, site });
    }

    let mut node = Node { steps, succs: Vec::new(), leaves: false, indirect: false, ecall, poll: block.loop_header };
    let mut edge = |addr: u64| match index.get(&addr) {
        Some(&to) => node.succs.push(to),
        None => node.leaves = true,
    };
    match block.term {
        Term::Fall { next } | Term::Svc { next } => edge(next),
        Term::Jump { target } => edge(target),
        Term::Branch { taken, fall } => {
            edge(taken);
            edge(fall);
        }
        // In a region a `br` leaves, and nothing dispatches on an address.
        Term::IndirectJump if local_edges.is_some() => node.leaves = true,
        Term::IndirectJump => {
            node.indirect = true;
            node.leaves = true;
        }
        // In a region a `blr` to the region's head and a `ret` to where one of its calls
        // returns stay in it (`lower::region`).
        Term::Call { target: None, .. } if local_edges.is_some() => {
            if let Some((Some(head), _)) = local_edges {
                node.succs.push(head);
            }
            node.leaves = true;
        }
        Term::Ret if local_edges.is_some() => {
            if let Some((_, returns)) = local_edges {
                node.succs.extend_from_slice(returns);
            }
            node.leaves = true;
        }
        Term::Call { .. } | Term::Ret | Term::Trap => node.leaves = true,
    }
    node
}

fn set_at(sets: &[RegSet], at: usize) -> RegSet {
    sets.get(at).copied().unwrap_or(0)
}

/// Forward: dirty registers on entry to and at the end of each block, before its terminator
/// syncs.
///
/// An indirect jump stores its dirty registers before it dispatches, so the blocks it can
/// land on (any of them) inherit nothing dirty from it. Without that, one `switch` would make
/// every register it has seen written count as dirty at every call in the function.
fn dirty(nodes: &[Node], syncs: &BTreeSet<u64>) -> (Vec<RegSet>, Vec<RegSet>) {
    let mut dirty_in: Vec<RegSet> = vec![0; nodes.len()];
    let mut dirty_at_end: Vec<RegSet> = vec![0; nodes.len()];
    loop {
        let mut changed = false;
        for (i, node) in nodes.iter().enumerate() {
            let at_end = node.dirty(set_at(&dirty_in, i), syncs, None);
            if let Some(slot) = dirty_at_end.get_mut(i) {
                *slot = at_end;
            }
            // Everything was stored before an `svc`; its result is written after.
            let out = if node.ecall { X0 } else { at_end };
            for &to in &node.succs {
                if let Some(slot) = dirty_in.get_mut(to).filter(|slot| **slot | out != **slot) {
                    *slot |= out;
                    changed = true;
                }
            }
        }
        if !changed {
            return (dirty_in, dirty_at_end);
        }
    }
}

pub fn analyze(blocks: &[Block]) -> Flow {
    analyze_with(blocks, None)
}

/// The analysis for a region of code a program generated (`crate::region`). There the register
/// file is the interpreter's hart, and a fault has to leave it exactly as the interpreter
/// would find it, so every load and store is a fault site and every site is a sync point.
pub fn analyze_region(blocks: &[Block], local_call: Option<u64>, local_returns: &[u64]) -> Flow {
    analyze_with(blocks, Some((local_call, local_returns)))
}

fn analyze_with(blocks: &[Block], region_edges: Option<(Option<u64>, &[u64])>) -> Flow {
    let index: BTreeMap<u64, usize> = blocks.iter().enumerate().map(|(i, b)| (b.start, i)).collect();
    let local_indices: Option<(Option<usize>, Vec<usize>)> = region_edges.map(|(call, returns)| {
        (call.and_then(|c| index.get(&c).copied()), returns.iter().filter_map(|e| index.get(e).copied()).collect())
    });
    let local_ref = local_indices.as_ref().map(|(call, rets)| (*call, rets.as_slice()));
    let nodes: Vec<Node> = blocks.iter().map(|block| node(block, &index, local_ref)).collect();
    let syncs: BTreeSet<u64> =
        nodes.iter().flat_map(|node| &node.steps).filter(|step| step.site).map(|step| step.pc).collect();
    let (dirty_in, dirty_at_end) = dirty(&nodes, &syncs);

    // What each fault site stores, which it reads.
    let site_reads: Vec<Vec<(u64, RegSet)>> = nodes
        .iter()
        .enumerate()
        .map(|(i, node)| {
            let mut sites = Vec::new();
            node.dirty(set_at(&dirty_in, i), &syncs, Some(&mut sites));
            sites
        })
        .collect();

    // Backward: live registers on entry to each block.
    let n = nodes.len();
    let mut live_in: Vec<RegSet> = vec![0; n];
    let mut live_dispatch: RegSet = 0;
    loop {
        let mut changed = false;
        for (i, node) in nodes.iter().enumerate().rev() {
            let mut live = node.succs.iter().fold(0, |acc, &to| acc | set_at(&live_in, to));
            if node.ecall {
                // The result register is written after the sync.
                live &= !X0;
            }
            if node.indirect {
                live |= live_dispatch;
            }
            if node.leaves || node.ecall {
                live |= set_at(&dirty_at_end, i);
            }
            let mut reads = site_reads.get(i).map(|sites| sites.iter().rev().peekable());
            for step in node.steps.iter().rev() {
                live = (live & !step.defs) | step.uses;
                if step.site {
                    // The flush comes before the access, so it reads the registers dirty
                    // before the instruction writes any.
                    if let Some(&(_, dirty)) = reads.as_mut().and_then(|reads| reads.next()) {
                        live |= dirty;
                    }
                }
            }
            if node.poll {
                // The poll's store reads each of them, so each must hold a value on every path
                // to the loop, including the ones that never wrote it.
                live |= set_at(&dirty_in, i);
            }
            if let Some(slot) = live_in.get_mut(i).filter(|slot| **slot != live) {
                *slot = live;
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

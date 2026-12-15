//! The checks for preemption, on real programs: whatever way a program goes round, it
//! passes one.
#![allow(clippy::panic, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use super::{polled, polls};
use crate::elf::{Image, Kind};
use crate::program::{Block, Program, Term};

const FIXTURES: [&str; 6] = ["goruntime", "torture", "records", "signals", "threads", "exceptions"];

fn program(name: &str) -> Program {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../kernel/tests/fixtures/aarch64").join(format!("{name}.elf"));
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let image = Image::parse(&bytes, Kind::Executable).unwrap_or_else(|e| panic!("{name}: {e}"));
    Program::new(image).unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// Where each block that does not check goes on to, among the blocks of the program: the
/// next block, a branch's target, a function it calls, and where the call returns to.
fn unchecked(program: &Program, all: &[Vec<Block>], polled: &BTreeSet<u64>) -> BTreeMap<u64, Vec<u64>> {
    let starts: BTreeSet<u64> = all.iter().flatten().map(|block| block.start).collect();
    let mut graph = BTreeMap::new();
    for (func, blocks) in program.functions.iter().zip(all) {
        for block in blocks.iter().filter(|block| !polls(block, (func.start, func.end), polled)) {
            let next = match block.term {
                Term::Fall { next } | Term::Svc { next } | Term::Jump { target: next } => vec![next],
                Term::Branch { taken, fall } => vec![taken, fall],
                Term::Call { target, ret } => target.into_iter().chain([ret]).collect(),
                Term::Ret | Term::IndirectJump | Term::Trap => Vec::new(),
            };
            graph.insert(block.start, next.into_iter().filter(|at| starts.contains(at)).collect());
        }
    }
    graph
}

/// A block of `graph` that is on a cycle of it, if one is.
fn on_a_cycle(graph: &BTreeMap<u64, Vec<u64>>) -> Option<u64> {
    // 1: on the path being walked, 2: done.
    let mut state: BTreeMap<u64, u8> = BTreeMap::new();
    for &root in graph.keys() {
        let mut path = vec![(root, 0_usize)];
        while let Some(&mut (node, ref mut next)) = path.last_mut() {
            if *next == 0 {
                match state.get(&node) {
                    Some(2) => {
                        path.pop();
                        continue;
                    }
                    Some(_) => return Some(node),
                    None => {
                        state.insert(node, 1);
                    }
                }
            }
            match graph.get(&node).and_then(|succs| succs.get(*next)) {
                Some(&succ) => {
                    *next += 1;
                    // A block that checks ends the way: it is not in the graph.
                    if graph.contains_key(&succ) {
                        path.push((succ, 0));
                    }
                }
                None => {
                    state.insert(node, 2);
                    path.pop();
                }
            }
        }
    }
    None
}

/// Every way round the blocks of a program, through branches and calls, passes a block
/// that checks: without those, what is left has no cycle. A return is no way round: it
/// goes back to where a call was made, and a caller that calls again went round a loop of
/// its own or was called again.
#[test]
fn every_way_round_passes_a_check() {
    for name in FIXTURES {
        let program = program(name);
        let all: Vec<Vec<Block>> = (0..program.functions.len()).map(|index| program.blocks(index, false)).collect();
        let polled = polled(&program, &all);
        let graph = unchecked(&program, &all, &polled);
        assert!(graph.len() < all.iter().map(Vec::len).sum::<usize>(), "{name}: nothing checks");
        assert_eq!(on_a_cycle(&graph), None, "{name}: a way round that checks nowhere");
    }
}

/// A call back checks unless the function it calls checks at its first block, as a Go
/// function does: such a call is on no way round that does not pass that block.
#[test]
fn a_call_back_to_a_function_that_checks_does_not_check_again() {
    let (mut calls_back, mut to_checked) = (0, 0);
    for name in FIXTURES {
        let program = program(name);
        let all: Vec<Vec<Block>> = (0..program.functions.len()).map(|index| program.blocks(index, false)).collect();
        let polled = polled(&program, &all);
        for (func, blocks) in program.functions.iter().zip(&all) {
            for block in blocks.iter().filter(|block| !block.loop_header) {
                let at = block.insts.last().map_or(block.start, |&(pc, _)| pc);
                let Term::Call { target: Some(target), .. } = block.term else { continue };
                if target > at {
                    continue;
                }
                calls_back += 1;
                to_checked += usize::from(polled.contains(&target));
                let checks = polls(block, (func.start, func.end), &polled);
                assert_eq!(checks, !polled.contains(&target), "{name}: the call at {at:#x}");
            }
        }
    }
    // Both kinds are there.
    assert!(to_checked > 0 && to_checked < calls_back, "{to_checked} of {calls_back}");
}

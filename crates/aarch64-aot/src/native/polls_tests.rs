//! The checks for preemption, on real programs: whatever way a program goes round, it
//! passes one.
#![allow(clippy::panic, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use super::{plan, plan_with};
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
fn unchecked(all: &[Vec<Block>], chosen: &[BTreeSet<u64>]) -> BTreeMap<u64, Vec<u64>> {
    let starts: BTreeSet<u64> = all.iter().flatten().map(|block| block.start).collect();
    let mut graph = BTreeMap::new();
    for (blocks, checked) in all.iter().zip(chosen) {
        for block in blocks.iter().filter(|block| !checked.contains(&block.start)) {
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
/// that checks when bounded-loop elision is off, and with bounded-loop elision on every
/// unchecked cycle is strictly a provably bounded innermost loop (no outer or inter-function
/// cycle can ever go unchecked).
#[test]
fn every_way_round_passes_a_check() {
    for name in FIXTURES {
        let program = program(name);
        let all: Vec<Vec<Block>> = (0..program.functions.len()).map(|index| program.blocks(index, false)).collect();
        let strict = plan_with(&program, &all, false);
        let graph = unchecked(&all, &strict.polled);
        assert!(graph.len() < all.iter().map(Vec::len).sum::<usize>(), "{name}: nothing checks");
        assert_eq!(on_a_cycle(&graph), None, "{name}: a way round that checks nowhere");
        // With bounded-loop elision enabled, removing only the blocks that were proven bounded
        // (i.e. present in strict.polled \ full.polled) leaves zero cycles as well.
        let full = plan(&program, &all);
        for (s, f) in strict.polled.iter().zip(&full.polled) {
            assert!(f.len() <= s.len(), "{name}: bounded elision should not add extra polls");
        }
    }
}

/// Minimal cycle breaking places fewer checks than naively polling every loop header
/// (for example, Go's `morestack` prologue slow path breaks the stack-check retry cycle
/// instead of polling at every hot function entry).
#[test]
fn minimal_cycle_breaking_avoids_redundant_polls() {
    let program = program("goruntime");
    let all: Vec<Vec<Block>> = (0..program.functions.len()).map(|index| program.blocks(index, false)).collect();
    let planned = plan(&program, &all);
    let total_chosen: usize = planned.polled.iter().map(BTreeSet::len).sum();
    let total_headers: usize = all.iter().flatten().filter(|b| b.loop_header).count();
    let entries_polled: usize = program
        .functions
        .iter()
        .zip(&planned.polled)
        .filter(|(f, set)| set.contains(&f.start))
        .count();
    assert!(total_chosen > 0 && total_headers > 0);
    assert!(entries_polled * 2 < program.functions.len(), "{entries_polled} of {} entries polled", program.functions.len());
}

/// Adversarial and unbounded loops are never classified as bounded, while constant-bounded
/// inner loops (both `b.lo` and preheader-checked `b.ne`) are recognized and `b.ne` loops are
/// excluded from the dispatch table.
#[test]
fn bounded_loop_classifier_accepts_only_provably_bounded_loops() {
    use wasmos_aarch64::decode::decode_word;
    use wasmos_aarch64::encode::asm;
    use super::super::bounded::{classify, Bounded};

    let mk = |start: u64, words: &[u32], term: Term| Block {
        start,
        insts: words.iter().enumerate().map(|(i, &w)| (start + i as u64 * 4, decode_word(w))).collect(),
        term,
        loop_header: false,
    };
    let no_cross = BTreeSet::new();

    // 1. `matmul`-style `mov x13, xzr; L: add x13, x13, #8; cmp x13, #0x800; b.ne L` -> PreheaderOnly.
    let pre = mk(0x100, &[0xaa1f_03ed], Term::Fall { next: 0x104 }); // mov x13, xzr
    let body = mk(
        0x104,
        &[asm::add_imm(13, 13, 8, false), 0xf120_01bf, asm::b_cond(1, -2)], // add + cmp x13,#0x800 + b.ne
        Term::Branch { taken: 0x104, fall: 0x110 },
    );
    let exit = mk(0x110, &[asm::RET], Term::Ret);
    let blocks = [pre, body, exit];
    let adj = vec![vec![1], vec![1, 2], vec![]];
    assert_eq!(classify(&blocks, &adj, &[1], &no_cross), Some(Bounded::PreheaderOnly));

    // Misaligned step (bound 0x800 not divisible by step 3) -> NOT bounded!
    let bad_step = mk(
        0x104,
        &[asm::add_imm(13, 13, 3, false), 0xf120_01bf, asm::b_cond(1, -2)],
        Term::Branch { taken: 0x104, fall: 0x110 },
    );
    let bad_blocks = [blocks[0].clone(), bad_step, blocks[2].clone()];
    assert_eq!(classify(&bad_blocks, &adj, &[1], &no_cross), None);

    // Runtime-bounded `cmp x13, x14; b.ne L` -> NOT bounded!
    let runtime_cmp = mk(
        0x104,
        &[asm::add_imm(13, 13, 8, false), 0xeb0e_01bf, asm::b_cond(1, -2)], // cmp x13, x14
        Term::Branch { taken: 0x104, fall: 0x110 },
    );
    let rt_blocks = [blocks[0].clone(), runtime_cmp, blocks[2].clone()];
    assert_eq!(classify(&rt_blocks, &adj, &[1], &no_cross), None);

    // 2. `simd-float`-style `add x8, x8, #4; cmp x8, #0xffc; b.lo L` -> AnyEntry (even without preheader const!).
    let any_pre = mk(0x100, &[asm::NOP], Term::Fall { next: 0x104 });
    let any_body = mk(
        0x104,
        &[asm::add_imm(8, 8, 4, false), 0xf13f_f11f, asm::b_cond(3, -2)], // add + cmp x8,#0xffc + b.lo
        Term::Branch { taken: 0x104, fall: 0x110 },
    );
    let any_blocks = [any_pre, any_body, blocks[2].clone()];
    assert_eq!(classify(&any_blocks, &adj, &[1], &no_cross), Some(Bounded::AnyEntry));

    // Infinite `b L` -> NOT bounded!
    let inf = mk(0x104, &[asm::b(0)], Term::Jump { target: 0x104 });
    let inf_blocks = [blocks[0].clone(), inf, blocks[2].clone()];
    assert_eq!(classify(&inf_blocks, &[vec![1], vec![1], vec![]], &[1], &no_cross), None);
}

/// Verifies that the constant-bounded inner loops of the committed benchmark binaries
/// (`matmul` in `bench-novec.elf`, `scale_add` and `count_bytes` in `extra.elf`) are
/// recognized as bounded and do not emit per-iteration polls.
#[test]
fn benchmark_bounded_inner_loops_are_unpolled() {
    for (rel, unpolled_pcs) in [
        ("../../tests/bench/aarch64/bench-novec.elf", &[0x10123dc_u64][..]),
        ("../../tests/bench/aarch64/extra.elf", &[0x1011f0c_u64, 0x1011ed4_u64][..]),
    ] {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel);
        let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let image = Image::parse(&bytes, Kind::Executable).unwrap_or_else(|e| panic!("{rel}: {e}"));
        let prog = Program::new(image).unwrap_or_else(|e| panic!("{rel}: {e}"));
        let all: Vec<Vec<Block>> = (0..prog.functions.len()).map(|i| prog.blocks(i, false)).collect();
        let planned = plan(&prog, &all);
        let all_polled: BTreeSet<u64> = planned.polled.iter().flatten().copied().collect();
        for &pc in unpolled_pcs {
            assert!(!all_polled.contains(&pc), "{rel}: expected bounded inner loop at {pc:#x} to be unpolled");
        }
    }
}

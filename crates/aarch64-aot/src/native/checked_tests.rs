//! Unit tests for loop-hoisted and threaded-dispatch address-check analysis (`SUB-2749`).

#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::path::PathBuf;

use super::checked;
use super::Host;
use crate::decode::{decode_word, Op};
use crate::elf::{Image, Kind};
use crate::program::{Block, Program, Term};

const HOST: Host = Host { address_bits: 38, lse: true };

fn bench_elf(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/bench/aarch64")
        .join(format!("{name}.elf"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

#[test]
fn benchmark_hot_loops_hoist_checks_and_pass_verifier() {
    for name in ["bench-novec", "bench", "extra"] {
        let bytes = bench_elf(name);
        let native = crate::native_code(&bytes, HOST).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(native.is_built(), "{name} not built: {:?}", native.not_built());
        assert_eq!(native.stats.skipped, 0, "{name}: skipped {:?}", native.stats.skip_reasons);

        let image = Image::parse(&bytes, Kind::Executable).expect("parse");
        let program = Program::new(image).expect("program");
        let all: Vec<Vec<Block>> = (0..program.functions.len()).map(|i| program.blocks(i, false)).collect();
        let has_regions = vec![false; all.len()];
        let plan = checked::plan(&program, &all, &has_regions);

        let hoisted_headers: usize = plan.funcs.iter().map(|f| f.headers.len()).sum();
        assert!(hoisted_headers > 0, "{name}: expected at least one hoisted loop");

        if name == "extra" {
            // `run_threaded` (`dispatch-goto`) at `0x1011f30` gets a function-local dispatch table
            // hoisting both the stepping bytecode pointer (`x9`) and jump-table base (`x10`).
            let threaded = plan
                .funcs
                .iter()
                .find(|f| f.dispatch.as_ref().is_some_and(|d| d.entry_pc == 0x101_1f30))
                .expect("expected run_threaded (0x1011f30) to get a local dispatch table");
            let spec = threaded.dispatch.as_ref().expect("dispatch spec");
            assert!(spec.members.len() >= 5, "expected dispatch handlers in members: {:?}", spec.members);
            for &pc in &spec.members {
                assert!(plan.table_excluded.contains(&pc), "handler {pc:#x} must be table_excluded");
                let bc = threaded.blocks.get(&pc).expect("handler block check");
                assert!(bc.has_base(9, -1), "x9[-1] must be hoisted in {pc:#x}");
                assert!(bc.derived.contains(&10), "x10 must be seeded as derived in {pc:#x}");
            }

            // Confirm zero `lsr <t1>, <reg>, #38` address tests remain inside `run_threaded`'s
            // handler blocks (`0x1011f54..0x1011fcc`).
            let mut tests_in_handlers = 0_usize;
            for (word_idx, &word) in native.blob.words[..native.blob.code as usize].iter().enumerate() {
                let byte_off = (word_idx as u32) * 4;
                let loc = native.blob.pcs.partition_point(|&(off, _)| off <= byte_off).checked_sub(1);
                let Some(pc) = loc.and_then(|i| native.blob.pcs[i].1) else { continue };
                if (0x101_1f54..0x101_1fcc).contains(&pc) {
                    let inst = decode_word(word);
                    if inst.op == Op::Ubfm && inst.sf && inst.imm == 38 && inst.amount == 63 {
                        tests_in_handlers += 1;
                    }
                }
            }
            assert_eq!(tests_in_handlers, 0, "expected 0 per-dispatch address tests in run_threaded handlers");

            // `run_switch` (`dispatch-switch`) loop at `0x1012008` hoists `x11[-1]`.
            let switch_fn = program
                .functions
                .iter()
                .position(|f| f.start <= 0x101_2008 && 0x101_2008 < f.end)
                .expect("run_switch function");
            let switch_fc = &plan.funcs[switch_fn];
            assert!(
                switch_fc.headers.contains_key(&0x101_2008)
                    && switch_fc.blocks.get(&0x101_2008).is_some_and(|b| b.has_base(11, -1)),
                "expected dispatch-switch loop to hoist x11[-1], got: {switch_fc:?}"
            );

            // `simd-float` (`0x1011f0c`) and `simd-bytes` (`0x1011ed4`) inner loops hoist their bases.
            assert!(
                plan.funcs.iter().any(|f| f.headers.contains_key(&0x101_1f0c)),
                "expected simd-float loop at 0x1011f0c to hoist address checks"
            );
            assert!(
                plan.funcs.iter().any(|f| f.headers.contains_key(&0x101_1ed4)),
                "expected simd-bytes loop at 0x1011ed4 to hoist address checks"
            );
        }
    }
}

fn synthetic_block(start: u64, words: &[u32], term: Term) -> Block {
    let insts = words
        .iter()
        .enumerate()
        .map(|(i, &w)| (start + (i as u64) * 4, decode_word(w)))
        .collect();
    Block { start, insts, term, loop_header: false }
}

#[test]
fn unsafe_loops_are_rejected_from_hoisting() {
    let cross = BTreeSet::new();
    let check = |blocks: Vec<Block>| {
        let mut excluded = BTreeSet::new();
        checked::analyse_function(&blocks, &cross, &mut excluded)
    };

    // 1. Stepping pointer with a downward step (`sub x0, x0, #8`) must NOT be hoisted.
    let fc = check(vec![
        synthetic_block(0x1000, &[0xd503_201f], Term::Fall { next: 0x1004 }),
        synthetic_block(
            0x1004,
            &[
                0xf940_0002, // ldr x2, [x0]
                0xd100_2000, // sub x0, x0, #8
                0xb5ff_ffc1, // cbnz x1, 0x1004
            ],
            Term::Branch { taken: 0x1004, fall: 0x1010 },
        ),
        synthetic_block(0x1010, &[0xd65f_03c0], Term::Ret),
    ]);
    assert!(fc.headers.is_empty(), "downward step must not hoist");

    // 2. Stepping pointer with step > MAX_STEP (`add x0, x0, #8192` via lsl #12) must NOT hoist.
    let fc = check(vec![
        synthetic_block(0x1000, &[0xd503_201f], Term::Fall { next: 0x1004 }),
        synthetic_block(
            0x1004,
            &[
                0xf940_0002, // ldr x2, [x0]
                0x9140_0800, // add x0, x0, #0x2000 (8192)
                0xb5ff_ffc1, // cbnz x1, 0x1004
            ],
            Term::Branch { taken: 0x1004, fall: 0x1010 },
        ),
        synthetic_block(0x1010, &[0xd65f_03c0], Term::Ret),
    ]);
    assert!(fc.headers.is_empty(), "step > MAX_STEP must not hoist");

    // 3. Loop with an unguarded cycle (steps x0 without dereferencing on one branch) must NOT hoist.
    let fc = check(vec![
        synthetic_block(0x1000, &[0xd503_201f], Term::Fall { next: 0x1004 }),
        synthetic_block(
            0x1004,
            &[
                0x9100_2000, // add x0, x0, #8
                0xb400_0061, // cbz x1, 0x1010 (skips dereference!)
            ],
            Term::Branch { taken: 0x1010, fall: 0x100c },
        ),
        synthetic_block(
            0x100c,
            &[0xf940_0002], // ldr x2, [x0]
            Term::Fall { next: 0x1010 },
        ),
        synthetic_block(
            0x1010,
            &[0xb5ff_ffa2], // cbnz x2, 0x1004
            Term::Branch { taken: 0x1004, fall: 0x1014 },
        ),
        synthetic_block(0x1014, &[0xd65f_03c0], Term::Ret),
    ]);
    assert!(fc.headers.is_empty(), "unguarded stepping cycle must not hoist");

    // 4. Loop containing a call must NOT hoist.
    let fc = check(vec![
        synthetic_block(0x1000, &[0xd503_201f], Term::Fall { next: 0x1004 }),
        synthetic_block(
            0x1004,
            &[
                0xf940_0002, // ldr x2, [x0]
                0x9400_0004, // bl 0x1014
            ],
            Term::Call { target: Some(0x1014), ret: 0x100c },
        ),
        synthetic_block(
            0x100c,
            &[0xb5ff_ffc1], // cbnz x1, 0x1004
            Term::Branch { taken: 0x1004, fall: 0x1010 },
        ),
        synthetic_block(0x1010, &[0xd65f_03c0], Term::Ret),
    ]);
    assert!(fc.headers.is_empty(), "loop with call must not hoist");
}

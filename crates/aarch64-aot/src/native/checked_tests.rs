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

/// Compact indirect jump and call sequences (`SUB-2750`):
/// - `extra.elf` `run_threaded` (`dispatch-goto`, local table at `0x101_0000`) emits at most
///   9 instructions and 2 branches per handler `br` (no `cbz`, no `tbnz`, no `ror`/`lsr`);
/// - `bench-novec.elf` `indirect` (`0x101_0000`) emits at most 10 lookup+call instructions
///   (no `cbz`, no `ror`/`lsr`);
/// - a `base == 0` binary (as Go's `.text` at `0x10000`) emits 7 instructions / 2 branches
///   for an unframed `br` (via local or span lookup) and 8 instructions / 3 branches for `blr`.
#[test]
fn indirect_dispatch_sequences_are_compact() {
    let is_branch = |op: Op| matches!(op, Op::B | Op::Bl | Op::Bcond | Op::Cbz | Op::Cbnz | Op::Tbz | Op::Tbnz | Op::Br | Op::Blr);
    let site_words = |native: &super::Native, guest_pc: u64, end_op: Op| -> Vec<crate::decode::Inst> {
        let code = &native.blob.words[..native.blob.code as usize];
        for (i, &w) in code.iter().enumerate() {
            let inst = decode_word(w);
            if inst.op != end_op {
                continue;
            }
            let off = (i as u32) * 4;
            let Some(loc) = native.blob.pcs.partition_point(|&(o, _)| o <= off).checked_sub(1) else { continue };
            if native.blob.pcs[loc].1 == Some(guest_pc) {
                let start = native.blob.pcs[loc].0 as usize / 4;
                return code[start..=i].iter().map(|&word| decode_word(word)).collect();
            }
        }
        panic!("did not find {end_op:?} at guest {guest_pc:#x}");
    };

    // 1. `extra.elf` `run_threaded` handlers (`dispatch-goto`): local table, no `cbz` or `tbnz`.
    let extra = crate::native_code(&bench_elf("extra"), HOST).expect("extra");
    for pc in [0x101_1f64_u64, 0x101_1f78, 0x101_1f9c, 0x101_1fb0, 0x101_1fc8] {
        let seq = site_words(&extra, pc, Op::Br);
        let branches = seq.iter().filter(|i| is_branch(i.op)).count();
        assert!(seq.len() <= 9, "run_threaded br at {pc:#x}: {} insts: {seq:?}", seq.len());
        assert_eq!(branches, 2, "run_threaded br at {pc:#x}: {branches} branches");
        assert!(!seq.iter().any(|i| matches!(i.op, Op::Cbz | Op::Tbz | Op::Tbnz | Op::Extr | Op::Ubfm)));
    }

    // 2. `bench-novec.elf` `indirect` (`0x1012528`): `set(LR)` (2 insts) + 10 lookup/blr insts.
    let novec = crate::native_code(&bench_elf("bench-novec"), HOST).expect("bench-novec");
    let seq = site_words(&novec, 0x101_2528, Op::Blr);
    let branches = seq.iter().filter(|i| is_branch(i.op)).count();
    assert!(seq.len() <= 12, "indirect blr: {} insts: {seq:?}", seq.len());
    assert_eq!(branches, 3, "indirect blr: {branches} branches");
    assert!(!seq.iter().any(|i| matches!(i.op, Op::Cbz | Op::Extr | Op::Ubfm)));

    // 3. Synthetic `base == 0` ELF (`.text` at `0x10000`, size > `0x10000` so `base == 0`):
    //    small function 0 (`0x10000..0x10010`) with a non-entry `blr x0` at `0x10004`, plus
    //    a `bl` to function 1 at `0x10010` so function 0 is tiny (`very_near == true`).
    const AT: u64 = 0x1_0000;
    const BODY_WORDS: usize = 0x4100; // > 64 KiB so `start <= size` aligns base to 0
    let mut code = vec![
        0x9100_0021_u32, // 0x10000: add x1, x1, #0 (prologue + poll attach here, not `blr`)
        0xd63f_0000,     // 0x10004: blr x0
        0x9400_0002,     // 0x10008: bl 0x10010 (starts function 1)
        0xd65f_03c0,     // 0x1000c: ret
    ];
    code.resize(BODY_WORDS, 0xd65f_03c0);
    let mut elf = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    for half in [2_u16, 183] {
        elf.extend(half.to_le_bytes());
    }
    elf.extend(1_u32.to_le_bytes());
    for word in [AT, 64_u64, 0] {
        elf.extend(word.to_le_bytes());
    }
    elf.extend(0_u32.to_le_bytes());
    for half in [64_u16, 56, 1, 64, 0, 0] {
        elf.extend(half.to_le_bytes());
    }
    let seg_off = 0x1000_u64;
    let seg_size = (code.len() * 4) as u64;
    for word in [1_u32, 5] {
        elf.extend(word.to_le_bytes());
    }
    for word in [seg_off, AT, AT, seg_size, seg_size, 0x1_0000] {
        elf.extend(word.to_le_bytes());
    }
    elf.resize(seg_off as usize, 0);
    elf.extend(code.iter().flat_map(|w| w.to_le_bytes()));
    let zero_base = crate::native_code(&elf, HOST).expect("zero_base");
    assert!(zero_base.is_built(), "{:?}", zero_base.not_built());
    let blr_seq = site_words(&zero_base, AT + 4, Op::Blr);
    // `set(LR, 0x10008)` (2 insts) + `and #!mask; cbnz; and #mask; adrp; ldrsw; tbnz; add; blr` (8 insts).
    assert!(blr_seq.len() <= 10, "base==0 blr: {} insts: {blr_seq:?}", blr_seq.len());
    assert_eq!(blr_seq.iter().filter(|i| is_branch(i.op)).count(), 3);
}

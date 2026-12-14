//! Generated AArch64 code against an AArch64 processor (`docs/arch.md` §8.16).
//!
//! `aarch64_differential` holds translated executables to what a processor did with the
//! vectors of `crates/aarch64/tests/vectors/`. Here the same words are code a WebAssembly
//! program generates and calls through a gate, run twice: on the interpreter with its decode
//! cache, and with every block translated as a region before it first runs. Both must leave
//! what the processor left. So the executor, the cache, the tier of regions and the
//! translator of executables are held to one answer, bit for bit.

#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

mod a64_dyncall;
mod aarch64_diff;
mod support;

use a64_dyncall::{CODE, INTERPRETED, RW, RX, TRANSLATED, V, call, generates_aarch64};
use aarch64_diff::cases::{Case, Differences, cases, difference};
use aarch64_diff::image::{BLOCK, PAGE, PAGE_ADDR, WINDOW_AT, generated, state_of};
use aarch64_diff::stategen::{State, WINDOW};
use support::{Arg, PAGE_SIZE, WasmProg, linux, run_wasm_with_limits};
use wasmos_vm::StoreResourceLimits;

/// Tests in one program: each is a region or more, and a process has room for 4096.
const BATCH: usize = 512;

/// Bytes of stack the generated code gets.
const STACK: usize = 4096;
/// Where the blocks of the tests are in the program's memory, and from where on below that
/// the loader may write.
const BLOCKS_AT: i64 = 0x7_0000;
const LOADER_FROM: i64 = 0x5_0000;

/// A program that maps the tests of `cases` as AArch64 code, calls them and writes the
/// blocks they left, then the page of test memory.
fn program(cases: &[Case]) -> Vec<u8> {
    let tests: Vec<(State, Vec<u32>)> = cases.iter().map(|case| (case.start.clone(), case.words.clone())).collect();
    let (words, entry, blocks) = generated(&tests);
    let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let mapped = (code.len() as u64).next_multiple_of(PAGE_SIZE);
    let pages = (BLOCKS_AT as usize + blocks.len()).div_ceil(PAGE_SIZE as usize) as u64 + 1;

    let mut p = WasmProg::new().with_mem_pages(pages);
    generates_aarch64(&mut p);
    // A stack of its own for the code: the program's default one is where its data is.
    let stack = p.scratch(STACK) + STACK as i64;
    p.i64_const(stack);
    p.raw(&[0x24, 0x00]); // global.set __stack_pointer
    let code_at = p.data(&code);
    // The loader puts the program's arguments below where its stack starts, which is in the
    // first pages of its memory: the blocks are above all of that.
    let hole = p.scratch(1);
    assert!(hole < LOADER_FROM, "the code ends at {hole:#x}");
    let _ = p.scratch((BLOCKS_AT - hole) as usize - 16);
    let blocks_at = p.data(&blocks);
    assert_eq!(blocks_at, BLOCKS_AT);
    let anon = linux::MAP_PRIVATE | linux::MAP_ANONYMOUS;
    // The first mapping of a process is at `CODE`.
    p.sys("SYS_mmap", &[Arg::I64(0), Arg::U64(mapped), Arg::I32(RW), Arg::I32(anon), Arg::I32(-1), Arg::I64(0)]);
    p.drop_top();
    // memory.copy(CODE, code, len)
    p.u64_const(CODE);
    p.i64_const(code_at);
    p.i64_const(code.len() as i64);
    p.raw(&[0xfc, 0x0a, 0x00, 0x00]);
    p.sys("SYS_mprotect", &[Arg::U64(CODE), Arg::U64(mapped), Arg::I32(RX)]);
    p.drop_top();
    // The page of test memory is where the vectors' addresses say.
    let page = PAGE_ADDR & !(PAGE_SIZE - 1);
    let fixed = anon | linux::MAP_FIXED;
    p.sys("SYS_mmap", &[Arg::U64(page), Arg::U64(PAGE_SIZE), Arg::I32(RW), Arg::I32(fixed), Arg::I32(-1), Arg::I64(0)]);
    p.drop_top();

    call(&mut p, "v_j", &[V::I64(blocks_at)], CODE + entry);
    for (addr, len) in [(blocks_at as u64, blocks.len()), (PAGE_ADDR, PAGE)] {
        p.sys("SYS_write", &[Arg::I32(1), Arg::U64(addr), Arg::I64(len as i64)]);
        p.drop_top();
    }
    p.exit_group(0);
    p.finish()
}

/// Runs the cases as generated code under `limits` and returns the state each left.
fn run_generated(cases: &[Case], limits: StoreResourceLimits) -> Vec<State> {
    let out = run_wasm_with_limits(&program(cases), limits);
    assert!(out.stderr.is_empty(), "stderr:\n{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.exit_code, 0, "the batch from {} #{} on; crashes: {:#?}", cases[0].file, cases[0].index, out.crashes);
    assert_eq!(out.stdout.len(), cases.len() * BLOCK + PAGE, "bytes written");
    let (blocks, page) = out.stdout.split_at(cases.len() * BLOCK);
    // No test may write test memory outside the window.
    for (at, byte) in page.iter().enumerate() {
        assert!(*byte == 0 || (WINDOW_AT..WINDOW_AT + WINDOW).contains(&at), "the page has {byte:#x} at +{at:#x}");
    }
    blocks.chunks(BLOCK).zip(cases).map(|(block, case)| state_of(block, &case.start)).collect()
}

/// Runs every case both ways and reports the ones that differ from the processor.
fn compare(cases: &[Case]) {
    let (mut interpreted, mut translated) = (Differences::default(), Differences::default());
    for batch in cases.chunks(BATCH) {
        interpreted.add(batch, &run_generated(batch, INTERPRETED));
        translated.add(batch, &run_generated(batch, TRANSLATED));
    }
    interpreted.assert_none("on the interpreter");
    translated.assert_none("in regions");
}

/// One vector in sixty-four: every template of every suite is in it.
#[test]
fn generated_code_matches_the_processor_interpreted_and_translated() {
    let cases = cases(64, 0);
    assert!(cases.len() > 2000, "{} vectors", cases.len());
    compare(&cases);
}

/// A changed result is seen: the harness compares what the program wrote.
#[test]
fn a_one_bit_difference_is_reported() {
    let mut cases = cases(4096, 7);
    assert!(cases.len() > 16, "{} vectors", cases.len());
    let got = run_generated(&cases, TRANSLATED);
    for (case, got) in cases.iter().zip(&got) {
        assert_eq!(difference(got, &case.want), None, "{} #{}", case.file, case.index);
    }
    cases[3].want.x[5] ^= 1 << 41;
    assert!(difference(&got[3], &cases[3].want).is_some_and(|what| what.starts_with("x5 ")));
}

/// Every vector. `A64_DIFF_PART=n/m` runs the `n`th of `m` parts.
#[test]
#[ignore = "about 170,000 vectors, each a region to compile (CI `aarch64-vectors` job)"]
fn every_vector_matches_the_processor_in_generated_code() {
    let all = cases(1, 0);
    let (part, parts) = std::env::var("A64_DIFF_PART")
        .ok()
        .and_then(|value| value.split_once('/').and_then(|(n, m)| Some((n.parse::<usize>().ok()?, m.parse::<usize>().ok()?))))
        .unwrap_or((0, 1));
    assert!(part < parts, "A64_DIFF_PART={part}/{parts}");
    let len = all.len().div_ceil(parts);
    compare(all.chunks(len).nth(part).unwrap_or_default());
}

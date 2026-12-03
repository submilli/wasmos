//! The interpreter with and without its decode cache (`docs/arch.md` §8.8), on the same
//! programs: `cargo bench -p wasmos-rv64 --bench decode_cache`. It prints the instructions
//! per second of each way and the speed-up.
//!
//! The memory is the tests' `Ram`, whose permission checks cost little, so this measures what
//! the cache saves in fetching and decoding. Through the kernel every fetch also asks the
//! permission table of the process, which the cache saves too: `docs/arch-plan.md` M4-12 has
//! both measurements.

#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing)]

#[path = "../tests/common/mod.rs"]
mod common;

use std::time::Instant;

use common::*;
use wasmos_rv64::{run, run_cached, Cpu, DecodeCache, Event};

const S0: u8 = 8;
const T2: u8 = 7;
/// What the kernel gives `run` at a time (`crates/vm/src/dyncall/mod.rs`).
const BUDGET: u64 = 16_384;
const DATA: u64 = BASE + 0x1000;

fn lbu(rd: u8, rs1: u8, offset: i32) -> u32 {
    i_type(0x03, 4, rd, rs1, offset)
}

/// A program, and what it is given in `a0`: the number of times round its loop.
struct Program {
    name: &'static str,
    code: Vec<u8>,
    iterations: u64,
}

fn programs() -> [Program; 2] {
    [
        Program {
            name: "count (3-instruction loop)",
            // do { a1++; } while (--a0);
            code: words(&[addi(A1, A1, 1), addi(A0, A0, -1), bne(A0, 0, -8), EBREAK]),
            iterations: 20_000_000,
        },
        Program {
            name: "checksum (call, 64-byte loop, return)",
            // do { a2 = sum(s0, 64) } while (--a0);   sum adds 64 bytes from s0 to a2.
            code: words(&[
                jal(RA, 16),
                addi(A0, A0, -1),
                bne(A0, 0, -8),
                EBREAK,
                addi(T0, S0, 0),
                addi(T1, S0, 64),
                lbu(T2, T0, 0),
                add(A2, A2, T2),
                addi(T0, T0, 1),
                bne(T0, T1, -12),
                RET,
            ]),
            iterations: 250_000,
        },
    ]
}

/// Runs `program` to its `ebreak` as the kernel does, a budget at a time, and returns the
/// hart and the seconds it took.
fn time(program: &Program, iterations: u64, mut cache: Option<&mut DecodeCache>) -> (Cpu, f64) {
    let (mut cpu, mut ram) = machine(&program.code);
    ram.poke(DATA, &(0..64).collect::<Vec<u8>>());
    cpu.set_x(S0, DATA);
    cpu.set_x(A0, iterations);
    let start = Instant::now();
    loop {
        let event = match cache.as_deref_mut() {
            Some(cache) => run_cached(&mut cpu, &mut ram, cache, BUDGET),
            None => run(&mut cpu, &mut ram, BUDGET),
        };
        match event {
            Event::Budget => {}
            Event::Ebreak => break,
            other => panic!("{}: {other:?} at {:#x}", program.name, cpu.pc()),
        }
    }
    (cpu, start.elapsed().as_secs_f64())
}

fn main() {
    // `cargo bench` passes `--bench`; `cargo test` runs this once, briefly.
    let full = std::env::args().any(|arg| arg == "--bench");
    for program in programs() {
        let iterations = if full { program.iterations } else { 10 };
        let (plain, plain_secs) = time(&program, iterations, None);
        let mut cache = DecodeCache::new();
        let (cached, cached_secs) = time(&program, iterations, Some(&mut cache));
        assert_eq!(cached, plain, "{}", program.name);
        if !full {
            continue;
        }
        let rate = |secs: f64| plain.instret() as f64 / secs / 1e6;
        println!(
            "{}: {} instructions; run {:.0} M/s, run_cached {:.0} M/s, {:.2}x",
            program.name,
            plain.instret(),
            rate(plain_secs),
            rate(cached_secs),
            plain_secs / cached_secs,
        );
    }
}

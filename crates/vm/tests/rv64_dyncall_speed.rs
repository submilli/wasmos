//! How fast RV64 code runs through a gate, interpreter and kernel included (`docs/arch.md`
//! §8.4, §8.8). Not a check: it prints instructions per second, for the record in
//! `docs/arch-plan.md` (M4-12). Run it in a release build:
//!
//! ```sh
//! cargo test --release -p wasmos-vm --test rv64_dyncall_speed -- --ignored --nocapture
//! ```

#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing)]

mod rv64_dyncall;
mod support;

use std::time::Instant;

use rv64_dyncall::asm::{addi, i_type, j_type};
use rv64_dyncall::{A0, A1, A2, Code, Guest, RA, RET, SP, T0, T1, V, add, bne, ld, sd};
use support::{decode_i64s, run_wasm};

const T2: u8 = 7;
const S0: u8 = 8;

/// The code, its entry, how many instructions it runs per iteration, and the iterations.
struct Program {
    name: &'static str,
    code: Code,
    entry: u64,
    per_iteration: u64,
    iterations: i64,
}

fn programs() -> [Program; 2] {
    let mut count = Code::default();
    // a1 = 0; do { a1++; } while (--a0); return a1;
    let entry = count.func(&[addi(A1, 0, 0), addi(A1, A1, 1), addi(A0, A0, -1), bne(A0, 0, -8), add(A0, A1, 0), RET]);
    let count = Program { name: "count (3-instruction loop)", code: count, entry, per_iteration: 3, iterations: 30_000_000 };

    let mut checksum = Code::default();
    // s0 = some 64 bytes of code; a2 = 0; do { a2 = sum(a2) } while (--a0); return a2;
    // `sum` adds the 64 bytes at s0 to a2 one at a time, with `lbu`.
    let entry = checksum.func(&[
        addi(SP, SP, -16),
        sd(RA, SP, 8),
        u32::from(S0) << 7 | 0x17, // auipc s0, 0
        addi(A2, 0, 0),
        j_type(RA, 28), // jal ra, sum
        addi(A0, A0, -1),
        bne(A0, 0, -8),
        ld(RA, SP, 8),
        addi(SP, SP, 16),
        add(A0, A2, 0),
        RET,
        // sum:
        addi(T0, S0, 0),
        addi(T1, S0, 64),
        i_type(0x03, 4, T2, T0, 0), // lbu t2, 0(t0)
        add(A2, A2, T2),
        addi(T0, T0, 1),
        bne(T0, T1, -12),
        RET,
    ]);
    let checksum = Program {
        name: "checksum (call, 64-byte loop, return)",
        code: checksum,
        entry,
        per_iteration: 262,
        iterations: 400_000,
    };
    [count, checksum]
}

/// Seconds to run the guest calling `program` with `iterations`, and what the call returned.
fn timed(program: &Program, iterations: i64) -> (f64, i64) {
    let mut guest = Guest::new(&program.code);
    guest.call("j_j", &[V::I64(iterations)], program.entry);
    let wasm = guest.finish();
    let start = Instant::now();
    let out = run_wasm(&wasm, &["/bin/test"], &[], b"");
    let secs = start.elapsed().as_secs_f64();
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
    let got = decode_i64s(&out.stdout);
    (secs, got.first().copied().unwrap_or_else(|| panic!("no result")))
}

#[test]
#[ignore = "a measurement, not a check: run it in a release build"]
fn rv64_code_through_a_gate_instructions_per_second() {
    for program in programs() {
        // A run of one iteration is what starting the guest costs; it is taken off.
        let (base, _) = timed(&program, 1);
        let (secs, result) = timed(&program, program.iterations);
        if program.per_iteration == 3 {
            assert_eq!(result, program.iterations, "{}", program.name);
        }
        let instructions = program.per_iteration as f64 * program.iterations as f64;
        let rate = instructions / (secs - base).max(1e-9) / 1e6;
        println!("{}: {instructions:.0} instructions in {:.3} s, {rate:.0} M/s", program.name, secs - base);
    }
}

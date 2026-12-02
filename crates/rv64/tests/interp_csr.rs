//! The counter CSRs: `rdcycle`, `rdtime` and `rdinstret` read `Bus::time`, and nothing writes
//! them (`docs/abi.md` §12.5).

// A failed step in a test should stop it with a message; addresses are computed freely.
#![allow(clippy::panic, clippy::arithmetic_side_effects)]

mod common;

use common::{machine, A0, A1};
use wasmos_rv64::{run, Event, Fault};

const CYCLE: u32 = 0xc00;
const TIME: u32 = 0xc01;
const INSTRET: u32 = 0xc02;
const FCSR: u32 = 0x003;

/// `csrr{w,s,c}` (`funct3` 1..3) and their immediate forms (5..7): `csr`, `rs1` (or the
/// immediate), `rd`.
fn csr(funct3: u32, csr: u32, rs1: u8, rd: u8) -> u32 {
    (csr << 20) | (u32::from(rs1) << 15) | (funct3 << 12) | (u32::from(rd) << 7) | 0x73
}

fn run_one(word: u32, now: u64) -> (Event, u64) {
    let (mut cpu, mut ram) = machine(&word.to_le_bytes());
    ram.now = now;
    cpu.set_x(A1, 5);
    let event = run(&mut cpu, &mut ram, 1);
    (event, cpu.x(A0))
}

#[test]
fn each_counter_reads_the_clock() {
    for counter in [CYCLE, TIME, INSTRET] {
        // `rdtime a0` is `csrrs a0, time, zero`; `csrrc` and the immediate forms with a zero
        // source read as well.
        for funct3 in [2, 3, 6, 7] {
            let (event, a0) = run_one(csr(funct3, counter, 0, A0), 123_456_789);
            assert_eq!((event, a0), (Event::Budget, 123_456_789), "csr {counter:#x} funct3 {funct3}");
        }
    }
}

#[test]
fn a_counter_cannot_be_written() {
    for counter in [CYCLE, TIME, INSTRET] {
        // `csrrw` writes even with `rd` zero; `csrrs` and `csrrc` with a source register
        // other than `x0`, and their immediate forms with a non-zero immediate.
        for (funct3, rs1) in [(1, 0), (1, A1), (2, A1), (3, A1), (5, 0), (6, 3), (7, 3)] {
            let (event, _) = run_one(csr(funct3, counter, rs1, A0), 1);
            assert_eq!(event, Event::Fault(Fault::Illegal), "csr {counter:#x} funct3 {funct3} rs1 {rs1}");
        }
    }
}

#[test]
fn other_csrs_are_still_illegal() {
    let (event, _) = run_one(csr(2, FCSR, 0, A0), 1);
    assert_eq!(event, Event::Fault(Fault::Illegal));
}

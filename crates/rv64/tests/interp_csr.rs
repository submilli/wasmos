//! The CSRs: the counters `rdcycle`, `rdtime` and `rdinstret` read `Bus::time`, and nothing
//! writes them (`docs/abi.md` §12.5); `fflags`, `frm` and `fcsr` are fields of one register
//! that holds what is written to it. Every other CSR is an illegal instruction.

// A failed step in a test should stop it with a message; addresses are computed freely.
#![allow(clippy::panic, clippy::arithmetic_side_effects)]

mod common;

use common::{csr, machine, words, A0, A1, A2};
use wasmos_rv64::{run, Event, Fault};

const CYCLE: u32 = 0xc00;
const TIME: u32 = 0xc01;
const INSTRET: u32 = 0xc02;
const FFLAGS: u32 = 0x001;
const FRM: u32 = 0x002;
const FCSR: u32 = 0x003;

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
fn other_csrs_are_illegal() {
    // `mstatus`, `sstatus`, `satp`, `ustatus`, `seed` and the high counters of RV32.
    for number in [0x300, 0x100, 0x180, 0x000, 0x015, 0xc80, 0xc81, 0x004] {
        for funct3 in [1, 2] {
            let (event, _) = run_one(csr(funct3, number, 0, A0), 1);
            assert_eq!(event, Event::Fault(Fault::Illegal), "csr {number:#x} funct3 {funct3}");
        }
    }
    // `vl`, `vtype` and `vlenb` can be read and not written.
    for number in [0xc20, 0xc21, 0xc22] {
        let (event, _) = run_one(csr(1, number, A1, A0), 1);
        assert_eq!(event, Event::Fault(Fault::Illegal), "csrrw {number:#x}");
        let (event, _) = run_one(csr(2, number, 0, A0), 1);
        assert_eq!(event, Event::Budget, "csrr {number:#x}");
    }
}

/// Runs `program` to its end and returns `fcsr` and `a0`.
fn fp_csr(program: &[u32], fcsr: u32, a1: u64) -> (u32, u64) {
    let (mut cpu, mut ram) = machine(&words(program));
    cpu.set_fcsr(fcsr);
    cpu.set_x(A1, a1);
    let steps = program.len() as u64;
    assert_eq!(run(&mut cpu, &mut ram, steps), Event::Budget);
    assert_eq!(cpu.instret(), steps);
    (cpu.fcsr(), cpu.x(A0))
}

#[test]
fn the_floating_point_csrs_are_fields_of_fcsr() {
    // Reads: `fflags` is bits 0..5, `frm` bits 5..8, `fcsr` both.
    assert_eq!(fp_csr(&[csr(2, FFLAGS, 0, A0)], 0b101_10011, 0), (0b101_10011, 0b10011));
    assert_eq!(fp_csr(&[csr(2, FRM, 0, A0)], 0b101_10011, 0), (0b101_10011, 0b101));
    assert_eq!(fp_csr(&[csr(2, FCSR, 0, A0)], 0b101_10011, 0), (0b101_10011, 0b101_10011));

    // `csrrw` returns the old field and writes the new one, keeping the other field; bits of
    // the source beyond the field are dropped.
    assert_eq!(fp_csr(&[csr(1, FRM, A1, A0)], 0b010_00101, 0xfff3), (0b011_00101, 0b010));
    assert_eq!(fp_csr(&[csr(1, FFLAGS, A1, A0)], 0b010_00101, 0xffea), (0b010_01010, 0b00101));
    assert_eq!(fp_csr(&[csr(1, FCSR, A1, A0)], 0b010_00101, 0x1234), (0x34, 0b010_00101));

    // Set and clear bits, from a register and from an immediate.
    assert_eq!(fp_csr(&[csr(2, FFLAGS, A1, A0)], 0b001_00001, 0b10000), (0b001_10001, 1));
    assert_eq!(fp_csr(&[csr(3, FCSR, A1, A0)], 0xff, 0x0f), (0xf0, 0xff));
    assert_eq!(fp_csr(&[csr(5, FRM, 4, A0)], 0b111_00000, 0), (0b100_00000, 0b111));
    assert_eq!(fp_csr(&[csr(6, FFLAGS, 2, A0)], 0, 0), (2, 0));
    assert_eq!(fp_csr(&[csr(7, FCSR, 0x1f, A0)], 0xff, 0), (0xe0, 0xff));

    // `fsrm`/`frrm` in sequence, `rd` zero writes and returns nothing.
    let program = [csr(1, FRM, A1, 0), csr(2, FRM, 0, A2), csr(2, FCSR, 0, A0)];
    assert_eq!(fp_csr(&program, 0x1f, 3), (0x7f, 0x7f));
}

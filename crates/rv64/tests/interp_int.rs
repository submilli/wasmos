//! RV64I and M arithmetic, one instruction at a time: `a0 = a1 op a2` or `a0 = a1 op imm`.

// A failed step in a test should stop it with a message; the encoders shift and add freely.
#![allow(clippy::panic, clippy::arithmetic_side_effects)]

mod common;

use common::{i_type, r_type, result_of, u_type, A0, A1, A2, BASE};

const MIN: u64 = 1 << 63;
const MAX: u64 = u64::MAX;
/// What a 32-bit result with its top bit set looks like in a register.
const NEG32: u64 = 0xffff_ffff_0000_0000;

fn reg(opcode: u32, f3: u32, f7: u32) -> u32 {
    r_type(opcode, f3, f7, A0, A1, A2)
}

fn imm(opcode: u32, f3: u32, value: i32) -> u32 {
    i_type(opcode, f3, A0, A1, value)
}

fn check(name: &str, word: u32, cases: &[(u64, u64, u64)]) {
    for &(a, b, want) in cases {
        let got = result_of(word, a, b);
        assert_eq!(got, want, "{name} {a:#x}, {b:#x}: got {got:#x}, want {want:#x}");
    }
}

#[test]
fn the_assembler_agrees_with_encodings_from_a_real_one() {
    assert_eq!(common::addi(A0, A1, -1), 0xfff5_8513);
    assert_eq!(common::sd(common::RA, common::SP, 8), 0x0011_3423);
    assert_eq!(common::beq(A0, A1, -4), 0xfeb5_0ee3);
    assert_eq!(common::jal(common::RA, 2048), 0x0010_00ef);
    assert_eq!(common::lui(A0, 0xfffff), 0xffff_f537);
    assert_eq!(i_type(0x13, 5, A0, A0, 0x400 | 63), 0x43f5_5513); // srai a0, a0, 63
    assert_eq!(common::mul(A0, A1, A2), 0x02c5_8533);
}

#[test]
fn register_arithmetic_and_logic() {
    check("add", reg(0x33, 0, 0), &[(MAX, 1, 0), (2, 3, 5)]);
    check("sub", reg(0x33, 0, 0x20), &[(0, 1, MAX), (5, 3, 2)]);
    check("xor", reg(0x33, 4, 0), &[(0xff00, 0x0ff0, 0xf0f0)]);
    check("or", reg(0x33, 6, 0), &[(0xff00, 0x0ff0, 0xfff0)]);
    check("and", reg(0x33, 7, 0), &[(0xff00, 0x0ff0, 0x0f00)]);
    check("slt", reg(0x33, 2, 0), &[(MAX, 1, 1), (1, MAX, 0), (3, 3, 0)]);
    check("sltu", reg(0x33, 3, 0), &[(MAX, 1, 0), (1, MAX, 1), (3, 3, 0)]);
}

#[test]
fn shifts_take_their_amount_modulo_the_width() {
    check("sll", reg(0x33, 1, 0), &[(1, 3, 8), (1, 64 + 3, 8), (1, 63, MIN)]);
    check("srl", reg(0x33, 5, 0), &[(MIN, 63, 1), (MAX, 64 + 60, 0xf)]);
    check("sra", reg(0x33, 5, 0x20), &[(MIN, 63, MAX), (MIN, 64 + 4, 0xf800_0000_0000_0000), (16, 2, 4)]);
    check("sllw", reg(0x3b, 1, 0), &[(1, 31, NEG32 | 0x8000_0000), (1, 32, 1), (0xffff_ffff_0000_0001, 4, 16)]);
    check("srlw", reg(0x3b, 5, 0), &[(NEG32 | 0x8000_0000, 31, 1), (0x1234_5678_8000_0000, 0, NEG32 | 0x8000_0000)]);
    check("sraw", reg(0x3b, 5, 0x20), &[(0x8000_0000, 31, MAX), (0x1_4000_0000, 30, 1), (0x8000_0000, 32, NEG32 | 0x8000_0000)]);
}

#[test]
fn thirty_two_bit_forms_ignore_the_upper_half_and_sign_extend() {
    check("addw", reg(0x3b, 0, 0), &[(0x7fff_ffff, 1, NEG32 | 0x8000_0000), (MAX, 1, 0), (0x1_0000_0000, 5, 5)]);
    check("subw", reg(0x3b, 0, 0x20), &[(0, 1, MAX), (0x8000_0000, 1, 0x7fff_ffff)]);
    check("mulw", reg(0x3b, 0, 1), &[(0x1_0000_ffff, 0x1_0000_ffff, NEG32 | 0xfffe_0001), (3, 5, 15)]);
}

#[test]
fn multiplication_keeps_either_half_of_the_product() {
    check("mul", reg(0x33, 0, 1), &[(MAX, MAX, 1), (0x1_0000_0001, 0x1_0000_0001, 0x2_0000_0001)]);
    check("mulh", reg(0x33, 1, 1), &[(MAX, MAX, 0), (MIN, MIN, 1 << 62), (MIN, 2, MAX), (MAX, 1, MAX)]);
    check("mulhsu", reg(0x33, 2, 1), &[(MAX, MAX, MAX), (2, MIN, 1), (MIN, MAX, MIN)]);
    check("mulhu", reg(0x33, 3, 1), &[(MAX, MAX, MAX - 1), (MIN, 2, 1), (1, MAX, 0)]);
}

#[test]
fn division_never_traps() {
    let minus = |n: u64| n.wrapping_neg();
    check("div", reg(0x33, 4, 1), &[(7, 0, MAX), (MIN, MAX, MIN), (minus(7), 2, minus(3)), (20, 6, 3)]);
    check("divu", reg(0x33, 5, 1), &[(7, 0, MAX), (MAX, 2, MAX >> 1), (20, 6, 3)]);
    check("rem", reg(0x33, 6, 1), &[(7, 0, 7), (MIN, MAX, 0), (minus(7), 2, MAX), (7, minus(2), 1)]);
    check("remu", reg(0x33, 7, 1), &[(7, 0, 7), (MAX, 16, 15)]);

    let min32 = 0x8000_0000_u64;
    check(
        "divw",
        reg(0x3b, 4, 1),
        &[(7, 0, MAX), (min32, 0xffff_ffff, NEG32 | min32), (0xffff_fff9, 2, minus(3)), (0xdead_0000_0000_0014, 6, 3)],
    );
    check("divuw", reg(0x3b, 5, 1), &[(7, 0, MAX), (0xffff_ffff, 2, 0x7fff_ffff), (min32, 1, NEG32 | min32)]);
    check("remw", reg(0x3b, 6, 1), &[(7, 0, 7), (min32, 0, NEG32 | min32), (min32, 0xffff_ffff, 0), (0xffff_fff9, 2, MAX)]);
    check("remuw", reg(0x3b, 7, 1), &[(min32 | 1, 0, NEG32 | min32 | 1), (0xffff_ffff, 16, 15)]);
}

#[test]
fn immediates_are_sign_extended() {
    check("addi", imm(0x13, 0, -1), &[(0, 0, MAX), (10, 0, 9)]);
    check("slti", imm(0x13, 2, -1), &[(MAX - 1, 0, 1), (0, 0, 0)]);
    // The immediate is sign-extended and then compared unsigned: `sltiu rd, rs, -1` is "not
    // all ones".
    check("sltiu -1", imm(0x13, 3, -1), &[(5, 0, 1), (MAX, 0, 0)]);
    check("sltiu 1", imm(0x13, 3, 1), &[(0, 0, 1), (1, 0, 0)]);
    check("xori", imm(0x13, 4, -1), &[(0xf0, 0, !0xf0)]);
    check("ori", imm(0x13, 6, 0x7ff), &[(0x1000, 0, 0x17ff)]);
    check("andi", imm(0x13, 7, -16), &[(0xff, 0, 0xf0)]);
    check("addiw", imm(0x1b, 0, 1), &[(0x7fff_ffff, 0, NEG32 | 0x8000_0000)]);
    check("sext.w", imm(0x1b, 0, 0), &[(0x1_8000_0000, 0, NEG32 | 0x8000_0000), (0xf_0000_0001, 0, 1)]);
}

#[test]
fn immediate_shifts() {
    check("slli", imm(0x13, 1, 63), &[(1, 0, MIN)]);
    check("srli", imm(0x13, 5, 63), &[(MIN, 0, 1)]);
    check("srai", imm(0x13, 5, 0x400 | 63), &[(MIN, 0, MAX)]);
    check("srai", imm(0x13, 5, 0x400 | 4), &[(0xf000_0000_0000_0000, 0, 0xff00_0000_0000_0000)]);
    check("slliw", imm(0x1b, 1, 31), &[(1, 0, NEG32 | 0x8000_0000)]);
    check("srliw", imm(0x1b, 5, 31), &[(0x8000_0000, 0, 1)]);
    check("sraiw", imm(0x1b, 5, 0x400 | 31), &[(0x8000_0000, 0, MAX)]);
}

#[test]
fn upper_immediates() {
    assert_eq!(result_of(u_type(0x37, A0, 0x12345), 0, 0), 0x1234_5000);
    assert_eq!(result_of(u_type(0x37, A0, 0x80000), 0, 0), NEG32 | 0x8000_0000);
    assert_eq!(result_of(u_type(0x17, A0, 1), 0, 0), BASE + 0x1000);
    assert_eq!(result_of(u_type(0x17, A0, 0xfffff), 0, 0), BASE - 0x1000);
}

#[test]
fn x0_reads_as_zero_and_ignores_writes() {
    // addi x0, a1, 5 then add a0, x0, a1
    let program = common::words(&[common::addi(0, A1, 5), common::add(A0, 0, A1)]);
    let (mut cpu, mut ram) = common::machine(&program);
    cpu.set_x(A1, 7);
    cpu.set_x(0, 99);
    assert_eq!(wasmos_rv64::run(&mut cpu, &mut ram, 2), wasmos_rv64::Event::Budget);
    assert_eq!((cpu.x(0), cpu.x(A0)), (0, 7));
}

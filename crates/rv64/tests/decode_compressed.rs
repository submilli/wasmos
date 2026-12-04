//! Every 16-bit encoding against the RISC-V specification (unprivileged ISA, chapter "C"
//! Standard Extension, RV64 only).
//!
//! The reference below is written from the specification's tables and not from the decoder:
//! for each encoding it gives the 32-bit instruction the compressed one expands to, or says it
//! is reserved. A compressed instruction must then decode to what its expansion decodes to,
//! and a reserved one to `Op::Illegal`. HINTs are not reserved: each expands to an instruction
//! that writes `x0` or leaves its register as it was, which is how the specification defines
//! them, and `hints_change_nothing_but_pc` checks that they run that way.
//!
//! Zc* (Zcb, Zcmp, Zcmt, ...) reuse some of the reserved encodings; RV64GC has none of them.

// A failed step in a test should stop it with a message; bit fields are computed freely.
#![allow(clippy::panic, clippy::arithmetic_side_effects)]

mod common;

use common::{machine, BASE};
use wasmos_rv64::decode::{decode, Inst, Op, Shape};
use wasmos_rv64::{run, Event};

/// What the specification says a 16-bit encoding is.
#[derive(Debug)]
enum Spec {
    /// The 32-bit instruction it expands to.
    Expands(u32),
    /// A HINT: it expands to this instruction, which changes no state.
    Hint(u32),
    Reserved,
}

/// Bits `hi..=lo` of `c`.
fn f(c: u32, hi: u32, lo: u32) -> u32 {
    (c >> lo) & ((1 << (hi - lo + 1)) - 1)
}

fn sext(v: u32, bits: u32) -> i32 {
    ((v << (32 - bits)) as i32) >> (32 - bits)
}

fn i_type(imm: i32, rs1: u32, f3: u32, rd: u32, opcode: u32) -> u32 {
    ((imm as u32 & 0xfff) << 20) | rs1 << 15 | f3 << 12 | rd << 7 | opcode
}

fn s_type(imm: u32, rs2: u32, rs1: u32, f3: u32, opcode: u32) -> u32 {
    (imm >> 5) << 25 | rs2 << 20 | rs1 << 15 | f3 << 12 | (imm & 31) << 7 | opcode
}

fn r_type(f7: u32, rs2: u32, rs1: u32, f3: u32, rd: u32, opcode: u32) -> u32 {
    f7 << 25 | rs2 << 20 | rs1 << 15 | f3 << 12 | rd << 7 | opcode
}

fn b_type(offset: i32, rs2: u32, rs1: u32, f3: u32) -> u32 {
    let o = offset as u32;
    f(o, 12, 12) << 31 | f(o, 10, 5) << 25 | rs2 << 20 | rs1 << 15 | f3 << 12 | f(o, 4, 1) << 8 | f(o, 11, 11) << 7 | 0x63
}

fn jal(rd: u32, offset: i32) -> u32 {
    let o = offset as u32;
    f(o, 20, 20) << 31 | f(o, 10, 1) << 21 | f(o, 11, 11) << 20 | f(o, 19, 12) << 12 | rd << 7 | 0x6f
}

const LOAD: u32 = 0x03;
const LOAD_FP: u32 = 0x07;
const STORE: u32 = 0x23;
const STORE_FP: u32 = 0x27;
const OP_IMM: u32 = 0x13;
const OP_IMM_32: u32 = 0x1b;
const OP: u32 = 0x33;
const OP_32: u32 = 0x3b;
const SP: u32 = 2;

/// The specification's table, quadrant by quadrant.
#[rustfmt::skip]
fn spec(c: u32) -> Spec {
    use Spec::*;
    let (op, funct3) = (c & 3, f(c, 15, 13));
    let rd = f(c, 11, 7);
    let rs2 = f(c, 6, 2);
    let rdp = 8 + f(c, 4, 2);
    let rs1p = 8 + f(c, 9, 7);
    let imm6 = sext(f(c, 12, 12) << 5 | f(c, 6, 2), 6);
    let shamt = (f(c, 12, 12) << 5 | f(c, 6, 2)) as i32;
    // uimm[5:3] in 12:10 and uimm[7:6] in 6:5: c.ld, c.sd, c.fld, c.fsd.
    let uimm_d = f(c, 12, 10) << 3 | f(c, 6, 5) << 6;
    // uimm[5:3] in 12:10, uimm[2] in 6, uimm[6] in 5: c.lw, c.sw.
    let uimm_w = f(c, 12, 10) << 3 | f(c, 6, 6) << 2 | f(c, 5, 5) << 6;
    // uimm[5] in 12, uimm[4:3|8:6] in 6:2: c.ldsp, c.fldsp.
    let uimm_ldsp = f(c, 12, 12) << 5 | f(c, 6, 5) << 3 | f(c, 4, 2) << 6;
    // uimm[5:3|8:6] in 12:7: c.sdsp, c.fsdsp.
    let uimm_sdsp = f(c, 12, 10) << 3 | f(c, 9, 7) << 6;
    let hint_if = |hint: bool, w: u32| if hint { Hint(w) } else { Expands(w) };
    match (op, funct3) {
        // C.ADDI4SPN: nzuimm[5:4|9:6|2|3]. nzuimm = 0 is reserved, and so is all-zero.
        (0, 0) => {
            let nzuimm = f(c, 12, 11) << 4 | f(c, 10, 7) << 6 | f(c, 6, 6) << 2 | f(c, 5, 5) << 3;
            if nzuimm == 0 { Reserved } else { Expands(i_type(nzuimm as i32, SP, 0, rdp, OP_IMM)) }
        }
        (0, 1) => Expands(i_type(uimm_d as i32, rs1p, 3, rdp, LOAD_FP)), // C.FLD
        (0, 2) => Expands(i_type(uimm_w as i32, rs1p, 2, rdp, LOAD)),    // C.LW
        (0, 3) => Expands(i_type(uimm_d as i32, rs1p, 3, rdp, LOAD)),    // C.LD
        (0, 4) => Reserved,
        (0, 5) => Expands(s_type(uimm_d, rdp, rs1p, 3, STORE_FP)),       // C.FSD
        (0, 6) => Expands(s_type(uimm_w, rdp, rs1p, 2, STORE)),          // C.SW
        (0, 7) => Expands(s_type(uimm_d, rdp, rs1p, 3, STORE)),          // C.SD
        // C.NOP (rd = 0, imm = 0), C.ADDI; rd = 0 with imm != 0 and imm = 0 with rd != 0 are HINTs.
        (1, 0) => hint_if((rd == 0) != (imm6 == 0), i_type(imm6, rd, 0, rd, OP_IMM)),
        // C.ADDIW: rd = 0 is reserved; imm = 0 is `sext.w`.
        (1, 1) => if rd == 0 { Reserved } else { Expands(i_type(imm6, rd, 0, rd, OP_IMM_32)) },
        // C.LI: rd = 0 is a HINT.
        (1, 2) => hint_if(rd == 0, i_type(imm6, 0, 0, rd, OP_IMM)),
        // C.ADDI16SP: nzimm[9] in 12, nzimm[4|6|8:7|5] in 6:2; nzimm = 0 is reserved.
        (1, 3) if rd == 2 => {
            let raw = f(c, 12, 12) << 9 | f(c, 6, 6) << 4 | f(c, 5, 5) << 6 | f(c, 4, 3) << 7 | f(c, 2, 2) << 5;
            if raw == 0 { Reserved } else { Expands(i_type(sext(raw, 10), SP, 0, SP, OP_IMM)) }
        }
        // C.LUI: nzimm[17] in 12, nzimm[16:12] in 6:2; nzimm = 0 is reserved, rd = 0 a HINT.
        (1, 3) => {
            let raw = f(c, 12, 12) << 17 | f(c, 6, 2) << 12;
            let upper = (sext(raw, 18) as u32) & 0xffff_f000;
            if raw == 0 { Reserved } else { hint_if(rd == 0, upper | rd << 7 | 0x37) }
        }
        (1, 4) => match (f(c, 11, 10), f(c, 12, 12), f(c, 6, 5)) {
            // C.SRLI, C.SRAI: shamt = 0 is a HINT on RV64.
            (0, _, _) => hint_if(shamt == 0, i_type(shamt, rs1p, 5, rs1p, OP_IMM)),
            (1, _, _) => hint_if(shamt == 0, i_type(0x400 | shamt, rs1p, 5, rs1p, OP_IMM)),
            (2, _, _) => Expands(i_type(imm6, rs1p, 7, rs1p, OP_IMM)), // C.ANDI
            (_, 0, 0) => Expands(r_type(0x20, rdp, rs1p, 0, rs1p, OP)), // C.SUB
            (_, 0, 1) => Expands(r_type(0, rdp, rs1p, 4, rs1p, OP)),    // C.XOR
            (_, 0, 2) => Expands(r_type(0, rdp, rs1p, 6, rs1p, OP)),    // C.OR
            (_, 0, 3) => Expands(r_type(0, rdp, rs1p, 7, rs1p, OP)),    // C.AND
            (_, 1, 0) => Expands(r_type(0x20, rdp, rs1p, 0, rs1p, OP_32)), // C.SUBW
            (_, 1, 1) => Expands(r_type(0, rdp, rs1p, 0, rs1p, OP_32)),    // C.ADDW
            _ => Reserved,
        },
        // C.J: offset[11|4|9:8|10|6|7|3:1|5].
        (1, 5) => {
            let raw = f(c, 12, 12) << 11 | f(c, 11, 11) << 4 | f(c, 10, 9) << 8 | f(c, 8, 8) << 10
                | f(c, 7, 7) << 6 | f(c, 6, 6) << 7 | f(c, 5, 3) << 1 | f(c, 2, 2) << 5;
            Expands(jal(0, sext(raw, 12)))
        }
        // C.BEQZ, C.BNEZ: offset[8|4:3] in 12:10, offset[7:6|2:1|5] in 6:2.
        (1, 6) | (1, 7) => {
            let raw = f(c, 12, 12) << 8 | f(c, 11, 10) << 3 | f(c, 6, 5) << 6 | f(c, 4, 3) << 1 | f(c, 2, 2) << 5;
            Expands(b_type(sext(raw, 9), 0, rs1p, funct3 - 6))
        }
        // C.SLLI: rd = 0 or shamt = 0 is a HINT.
        (2, 0) => hint_if(rd == 0 || shamt == 0, i_type(shamt, rd, 1, rd, OP_IMM)),
        (2, 1) => Expands(i_type(uimm_ldsp as i32, SP, 3, rd, LOAD_FP)), // C.FLDSP
        // C.LWSP: uimm[5] in 12, uimm[4:2|7:6] in 6:2; rd = 0 is reserved.
        (2, 2) => {
            let uimm = f(c, 12, 12) << 5 | f(c, 6, 4) << 2 | f(c, 3, 2) << 6;
            if rd == 0 { Reserved } else { Expands(i_type(uimm as i32, SP, 2, rd, LOAD)) }
        }
        (2, 3) => if rd == 0 { Reserved } else { Expands(i_type(uimm_ldsp as i32, SP, 3, rd, LOAD)) }, // C.LDSP
        (2, 4) => match (f(c, 12, 12), rd, rs2) {
            (0, 0, 0) => Reserved,                                         // C.JR with rs1 = 0
            (0, _, 0) => Expands(i_type(0, rd, 0, 0, 0x67)),               // C.JR
            (0, _, _) => hint_if(rd == 0, r_type(0, rs2, 0, 0, rd, OP)),   // C.MV
            (_, 0, 0) => Expands(0x0010_0073),                             // C.EBREAK
            (_, _, 0) => Expands(i_type(0, rd, 0, 1, 0x67)),               // C.JALR
            _ => hint_if(rd == 0, r_type(0, rs2, rd, 0, rd, OP)),          // C.ADD
        },
        (2, 5) => Expands(s_type(uimm_sdsp, rs2, SP, 3, STORE_FP)), // C.FSDSP
        // C.SWSP: uimm[5:2|7:6] in 12:7.
        (2, 6) => Expands(s_type(f(c, 12, 9) << 2 | f(c, 8, 7) << 6, rs2, SP, 2, STORE)),
        (2, 7) => Expands(s_type(uimm_sdsp, rs2, SP, 3, STORE)), // C.SDSP
        _ => Reserved,
    }
}

/// The fields of `inst` that mean something for its operation: a 32-bit decode leaves the bits
/// of an immediate in register fields the instruction does not use, and the rounding mode
/// field of an instruction that does not round.
fn meaning(inst: &Inst) -> (Op, bool, i64, [u8; 3]) {
    let (rd, rs1, rs2) = match inst.shape() {
        Shape::None | Shape::Ecall => (0, 0, 0),
        Shape::Rd | Shape::Frd => (inst.rd, 0, 0),
        Shape::Rs1 | Shape::Frs1 => (0, inst.rs1, 0),
        Shape::RdRs1 | Shape::FrdRs1 | Shape::FrdFrs1 | Shape::RdFrs1 => (inst.rd, inst.rs1, 0),
        Shape::Rs1Rs2 | Shape::Rs1Frs2 => (0, inst.rs1, inst.rs2),
        Shape::RdRs1Rs2 | Shape::FrdFrs1Frs2 | Shape::RdFrs1Frs2 | Shape::FrdFrs1Frs2Frs3 => {
            (inst.rd, inst.rs1, inst.rs2)
        }
    };
    (inst.op, inst.dbl, inst.imm, [rd, rs1, rs2])
}

fn decode16(c: u32) -> Inst {
    decode(&(c as u16).to_le_bytes()).unwrap_or_else(|| panic!("{c:#06x}: two bytes are not enough"))
}

fn decode32(w: u32) -> Inst {
    decode(&w.to_le_bytes()).unwrap_or_else(|| panic!("{w:#010x}: four bytes are not enough"))
}

fn compressed() -> impl Iterator<Item = u32> {
    (0..=u32::from(u16::MAX)).filter(|c| c & 3 != 3)
}

#[test]
fn every_16_bit_encoding_decodes_as_the_specification_expands_it() {
    let (mut expanded, mut reserved) = (0, 0);
    for c in compressed() {
        let inst = decode16(c);
        assert_eq!(inst.len, 2, "{c:#06x}");
        match spec(c) {
            Spec::Expands(w) | Spec::Hint(w) => {
                let full = decode32(w);
                assert_ne!(full.op, Op::Illegal, "{c:#06x}: the reference expanded it to {w:#010x}, which is illegal");
                assert_eq!(meaning(&inst), meaning(&full), "{c:#06x} expands to {w:#010x}");
                expanded += 1;
            }
            Spec::Reserved => {
                assert_eq!(inst.op, Op::Illegal, "{c:#06x} is reserved, decoded as {inst:?}");
                reserved += 1;
            }
        }
    }
    // Counted from the table: the reserved encodings are 0x0000 and the other 7 of C.ADDI4SPN
    // with nzuimm = 0 (8), quadrant 0 funct3 = 100 (2048), C.ADDIW, C.LWSP and C.LDSP with
    // rd = 0 (3 * 64), C.ADDI16SP and C.LUI with a zero immediate (1 + 31), the two unused
    // C.SUBW / C.ADDW slots (2 * 8 * 8), and C.JR with rs1 = 0 (1).
    assert_eq!(reserved, 8 + 2048 + 3 * 64 + 1 + 31 + 128 + 1);
    assert_eq!(expanded + reserved, 3 * 16384);
}

#[test]
fn hints_change_nothing_but_pc() {
    let hints: Vec<u32> = compressed().filter(|&c| matches!(spec(c), Spec::Hint(_))).collect();
    // The specification's table of HINTs: C.ADDI with rd = 0 or imm = 0 (63 + 31), C.LI with
    // rd = 0 (64), C.LUI with rd = 0 (63), C.SRLI and C.SRAI with shamt = 0 (2 * 8), C.SLLI
    // with rd = 0 or shamt = 0 (64 + 31), C.MV and C.ADD with rd = 0 (2 * 31).
    assert_eq!(hints.len(), 94 + 64 + 63 + 16 + 95 + 62);
    for c in hints {
        let (mut cpu, mut ram) = machine(&(c as u16).to_le_bytes());
        for r in 1..32 {
            cpu.set_x(r, 0x0123_4567_89ab_cdef_u64.rotate_left(u32::from(r)));
        }
        let before = cpu.clone();
        assert_eq!(run(&mut cpu, &mut ram, 1), Event::Budget, "{c:#06x}");
        assert_eq!(cpu.pc(), BASE + 2, "{c:#06x}");
        for r in 0..32 {
            assert_eq!(cpu.x(r), before.x(r), "{c:#06x} changed x{r}");
        }
    }
}

#[test]
fn reserved_encodings_stop_as_illegal_instructions() {
    for c in compressed().filter(|&c| matches!(spec(c), Spec::Reserved)) {
        let (mut cpu, mut ram) = machine(&(c as u16).to_le_bytes());
        let before = cpu.clone();
        assert_eq!(run(&mut cpu, &mut ram, 1), Event::Fault(wasmos_rv64::Fault::Illegal), "{c:#06x}");
        assert_eq!(cpu, before, "{c:#06x}");
    }
}

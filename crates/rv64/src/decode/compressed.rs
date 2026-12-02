//! The 16-bit (C extension) encodings, each decoded to the base instruction it abbreviates.
//!
//! A reserved encoding is [`Op::Illegal`]. A HINT decodes to the instruction it expands to,
//! which writes `x0` or leaves its register as it was, so it runs as a no-op. Every encoding
//! is checked against the specification's table in `tests/decode_compressed.rs`.

use super::{sext, Inst, Op};

pub(super) fn decode16(c: u16) -> Inst {
    use Op::*;
    let c = u32::from(c);
    let ill = Inst::illegal(2);
    let mk = |op: Op, rd: u32, rs1: u32, rs2: u32, imm: i64| Inst {
        op,
        rd: rd as u8,
        rs1: rs1 as u8,
        rs2: rs2 as u8,
        rs3: 0,
        imm,
        rm: 7,
        dbl: false,
        len: 2,
    };
    let bit = |n: u32| (c >> n) & 1;
    // Bits `hi..=lo` of the instruction.
    let bits = |hi: u32, lo: u32| (c >> lo) & (u32::MAX >> 31_u32.saturating_sub(hi.saturating_sub(lo)));
    // The three-bit register fields name `x8`..`x15`.
    let rdp = 8 | bits(4, 2);
    let rs1p = 8 | bits(9, 7);
    let rd = bits(11, 7);
    let rs2 = bits(6, 2);
    let imm6 = sext(bit(12) << 5 | bits(6, 2), 6);
    let shamt = i64::from(bit(12) << 5 | bits(6, 2));
    match (c & 3, c >> 13) {
        (0, 0) => {
            let imm = bits(10, 7) << 6 | bits(12, 11) << 4 | bit(5) << 3 | bit(6) << 2;
            if imm == 0 { ill } else { mk(Addi, rdp, 2, 0, i64::from(imm)) }
        }
        (0, 1) => Inst { dbl: true, ..mk(Fl, rdp, rs1p, 0, i64::from(bits(12, 10) << 3 | bits(6, 5) << 6)) },
        (0, 2) => mk(Lw, rdp, rs1p, 0, i64::from(bits(12, 10) << 3 | bit(6) << 2 | bit(5) << 6)),
        (0, 3) => mk(Ld, rdp, rs1p, 0, i64::from(bits(12, 10) << 3 | bits(6, 5) << 6)),
        (0, 5) => Inst { dbl: true, ..mk(Fs, 0, rs1p, rdp, i64::from(bits(12, 10) << 3 | bits(6, 5) << 6)) },
        (0, 6) => mk(Sw, 0, rs1p, rdp, i64::from(bits(12, 10) << 3 | bit(6) << 2 | bit(5) << 6)),
        (0, 7) => mk(Sd, 0, rs1p, rdp, i64::from(bits(12, 10) << 3 | bits(6, 5) << 6)),
        (1, 0) => mk(Addi, rd, rd, 0, imm6),
        (1, 1) if rd != 0 => mk(Addiw, rd, rd, 0, imm6),
        (1, 2) => mk(Addi, rd, 0, 0, imm6),
        (1, 3) if rd == 2 => {
            let imm = sext(bit(12) << 9 | bits(4, 3) << 7 | bit(5) << 6 | bit(2) << 5 | bit(6) << 4, 10);
            if imm == 0 { ill } else { mk(Addi, 2, 2, 0, imm) }
        }
        (1, 3) => {
            let imm = sext(bit(12) << 17 | bits(6, 2) << 12, 18);
            if imm == 0 { ill } else { mk(Lui, rd, 0, 0, imm) }
        }
        (1, 4) => match bits(11, 10) {
            0 => mk(Srli, rs1p, rs1p, 0, shamt),
            1 => mk(Srai, rs1p, rs1p, 0, shamt),
            2 => mk(Andi, rs1p, rs1p, 0, imm6),
            _ => {
                let op = match (bit(12), bits(6, 5)) {
                    (0, 0) => Sub,
                    (0, 1) => Xor,
                    (0, 2) => Or,
                    (0, 3) => And,
                    (1, 0) => Subw,
                    (1, 1) => Addw,
                    _ => return ill,
                };
                mk(op, rs1p, rs1p, rdp, 0)
            }
        },
        (1, 5) => {
            let imm = sext(
                bit(12) << 11 | bit(11) << 4 | bits(10, 9) << 8 | bit(8) << 10 | bit(7) << 6 | bit(6) << 7
                    | bits(5, 3) << 1 | bit(2) << 5,
                12,
            );
            mk(Jal, 0, 0, 0, imm)
        }
        (1, 6) | (1, 7) => {
            let imm = sext(bit(12) << 8 | bits(11, 10) << 3 | bits(6, 5) << 6 | bits(4, 3) << 1 | bit(2) << 5, 9);
            mk(if c >> 13 == 6 { Beq } else { Bne }, 0, rs1p, 0, imm)
        }
        (2, 0) => mk(Slli, rd, rd, 0, shamt),
        (2, 1) => Inst { dbl: true, ..mk(Fl, rd, 2, 0, i64::from(bit(12) << 5 | bits(6, 5) << 3 | bits(4, 2) << 6)) },
        (2, 2) if rd != 0 => mk(Lw, rd, 2, 0, i64::from(bit(12) << 5 | bits(6, 4) << 2 | bits(3, 2) << 6)),
        (2, 3) if rd != 0 => mk(Ld, rd, 2, 0, i64::from(bit(12) << 5 | bits(6, 5) << 3 | bits(4, 2) << 6)),
        (2, 4) => match (bit(12), rd, rs2) {
            (0, 0, 0) => ill,
            (0, _, 0) => mk(Jalr, 0, rd, 0, 0),
            (0, _, _) => mk(Add, rd, 0, rs2, 0),
            (_, 0, 0) => mk(Ebreak, 0, 0, 0, 0),
            (_, _, 0) => mk(Jalr, 1, rd, 0, 0),
            _ => mk(Add, rd, rd, rs2, 0),
        },
        (2, 5) => Inst { dbl: true, ..mk(Fs, 0, 2, rs2, i64::from(bits(12, 10) << 3 | bits(9, 7) << 6)) },
        (2, 6) => mk(Sw, 0, 2, rs2, i64::from(bits(12, 9) << 2 | bits(8, 7) << 6)),
        (2, 7) => mk(Sd, 0, 2, rs2, i64::from(bits(12, 10) << 3 | bits(9, 7) << 6)),
        _ => ill,
    }
}

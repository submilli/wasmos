//! The 32-bit encodings.

use super::{sext, vector, Inst, Op};

pub(super) fn decode32(w: u32) -> Inst {
    let opcode = w & 0x7f;
    let rd = ((w >> 7) & 31) as u8;
    let f3 = (w >> 12) & 7;
    let rs1 = ((w >> 15) & 31) as u8;
    let rs2 = ((w >> 20) & 31) as u8;
    let f7 = w >> 25;
    let imm_i = i64::from((w as i32) >> 20);
    let imm_s = i64::from(((w as i32) >> 25) << 5) | i64::from((w >> 7) & 31);
    let imm_b = sext(
        ((w >> 31) & 1) << 12 | ((w >> 7) & 1) << 11 | ((w >> 25) & 0x3f) << 5 | ((w >> 8) & 0xf) << 1,
        13,
    );
    let imm_u = i64::from((w & 0xffff_f000) as i32);
    let imm_j = sext(
        ((w >> 31) & 1) << 20 | ((w >> 12) & 0xff) << 12 | ((w >> 20) & 1) << 11 | ((w >> 21) & 0x3ff) << 1,
        21,
    );
    let mk = |op: Op, imm: i64| Inst { op, rd, rs1, rs2, rs3: 0, imm, rm: f3 as u8, dbl: false, len: 4 };
    let ill = Inst::illegal(4);
    use Op::*;
    match opcode {
        0x37 => mk(Lui, imm_u),
        0x17 => mk(Auipc, imm_u),
        0x6f => mk(Jal, imm_j),
        0x67 if f3 == 0 => mk(Jalr, imm_i),
        0x63 => match f3 {
            0 => mk(Beq, imm_b),
            1 => mk(Bne, imm_b),
            4 => mk(Blt, imm_b),
            5 => mk(Bge, imm_b),
            6 => mk(Bltu, imm_b),
            7 => mk(Bgeu, imm_b),
            _ => ill,
        },
        0x03 => match f3 {
            0 => mk(Lb, imm_i),
            1 => mk(Lh, imm_i),
            2 => mk(Lw, imm_i),
            3 => mk(Ld, imm_i),
            4 => mk(Lbu, imm_i),
            5 => mk(Lhu, imm_i),
            6 => mk(Lwu, imm_i),
            _ => ill,
        },
        0x23 => match f3 {
            0 => mk(Sb, imm_s),
            1 => mk(Sh, imm_s),
            2 => mk(Sw, imm_s),
            3 => mk(Sd, imm_s),
            _ => ill,
        },
        0x13 => {
            let shamt = i64::from((w >> 20) & 0x3f);
            let top12 = w >> 20;
            match (f3, w >> 26) {
                (0, _) => mk(Addi, imm_i),
                (2, _) => mk(Slti, imm_i),
                (3, _) => mk(Sltiu, imm_i),
                (4, _) => mk(Xori, imm_i),
                (6, _) => mk(Ori, imm_i),
                (7, _) => mk(Andi, imm_i),
                (1, 0) => mk(Slli, shamt),
                (1, 0x0a) => mk(Bseti, shamt),
                (1, 0x12) => mk(Bclri, shamt),
                (1, 0x1a) => mk(Binvi, shamt),
                (1, 0x18) => match top12 {
                    0x600 => mk(Clz, 0),
                    0x601 => mk(Ctz, 0),
                    0x602 => mk(Cpop, 0),
                    0x604 => mk(SextB, 0),
                    0x605 => mk(SextH, 0),
                    _ => ill,
                },
                (5, 0) => mk(Srli, shamt),
                (5, 0x10) => mk(Srai, shamt),
                (5, 0x12) => mk(Bexti, shamt),
                (5, 0x18) => mk(Rori, shamt),
                (5, _) if top12 == 0x287 => mk(OrcB, 0),
                (5, _) if top12 == 0x6b8 => mk(Rev8, 0),
                _ => ill,
            }
        }
        0x1b => {
            let shamt = i64::from(rs2);
            let shamt6 = i64::from((w >> 20) & 0x3f);
            match (f3, f7) {
                (0, _) => mk(Addiw, imm_i),
                (1, 0) => mk(Slliw, shamt),
                (1, _) if (w >> 26) == 0x02 => mk(SlliUw, shamt6),
                (1, 0x30) => match rs2 {
                    0 => mk(Clzw, 0),
                    1 => mk(Ctzw, 0),
                    2 => mk(Cpopw, 0),
                    _ => ill,
                },
                (5, 0) => mk(Srliw, shamt),
                (5, 0x20) => mk(Sraiw, shamt),
                (5, 0x30) => mk(Roriw, shamt),
                _ => ill,
            }
        }
        0x33 => {
            let op = match (f7, f3) {
                (0, 0) => Add,
                (0, 1) => Sll,
                (0, 2) => Slt,
                (0, 3) => Sltu,
                (0, 4) => Xor,
                (0, 5) => Srl,
                (0, 6) => Or,
                (0, 7) => And,
                (0x05, 4) => Min,
                (0x05, 5) => Minu,
                (0x05, 6) => Max,
                (0x05, 7) => Maxu,
                (0x10, 2) => Sh1Add,
                (0x10, 4) => Sh2Add,
                (0x10, 6) => Sh3Add,
                (0x14, 1) => Bset,
                (0x20, 0) => Sub,
                (0x20, 4) => Xnor,
                (0x20, 5) => Sra,
                (0x20, 6) => Orn,
                (0x20, 7) => Andn,
                (0x24, 1) => Bclr,
                (0x24, 5) => Bext,
                (0x30, 1) => Rol,
                (0x30, 5) => Ror,
                (0x34, 1) => Binv,
                (1, 0) => Mul,
                (1, 1) => Mulh,
                (1, 2) => Mulhsu,
                (1, 3) => Mulhu,
                (1, 4) => Div,
                (1, 5) => Divu,
                (1, 6) => Rem,
                (1, 7) => Remu,
                _ => return ill,
            };
            mk(op, 0)
        }
        0x3b => {
            let op = match (f7, f3) {
                (0, 0) => Addw,
                (0, 1) => Sllw,
                (0, 5) => Srlw,
                (0x04, 0) => AddUw,
                (0x04, 4) if rs2 == 0 => ZextH,
                (0x10, 2) => Sh1AddUw,
                (0x10, 4) => Sh2AddUw,
                (0x10, 6) => Sh3AddUw,
                (0x20, 0) => Subw,
                (0x20, 5) => Sraw,
                (0x30, 1) => Rolw,
                (0x30, 5) => Rorw,
                (1, 0) => Mulw,
                (1, 4) => Divw,
                (1, 5) => Divuw,
                (1, 6) => Remw,
                (1, 7) => Remuw,
                _ => return ill,
            };
            mk(op, 0)
        }
        0x0f => match f3 {
            0 => mk(Fence, 0),
            1 => mk(FenceI, 0),
            _ => ill,
        },
        0x73 => {
            let csr = i64::from(w >> 20);
            match f3 {
                0 if w == 0x0000_0073 => mk(Ecall, 0),
                0 if w == 0x0010_0073 => mk(Ebreak, 0),
                1 => mk(Csrrw, csr),
                2 => mk(Csrrs, csr),
                3 => mk(Csrrc, csr),
                5 => mk(Csrrwi, csr),
                6 => mk(Csrrsi, csr),
                7 => mk(Csrrci, csr),
                _ => ill,
            }
        }
        0x2f => {
            let dbl = match f3 {
                2 => false,
                3 => true,
                _ => return ill,
            };
            let op = match w >> 27 {
                0x02 if rs2 == 0 => Lr,
                0x03 => Sc,
                0x01 => AmoSwap,
                0x00 => AmoAdd,
                0x04 => AmoXor,
                0x0c => AmoAnd,
                0x08 => AmoOr,
                0x10 => AmoMin,
                0x14 => AmoMax,
                0x18 => AmoMinu,
                0x1c => AmoMaxu,
                _ => return ill,
            };
            Inst { dbl, ..mk(op, 0) }
        }
        0x07 => match f3 {
            2 => mk(Fl, imm_i),
            3 => Inst { dbl: true, ..mk(Fl, imm_i) },
            _ => vector_mem(w, Vload, mk),
        },
        0x27 => match f3 {
            2 => mk(Fs, imm_s),
            3 => Inst { dbl: true, ..mk(Fs, imm_s) },
            _ => vector_mem(w, Vstore, mk),
        },
        0x57 => decode_op_v(w, f3, mk),
        0x43 | 0x47 | 0x4b | 0x4f => {
            let dbl = match (w >> 25) & 3 {
                0 => false,
                1 => true,
                _ => return ill,
            };
            let op = match opcode {
                0x43 => Fmadd,
                0x47 => Fmsub,
                0x4b => Fnmsub,
                _ => Fnmadd,
            };
            Inst { dbl, rs3: (w >> 27) as u8, ..mk(op, 0) }
        }
        0x53 => decode_op_fp(f7, f3, rs2, mk(Illegal, 0)),
        _ => ill,
    }
}

fn decode_op_fp(f7: u32, f3: u32, rs2: u8, base: Inst) -> Inst {
    use Op::*;
    let dbl = match f7 & 3 {
        0 => false,
        1 => true,
        _ => return Inst::illegal(4),
    };
    let op = match (f7 >> 2, f3, rs2) {
        (0x00, _, _) => Fadd,
        (0x01, _, _) => Fsub,
        (0x02, _, _) => Fmul,
        (0x03, _, _) => Fdiv,
        (0x0b, _, 0) => Fsqrt,
        (0x04, 0, _) => Fsgnj,
        (0x04, 1, _) => Fsgnjn,
        (0x04, 2, _) => Fsgnjx,
        (0x05, 0, _) => Fmin,
        (0x05, 1, _) => Fmax,
        // fcvt.s.d has rs2 = 1 (source is double), fcvt.d.s has rs2 = 0.
        (0x08, _, 1) if !dbl => FcvtFloat,
        (0x08, _, 0) if dbl => FcvtFloat,
        (0x14, 0, _) => Fle,
        (0x14, 1, _) => Flt,
        (0x14, 2, _) => Feq,
        (0x18, _, 0..=3) => FcvtToInt,
        (0x1a, _, 0..=3) => FcvtFromInt,
        (0x1c, 0, 0) => FmvToInt,
        (0x1c, 1, 0) => Fclass,
        (0x1e, 0, 0) => FmvFromInt,
        _ => return Inst::illegal(4),
    };
    Inst { op, dbl, ..base }
}

/// A vector load or store keeps its whole word in `imm`; the vector unit takes it apart.
fn vector_mem(w: u32, op: Op, mk: impl Fn(Op, i64) -> Inst) -> Inst {
    match vector::mem(w) {
        Some(_) => mk(op, i64::from(w)),
        None => Inst::illegal(4),
    }
}

/// OP-V. The word is kept in `imm`; `Op` says only which scalar registers it uses.
fn decode_op_v(w: u32, f3: u32, mk: impl Fn(Op, i64) -> Inst) -> Inst {
    use vector::{Src, VOp};
    use Op::*;
    let word = i64::from(w);
    if f3 == 7 {
        return match vector::vset(w) {
            Some(vector::Vset::Vli { .. }) => mk(Vsetvli, word),
            Some(vector::Vset::Vivli { .. }) => mk(Vsetivli, word),
            Some(vector::Vset::Vl) => mk(Vsetvl, word),
            None => Inst::illegal(4),
        };
    }
    let Some(arith) = vector::arith(w) else { return Inst::illegal(4) };
    let op = match (arith.op, arith.src) {
        (VOp::MvXS | VOp::Cpop | VOp::First, _) => VtoX,
        (VOp::FmvFS, _) => VtoF,
        (_, Src::X) => Vx,
        (_, Src::F) => Vf,
        (_, Src::V | Src::I) => Vv,
    };
    mk(op, word)
}

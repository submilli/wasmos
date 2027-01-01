//! Branches, exception-generating instructions and system instructions.

use super::sysreg::{self, SysReg};
use super::{bits, or_zr, sext, Inst, Op, LR};

pub(super) fn decode(word: u32) -> Inst {
    let ill = Inst::illegal(word);
    let rt = or_zr(bits(word, 0, 5));
    if bits(word, 26, 5) == 0b00101 {
        let op = if bits(word, 31, 1) == 1 { Op::Bl } else { Op::B };
        return Inst { imm: sext(bits(word, 0, 26), 26).wrapping_shl(2), ..Inst::new(op, word) };
    }
    let imm19 = sext(bits(word, 5, 19), 19).wrapping_shl(2);
    match bits(word, 25, 6) {
        0b011010 => {
            let op = if bits(word, 24, 1) == 1 { Op::Cbnz } else { Op::Cbz };
            return Inst { rd: rt, imm: imm19, ..Inst::new(op, word) };
        }
        0b011011 => {
            let op = if bits(word, 24, 1) == 1 { Op::Tbnz } else { Op::Tbz };
            let bit = (bits(word, 31, 1) << 5) | bits(word, 19, 5);
            let imm = sext(bits(word, 5, 14), 14).wrapping_shl(2);
            return Inst { rd: rt, imm, amount: bit as u8, sf: true, ..Inst::new(op, word) };
        }
        _ => {}
    }
    match bits(word, 24, 8) {
        0b0101_0100 if bits(word, 4, 1) == 0 => {
            Inst { imm: imm19, cond: bits(word, 0, 4) as u8, ..Inst::new(Op::Bcond, word) }
        }
        0b1101_0100 => {
            let imm = i64::from(bits(word, 5, 16));
            match (bits(word, 21, 3), bits(word, 0, 5)) {
                (0b000, 0b00001) => Inst { imm, ..Inst::new(Op::Svc, word) },
                (0b001, 0b00000) => Inst { imm, ..Inst::new(Op::Brk, word) },
                _ => ill,
            }
        }
        0b1101_0101 if bits(word, 22, 2) == 0 => system(word),
        0b1101_0110 | 0b1101_0111 => register_branch(word),
        _ => ill,
    }
}

/// `br`, `blr` and `ret`, with the pointer-authentication forms. No pointer is ever signed
/// here, so authenticating one changes nothing and those forms are the plain ones.
fn register_branch(word: u32) -> Inst {
    let ill = Inst::illegal(word);
    if bits(word, 16, 5) != 0b11111 {
        return ill;
    }
    let (opc, op3, op4) = (bits(word, 21, 4), bits(word, 10, 6), bits(word, 0, 5));
    let rn = or_zr(bits(word, 5, 5));
    let plain = op3 == 0 && op4 == 0;
    // `braaz`, `blraaz`, `retaa` and their `b` keys: the modifier field is all ones.
    let zero_modifier = (op3 == 0b000010 || op3 == 0b000011) && op4 == 0b11111;
    // `braa`, `blraa`: the modifier is a register, which is not read.
    let with_modifier = op3 == 0b000010 || op3 == 0b000011;
    let op = match opc {
        0b0000 if plain || zero_modifier => Op::Br,
        0b0001 if plain || zero_modifier => Op::Blr,
        0b0010 if plain => Op::Ret,
        0b0010 if zero_modifier && rn == 31 => return Inst { rn: LR, ..Inst::new(Op::Ret, word) },
        0b1000 if with_modifier => Op::Br,
        0b1001 if with_modifier => Op::Blr,
        _ => return ill,
    };
    Inst { rn, ..Inst::new(op, word) }
}

fn system(word: u32) -> Inst {
    let ill = Inst::illegal(word);
    let (l, op0, op1) = (bits(word, 21, 1), bits(word, 19, 2), bits(word, 16, 3));
    let (crn, crm, op2) = (bits(word, 12, 4), bits(word, 8, 4), bits(word, 5, 3));
    let rt = or_zr(bits(word, 0, 5));
    match (l, op0) {
        // Hints, of which every one is a `nop` here: `yield`, `wfe`, `bti`, and the ones that
        // sign and authenticate the link register (`paciasp`, `autiasp`, `xpaclri`).
        (0, 0b00) if op1 == 0b011 && crn == 0b0010 && rt == 31 => Inst::new(Op::Nop, word),
        (0, 0b00) if op1 == 0b011 && crn == 0b0011 && rt == 31 => match op2 {
            0b010 => Inst::new(Op::Clrex, word),
            0b100 => Inst::new(Op::Dsb, word),
            0b101 => Inst::new(Op::Dmb, word),
            // `isb`, and `sb`, which has one encoding: there is no instruction pipeline to flush.
            0b110 => Inst::new(Op::Nop, word),
            0b111 if crm == 0 => Inst::new(Op::Nop, word),
            _ => ill,
        },
        (0, 0b01) if op1 == 0b011 && crn == 0b0111 => match (crm, op2) {
            (0b0100, 0b001) => Inst { rd: rt, ..Inst::new(Op::DcZva, word) },
            (0b0101, 0b001) => Inst { rd: rt, ..Inst::new(Op::IcIvau, word) },
            // `dc cvac`, `dc cvau`, `dc cvap`, `dc cvadp`, `dc civac`: there is no data cache.
            (0b1010..=0b1110, 0b001) => Inst::new(Op::Nop, word),
            _ => ill,
        },
        (_, 0b10 | 0b11) => {
            let register = i64::from(bits(word, 5, 15));
            let state = [SysReg::NZCV, SysReg::FPCR, SysReg::FPSR, SysReg::TPIDR_EL0].contains(&register);
            let readable = state || sysreg::is_counter(register) || sysreg::constant(register).is_some();
            match l {
                1 if readable => Inst { rd: rt, imm: register, ..Inst::new(Op::Mrs, word) },
                0 if state => Inst { rd: rt, imm: register, ..Inst::new(Op::Msr, word) },
                _ => ill,
            }
        }
        _ => ill,
    }
}

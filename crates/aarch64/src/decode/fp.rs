//! Scalar floating point, and the dispatch of everything else in its encoding group to the
//! SIMD unit.

use super::{bits, or_zr, Inst, Mode, Op, Rounding};

/// The precision a `ptype` field names, as `Inst::size`: 2 for single, 3 for double, 1 for
/// half. `None` for the reserved value.
const fn precision(ptype: u32) -> Option<u8> {
    match ptype {
        0 => Some(2),
        1 => Some(3),
        3 => Some(1),
        _ => None,
    }
}

/// The bits of the constant an 8-bit floating-point immediate stands for (`VFPExpandImm`).
#[must_use]
pub fn expand_imm(imm8: u32, double: bool) -> u64 {
    let sign = u64::from(bits(imm8, 7, 1));
    let b6 = u64::from(bits(imm8, 6, 1));
    let low = u64::from(bits(imm8, 0, 6));
    if double {
        let exponent = ((b6 ^ 1) << 10) | (if b6 == 1 { 0xff << 2 } else { 0 }) | (low >> 4);
        (sign << 63) | (exponent << 52) | ((low & 0xf) << 48)
    } else {
        let exponent = ((b6 ^ 1) << 7) | (if b6 == 1 { 0x1f << 2 } else { 0 }) | (low >> 4);
        (sign << 31) | (exponent << 23) | ((low & 0xf) << 19)
    }
}

pub(super) fn decode(word: u32) -> Inst {
    // Scalar floating point is `x0x1 111x`; the rest of the group is Advanced SIMD.
    let scalar = bits(word, 30, 1) == 0 && bits(word, 28, 1) == 1 && bits(word, 25, 3) == 0b111;
    let inst = if scalar { scalar_fp(word) } else { None };
    inst.unwrap_or_else(|| simd(word))
}

/// An Advanced SIMD instruction, classified by the general registers it uses.
fn simd(word: u32) -> Inst {
    let Some(operands) = crate::simd::operands(word) else { return Inst::illegal(word) };
    let (rd, rn) = (bits(word, 0, 5) as u8, bits(word, 5, 5) as u8);
    match operands.general {
        crate::simd::General::None => Inst::new(Op::SimdV, word),
        crate::simd::General::Reads => Inst { rn: or_zr(u32::from(rn)), ..Inst::new(Op::SimdFromX, word) },
        crate::simd::General::Writes => Inst { rd: or_zr(u32::from(rd)), ..Inst::new(Op::SimdToX, word) },
    }
}

fn scalar_fp(word: u32) -> Option<Inst> {
    if bits(word, 31, 1) != 0 && bits(word, 24, 1) == 1 {
        return None;
    }
    let size = precision(bits(word, 22, 2));
    let (rd, rn, rm) = (bits(word, 0, 5) as u8, bits(word, 5, 5) as u8, bits(word, 16, 5) as u8);
    if bits(word, 24, 1) == 1 {
        // Three sources: `rd = ±ra ± rn * rm`.
        let size = size.filter(|&size| size >= 2 && bits(word, 29, 1) == 0)?;
        let op = match (bits(word, 21, 1), bits(word, 15, 1)) {
            (0, 0) => Op::Fmadd,
            (0, _) => Op::Fmsub,
            (_, 0) => Op::Fnmadd,
            _ => Op::Fnmsub,
        };
        return Some(Inst { rd, rn, rm, ra: bits(word, 10, 5) as u8, size, ..Inst::new(op, word) });
    }
    if bits(word, 29, 1) != 0 {
        return None;
    }
    if bits(word, 21, 1) == 0 {
        return fixed_point(word);
    }
    if bits(word, 10, 6) == 0 {
        return integer(word);
    }
    if bits(word, 31, 1) != 0 {
        return None;
    }
    let cond = bits(word, 12, 4) as u8;
    match bits(word, 10, 2) {
        0b01 => {
            let size = size.filter(|&size| size >= 2)?;
            let flags = bits(word, 0, 4) as u8;
            Some(Inst { rn, rm, cond, flags, size, ..Inst::new(Op::Fccmp, word) })
        }
        0b10 => {
            let size = size.filter(|&size| size >= 2)?;
            let op = match bits(word, 12, 4) {
                0 => Op::Fmul,
                1 => Op::Fdiv,
                2 => Op::Fadd,
                3 => Op::Fsub,
                4 => Op::Fmax,
                5 => Op::Fmin,
                6 => Op::Fmaxnm,
                7 => Op::Fminnm,
                8 => Op::Fnmul,
                _ => return None,
            };
            Some(Inst { rd, rn, rm, size, ..Inst::new(op, word) })
        }
        0b11 => {
            let size = size.filter(|&size| size >= 2)?;
            Some(Inst { rd, rn, rm, cond, size, ..Inst::new(Op::Fcsel, word) })
        }
        _ => unary_compare_immediate(word),
    }
}

/// Bits 11..10 are 00: one source, a comparison, or an immediate.
fn unary_compare_immediate(word: u32) -> Option<Inst> {
    let ptype = bits(word, 22, 2);
    let size = precision(ptype);
    let (rd, rn, rm) = (bits(word, 0, 5) as u8, bits(word, 5, 5) as u8, bits(word, 16, 5) as u8);
    if bits(word, 12, 1) == 1 {
        // An immediate: bits 9..5 are zero.
        let size = size.filter(|&size| size >= 2 && bits(word, 5, 5) == 0)?;
        let value = expand_imm(bits(word, 13, 8), size == 3);
        return Some(Inst { rd, imm: value.cast_signed(), size, ..Inst::new(Op::FmovImm, word) });
    }
    if bits(word, 13, 1) == 1 {
        // A comparison, with a register or with zero. The signalling forms (`fcmpe`) differ
        // only in the exceptions they raise, and none is raised here.
        let size = size.filter(|&size| size >= 2 && bits(word, 14, 2) == 0 && bits(word, 0, 3) == 0)?;
        let mode = if bits(word, 3, 1) == 1 { Mode::Imm } else { Mode::Shifted };
        return Some(Inst { rn, rm, mode, size, ..Inst::new(Op::Fcmp, word) });
    }
    if bits(word, 14, 1) != 1 {
        return None;
    }
    // One source.
    let opcode = bits(word, 15, 6);
    let double_or_single = size.filter(|&size| size >= 2);
    let (op, size, flags) = match opcode {
        0b000000 => (Op::Fmov, double_or_single?, 0),
        0b000001 => (Op::Fabs, double_or_single?, 0),
        0b000010 => (Op::Fneg, double_or_single?, 0),
        0b000011 => (Op::Fsqrt, double_or_single?, 0),
        // `fcvt`: the opcode names the destination, which differs from the source.
        0b000100 | 0b000101 | 0b000111 => {
            let to = match opcode {
                0b000100 => 2,
                0b000101 => 3,
                _ => 1,
            };
            (Op::Fcvt, size.filter(|&from| from != to)?, to)
        }
        0b001000 => (Op::Frint, double_or_single?, Rounding::Nearest as u8),
        0b001001 => (Op::Frint, double_or_single?, Rounding::Up as u8),
        0b001010 => (Op::Frint, double_or_single?, Rounding::Down as u8),
        0b001011 => (Op::Frint, double_or_single?, Rounding::Zero as u8),
        0b001100 => (Op::Frint, double_or_single?, Rounding::Away as u8),
        // `frintx` raises Inexact, which is not kept; `frinti` does not.
        0b001110 | 0b001111 => (Op::Frint, double_or_single?, Rounding::Current as u8),
        _ => return None,
    };
    Some(Inst { rd, rn, size, flags, ..Inst::new(op, word) })
}

/// Conversions between floating point and integer, and `fmov` between the register files.
fn integer(word: u32) -> Option<Inst> {
    let sf = bits(word, 31, 1) == 1;
    let ptype = bits(word, 22, 2);
    let (rmode, opcode) = (bits(word, 19, 2), bits(word, 16, 3));
    let (rd, rn) = (bits(word, 0, 5), bits(word, 5, 5));
    // `fmov` between a general register and a float register of the same width, or the
    // upper half of a vector.
    if opcode >= 6 {
        let (size, flags) = match (sf, ptype, rmode) {
            (false, 0, 0) => (2, 0),
            (true, 1, 0) => (3, 0),
            (true, 2, 1) => (3, 1),
            _ => return None,
        };
        return Some(if opcode == 6 {
            Inst { rd: or_zr(rd), rn: rn as u8, size, flags, sf, ..Inst::new(Op::FmovToInt, word) }
        } else {
            Inst { rd: rd as u8, rn: or_zr(rn), size, flags, sf, ..Inst::new(Op::FmovFromInt, word) }
        });
    }
    let size = precision(ptype).filter(|&size| size >= 2)?;
    let to_int = |op: Op, rounding: Rounding| {
        Some(Inst { rd: or_zr(rd), rn: rn as u8, size, flags: rounding as u8, sf, ..Inst::new(op, word) })
    };
    match (rmode, opcode) {
        (0, 0) => to_int(Op::Fcvts, Rounding::Nearest),
        (0, 1) => to_int(Op::Fcvtu, Rounding::Nearest),
        (0, 2) => Some(Inst { rd: rd as u8, rn: or_zr(rn), size, sf, ..Inst::new(Op::Scvtf, word) }),
        (0, 3) => Some(Inst { rd: rd as u8, rn: or_zr(rn), size, sf, ..Inst::new(Op::Ucvtf, word) }),
        (0, 4) => to_int(Op::Fcvts, Rounding::Away),
        (0, 5) => to_int(Op::Fcvtu, Rounding::Away),
        (1, 0) => to_int(Op::Fcvts, Rounding::Up),
        (1, 1) => to_int(Op::Fcvtu, Rounding::Up),
        (2, 0) => to_int(Op::Fcvts, Rounding::Down),
        (2, 1) => to_int(Op::Fcvtu, Rounding::Down),
        (3, 0) => to_int(Op::Fcvts, Rounding::Zero),
        (3, 1) => to_int(Op::Fcvtu, Rounding::Zero),
        _ => None,
    }
}

/// Conversions between floating point and fixed point: `scale` is 64 less the fraction bits.
fn fixed_point(word: u32) -> Option<Inst> {
    let sf = bits(word, 31, 1) == 1;
    let size = precision(bits(word, 22, 2)).filter(|&size| size >= 2)?;
    let scale = bits(word, 10, 6);
    if !sf && scale < 32 {
        return None;
    }
    let amount = 64_u32.saturating_sub(scale) as u8;
    let (rd, rn) = (bits(word, 0, 5), bits(word, 5, 5));
    let from_int = |op: Op| Inst { rd: rd as u8, rn: or_zr(rn), size, amount, sf, ..Inst::new(op, word) };
    let to_int = |op: Op| {
        Inst { rd: or_zr(rd), rn: rn as u8, size, amount, flags: Rounding::Zero as u8, sf, ..Inst::new(op, word) }
    };
    match (bits(word, 19, 2), bits(word, 16, 3)) {
        (0, 2) => Some(from_int(Op::Scvtf)),
        (0, 3) => Some(from_int(Op::Ucvtf)),
        (3, 0) => Some(to_int(Op::Fcvts)),
        (3, 1) => Some(to_int(Op::Fcvtu)),
        _ => None,
    }
}

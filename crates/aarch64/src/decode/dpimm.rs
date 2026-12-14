//! Data processing with an immediate operand.

use super::{bits, or_sp, or_zr, sext, Inst, Op};

/// The value a logical immediate encodes (`DecodeBitMasks`), for a register of 32 or 64
/// bits. `None` for an encoding that is reserved.
pub(crate) fn bit_mask(n: u32, imms: u32, immr: u32, sf: bool) -> Option<u64> {
    if n == 1 && !sf {
        return None;
    }
    // The element size is given by the highest set bit of `N:NOT(imms)`.
    let pattern = (n << 6) | (!imms & 0x3f);
    let len = 31_u32.checked_sub(pattern.leading_zeros())?;
    if len == 0 {
        return None;
    }
    let size = 1_u32.wrapping_shl(len);
    let levels = size.wrapping_sub(1);
    let (s, r) = (imms & levels, immr & levels);
    if s == levels {
        return None;
    }
    let ones = u64::MAX.wrapping_shr(63_u32.saturating_sub(s));
    let element_mask = if size == 64 { u64::MAX } else { !u64::MAX.wrapping_shl(size) };
    let rotated = if r == 0 {
        ones
    } else {
        (ones.wrapping_shr(r) | ones.wrapping_shl(size.wrapping_sub(r))) & element_mask
    };
    let mut value = 0_u64;
    let mut at = 0_u32;
    while at < 64 {
        value |= rotated.wrapping_shl(at);
        at = at.wrapping_add(size);
    }
    Some(if sf { value } else { value & 0xffff_ffff })
}

pub(super) fn decode(word: u32) -> Inst {
    let sf = bits(word, 31, 1) == 1;
    let (rd, rn) = (bits(word, 0, 5), bits(word, 5, 5));
    let ill = Inst::illegal(word);
    match bits(word, 23, 3) {
        0b000 | 0b001 => {
            let imm = sext((bits(word, 5, 19) << 2) | bits(word, 29, 2), 21);
            let (op, imm) = if sf { (Op::Adrp, imm.wrapping_shl(12)) } else { (Op::Adr, imm) };
            Inst { rd: or_zr(rd), imm, sf: true, ..Inst::new(op, word) }
        }
        0b010 => {
            let imm = i64::from(bits(word, 10, 12)).wrapping_shl(if bits(word, 22, 1) == 1 { 12 } else { 0 });
            let (op, set_flags) = match bits(word, 29, 2) {
                0 => (Op::Add, false),
                1 => (Op::Adds, true),
                2 => (Op::Sub, false),
                _ => (Op::Subs, true),
            };
            let rd = if set_flags { or_zr(rd) } else { or_sp(rd) };
            Inst { rd, rn: or_sp(rn), imm, ..Inst::new(op, word) }
        }
        0b100 => {
            let Some(mask) = bit_mask(bits(word, 22, 1), bits(word, 10, 6), bits(word, 16, 6), sf) else {
                return ill;
            };
            let (op, rd) = match bits(word, 29, 2) {
                0 => (Op::And, or_sp(rd)),
                1 => (Op::Orr, or_sp(rd)),
                2 => (Op::Eor, or_sp(rd)),
                _ => (Op::Ands, or_zr(rd)),
            };
            Inst { rd, rn: or_zr(rn), imm: mask.cast_signed(), ..Inst::new(op, word) }
        }
        0b101 => {
            let hw = bits(word, 21, 2);
            if !sf && hw >= 2 {
                return ill;
            }
            let shift = hw.wrapping_mul(16);
            let chunk = u64::from(bits(word, 5, 16));
            let placed = chunk.wrapping_shl(shift);
            let width_mask = if sf { u64::MAX } else { 0xffff_ffff };
            match bits(word, 29, 2) {
                0 => Inst { rd: or_zr(rd), imm: (!placed & width_mask).cast_signed(), ..Inst::new(Op::MovImm, word) },
                2 => Inst { rd: or_zr(rd), imm: placed.cast_signed(), ..Inst::new(Op::MovImm, word) },
                3 => Inst { rd: or_zr(rd), imm: chunk.cast_signed(), amount: shift as u8, ..Inst::new(Op::Movk, word) },
                _ => ill,
            }
        }
        0b110 => {
            let (n, immr, imms) = (bits(word, 22, 1), bits(word, 16, 6), bits(word, 10, 6));
            if (n == 1) != sf || (!sf && (immr >= 32 || imms >= 32)) {
                return ill;
            }
            let op = match bits(word, 29, 2) {
                0 => Op::Sbfm,
                1 => Op::Bfm,
                2 => Op::Ubfm,
                _ => return ill,
            };
            Inst { rd: or_zr(rd), rn: or_zr(rn), amount: immr as u8, flags: imms as u8, ..Inst::new(op, word) }
        }
        0b111 => {
            let (n, imms) = (bits(word, 22, 1), bits(word, 10, 6));
            if bits(word, 29, 2) != 0 || bits(word, 21, 1) != 0 || (n == 1) != sf || (!sf && imms >= 32) {
                return ill;
            }
            let rm = or_zr(bits(word, 16, 5));
            Inst { rd: or_zr(rd), rn: or_zr(rn), rm, amount: imms as u8, ..Inst::new(Op::Extr, word) }
        }
        _ => ill,
    }
}

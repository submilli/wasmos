//! The modified immediates: `movi`, `mvni`, `orr` and `bic` with a constant, and `fmov` of
//! a constant to a vector.

use super::lanes::{bit, field};
use super::plan::{ImmOp, Op};

/// The 64 bits the eight bits `abcdefgh` stand for (`AdvSIMDExpandImm`).
fn expand(op: bool, cmode: u32, imm8: u64) -> u64 {
    let twice = |value: u64| value | (value << 32);
    let four_times = |value: u64| twice(value | (value << 16));
    match cmode >> 1 {
        0b000 => twice(imm8),
        0b001 => twice(imm8 << 8),
        0b010 => twice(imm8 << 16),
        0b011 => twice(imm8 << 24),
        0b100 => four_times(imm8),
        0b101 => four_times(imm8 << 8),
        // The bits below the eight are ones.
        0b110 if cmode & 1 == 0 => twice((imm8 << 8) | 0xff),
        0b110 => twice((imm8 << 16) | 0xffff),
        _ => match (cmode & 1 == 1, op) {
            (false, false) => imm8.wrapping_mul(0x0101_0101_0101_0101),
            // Each bit is a byte of ones or of zeros.
            (false, true) => {
                let mut bytes = 0;
                for at in 0..8_u32 {
                    if (imm8 >> at) & 1 == 1 {
                        bytes |= 0xff_u64.wrapping_shl(at.wrapping_mul(8));
                    }
                }
                bytes
            }
            (true, false) => twice(float(imm8, 5, 19)),
            (true, true) => float(imm8, 8, 48),
        },
    }
}

/// A floating-point constant: sign `a`, exponent `NOT(b)` and then `b` repeated `repeat`
/// times and `cd`, fraction `efgh` and zeros. `low` is the bits below `efgh`.
fn float(imm8: u64, repeat: u32, low: u32) -> u64 {
    let (a, b) = (imm8 >> 7, (imm8 >> 6) & 1);
    let run = if b == 1 { 1_u64.wrapping_shl(repeat).wrapping_sub(1) } else { 0 };
    let exponent = ((b ^ 1).wrapping_shl(repeat.wrapping_add(2))) | (run << 2) | ((imm8 >> 4) & 3);
    let above = exponent | a.wrapping_shl(repeat.wrapping_add(3));
    ((above << 4) | (imm8 & 0xf)).wrapping_shl(low)
}

/// `0 Q op 0111100000 abc cmode 0 1 defgh Rd`.
pub(super) fn decode(word: u32) -> Option<Op> {
    let (q, op) = (bit(word, 30), bit(word, 29));
    let cmode = field(word, 12, 4);
    if bit(word, 11) {
        return None;
    }
    let how = match (cmode, op) {
        // 32-bit and 16-bit elements: an odd `cmode` sets or clears the bits instead.
        (0b0000..=0b1011, false) if cmode & 1 == 1 => ImmOp::Orr,
        (0b0000..=0b1011, true) if cmode & 1 == 1 => ImmOp::Bic,
        // `fmov` of doubles has no 64-bit form.
        (0b1111, true) if !q => return None,
        _ => ImmOp::Set,
    };
    let imm8 = u64::from((field(word, 16, 3) << 5) | field(word, 5, 5));
    let mut low = expand(op, cmode, imm8);
    // `mvni`, and `bic`, which clears the constant's bits itself.
    if op && cmode < 0b1110 && how == ImmOp::Set {
        low = !low;
    }
    let value = if q { u128::from(low) | (u128::from(low) << 64) } else { u128::from(low) };
    Some(Op::Imm { value, how, q })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn constant(word: u32) -> Option<u128> {
        match decode(word) {
            Some(Op::Imm { value, .. }) => Some(value),
            _ => None,
        }
    }

    #[test]
    fn constants_expand_as_the_assembler_writes_them() {
        // `movi v0.16b, #0x55`.
        assert_eq!(constant(0x4f02_e6a0), Some(0x5555_5555_5555_5555_5555_5555_5555_5555));
        // `movi v0.2s, #0x12, lsl #8`.
        assert_eq!(constant(0x0f00_2640), Some(0x0000_1200_0000_1200));
        // `mvni v0.4h, #1`.
        assert_eq!(constant(0x2f00_8420), Some(0xfffe_fffe_fffe_fffe));
        // `movi v0.4s, #0xab, msl #16`.
        assert_eq!(constant(0x4f05_d560).map(|value| value as u32), Some(0x00ab_ffff));
        // `movi d0, #0xff00ff00ff00ff00`.
        assert_eq!(constant(0x2f05_e540), Some(0xff00_ff00_ff00_ff00));
        // `fmov v0.2d, #1.0` and `fmov v0.4s, #-2.5`.
        assert_eq!(constant(0x6f03_f600).map(|value| value as u64), Some(1.0_f64.to_bits()));
        assert_eq!(constant(0x4f04_f480).map(|value| value as u32), Some((-2.5_f32).to_bits()));
        // `fmov` of doubles to half a register does not exist.
        assert_eq!(constant(0x2f03_f600), None);
    }
}

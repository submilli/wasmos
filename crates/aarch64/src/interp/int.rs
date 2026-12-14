//! Integer arithmetic that needs more than one operator, and the condition flags.
//!
//! Flags are four bits, N Z C V from bit 3 down, as an instruction's `nzcv` field has them.

use crate::decode::{Extend, Inst, Mode, Op, Shift};

pub(super) const N: u8 = 8;
pub(super) const Z: u8 = 4;
pub(super) const C: u8 = 2;
pub(super) const V: u8 = 1;

/// The low 32 bits when the instruction is a 32-bit one.
pub(super) const fn width(value: u64, sf: bool) -> u64 {
    if sf { value } else { value & 0xffff_ffff }
}

pub(crate) use crate::decode::cond_holds as holds;

/// `a + b + carry` and the flags it sets.
pub(super) const fn add_with_carry(a: u64, b: u64, carry: bool, sf: bool) -> (u64, u8) {
    let (a, b) = (width(a, sf), width(b, sf));
    let (partial, c1) = a.overflowing_add(b);
    let (sum, c2) = partial.overflowing_add(carry as u64);
    let result = width(sum, sf);
    let sign = if sf { 63 } else { 31 };
    let carry_out = if sf { c1 || c2 } else { sum >> 32 != 0 };
    let overflow = ((a ^ result) & (b ^ result)) >> sign & 1 != 0;
    let mut flags = 0;
    if result >> sign & 1 != 0 {
        flags |= N;
    }
    if result == 0 {
        flags |= Z;
    }
    if carry_out {
        flags |= C;
    }
    if overflow {
        flags |= V;
    }
    (result, flags)
}

/// The flags a logical instruction sets: N and Z of the result, C and V clear.
pub(super) const fn logic_flags(result: u64, sf: bool) -> u8 {
    let sign = if sf { 63 } else { 31 };
    let mut flags = 0;
    if result >> sign & 1 != 0 {
        flags |= N;
    }
    if width(result, sf) == 0 {
        flags |= Z;
    }
    flags
}

/// `value` shifted by `amount`, which is less than the width.
pub(super) const fn shift(value: u64, kind: Shift, amount: u32, sf: bool) -> u64 {
    let value = width(value, sf);
    let shifted = match (kind, sf) {
        (Shift::Lsl, _) => value.wrapping_shl(amount),
        (Shift::Lsr, _) => value.wrapping_shr(amount),
        (Shift::Asr, true) => (value as i64).wrapping_shr(amount) as u64,
        (Shift::Asr, false) => (value as u32 as i32).wrapping_shr(amount) as u32 as u64,
        (Shift::Ror, true) => value.rotate_right(amount),
        (Shift::Ror, false) => (value as u32).rotate_right(amount) as u64,
    };
    width(shifted, sf)
}

/// The second operand of an arithmetic or logical instruction, given the value of `rm`.
pub(super) const fn operand(inst: &Inst, rm: u64) -> u64 {
    match inst.mode {
        Mode::Shifted => shift(rm, Shift::of(inst.shift), inst.amount as u32, inst.sf),
        Mode::Extended => width(Extend::of(inst.shift).apply(rm).wrapping_shl(inst.amount as u32), inst.sf),
        Mode::Imm | Mode::Pre | Mode::Post | Mode::Literal => width(inst.imm as u64, inst.sf),
    }
}

const fn low_ones(count: u32) -> u64 {
    if count >= 64 { u64::MAX } else { !u64::MAX.wrapping_shl(count) }
}

/// `sbfm`, `bfm` and `ubfm`: `src` is `rn`, `dst` what `rd` holds.
pub(super) const fn bitfield(op: Op, dst: u64, src: u64, immr: u32, imms: u32, sf: bool) -> u64 {
    let bits: u32 = if sf { 64 } else { 32 };
    // Either a field of `src` moved down to bit 0, or its low bits moved up.
    let (len, field, at) = if imms >= immr {
        let len = imms.wrapping_sub(immr).wrapping_add(1);
        (len, src.wrapping_shr(immr) & low_ones(len), 0)
    } else {
        let len = imms.wrapping_add(1);
        (len, src & low_ones(len), bits.wrapping_sub(immr))
    };
    let placed = field.wrapping_shl(at);
    let result = match op {
        Op::Bfm => (dst & !low_ones(len).wrapping_shl(at)) | placed,
        Op::Sbfm => {
            let unused = 64_u32.saturating_sub(len);
            ((field.wrapping_shl(unused) as i64).wrapping_shr(unused) as u64).wrapping_shl(at)
        }
        _ => placed,
    };
    width(result, sf)
}

pub(super) const fn extr(high: u64, low: u64, lsb: u32, sf: bool) -> u64 {
    if lsb == 0 {
        return width(low, sf);
    }
    let bits: u32 = if sf { 64 } else { 32 };
    let (high, low) = (width(high, sf), width(low, sf));
    width(low.wrapping_shr(lsb) | high.wrapping_shl(bits.wrapping_sub(lsb)), sf)
}

/// Division never traps: by zero it gives zero, and the one signed overflow wraps.
pub(super) const fn udiv(a: u64, b: u64, sf: bool) -> u64 {
    match width(a, sf).checked_div(width(b, sf)) {
        Some(quotient) => quotient,
        None => 0,
    }
}

pub(super) const fn sdiv(a: u64, b: u64, sf: bool) -> u64 {
    // `checked_div` refuses a zero divisor; `wrapping_div` is then the overflow alone.
    if sf {
        match (a as i64).checked_div(b as i64) {
            Some(quotient) => quotient as u64,
            None if b == 0 => 0,
            None => a,
        }
    } else {
        match (a as u32 as i32).checked_div(b as u32 as i32) {
            Some(quotient) => quotient as u32 as u64,
            None if b as u32 == 0 => 0,
            None => a as u32 as u64,
        }
    }
}

pub(super) const fn smulh(a: u64, b: u64) -> u64 {
    ((a as i64 as i128).wrapping_mul(b as i64 as i128) >> 64) as u64
}

pub(super) const fn umulh(a: u64, b: u64) -> u64 {
    ((a as u128).wrapping_mul(b as u128) >> 64) as u64
}

pub(super) const fn rev16(value: u64) -> u64 {
    ((value & 0xff00_ff00_ff00_ff00) >> 8) | ((value & 0x00ff_00ff_00ff_00ff) << 8)
}

/// Leading bits equal to the sign bit, not counting it.
pub(super) const fn cls(value: u64, sf: bool) -> u64 {
    let count = if sf {
        (value ^ ((value as i64) >> 1) as u64).leading_zeros()
    } else {
        let value = value as u32;
        (value ^ ((value as i32) >> 1) as u32).leading_zeros()
    };
    count.saturating_sub(1) as u64
}

/// One step of a CRC over the low `1 << size` bytes of `data`, with the reflected
/// polynomial `poly` and no inversion.
pub(crate) const fn crc(acc: u32, data: u64, size: u8, poly: u32) -> u32 {
    let mut crc = acc;
    let mut byte = 0_u32;
    let bytes = 1_u32.wrapping_shl(size as u32);
    while byte < bytes {
        crc ^= (data.wrapping_shr(byte.wrapping_mul(8)) & 0xff) as u32;
        let mut bit = 0_u32;
        while bit < 8 {
            crc = (crc >> 1) ^ (poly & 0_u32.wrapping_sub(crc & 1));
            bit = bit.wrapping_add(1_u32);
        }
        byte = byte.wrapping_add(1);
    }
    crc
}

/// The polynomials of `crc32*` and `crc32c*`, reflected.
pub const CRC32_POLY: u32 = 0xedb8_8320;
pub const CRC32C_POLY: u32 = 0x82f6_3b78;

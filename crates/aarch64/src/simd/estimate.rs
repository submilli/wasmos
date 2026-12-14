//! The reciprocal and reciprocal square root estimates.
//!
//! The architecture defines these results exactly, from tables of 256 entries that it gives
//! as integer formulas (`RecipEstimate`, `RecipSqrtEstimate`), so they are computed in
//! integers here and are the same on every host.

use super::lanes::mask;

/// The estimate of `1 / a` for `a` in 256..512, which stands for [0.5, 1): a value in
/// 256..512 that stands for [1, 2).
fn recip(a: u64) -> u64 {
    let odd = a.wrapping_mul(2).wrapping_add(1);
    let quotient = (1_u64 << 19).checked_div(odd).unwrap_or(0);
    quotient.wrapping_add(1) / 2
}

/// The estimate of `1 / sqrt(a)` for `a` in 128..512, which stands for [0.25, 1).
fn recip_sqrt(a: u64) -> u64 {
    let a = if a < 256 { a.wrapping_mul(2).wrapping_add(1) } else { (a | 1).wrapping_mul(2) };
    let mut b: u64 = 512;
    while a.wrapping_mul(b.wrapping_add(1)).wrapping_mul(b.wrapping_add(1)) < (1 << 28) {
        b = b.wrapping_add(1);
    }
    b.wrapping_add(1) / 2
}

/// `urecpe`: the estimate for an unsigned fixed-point number of 32 bits.
pub(super) fn unsigned_recip(value: u64) -> u64 {
    if value & 0x8000_0000 == 0 {
        0xffff_ffff
    } else {
        recip((value >> 23) & 0x1ff) << 23
    }
}

/// `ursqrte`.
pub(super) fn unsigned_recip_sqrt(value: u64) -> u64 {
    if value & 0xc000_0000 == 0 {
        0xffff_ffff
    } else {
        recip_sqrt((value >> 23) & 0x1ff) << 23
    }
}

/// A floating-point value of `bits` bits, taken apart.
struct Parts {
    /// The sign, in place.
    sign: u64,
    exponent: u64,
    /// The fraction as 52 bits, whatever the format.
    fraction: u64,
    /// Bits of the format's exponent and of its fraction.
    exponent_bits: u32,
    fraction_bits: u32,
}

impl Parts {
    fn of(value: u64, bits: u32) -> Self {
        let (exponent_bits, fraction_bits) = if bits == 32 { (8, 23) } else { (11, 52) };
        Self {
            sign: value & 1_u64.wrapping_shl(bits.wrapping_sub(1)),
            exponent: value.wrapping_shr(fraction_bits) & mask(exponent_bits),
            fraction: (value & mask(fraction_bits)).wrapping_shl(52_u32.wrapping_sub(fraction_bits)),
            exponent_bits,
            fraction_bits,
        }
    }

    fn max_exponent(&self) -> u64 {
        mask(self.exponent_bits)
    }

    fn nan(&self) -> bool {
        self.exponent == self.max_exponent() && self.fraction != 0
    }

    fn infinite(&self) -> bool {
        self.exponent == self.max_exponent() && self.fraction == 0
    }

    fn zero(&self) -> bool {
        self.exponent == 0 && self.fraction == 0
    }

    /// A value of the format with this sign.
    fn pack(&self, exponent: u64, fraction: u64) -> u64 {
        self.sign
            | (exponent & self.max_exponent()).wrapping_shl(self.fraction_bits)
            | fraction.wrapping_shr(52_u32.wrapping_sub(self.fraction_bits))
    }

    fn default_nan(&self) -> u64 {
        (self.max_exponent().wrapping_shl(1) | 1).wrapping_shl(self.fraction_bits.wrapping_sub(1))
    }

    fn infinity(&self) -> u64 {
        self.pack(self.max_exponent(), 0)
    }
}

const FRACTION: u64 = (1 << 52) - 1;

/// `frecpe`: an estimate of `1 / value` good to eight bits.
pub(super) fn float_recip(value: u64, bits: u32) -> u64 {
    let parts = Parts::of(value, bits);
    if parts.nan() {
        return parts.default_nan();
    }
    if parts.infinite() {
        return parts.sign;
    }
    // The reciprocal of a number below a quarter of the smallest normal one overflows.
    if parts.exponent == 0 && parts.fraction >> 50 == 0 {
        return parts.infinity();
    }
    let (mut exponent, mut fraction) = (parts.exponent.cast_signed(), parts.fraction);
    if exponent == 0 {
        if fraction >> 51 == 0 {
            exponent = -1;
            fraction = (fraction << 2) & FRACTION;
        } else {
            fraction = (fraction << 1) & FRACTION;
        }
    }
    let estimate = recip(0x100 | (fraction >> 44));
    let top: i64 = if bits == 32 { 253 } else { 2045 };
    let result_exponent = top.wrapping_sub(exponent);
    let fraction = (estimate & 0xff) << 44;
    // A result below the normal numbers is written as a subnormal one.
    match result_exponent {
        0 => parts.pack(0, (1 << 51) | (fraction >> 1)),
        -1 => parts.pack(0, (1 << 50) | (fraction >> 2)),
        _ => parts.pack(result_exponent.cast_unsigned(), fraction),
    }
}

/// `frsqrte`: an estimate of `1 / sqrt(value)` good to eight bits.
pub(super) fn float_recip_sqrt(value: u64, bits: u32) -> u64 {
    let parts = Parts::of(value, bits);
    if parts.nan() {
        return parts.default_nan();
    }
    if parts.zero() {
        return parts.infinity();
    }
    if parts.sign != 0 {
        return parts.default_nan();
    }
    if parts.infinite() {
        return 0;
    }
    let (mut exponent, mut fraction) = (parts.exponent.cast_signed(), parts.fraction);
    if exponent == 0 {
        // A subnormal number, which is not zero: normalize it.
        while fraction >> 51 == 0 {
            fraction <<= 1;
            exponent = exponent.wrapping_sub(1);
        }
        fraction = (fraction << 1) & FRACTION;
    }
    let scaled = if exponent & 1 == 0 { 0x100 | (fraction >> 44) } else { 0x80 | (fraction >> 45) };
    let top: i64 = if bits == 32 { 380 } else { 3068 };
    let result_exponent = top.wrapping_sub(exponent) / 2;
    parts.pack(result_exponent.cast_unsigned(), (recip_sqrt(scaled) & 0xff) << 44)
}

/// `frecpx`: the value with its exponent inverted and its fraction cleared.
pub(super) fn float_recip_exponent(value: u64, bits: u32) -> u64 {
    let parts = Parts::of(value, bits);
    if parts.nan() {
        parts.default_nan()
    } else if parts.exponent == 0 {
        parts.pack(parts.max_exponent().wrapping_sub(1), 0)
    } else {
        parts.pack(!parts.exponent, 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tables_start_and_end_as_the_architecture_gives_them() {
        assert_eq!(recip(256), 511);
        assert_eq!(recip(511), 256);
        assert_eq!(recip_sqrt(128), 511);
        assert_eq!(recip_sqrt(511), 256);
    }

    #[test]
    fn estimates_of_simple_values() {
        // 255/256 of a half.
        assert_eq!(float_recip(u64::from(1.0_f32.to_bits()), 32), 0x3f7f_8000);
        assert_eq!(f64::from_bits(float_recip(2.0_f64.to_bits(), 64)), 0.499_023_437_5);
        assert_eq!(f64::from_bits(float_recip_sqrt(4.0_f64.to_bits(), 64)), 0.499_023_437_5);
        assert_eq!(float_recip(0, 64), f64::INFINITY.to_bits());
        assert_eq!(float_recip_sqrt((-1.0_f64).to_bits(), 64), crate::fp::DEFAULT_NAN_64);
        assert_eq!(float_recip_sqrt(u64::from((-0.0_f32).to_bits()), 32), u64::from(f32::NEG_INFINITY.to_bits()));
        assert_eq!(unsigned_recip(0x8000_0000), 0xff80_0000);
        assert_eq!(unsigned_recip_sqrt(0x4000_0000), 0xff80_0000);
    }

    #[test]
    fn the_exponent_is_inverted() {
        assert_eq!(float_recip_exponent(1.5_f64.to_bits(), 64), 0x4000_0000_0000_0000);
        assert_eq!(float_recip_exponent(u64::from(1_u32), 32), 0x7f00_0000);
    }
}

//! The meaning of floating-point arithmetic, once, for scalar and vector instructions.
//!
//! All AArch64 code here has one floating-point model (`docs/abi.md` §18.9), whether it is
//! interpreted, translated ahead of time or run by the SIMD unit:
//!
//! - arithmetic rounds to nearest, ties to even, whatever `FPCR` says;
//! - no exception is raised and no flag accrues in `FPSR`;
//! - every NaN an operation computes is the default NaN, as the architecture gives with
//!   `FPCR.DN` set. Moves, loads, stores, selects, `fabs` and `fneg` keep a NaN's bits.
//!
//! The functions take and return a value's bits, so nothing depends on how the host passes
//! floats. The translator emits the same operations as compiler IR, and a test compares the
//! two bit for bit.

use crate::decode::Rounding;

pub const DEFAULT_NAN_32: u32 = 0x7fc0_0000;
pub const DEFAULT_NAN_64: u64 = 0x7ff8_0000_0000_0000;
const QUIET_32: u32 = 0x0040_0000;
const QUIET_64: u64 = 0x0008_0000_0000_0000;

/// A floating-point format an instruction computes in.
pub trait Float: Copy + PartialOrd {
    type Bits: Copy + Eq;
    const DEFAULT_NAN: Self::Bits;
    fn of(bits: Self::Bits) -> Self;
    fn bits(self) -> Self::Bits;
    fn nan(self) -> bool;
    /// A NaN whose quiet bit is clear.
    fn signaling(self) -> bool;
    fn negative(self) -> bool;
    fn zero(self) -> bool;
    fn infinite(self) -> bool;
    fn add(self, other: Self) -> Self;
    fn sub(self, other: Self) -> Self;
    fn mul(self, other: Self) -> Self;
    fn div(self, other: Self) -> Self;
    fn sqrt(self) -> Self;
    fn neg(self) -> Self;
    fn abs(self) -> Self;
    /// `self * a + b`, rounded once.
    fn fma(self, a: Self, b: Self) -> Self;
    fn trunc(self) -> Self;
    fn floor(self) -> Self;
    fn ceil(self) -> Self;
    fn nearest_even(self) -> Self;
    fn half() -> Self;
    fn one() -> Self;
    fn two() -> Self;
    fn copysign(self, sign: Self) -> Self;
    /// `self * 2^exponent`, for the fixed-point conversions.
    fn scale(self, exponent: i32) -> Self;
    fn to_f64(self) -> f64;
}

macro_rules! float {
    ($float:ty, $bits:ty, $nan:expr, $quiet:expr) => {
        impl Float for $float {
            type Bits = $bits;
            const DEFAULT_NAN: $bits = $nan;
            fn of(bits: $bits) -> Self { <$float>::from_bits(bits) }
            fn bits(self) -> $bits { self.to_bits() }
            fn nan(self) -> bool { self.is_nan() }
            fn signaling(self) -> bool { self.is_nan() && self.to_bits() & $quiet == 0 }
            fn negative(self) -> bool { self.is_sign_negative() }
            fn zero(self) -> bool { self == 0.0 }
            fn infinite(self) -> bool { self.is_infinite() }
            fn add(self, other: Self) -> Self { self + other }
            fn sub(self, other: Self) -> Self { self - other }
            fn mul(self, other: Self) -> Self { self * other }
            fn div(self, other: Self) -> Self { self / other }
            fn sqrt(self) -> Self { <$float>::sqrt(self) }
            fn neg(self) -> Self { -self }
            fn abs(self) -> Self { <$float>::abs(self) }
            fn fma(self, a: Self, b: Self) -> Self { self.mul_add(a, b) }
            fn trunc(self) -> Self { <$float>::trunc(self) }
            fn floor(self) -> Self { <$float>::floor(self) }
            fn ceil(self) -> Self { <$float>::ceil(self) }
            fn nearest_even(self) -> Self { self.round_ties_even() }
            fn half() -> Self { 0.5 }
            fn one() -> Self { 1.0 }
            fn two() -> Self { 2.0 }
            fn copysign(self, sign: Self) -> Self { <$float>::copysign(self, sign) }
            fn scale(self, exponent: i32) -> Self { self * (2.0 as $float).powi(exponent) }
            fn to_f64(self) -> f64 { f64::from(self) }
        }
    };
}

float!(f32, u32, DEFAULT_NAN_32, QUIET_32);
float!(f64, u64, DEFAULT_NAN_64, QUIET_64);

/// The result of an operation as it is written: a NaN is the default NaN.
pub fn canonical<F: Float>(value: F) -> F::Bits {
    if value.nan() { F::DEFAULT_NAN } else { value.bits() }
}

/// `fmax` and `fmin`: a NaN operand gives the default NaN, and minus zero is below plus zero.
pub fn max<F: Float>(a: F, b: F) -> F::Bits {
    if a.nan() || b.nan() {
        F::DEFAULT_NAN
    } else if a.zero() && b.zero() {
        (if a.negative() { b } else { a }).bits()
    } else {
        (if a > b { a } else { b }).bits()
    }
}

pub fn min<F: Float>(a: F, b: F) -> F::Bits {
    if a.nan() || b.nan() {
        F::DEFAULT_NAN
    } else if a.zero() && b.zero() {
        (if a.negative() { a } else { b }).bits()
    } else {
        (if a < b { a } else { b }).bits()
    }
}

/// `fmaxnm` and `fminnm`: a quiet NaN beside a number is taken as missing. Two NaNs, or a
/// signalling one, give the default NaN.
pub fn max_number<F: Float>(a: F, b: F) -> F::Bits {
    match missing(a, b) {
        Some(bits) => bits,
        None => max(a, b),
    }
}

pub fn min_number<F: Float>(a: F, b: F) -> F::Bits {
    match missing(a, b) {
        Some(bits) => bits,
        None => min(a, b),
    }
}

fn missing<F: Float>(a: F, b: F) -> Option<F::Bits> {
    if a.signaling() || b.signaling() {
        Some(F::DEFAULT_NAN)
    } else if a.nan() && !b.nan() {
        Some(b.bits())
    } else if b.nan() && !a.nan() {
        Some(a.bits())
    } else {
        None
    }
}

/// `value` rounded to an integral value in its own format. A NaN stays one (the caller
/// writes it through [`canonical`]).
pub fn round<F: Float>(value: F, rounding: Rounding) -> F {
    match rounding {
        Rounding::Nearest | Rounding::Current => value.nearest_even(),
        Rounding::Up => value.ceil(),
        Rounding::Down => value.floor(),
        Rounding::Zero => value.trunc(),
        Rounding::Away => {
            // Exact: the difference of a value and its integral part has no more digits than
            // the value.
            let whole = value.trunc();
            let rest = value.sub(whole).abs();
            if rest >= F::half() { whole.add(F::one().copysign(value)) } else { whole }
        }
    }
}

/// `value * 2^fraction_bits`, rounded to an integer by `rounding`, as a signed integer of
/// `width` bits: saturated at its range, and zero for a NaN.
pub fn to_signed<F: Float>(value: F, rounding: Rounding, fraction_bits: u8, width: u32) -> u64 {
    let rounded = round(value.scale(i32::from(fraction_bits)), rounding).to_f64();
    if width == 32 {
        // Rust's conversions saturate and take a NaN to zero.
        (rounded as i32).cast_unsigned().into()
    } else {
        (rounded as i64).cast_unsigned()
    }
}

/// The same for an unsigned integer.
pub fn to_unsigned<F: Float>(value: F, rounding: Rounding, fraction_bits: u8, width: u32) -> u64 {
    let rounded = round(value.scale(i32::from(fraction_bits)), rounding).to_f64();
    if width == 32 { (rounded as u32).into() } else { rounded as u64 }
}

/// `fmulx`: a product in which zero times infinity is two, with the sign a product has.
pub fn mul_extended<F: Float>(a: F, b: F) -> F::Bits {
    if (a.zero() && b.infinite()) || (a.infinite() && b.zero()) {
        let two = F::two();
        (if a.negative() == b.negative() { two } else { two.neg() }).bits()
    } else {
        canonical(a.mul(b))
    }
}

/// `frecps`: `2 - a * b`, rounded once. Zero times infinity counts as zero.
pub fn recip_step<F: Float>(a: F, b: F) -> F::Bits {
    if a.nan() || b.nan() {
        F::DEFAULT_NAN
    } else if (a.zero() && b.infinite()) || (a.infinite() && b.zero()) {
        F::two().bits()
    } else {
        canonical(a.neg().fma(b, F::two()))
    }
}

/// `frsqrts`: `(3 - a * b) / 2`, rounded once. Zero times infinity counts as zero.
pub fn recip_sqrt_step<F: Float>(a: F, b: F) -> F::Bits {
    let one_and_half = F::one().add(F::half());
    if a.nan() || b.nan() {
        F::DEFAULT_NAN
    } else if (a.zero() && b.infinite()) || (a.infinite() && b.zero()) {
        one_and_half.bits()
    } else {
        // The result is `1.5 - (a / 2) * b`. Halving the larger operand is exact unless both
        // are so small that their product does not show beside 1.5 anyway, and halving the
        // result instead would round twice, or overflow first.
        let (large, small) = if a.abs() >= b.abs() { (a, b) } else { (b, a) };
        canonical(large.mul(F::half()).neg().fma(small, one_and_half))
    }
}

/// Double to single precision, rounded to odd (`fcvtxn`): a value that is not a single
/// becomes the nearer one towards zero with its lowest bit set, so that rounding the result
/// again to fewer digits rounds the original value correctly.
#[must_use]
pub fn f64_to_f32_odd(value: f64) -> u32 {
    if value.is_nan() {
        return DEFAULT_NAN_32;
    }
    let nearest = value as f32;
    let back = f64::from(nearest);
    if back == value {
        return nearest.to_bits();
    }
    // A single's bits, less one, are the next single towards zero.
    let towards_zero = if back.abs() > value.abs() { nearest.to_bits().wrapping_sub(1) } else { nearest.to_bits() };
    towards_zero | 1
}

/// The flags a comparison sets, as NZCV in bits 3..0: less 1000, equal 0110, greater 0010,
/// unordered 0011.
pub fn compare<F: Float>(a: F, b: F) -> u8 {
    if a.nan() || b.nan() {
        0b0011
    } else if a < b {
        0b1000
    } else if a > b {
        0b0010
    } else {
        0b0110
    }
}

/// Half precision to double: every half is a double exactly.
#[must_use]
pub fn half_to_f64(bits: u16) -> f64 {
    let sign = if bits & 0x8000 == 0 { 1.0 } else { -1.0 };
    let exponent = i32::from((bits >> 10) & 0x1f);
    let fraction = f64::from(bits & 0x3ff);
    match exponent {
        0 => sign * fraction * 2.0_f64.powi(-24),
        0x1f if fraction == 0.0 => sign * f64::INFINITY,
        0x1f => f64::NAN,
        _ => sign * (1024.0 + fraction) * 2.0_f64.powi(exponent.saturating_sub(25)),
    }
}

/// Double to half precision, rounded to nearest, ties to even; a NaN is the default NaN.
#[must_use]
pub fn f64_to_half(value: f64) -> u16 {
    const DEFAULT_NAN_16: u16 = 0x7e00;
    if value.is_nan() {
        return DEFAULT_NAN_16;
    }
    let sign = if value.is_sign_negative() { 0x8000_u16 } else { 0 };
    let magnitude = value.abs();
    // Halves are the multiples of 2^-24 below 2^-14, and then eleven significant bits.
    if magnitude >= 65520.0 {
        return sign | 0x7c00;
    }
    if magnitude < 2.0_f64.powi(-14) {
        let steps = (magnitude * 2.0_f64.powi(24)).round_ties_even();
        return sign | steps as u16;
    }
    let exponent = (magnitude.to_bits() >> 52) as i32;
    let unbiased = exponent.saturating_sub(1023);
    let scaled = (magnitude * 2.0_f64.powi(10_i32.saturating_sub(unbiased))).round_ties_even();
    // Rounding up to 2048 carries into the exponent, which the sum does by itself.
    let biased = unbiased.saturating_add(15).cast_unsigned() as u16;
    sign | ((biased << 10).wrapping_add(scaled as u16).wrapping_sub(1024))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_computed_nan_is_the_default_nan() {
        assert_eq!(canonical(f64::from_bits(0x7ff0_0000_0000_0001)), DEFAULT_NAN_64);
        assert_eq!(canonical(-f32::NAN), DEFAULT_NAN_32);
        assert_eq!(canonical(1.5_f64), 1.5_f64.to_bits());
    }

    #[test]
    fn minimum_and_maximum_order_the_zeros_and_refuse_nans() {
        assert_eq!(max(0.0_f64, -0.0), 0.0_f64.to_bits());
        assert_eq!(min(0.0_f64, -0.0), (-0.0_f64).to_bits());
        assert_eq!(max(f32::NAN, 1.0), DEFAULT_NAN_32);
        assert_eq!(max_number(f32::NAN, 1.0), 1.0_f32.to_bits());
        assert_eq!(min_number(2.0, f64::NAN), 2.0_f64.to_bits());
        assert_eq!(min_number(f64::NAN, f64::NAN), DEFAULT_NAN_64);
        let signaling = f64::from_bits(0x7ff0_0000_0000_0001);
        assert_eq!(max_number(signaling, 1.0), DEFAULT_NAN_64);
    }

    #[test]
    fn rounding_away_takes_ties_from_zero_and_nothing_else() {
        assert_eq!(round(2.5_f64, Rounding::Away), 3.0);
        assert_eq!(round(-2.5_f64, Rounding::Away), -3.0);
        assert_eq!(round(0.499_999_999_999_999_94_f64, Rounding::Away), 0.0);
        assert_eq!(round(2.5_f64, Rounding::Nearest), 2.0);
        assert_eq!(round(-0.2_f32, Rounding::Up).to_bits(), (-0.0_f32).to_bits());
    }

    #[test]
    fn conversions_to_integers_saturate() {
        assert_eq!(to_signed(1e30_f64, Rounding::Zero, 0, 32), 0x7fff_ffff);
        assert_eq!(to_signed(-1e30_f64, Rounding::Zero, 0, 64), 0x8000_0000_0000_0000);
        assert_eq!(to_signed(f64::NAN, Rounding::Zero, 0, 64), 0);
        assert_eq!(to_unsigned(-1.0_f32, Rounding::Zero, 0, 32), 0);
        assert_eq!(to_unsigned(1.75_f64, Rounding::Zero, 2, 64), 7);
        assert_eq!(to_signed(-1.5_f64, Rounding::Away, 0, 32), 0xffff_fffe);
    }

    #[test]
    fn half_precision_converts_both_ways() {
        for (half, double) in [(0x3c00_u16, 1.0), (0xc000, -2.0), (0x7bff, 65504.0), (0x0001, 2.0_f64.powi(-24)), (0x0400, 2.0_f64.powi(-14))] {
            assert_eq!(half_to_f64(half), double);
            assert_eq!(f64_to_half(double), half);
        }
        assert_eq!(f64_to_half(65520.0), 0x7c00);
        assert_eq!(f64_to_half(1e-30), 0);
        assert_eq!(f64_to_half(f64::NAN), 0x7e00);
        // Ties go to the even neighbour: 1 + 2^-11 is halfway between two halves.
        assert_eq!(f64_to_half(1.0 + 2.0_f64.powi(-11)), 0x3c00);
        assert_eq!(f64_to_half(1.0 + 3.0 * 2.0_f64.powi(-11)), 0x3c02);
    }

    #[test]
    fn the_extended_product_and_the_newton_steps_take_zero_times_infinity() {
        assert_eq!(mul_extended(0.0_f64, f64::NEG_INFINITY), (-2.0_f64).to_bits());
        assert_eq!(mul_extended(3.0_f32, 2.0), 6.0_f32.to_bits());
        assert_eq!(mul_extended(f32::NAN, 0.0), DEFAULT_NAN_32);
        assert_eq!(recip_step(f64::INFINITY, 0.0), 2.0_f64.to_bits());
        assert_eq!(recip_step(3.0_f64, 0.5), 0.5_f64.to_bits());
        assert_eq!(recip_step(f64::INFINITY, 1.0), f64::NEG_INFINITY.to_bits());
        assert_eq!(recip_sqrt_step(0.0_f32, f32::INFINITY), 1.5_f32.to_bits());
        assert_eq!(recip_sqrt_step(2.0_f64, 0.5), 1.0_f64.to_bits());
        // Three less the product overflows, half of it does not.
        assert_eq!(recip_sqrt_step(f64::MAX, -2.0), f64::MAX.to_bits());
        assert_eq!(recip_sqrt_step(f64::MIN_POSITIVE, f64::MIN_POSITIVE), 1.5_f64.to_bits());
    }

    #[test]
    fn rounding_to_odd_marks_what_is_not_exact() {
        assert_eq!(f64_to_f32_odd(1.5), 1.5_f32.to_bits());
        assert_eq!(f64_to_f32_odd(1.0 + 2.0_f64.powi(-40)), 1.0_f32.to_bits() | 1);
        assert_eq!(f64_to_f32_odd(-(2.0 - 2.0_f64.powi(-40))), (-2.0_f32).to_bits().wrapping_sub(1));
        assert_eq!(f64_to_f32_odd(1e300), f32::MAX.to_bits());
        assert_eq!(f64_to_f32_odd(1e-300), 1);
        assert_eq!(f64_to_f32_odd(f64::NAN), DEFAULT_NAN_32);
    }
}

//! Floating-point operations on one element. `crate::fp` says what the arithmetic means;
//! this adds what only the vector instructions have.

use super::estimate;
use crate::decode::Rounding;
use crate::fp::{self, Float};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[rustfmt::skip]
pub(super) enum Fp {
    Add, Sub, Mul, Div, Max, Min, Maxnm, Minnm,
    /// A product in which zero times infinity is two.
    Mulx,
    /// `|n - m|`.
    Abd,
    /// `d + n * m` and `d - n * m`, rounded once.
    Mla, Mls,
    /// `2 - n * m` and `(3 - n * m) / 2`, rounded once: the steps of Newton's iterations.
    Recps, Rsqrts,
    Cmeq, Cmge, Cmgt,
    /// Comparisons of the absolute values.
    Acge, Acgt,
    Cmeq0, Cmge0, Cmgt0, Cmle0, Cmlt0,
    Abs, Neg, Sqrt,
    /// To an integral value.
    Rint(Rounding),
    /// To an integer of the element's width, with fraction bits.
    ToSigned(Rounding, u8), ToUnsigned(Rounding, u8),
    FromSigned(u8), FromUnsigned(u8),
    Recpe, Rsqrte, Recpx,
    /// From the format of half the width, and to it. `NarrowOdd` rounds to odd.
    Widen, Narrow, NarrowOdd,
}

/// A format as an element: its bits in a `u64`.
trait Lane: Float {
    const WIDTH: u32;
    fn of_lane(bits: u64) -> Self;
    fn lane(bits: Self::Bits) -> u64;
}

impl Lane for f32 {
    const WIDTH: u32 = 32;

    fn of_lane(bits: u64) -> Self {
        Self::from_bits(bits as u32)
    }

    fn lane(bits: u32) -> u64 {
        bits.into()
    }
}

impl Lane for f64 {
    const WIDTH: u32 = 64;

    fn of_lane(bits: u64) -> Self {
        Self::from_bits(bits)
    }

    fn lane(bits: u64) -> u64 {
        bits
    }
}

impl Fp {
    pub(super) const fn reads_d(self) -> bool {
        matches!(self, Self::Mla | Self::Mls)
    }

    /// `bits` is 32 or 64.
    pub(super) fn apply(self, d: u64, n: u64, m: u64, bits: u32) -> u64 {
        let single = bits == 32;
        let sign = 1_u64.wrapping_shl(bits.wrapping_sub(1));
        match self {
            // These keep a NaN's bits.
            Self::Abs => n & !sign,
            Self::Neg => n ^ sign,
            Self::FromSigned(fraction) if single => from_integer::<f32>(n as u32 as i32 as f32, fraction),
            Self::FromSigned(fraction) => from_integer::<f64>(n as i64 as f64, fraction),
            Self::FromUnsigned(fraction) if single => from_integer::<f32>(n as u32 as f32, fraction),
            Self::FromUnsigned(fraction) => from_integer::<f64>(n as f64, fraction),
            Self::Recpe => estimate::float_recip(n, bits),
            Self::Rsqrte => estimate::float_recip_sqrt(n, bits),
            Self::Recpx => estimate::float_recip_exponent(n, bits),
            Self::Widen if single => fp::canonical(fp::half_to_f64(n as u16) as f32).into(),
            Self::Widen => fp::canonical(f64::from(f32::from_bits(n as u32))),
            Self::Narrow if single => fp::f64_to_half(f32::from_bits(n as u32).into()).into(),
            Self::Narrow => fp::canonical(f64::from_bits(n) as f32).into(),
            Self::NarrowOdd => fp::f64_to_f32_odd(f64::from_bits(n)).into(),
            _ if single => arithmetic::<f32>(self, f32::of_lane(d), f32::of_lane(n), f32::of_lane(m)),
            _ => arithmetic::<f64>(self, f64::of_lane(d), f64::of_lane(n), f64::of_lane(m)),
        }
    }
}

/// An integer already converted, which rounded it once, with `fraction` bits. Scaling by a
/// power of two is exact.
fn from_integer<F: Lane>(value: F, fraction: u8) -> u64 {
    F::lane(value.scale(i32::from(fraction).wrapping_neg()).bits())
}

fn arithmetic<F: Lane>(op: Fp, d: F, n: F, m: F) -> u64 {
    let zero = F::of_lane(0);
    let flag = |holds: bool| if holds { u64::MAX } else { 0 };
    let bits = match op {
        Fp::Add => fp::canonical(n.add(m)),
        Fp::Sub => fp::canonical(n.sub(m)),
        Fp::Mul => fp::canonical(n.mul(m)),
        Fp::Div => fp::canonical(n.div(m)),
        Fp::Max => fp::max(n, m),
        Fp::Min => fp::min(n, m),
        Fp::Maxnm => fp::max_number(n, m),
        Fp::Minnm => fp::min_number(n, m),
        Fp::Mulx => fp::mul_extended(n, m),
        Fp::Abd => fp::canonical(n.sub(m).abs()),
        Fp::Mla => fp::canonical(n.fma(m, d)),
        Fp::Mls => fp::canonical(n.neg().fma(m, d)),
        Fp::Recps => fp::recip_step(n, m),
        Fp::Rsqrts => fp::recip_sqrt_step(n, m),
        Fp::Sqrt => fp::canonical(n.sqrt()),
        Fp::Rint(rounding) => fp::canonical(fp::round(n, rounding)),
        Fp::Cmeq => return flag(n == m),
        Fp::Cmge => return flag(n >= m),
        Fp::Cmgt => return flag(n > m),
        Fp::Acge => return flag(n.abs() >= m.abs()),
        Fp::Acgt => return flag(n.abs() > m.abs()),
        Fp::Cmeq0 => return flag(n == zero),
        Fp::Cmge0 => return flag(n >= zero),
        Fp::Cmgt0 => return flag(n > zero),
        Fp::Cmle0 => return flag(n <= zero),
        Fp::Cmlt0 => return flag(n < zero),
        Fp::ToSigned(rounding, fraction) => return fp::to_signed(n, rounding, fraction, F::WIDTH),
        Fp::ToUnsigned(rounding, fraction) => return fp::to_unsigned(n, rounding, fraction, F::WIDTH),
        // Done on the bits, by `Fp::apply`.
        Fp::Abs | Fp::Neg | Fp::FromSigned(_) | Fp::FromUnsigned(_) => n.bits(),
        Fp::Recpe | Fp::Rsqrte | Fp::Recpx | Fp::Widen | Fp::Narrow | Fp::NarrowOdd => n.bits(),
    };
    F::lane(bits)
}

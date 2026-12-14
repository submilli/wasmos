//! Integer operations on one element that wrap or do not overflow.

use super::lanes::{mask, sx};

/// `d`, `n` and `m` in the comments are the elements of the destination and the two sources.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[rustfmt::skip]
pub(super) enum Int {
    Add, Sub, Mul,
    /// `d + n * m`, `d - n * m`.
    Mla, Mls,
    /// The product of two polynomials over {0, 1}.
    Pmul,
    And, Bic, Orr, Orn, Eor, Not,
    /// `n` where `d` is set and `m` elsewhere.
    Bsl,
    /// `n` where `m` is set, and `d` where it is clear (`Bif`: the reverse).
    Bit, Bif,
    Cmeq, Cmge, Cmgt, Cmhi, Cmhs, Cmtst,
    Cmeq0, Cmge0, Cmgt0, Cmle0, Cmlt0,
    Smax, Smin, Umax, Umin,
    /// `|n - m|`, and `d` plus that.
    Sabd, Uabd, Saba, Uaba,
    /// `(n + m) >> 1` without losing the carry, rounded up in `Srhadd` and `Urhadd`.
    Shadd, Uhadd, Srhadd, Urhadd,
    Shsub, Uhsub,
    Abs, Neg, Cls, Clz, Cnt, Rbit,
    /// The upper half of `n + m`, or of `n - m`.
    HighHalf { sub: bool, round: bool },
}

impl Int {
    pub(super) const fn reads_d(self) -> bool {
        matches!(self, Self::Mla | Self::Mls | Self::Bsl | Self::Bit | Self::Bif | Self::Saba | Self::Uaba)
    }

    #[rustfmt::skip]
    pub(super) fn apply(self, d: u64, n: u64, m: u64, bits: u32) -> u64 {
        let (sn, sm) = (sx(n, bits), sx(m, bits));
        // Sums of two elements, with room for the carry.
        let (wn, wm) = (i128::from(sn), i128::from(sm));
        let (un, um) = (i128::from(n), i128::from(m));
        let flag = |holds: bool| if holds { u64::MAX } else { 0 };
        match self {
            Self::Add => n.wrapping_add(m),
            Self::Sub => n.wrapping_sub(m),
            Self::Mul => n.wrapping_mul(m),
            Self::Mla => d.wrapping_add(n.wrapping_mul(m)),
            Self::Mls => d.wrapping_sub(n.wrapping_mul(m)),
            Self::Pmul => polynomial_product(n, m),
            Self::And => n & m,
            Self::Bic => n & !m,
            Self::Orr => n | m,
            Self::Orn => n | !m,
            Self::Eor => n ^ m,
            Self::Not => !n,
            Self::Bsl => (d & n) | (!d & m),
            Self::Bit => (d & !m) | (n & m),
            Self::Bif => (d & m) | (n & !m),
            Self::Cmeq => flag(n == m),
            Self::Cmge => flag(sn >= sm),
            Self::Cmgt => flag(sn > sm),
            Self::Cmhi => flag(n > m),
            Self::Cmhs => flag(n >= m),
            Self::Cmtst => flag(n & m != 0),
            Self::Cmeq0 => flag(n == 0),
            Self::Cmge0 => flag(sn >= 0),
            Self::Cmgt0 => flag(sn > 0),
            Self::Cmle0 => flag(sn <= 0),
            Self::Cmlt0 => flag(sn < 0),
            Self::Smax => sn.max(sm) as u64,
            Self::Smin => sn.min(sm) as u64,
            Self::Umax => n.max(m),
            Self::Umin => n.min(m),
            Self::Sabd => sn.abs_diff(sm),
            Self::Uabd => n.abs_diff(m),
            Self::Saba => d.wrapping_add(sn.abs_diff(sm)),
            Self::Uaba => d.wrapping_add(n.abs_diff(m)),
            Self::Shadd => (wn.wrapping_add(wm) >> 1) as u64,
            Self::Uhadd => (un.wrapping_add(um) >> 1) as u64,
            Self::Srhadd => (wn.wrapping_add(wm).wrapping_add(1) >> 1) as u64,
            Self::Urhadd => (un.wrapping_add(um).wrapping_add(1) >> 1) as u64,
            Self::Shsub => (wn.wrapping_sub(wm) >> 1) as u64,
            Self::Uhsub => (un.wrapping_sub(um) >> 1) as u64,
            Self::Abs => sn.wrapping_abs() as u64,
            Self::Neg => n.wrapping_neg(),
            // The bits after the sign that equal it: the zeros that lead in `n ^ (n >> 1)`
            // once the sign's own position is left out.
            Self::Cls => {
                let differs = (sn ^ (sn >> 1)) as u64 & mask(bits.saturating_sub(1));
                u64::from(differs.leading_zeros()).saturating_sub(u64::from(65_u32.saturating_sub(bits)))
            }
            Self::Clz => u64::from(n.leading_zeros()).saturating_sub(u64::from(64_u32.saturating_sub(bits))),
            Self::Cnt => u64::from(n.count_ones()),
            Self::Rbit => n.reverse_bits().wrapping_shr(64_u32.saturating_sub(bits)),
            Self::HighHalf { sub, round } => {
                let half = bits / 2;
                let sum = if sub { n.wrapping_sub(m) } else { n.wrapping_add(m) };
                let rounding = if round { 1_u64.wrapping_shl(half.saturating_sub(1)) } else { 0 };
                (sum.wrapping_add(rounding) & mask(bits)).wrapping_shr(half)
            }
        }
    }
}

/// The carry-less product of `a` and `b`, which fits when both are of 32 bits at most.
fn polynomial_product(a: u64, b: u64) -> u64 {
    let mut product = 0;
    for at in 0..32 {
        if b.wrapping_shr(at) & 1 == 1 {
            product ^= a.wrapping_shl(at);
        }
    }
    product
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn halving_keeps_the_carry() {
        assert_eq!(Int::Uhadd.apply(0, 0xff, 0xff, 8) & 0xff, 0xff);
        assert_eq!(Int::Shadd.apply(0, 0x80, 0x80, 8) & 0xff, 0x80);
        assert_eq!(Int::Urhadd.apply(0, u64::MAX, u64::MAX, 64), u64::MAX);
        assert_eq!(Int::Uhsub.apply(0, 0, 1, 8) & 0xff, 0xff);
    }

    #[test]
    fn counts_of_leading_bits() {
        assert_eq!(Int::Cls.apply(0, 0, 0, 8), 7);
        assert_eq!(Int::Cls.apply(0, 0xff, 0, 8), 7);
        assert_eq!(Int::Cls.apply(0, 0x40, 0, 8), 0);
        assert_eq!(Int::Cls.apply(0, 0xfffe, 0, 16), 14);
        assert_eq!(Int::Cls.apply(0, 1, 0, 64), 62);
        assert_eq!(Int::Clz.apply(0, 1, 0, 16), 15);
        assert_eq!(Int::Clz.apply(0, 0, 0, 64), 64);
        assert_eq!(Int::Rbit.apply(0, 0x01, 0, 8), 0x80);
    }

    #[test]
    fn the_upper_half_of_a_sum() {
        assert_eq!(Int::HighHalf { sub: false, round: false }.apply(0, 0x12ff, 0x0001, 16), 0x13);
        assert_eq!(Int::HighHalf { sub: false, round: true }.apply(0, 0x1280, 0, 16), 0x13);
        assert_eq!(Int::HighHalf { sub: true, round: false }.apply(0, 0, 1, 16), 0xff);
    }

    #[test]
    fn polynomials_multiply_without_carries() {
        assert_eq!(Int::Pmul.apply(0, 0b11, 0b11, 8), 0b101);
        assert_eq!(Int::Pmul.apply(0, 0xff, 0xff, 16), 0x5555);
    }
}

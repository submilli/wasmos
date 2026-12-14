//! Integer operations on one element that saturate, and the shifts.
//!
//! Each computes its exact result in 128 bits, where nothing an element of 64 bits can
//! produce overflows, and then brings it into the element's range. `FPSR.QC` is not kept
//! (`docs/abi.md` §18.9).

use super::lanes::{mask, sx};

/// How a result too large for its element is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Clamp {
    /// Its low bits.
    Wrap,
    /// The nearest signed value.
    Signed,
    /// The nearest unsigned value.
    Unsigned,
}

impl Clamp {
    fn apply(self, value: i128, bits: u32) -> u64 {
        let top = i128::from(mask(bits.saturating_sub(1)));
        match self {
            Self::Wrap => value as u64,
            Self::Signed => value.clamp(top.wrapping_neg().wrapping_sub(1), top) as u64,
            Self::Unsigned => value.clamp(0, i128::from(mask(bits))) as u64,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[rustfmt::skip]
pub(super) enum Sat {
    Sqadd, Uqadd, Sqsub, Uqsub, Sqabs, Sqneg,
    /// Signed `d` plus unsigned `n`, and unsigned `d` plus signed `n`.
    Suqadd, Usqadd,
    /// The upper half of `2 * n * m`.
    Sqdmulh { round: bool },
    /// `2 * n * m` of elements already extended to the width, and `d` plus or minus that.
    Sqdmull, Sqdmlal, Sqdmlsl,
}

impl Sat {
    pub(super) const fn reads_d(self) -> bool {
        matches!(self, Self::Suqadd | Self::Usqadd | Self::Sqdmlal | Self::Sqdmlsl)
    }

    pub(super) fn apply(self, d: u64, n: u64, m: u64, bits: u32) -> u64 {
        let (sd, sn, sm) = (i128::from(sx(d, bits)), i128::from(sx(n, bits)), i128::from(sx(m, bits)));
        let (ud, un, um) = (i128::from(d), i128::from(n), i128::from(m));
        let doubled = sn.wrapping_mul(sm).wrapping_mul(2);
        let signed = |value: i128| Clamp::Signed.apply(value, bits);
        let unsigned = |value: i128| Clamp::Unsigned.apply(value, bits);
        match self {
            Self::Sqadd => signed(sn.wrapping_add(sm)),
            Self::Uqadd => unsigned(un.wrapping_add(um)),
            Self::Sqsub => signed(sn.wrapping_sub(sm)),
            Self::Uqsub => unsigned(un.wrapping_sub(um)),
            Self::Sqabs => signed(sn.wrapping_abs()),
            Self::Sqneg => signed(sn.wrapping_neg()),
            Self::Suqadd => signed(sd.wrapping_add(un)),
            Self::Usqadd => unsigned(ud.wrapping_add(sn)),
            Self::Sqdmulh { round } => {
                let rounding = if round { i128::from(1_u64.wrapping_shl(bits.saturating_sub(1))) } else { 0 };
                signed(doubled.wrapping_add(rounding).wrapping_shr(bits))
            }
            Self::Sqdmull => signed(doubled),
            // The product saturates before it is added, and the sum again.
            Self::Sqdmlal => signed(sd.wrapping_add(i128::from(sx(signed(doubled), bits)))),
            Self::Sqdmlsl => signed(sd.wrapping_sub(i128::from(sx(signed(doubled), bits)))),
        }
    }
}

/// `value`, which fits in 65 bits, shifted left by `amount`, or right if it is negative.
/// A left shift that leaves nothing of the value within `bits` gives zero when the result
/// wraps and a value beyond every range when it saturates.
fn shifted(value: i128, amount: i32, round: bool, clamp: Clamp, bits: u32) -> i128 {
    if amount >= 0 {
        let left = amount.cast_unsigned();
        if left < bits {
            value.wrapping_shl(left)
        } else if clamp == Clamp::Wrap {
            0
        } else {
            value.saturating_mul(i128::MAX)
        }
    } else {
        // Past 65 places nothing is left, with or without rounding.
        let right = amount.unsigned_abs().min(65);
        let rounding = if round { 1_i128.wrapping_shl(right.saturating_sub(1)) } else { 0 };
        value.wrapping_add(rounding).wrapping_shr(right)
    }
}

/// A shift by an immediate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ByImm {
    /// Whether `n` is a signed number.
    pub signed: bool,
    pub round: bool,
    /// Places to the left; negative is to the right.
    pub amount: i8,
    pub clamp: Clamp,
    /// The result is an element of half the width (the clamp is to that).
    pub narrow: bool,
    /// The result is added to `d`.
    pub accumulate: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Shift {
    /// By the signed low byte of `m`.
    ByReg { signed: bool, round: bool, saturate: bool },
    ByImm(ByImm),
    /// `n` shifted right, or left, into `d`, which keeps the bits the shift vacates.
    Sri(u8),
    Sli(u8),
}

impl Shift {
    pub(super) const fn reads_d(self) -> bool {
        matches!(self, Self::Sri(_) | Self::Sli(_) | Self::ByImm(ByImm { accumulate: true, .. }))
    }

    pub(super) fn apply(self, d: u64, n: u64, m: u64, bits: u32) -> u64 {
        let number = |signed: bool| if signed { i128::from(sx(n, bits)) } else { i128::from(n) };
        match self {
            Self::ByReg { signed, round, saturate } => {
                let clamp = match (saturate, signed) {
                    (false, _) => Clamp::Wrap,
                    (true, true) => Clamp::Signed,
                    (true, false) => Clamp::Unsigned,
                };
                let amount = i32::from(m as u8 as i8);
                clamp.apply(shifted(number(signed), amount, round, clamp, bits), bits)
            }
            Self::ByImm(shift) => {
                let wide = shifted(number(shift.signed), shift.amount.into(), shift.round, shift.clamp, bits);
                let result = shift.clamp.apply(wide, if shift.narrow { bits / 2 } else { bits });
                if shift.accumulate {
                    d.wrapping_add(result)
                } else {
                    result
                }
            }
            Self::Sri(amount) => {
                let moved = (n & mask(bits)).checked_shr(amount.into()).unwrap_or(0);
                let kept = !mask(bits).checked_shr(amount.into()).unwrap_or(0);
                (d & kept) | moved
            }
            Self::Sli(amount) => {
                let kept = mask(u32::from(amount));
                (d & kept) | n.wrapping_shl(amount.into())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sums_stop_at_the_ends_of_the_range() {
        assert_eq!(Sat::Sqadd.apply(0, 0x7f, 1, 8) & 0xff, 0x7f);
        assert_eq!(Sat::Sqadd.apply(0, 0x80, 0xff, 8) & 0xff, 0x80);
        assert_eq!(Sat::Uqadd.apply(0, u64::MAX, 1, 64), u64::MAX);
        assert_eq!(Sat::Uqsub.apply(0, 1, 2, 16) & 0xffff, 0);
        assert_eq!(Sat::Sqsub.apply(0, 1 << 63, 1, 64), 1 << 63);
        assert_eq!(Sat::Sqabs.apply(0, 0x8000, 0, 16) & 0xffff, 0x7fff);
        assert_eq!(Sat::Suqadd.apply(0x7f, 1, 0, 8) & 0xff, 0x7f);
        assert_eq!(Sat::Usqadd.apply(1, 0xfe, 0, 8) & 0xff, 0);
    }

    #[test]
    fn doubling_products_saturate_only_for_the_two_minimums() {
        assert_eq!(Sat::Sqdmulh { round: false }.apply(0, 0x8000, 0x8000, 16) & 0xffff, 0x7fff);
        assert_eq!(Sat::Sqdmulh { round: false }.apply(0, 0x4000, 0x4000, 16) & 0xffff, 0x2000);
        assert_eq!(Sat::Sqdmulh { round: true }.apply(0, 0x0001, 0x4000, 16) & 0xffff, 1);
        assert_eq!(Sat::Sqdmull.apply(0, 0xffff_ffff_8000_0000, 0xffff_ffff_8000_0000, 64), i64::MAX as u64);
        assert_eq!(Sat::Sqdmlal.apply(1, 2, 3, 32) & 0xffff_ffff, 13);
    }

    #[test]
    fn shifts_by_a_register_go_both_ways() {
        let ushl = Shift::ByReg { signed: false, round: false, saturate: false };
        assert_eq!(ushl.apply(0, 0x81, 1, 8) & 0xff, 0x02);
        assert_eq!(ushl.apply(0, 0x81, 0xff, 8) & 0xff, 0x40);
        assert_eq!(ushl.apply(0, 0x81, 8, 8) & 0xff, 0);
        assert_eq!(ushl.apply(0, u64::MAX, 0xc0, 64), 0);
        let sshl = Shift::ByReg { signed: true, round: false, saturate: false };
        assert_eq!(sshl.apply(0, 0x80, 0x80, 8) & 0xff, 0xff);
        let urshl = Shift::ByReg { signed: false, round: true, saturate: false };
        assert_eq!(urshl.apply(0, 1 << 63, 0xc0, 64), 1);
        assert_eq!(urshl.apply(0, u64::MAX, 0x80, 64), 0);
        let sqshl = Shift::ByReg { signed: true, round: false, saturate: true };
        assert_eq!(sqshl.apply(0, 1, 127, 64), i64::MAX as u64);
        assert_eq!(sqshl.apply(0, u64::MAX, 64, 64), 1 << 63);
        assert_eq!(sqshl.apply(0, 0, 100, 64), 0);
        let uqshl = Shift::ByReg { signed: false, round: false, saturate: true };
        assert_eq!(uqshl.apply(0, 0x40, 2, 8) & 0xff, 0xff);
        assert_eq!(uqshl.apply(0, u64::MAX, 63, 64), u64::MAX);
    }

    #[test]
    fn insertions_keep_what_the_shift_vacates() {
        assert_eq!(Shift::Sri(4).apply(0xab, 0xcd, 0, 8), 0xac);
        assert_eq!(Shift::Sri(8).apply(0xab, 0xcd, 0, 8) & 0xff, 0xab);
        assert_eq!(Shift::Sli(4).apply(0xab, 0xcd, 0, 8) & 0xff, 0xdb);
        assert_eq!(Shift::Sli(0).apply(0xab, 0xcd, 0, 8) & 0xff, 0xcd);
    }

    #[test]
    fn narrowing_shifts_clamp_to_the_narrow_element() {
        let sqshrn = ByImm { signed: true, round: false, amount: -4, clamp: Clamp::Signed, narrow: true, accumulate: false };
        assert_eq!(Shift::ByImm(sqshrn).apply(0, 0x7fff, 0, 16) & 0xff, 0x7f);
        assert_eq!(Shift::ByImm(sqshrn).apply(0, 0x0120, 0, 16) & 0xff, 0x12);
        let sqshrun = ByImm { clamp: Clamp::Unsigned, ..sqshrn };
        assert_eq!(Shift::ByImm(sqshrun).apply(0, 0x8000, 0, 16) & 0xff, 0);
        let urshr = ByImm { signed: false, round: true, amount: -64, clamp: Clamp::Wrap, narrow: false, accumulate: false };
        assert_eq!(Shift::ByImm(urshr).apply(0, 1 << 63, 0, 64), 1);
    }
}

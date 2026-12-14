//! Shifts by an immediate, and the conversions between floating point and fixed point:
//! `0 Q U 011110 immh immb opcode 1 Rn Rd` with `immh` not zero, and the scalar form
//! `01 U 111110 immh immb opcode 1 Rn Rd`.
//!
//! `immh:immb` holds both the element size, as its highest set bit, and the amount: a shift
//! to the left is what is above that bit, and one to the right twice the width less the
//! whole field.

use super::elem::Elem;
use super::fpvec::Fp;
use super::lanes::{bit, bits, field, Shape};
use super::plan::Op;
use super::sat::{ByImm, Clamp, Shift};
use crate::decode::Rounding;

/// What an instruction of the group is.
enum Kind {
    /// To the right, in place.
    Right { round: bool, accumulate: bool },
    Sri,
    Left { clamp: Clamp, signed: bool },
    Sli,
    /// To the right into elements of half the width.
    Narrow { round: bool, signed: bool, clamp: Clamp },
    /// To the left into elements of twice the width.
    Long,
    FromFixed,
    ToFixed,
}

/// The instruction, and whether it has a scalar form.
#[rustfmt::skip]
const fn kind(u: bool, opcode: u32) -> Option<(Kind, bool)> {
    let signed = !u;
    let saturating = if u { Clamp::Unsigned } else { Clamp::Signed };
    Some(match (opcode, u) {
        (0b00000, _) => (Kind::Right { round: false, accumulate: false }, true),
        (0b00010, _) => (Kind::Right { round: false, accumulate: true }, true),
        (0b00100, _) => (Kind::Right { round: true, accumulate: false }, true),
        (0b00110, _) => (Kind::Right { round: true, accumulate: true }, true),
        (0b01000, true) => (Kind::Sri, true),
        (0b01010, false) => (Kind::Left { clamp: Clamp::Wrap, signed: false }, true),
        (0b01010, true) => (Kind::Sli, true),
        // `sqshlu`: a signed number to an unsigned range.
        (0b01100, true) => (Kind::Left { clamp: Clamp::Unsigned, signed: true }, true),
        (0b01110, _) => (Kind::Left { clamp: saturating, signed }, true),
        (0b10000, false) => (Kind::Narrow { round: false, signed: false, clamp: Clamp::Wrap }, false),
        (0b10001, false) => (Kind::Narrow { round: true, signed: false, clamp: Clamp::Wrap }, false),
        // `sqshrun`, `sqrshrun`.
        (0b10000, true) => (Kind::Narrow { round: false, signed: true, clamp: Clamp::Unsigned }, true),
        (0b10001, true) => (Kind::Narrow { round: true, signed: true, clamp: Clamp::Unsigned }, true),
        (0b10010, _) => (Kind::Narrow { round: false, signed, clamp: saturating }, true),
        (0b10011, _) => (Kind::Narrow { round: true, signed, clamp: saturating }, true),
        (0b10100, _) => (Kind::Long, false),
        (0b11100, _) => (Kind::FromFixed, true),
        (0b11111, _) => (Kind::ToFixed, true),
        _ => return None,
    })
}

pub(super) fn decode(word: u32, scalar: bool) -> Option<Op> {
    let (q, u) = (bit(word, 30), bit(word, 29));
    let amount = field(word, 16, 7);
    let size = 28_u32.checked_sub(amount.leading_zeros())? as u8;
    if size > 3 {
        return None;
    }
    let width = bits(size);
    // Both fit in a byte: the field is below twice the width, and the width at most 64.
    let left = amount.wrapping_sub(width) as i8;
    let right = (left as i16).wrapping_sub(width as i16) as i8;
    let (kind, has_scalar) = kind(u, field(word, 11, 5))?;
    if scalar && !has_scalar {
        return None;
    }
    let shape = if scalar { Shape::scalar(size) } else { Shape::vector(size, q) };
    let halves = if scalar { 1 } else { Shape::vector(size, false).count };
    let plain = ByImm { signed: !u, round: false, amount: 0, clamp: Clamp::Wrap, narrow: false, accumulate: false };
    let f: Elem = match kind {
        // What narrows or widens does so between this size and twice it.
        Kind::Narrow { round, signed, clamp } => {
            let shift = ByImm { signed, round, amount: right, clamp, narrow: true, ..plain };
            return (size < 3).then_some(Op::Narrow { f: Shift::ByImm(shift).into(), size, count: halves, upper: q && !scalar });
        }
        Kind::Long => {
            let f = Shift::ByImm(ByImm { amount: left, ..plain }).into();
            return (size < 3).then_some(Op::Long { f, size, count: halves, upper: q, signed: !u, wide_n: false });
        }
        Kind::Right { round, accumulate } => Shift::ByImm(ByImm { round, amount: right, accumulate, ..plain }).into(),
        Kind::Sri => Shift::Sri(right.unsigned_abs()).into(),
        Kind::Left { clamp, signed } => Shift::ByImm(ByImm { signed, amount: left, clamp, ..plain }).into(),
        Kind::Sli => Shift::Sli(left.unsigned_abs()).into(),
        Kind::FromFixed if u => Fp::FromUnsigned(right.unsigned_abs()).into(),
        Kind::FromFixed => Fp::FromSigned(right.unsigned_abs()).into(),
        Kind::ToFixed if u => Fp::ToUnsigned(Rounding::Zero, right.unsigned_abs()).into(),
        Kind::ToFixed => Fp::ToSigned(Rounding::Zero, right.unsigned_abs()).into(),
    };
    let float = matches!(kind, Kind::FromFixed | Kind::ToFixed);
    // The shifts that have a scalar form have it for doublewords only, unless they saturate.
    let saturates = matches!(kind, Kind::Left { clamp: Clamp::Signed | Clamp::Unsigned, .. });
    let exists = if float {
        size >= 2
    } else if scalar {
        size == 3 || saturates
    } else {
        true
    };
    (exists && (scalar || size < 3 || q)).then_some(Op::Map { f, shape })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn amount(word: u32) -> Option<(i8, u8)> {
        match decode(word, false) {
            Some(Op::Map { f: Elem::Shift(Shift::ByImm(shift)), shape }) => Some((shift.amount, shape.size)),
            _ => None,
        }
    }

    #[test]
    fn the_field_holds_the_size_and_the_amount() {
        // `shl v0.4s, v1.4s, #3`, `ushr v0.16b, v1.16b, #8`, `sshr v0.2d, v1.2d, #1`.
        assert_eq!(amount(0x4f23_5420), Some((3, 2)));
        assert_eq!(amount(0x6f08_0420), Some((-8, 0)));
        assert_eq!(amount(0x4f7f_0420), Some((-1, 3)));
        // Doublewords need the whole register.
        assert_eq!(amount(0x0f7f_0420), None);
    }
}

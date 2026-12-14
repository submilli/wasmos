//! Three registers of different shapes: `0 Q U 01110 size 1 Rm opcode 00 Rn Rd`, and the
//! scalar form `01 U 11110 size 1 Rm opcode 00 Rn Rd` of the saturating doubling products.
//!
//! `size` is that of the narrow elements, and `Q` chooses which half of a register they
//! are taken from or written to.

use super::elem::Elem;
use super::int::Int;
use super::lanes::{bit, field, Shape};
use super::plan::Op;
use super::sat::Sat;

/// What an instruction of the group is.
enum Kind {
    /// Wide elements from narrow ones.
    Long(Elem),
    /// Wide elements from wide `n` and narrow `m`.
    Wide(Int),
    /// Narrow elements from wide ones.
    Narrow(Int),
}

fn long(f: impl Into<Elem>) -> Option<Kind> {
    Some(Kind::Long(f.into()))
}

#[rustfmt::skip]
fn kind(u: bool, opcode: u32) -> Option<Kind> {
    match (opcode, u) {
        (0b0000, _) => long(Int::Add),
        (0b0001, _) => Some(Kind::Wide(Int::Add)),
        (0b0010, _) => long(Int::Sub),
        (0b0011, _) => Some(Kind::Wide(Int::Sub)),
        (0b0100, _) => Some(Kind::Narrow(Int::HighHalf { sub: false, round: u })),
        (0b0101, false) => long(Int::Saba),
        (0b0101, true) => long(Int::Uaba),
        (0b0110, _) => Some(Kind::Narrow(Int::HighHalf { sub: true, round: u })),
        (0b0111, false) => long(Int::Sabd),
        (0b0111, true) => long(Int::Uabd),
        (0b1000, _) => long(Int::Mla),
        (0b1001, false) => long(Sat::Sqdmlal),
        (0b1010, _) => long(Int::Mls),
        (0b1011, false) => long(Sat::Sqdmlsl),
        (0b1100, _) => long(Int::Mul),
        (0b1101, false) => long(Sat::Sqdmull),
        (0b1110, false) => long(Int::Pmul),
        _ => None,
    }
}

pub(super) fn decode(word: u32, scalar: bool) -> Option<Op> {
    let (q, u) = (bit(word, 30), bit(word, 29));
    let size = field(word, 22, 2) as u8;
    let kind = kind(u, field(word, 12, 4))?;
    if size == 3 {
        return None;
    }
    let count = if scalar { 1 } else { Shape::vector(size, false).count };
    let signed = !u;
    match kind {
        Kind::Long(f) => {
            // Polynomials of bytes only: of doublewords is a cryptographic extension.
            let exists = match f {
                Elem::Sat(_) => size != 0,
                Elem::Int(Int::Pmul) => size == 0 && !scalar,
                _ => !scalar,
            };
            // The coefficients of a polynomial have no sign.
            let signed = signed && f != Elem::Int(Int::Pmul);
            exists.then_some(Op::Long { f, size, count, upper: q && !scalar, signed, wide_n: false })
        }
        Kind::Wide(f) => (!scalar).then_some(Op::Long { f: f.into(), size, count, upper: q, signed, wide_n: true }),
        Kind::Narrow(f) => (!scalar).then_some(Op::Narrow { f: f.into(), size, count, upper: q }),
    }
}

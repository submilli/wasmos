//! A vector and one element of another: `0 Q U 01111 size L M Rm opcode H 0 Rn Rd`, and the
//! scalar form `01 U 11111 size L M Rm opcode H 0 Rn Rd`.
//!
//! The element is `Rm`'s at the index `H:L:M` holds, as many bits of it as the element size
//! leaves; `M` is the top of the register number where the index does not need it.

use super::elem::Elem;
use super::fpvec::Fp;
use super::int::Int;
use super::lanes::{bit, field, Shape};
use super::plan::Op;
use super::sat::Sat;

/// What an instruction of the group is.
enum Kind {
    Same(Elem),
    Long(Elem),
    Float(Fp),
}

/// The instruction, and whether it has a scalar form.
#[rustfmt::skip]
fn kind(u: bool, opcode: u32) -> Option<(Kind, bool)> {
    let same = |f: Elem, scalar: bool| Some((Kind::Same(f), scalar));
    let long = |f: Elem, scalar: bool| Some((Kind::Long(f), scalar));
    match (opcode, u) {
        (0b0000, true) => same(Int::Mla.into(), false),
        (0b0100, true) => same(Int::Mls.into(), false),
        (0b1000, false) => same(Int::Mul.into(), false),
        (0b1100, false) => same(Sat::Sqdmulh { round: false }.into(), true),
        (0b1101, false) => same(Sat::Sqdmulh { round: true }.into(), true),
        (0b0010, _) => long(Int::Mla.into(), false),
        (0b0110, _) => long(Int::Mls.into(), false),
        (0b1010, _) => long(Int::Mul.into(), false),
        (0b0011, false) => long(Sat::Sqdmlal.into(), true),
        (0b0111, false) => long(Sat::Sqdmlsl.into(), true),
        (0b1011, false) => long(Sat::Sqdmull.into(), true),
        (0b0001, false) => Some((Kind::Float(Fp::Mla), true)),
        (0b0101, false) => Some((Kind::Float(Fp::Mls), true)),
        (0b1001, false) => Some((Kind::Float(Fp::Mul), true)),
        (0b1001, true) => Some((Kind::Float(Fp::Mulx), true)),
        _ => None,
    }
}

/// The form, the second source's register, and the size and index of its element.
pub(super) fn decode(word: u32, scalar: bool) -> Option<(Op, u8, (u8, u8))> {
    let (q, u) = (bit(word, 30), bit(word, 29));
    let size = field(word, 22, 2) as u8;
    let (h, l, m) = (field(word, 11, 1), field(word, 21, 1), field(word, 20, 1));
    let (kind, has_scalar) = kind(u, field(word, 12, 4))?;
    if scalar && !has_scalar {
        return None;
    }
    let float = matches!(kind, Kind::Float(_));
    let low = field(word, 16, 4);
    let (rm, index) = match size {
        1 if !float => (low, (h << 2) | (l << 1) | m),
        2 => ((m << 4) | low, (h << 1) | l),
        // A double, in a register that holds two.
        3 if float && l == 0 && (q || scalar) => ((m << 4) | low, h),
        _ => return None,
    };
    let shape = if scalar { Shape::scalar(size) } else { Shape::vector(size, q) };
    let op = match kind {
        Kind::Same(f) => Op::Map { f, shape },
        Kind::Float(f) => Op::Map { f: f.into(), shape },
        Kind::Long(f) => {
            let count = if scalar { 1 } else { Shape::vector(size, false).count };
            Op::Long { f, size, count, upper: q && !scalar, signed: !u, wide_n: false }
        }
    };
    Some((op, rm as u8, (size, index as u8)))
}

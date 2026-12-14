//! One element from a whole register: `0 Q U 01110 size 11000 opcode 10 Rn Rd`, and the
//! scalar pairwise instructions `01 U 11110 size 11000 opcode 10 Rn Rd`, which reduce the
//! two elements of a register.

use super::elem::Elem;
use super::fpvec::Fp;
use super::int::Int;
use super::lanes::{bit, field, Shape};
use super::plan::Op;

/// The floating-point reduction an opcode names; `second` is bit 23.
const fn float(opcode: u32, second: bool) -> Option<Fp> {
    Some(match (opcode, second) {
        (0b01100, false) => Fp::Maxnm,
        (0b01100, true) => Fp::Minnm,
        (0b01111, false) => Fp::Max,
        (0b01111, true) => Fp::Min,
        _ => return None,
    })
}

pub(super) fn decode(word: u32, scalar: bool) -> Option<Op> {
    let (q, u) = (bit(word, 30), bit(word, 29));
    let size = field(word, 22, 2) as u8;
    let opcode = field(word, 12, 5);
    let double = size & 1 == 1;
    if scalar {
        let fp_shape = Shape { size: if double { 3 } else { 2 }, count: 2 };
        return match (opcode, u) {
            (0b11011, false) => (size == 3).then_some(Op::Across { f: Int::Add.into(), shape: Shape { size, count: 2 } }),
            (0b01101, true) => (size < 2).then_some(Op::Across { f: Fp::Add.into(), shape: fp_shape }),
            (_, true) => float(opcode, size >= 2).map(|f| Op::Across { f: f.into(), shape: fp_shape }),
            _ => None,
        };
    }
    let shape = Shape::vector(size, q);
    // A sum or an extreme of two elements is not an instruction of this group.
    let integer = shape.count >= 4 && size < 3;
    let across = |f: Int| integer.then_some(Op::Across { f: Elem::Int(f), shape });
    match (opcode, u) {
        (0b00011, _) => integer.then_some(Op::AcrossLong { signed: !u, shape }),
        (0b01010, false) => across(Int::Smax),
        (0b01010, true) => across(Int::Umax),
        (0b11010, false) => across(Int::Smin),
        (0b11010, true) => across(Int::Umin),
        (0b11011, false) => across(Int::Add),
        // Of four singles only.
        (_, true) if q && !double => float(opcode, size >= 2).map(|f| Op::Across { f: f.into(), shape: Shape::vector(2, true) }),
        _ => None,
    }
}

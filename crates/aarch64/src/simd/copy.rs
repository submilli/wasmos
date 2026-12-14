//! Copies of elements: `dup`, `ins`, `umov`, `smov`, and `mov` of an element to a scalar.

use super::lanes::{bit, field, Shape};
use super::plan::Op;

/// The element size an `imm5` names by its lowest set bit, and the index its upper bits are.
fn element(imm5: u32) -> Option<(u8, u8)> {
    let size = imm5.trailing_zeros();
    (size <= 3).then(|| (size as u8, imm5.wrapping_shr(size.wrapping_add(1)) as u8))
}

/// `0 Q op 01110000 imm5 0 imm4 1 Rn Rd`, and with bits 30 and 28 set the scalar form.
pub(super) fn decode(word: u32, scalar: bool) -> Option<Op> {
    let (q, op) = (bit(word, 30), bit(word, 29));
    let (imm5, imm4) = (field(word, 16, 5), field(word, 11, 4));
    let (size, index) = element(imm5)?;
    if scalar {
        return (!op && imm4 == 0).then_some(Op::DupElement { index, shape: Shape::scalar(size) });
    }
    if op {
        // `ins` of an element: the source's index is the upper bits of `imm4`.
        let from = imm4.wrapping_shr(size.into()) as u8;
        return q.then_some(Op::InsElement { size, to: index, from });
    }
    let whole = size < 3 || q;
    match imm4 {
        0b0000 if whole => Some(Op::DupElement { index, shape: Shape::vector(size, q) }),
        0b0001 if whole => Some(Op::DupGeneral { shape: Shape::vector(size, q) }),
        0b0011 if q => Some(Op::InsGeneral { size, to: index }),
        // To a 32-bit register from a byte or a halfword, to a 64-bit one from a word too.
        0b0101 if size < 2 || (q && size == 2) => Some(Op::Smov { size, index, wide: q }),
        // To a register of the element's width, or the next wider there is.
        0b0111 if (q && size == 3) || (!q && size < 3) => Some(Op::Umov { size, index }),
        _ => None,
    }
}

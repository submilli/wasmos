//! Instructions that move elements about: `uzp`, `trn`, `zip`, `ext`, `tbl` and `tbx`.

use super::lanes::{bit, build, field, get, Shape};
use super::plan::Op;
use super::Vregs;

/// The instructions with bits 28..24 `01110`, bit 21 clear and bits 15 and 10 clear.
pub(super) fn decode(word: u32) -> Option<Op> {
    let (q, size) = (bit(word, 30), field(word, 22, 2) as u8);
    let shape = Shape::vector(size, q);
    if bit(word, 29) {
        // `ext`: the position is in bytes, and stays within the vector.
        let position = field(word, 11, 4) as u8;
        return (size == 0 && (q || position < 8)).then_some(Op::Ext { position, q });
    }
    if !bit(word, 11) {
        let len = (field(word, 13, 2) as u8).wrapping_add(1);
        return (size == 0).then_some(Op::Table { len, keep: bit(word, 12), q });
    }
    if size == 3 && !q {
        return None;
    }
    let second = bit(word, 14);
    match field(word, 12, 2) {
        0b01 => Some(Op::Uzp { second, shape }),
        0b10 => Some(Op::Trn { second, shape }),
        0b11 => Some(Op::Zip { second, shape }),
        _ => None,
    }
}

/// Bit `r` for each of the `len` registers of a table that starts at `rn`.
pub(super) fn table_registers(rn: u8, len: u8) -> u32 {
    1_u32.wrapping_shl(len.into()).wrapping_sub(1).rotate_left(rn.into())
}

/// `tbl` and `tbx`: `fallback` is what a byte that picks nothing becomes.
pub(super) fn table(regs: &Vregs, rn: u8, len: u8, q: bool, indices: u128, fallback: u128) -> u128 {
    build(Shape::vector(0, q), |i| {
        let index = get(indices, 0, i) as u8;
        let (register, byte) = (index / 16, index % 16);
        if register < len {
            get(regs.get(rn.wrapping_add(register) & 31), 0, byte)
        } else {
            get(fallback, 0, i)
        }
    })
}

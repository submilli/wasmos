//! Immediates: a constant in a register, and the masks a logical instruction can hold.

use super::asm;

/// Up to four instruction words.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Words {
    words: [u32; 4],
    len: u8,
}

impl Words {
    fn push(&mut self, word: u32) {
        if let Some(slot) = self.words.get_mut(usize::from(self.len)) {
            *slot = word;
            self.len = self.len.saturating_add(1);
        }
    }

    #[must_use]
    pub fn as_slice(&self) -> &[u32] {
        self.words.get(..usize::from(self.len)).unwrap_or(&[])
    }
}

/// `rd = value`: a `movz` and a `movk` for each further sixteen bits that are not zero.
#[must_use]
pub fn mov_imm(rd: u8, value: u64) -> Words {
    let mut out = Words::default();
    for hw in 0..4_u8 {
        let part = (value >> (16 * u32::from(hw))) as u16;
        if part == 0 {
            continue;
        }
        out.push(if out.len == 0 { asm::movz(rd, part, hw) } else { asm::movk(rd, part, hw) });
    }
    if out.len == 0 {
        out.push(asm::movz(rd, 0, 0));
    }
    out
}

/// The `N:immr:imms` of the 64-bit logical immediate `value`, if it is one: a run of ones,
/// rotated, repeated in elements of 2, 4, 8, 16, 32 or 64 bits.
#[must_use]
pub fn logical_imm(value: u64) -> Option<u32> {
    if value == 0 || value == u64::MAX {
        return None;
    }
    // The smallest element the value repeats in.
    let mut size = 64_u32;
    while size > 2 {
        let half = size / 2;
        let mask = u64::MAX >> (64_u32.wrapping_sub(half));
        if (value & mask) != ((value >> half) & mask) {
            break;
        }
        size = half;
    }
    let mask = u64::MAX >> (64_u32.wrapping_sub(size));
    let element = value & mask;
    // Rotated right until its ones are a run from bit 0.
    let rotate = |by: u32| if by == 0 { element } else { ((element >> by) | (element << (size.wrapping_sub(by)))) & mask };
    let ones = element.count_ones();
    let run = u64::MAX >> (64_u32.wrapping_sub(ones));
    let right = (0..size).find(|&by| rotate(by) == run)?;
    // The element is the run rotated right by `immr`.
    let immr = size.wrapping_sub(right).checked_rem(size).unwrap_or(0);
    let n = u32::from(size == 64);
    let imms = (!(size.wrapping_mul(2).wrapping_sub(1)) & 0x3f) | ones.wrapping_sub(1);
    Some(n << 12 | immr << 6 | imms)
}

//! The elements of a vector register.
//!
//! A register is a `u128` whose bit 0 is bit 0 of element 0. An element travels as a `u64`,
//! zero-extended; `size` is the base-two logarithm of its bytes, 0 to 3.

/// The elements an instruction computes: `count` of them, of `size`. Whatever a register
/// holds above them is written as zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Shape {
    pub size: u8,
    pub count: u8,
}

impl Shape {
    /// A vector of 64 bits, or of 128 if `q`.
    pub(super) const fn vector(size: u8, q: bool) -> Self {
        let bytes: u8 = if q { 16 } else { 8 };
        Self { size, count: bytes.wrapping_shr(size as u32 & 3) }
    }

    pub(super) const fn scalar(size: u8) -> Self {
        Self { size, count: 1 }
    }

    pub(super) const fn bits(self) -> u32 {
        bits(self.size)
    }
}

/// Bits of an element of `size`.
pub(super) const fn bits(size: u8) -> u32 {
    8_u32.wrapping_shl(size as u32 & 3)
}

/// The low `bits` bits set.
pub(super) const fn mask(bits: u32) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        1_u64.wrapping_shl(bits).wrapping_sub(1)
    }
}

/// The low `bits` bits of `value` as a signed number.
pub(super) const fn sx(value: u64, bits: u32) -> i64 {
    let unused = 64_u32.saturating_sub(bits);
    (value.wrapping_shl(unused) as i64).wrapping_shr(unused)
}

/// Element `index` of `vector`. An element past the register is zero.
pub(super) fn get(vector: u128, size: u8, index: u8) -> u64 {
    let at = u32::from(index).wrapping_mul(bits(size));
    (vector.checked_shr(at).unwrap_or(0) as u64) & mask(bits(size))
}

/// `vector` with element `index` replaced by the low bits of `value`.
pub(super) fn set(vector: u128, size: u8, index: u8, value: u64) -> u128 {
    let at = u32::from(index).wrapping_mul(bits(size));
    let field = u128::from(mask(bits(size)));
    match field.checked_shl(at) {
        Some(place) => (vector & !place) | (u128::from(value) & field).wrapping_shl(at),
        None => vector,
    }
}

/// A register of `shape` whose element `i` is `element(i)`.
pub(super) fn build(shape: Shape, mut element: impl FnMut(u8) -> u64) -> u128 {
    let mut vector = 0;
    for index in 0..shape.count {
        vector = set(vector, shape.size, index, element(index));
    }
    vector
}

/// The lower or the upper 64 bits of a register, as a register.
pub(super) const fn half(vector: u128, upper: bool) -> u128 {
    if upper {
        vector >> 64
    } else {
        vector & u64::MAX as u128
    }
}

/// Bits `lo..lo + len` of an instruction word.
pub(super) const fn field(word: u32, lo: u32, len: u32) -> u32 {
    word.wrapping_shr(lo) & !u32::MAX.wrapping_shl(len)
}

/// One bit of an instruction word.
pub(super) const fn bit(word: u32, at: u32) -> bool {
    word.wrapping_shr(at) & 1 == 1
}

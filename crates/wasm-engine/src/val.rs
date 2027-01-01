//! Values as the embedder passes them, and as compiled code is handed them.

use wasmos_wasm_compile::ValType;

/// A value. A float is held as its bits, so that a NaN keeps its payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Val {
    /// An `i32`.
    I32(i32),
    /// An `i64`.
    I64(i64),
    /// The bits of an `f32`.
    F32(u32),
    /// The bits of an `f64`.
    F64(u64),
}

impl Val {
    /// The type of the value.
    pub fn ty(&self) -> ValType {
        match self {
            Self::I32(_) => ValType::I32,
            Self::I64(_) => ValType::I64,
            Self::F32(_) => ValType::F32,
            Self::F64(_) => ValType::F64,
        }
    }

    /// The zero of a type.
    pub fn zero(ty: ValType) -> Self {
        Self::from_bits(ty, 0)
    }

    /// The value of type `ty` with these bits; for a 32-bit type, the low half.
    pub fn from_bits(ty: ValType, bits: u64) -> Self {
        // Truncation is the point: a 32-bit value is the low half of its word.
        let low = (bits & 0xffff_ffff) as u32;
        match ty {
            ValType::I32 => Self::I32(low.cast_signed()),
            ValType::I64 => Self::I64(bits.cast_signed()),
            ValType::F32 => Self::F32(low),
            ValType::F64 => Self::F64(bits),
        }
    }

    /// The bits of the value, a 32-bit one zero-extended.
    pub fn to_bits(&self) -> u64 {
        match *self {
            Self::I32(value) => u64::from(value.cast_unsigned()),
            Self::I64(value) => value.cast_unsigned(),
            Self::F32(bits) => u64::from(bits),
            Self::F64(bits) => bits,
        }
    }

    /// An `f32`.
    pub fn f32(value: f32) -> Self {
        Self::F32(value.to_bits())
    }

    /// An `f64`.
    pub fn f64(value: f64) -> Self {
        Self::F64(value.to_bits())
    }
}

impl From<i32> for Val {
    fn from(value: i32) -> Self {
        Self::I32(value)
    }
}

impl From<i64> for Val {
    fn from(value: i64) -> Self {
        Self::I64(value)
    }
}

/// One value in an array passed between the host and compiled code: 16 bytes, aligned, of
/// which a value of today's types uses the first 4 or 8 (`layout::VALUE_SLOT`).
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Slot(pub(crate) [u64; 2]);

const _: () = assert!(size_of::<Slot>() == wasmos_wasm_compile::layout::VALUE_SLOT as usize);

impl Slot {
    pub(crate) fn of(value: &Val) -> Self {
        Self([value.to_bits(), 0])
    }

    /// Reads a value compiled code stored. It wrote as many bytes as the type has, so the
    /// rest of the word is whatever was there.
    pub(crate) fn get(&self, ty: ValType) -> Val {
        let [bits, _] = self.0;
        Val::from_bits(ty, bits)
    }
}

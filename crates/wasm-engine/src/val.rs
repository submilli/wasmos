//! Values as the embedder passes them, and as compiled code is handed them.

use std::num::NonZeroU64;

use wasmos_wasm_compile::{RefType, ValType};

use crate::error::Error;
use crate::func::Func;
use crate::store::Store;

/// An opaque host reference (`externref`). Non-null: null is `None` in [`Val::ExternRef`].
///
/// The engine never allocates for an `externref`; it carries the word the embedder hands in
/// unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ExternRef(NonZeroU64);

impl ExternRef {
    /// Wraps a non-zero opaque word as an `externref`. Returns `None` for 0.
    pub fn new(raw: u64) -> Option<Self> {
        NonZeroU64::new(raw).map(Self)
    }

    /// Wraps a non-zero opaque word as an `externref`.
    pub fn from_nonzero(raw: NonZeroU64) -> Self {
        Self(raw)
    }

    /// The opaque non-zero word.
    pub fn raw(self) -> u64 {
        self.0.get()
    }
}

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
    /// A function reference, or null.
    FuncRef(Option<Func>),
    /// An opaque host reference, or null.
    ExternRef(Option<ExternRef>),
}

impl Val {
    /// The type of the value.
    pub fn ty(&self) -> ValType {
        match self {
            Self::I32(_) => ValType::I32,
            Self::I64(_) => ValType::I64,
            Self::F32(_) => ValType::F32,
            Self::F64(_) => ValType::F64,
            Self::FuncRef(_) => ValType::FuncRef,
            Self::ExternRef(_) => ValType::ExternRef,
        }
    }

    /// The zero (or null) of a type.
    pub fn zero(ty: ValType) -> Self {
        match ty {
            ValType::I32 => Self::I32(0),
            ValType::I64 => Self::I64(0),
            ValType::F32 => Self::F32(0),
            ValType::F64 => Self::F64(0),
            ValType::FuncRef => Self::FuncRef(None),
            ValType::ExternRef => Self::ExternRef(None),
        }
    }

    /// A null reference of type `ty`.
    pub fn null(ty: RefType) -> Self {
        Self::zero(ty.val_type())
    }

    /// Decodes a value of type `ty` from its raw 64-bit representation in `store`.
    pub(crate) fn from_bits_in(store: &Store, ty: ValType, bits: u64) -> Result<Self, Error> {
        let low = (bits & 0xffff_ffff) as u32;
        Ok(match ty {
            ValType::I32 => Self::I32(low.cast_signed()),
            ValType::I64 => Self::I64(bits.cast_signed()),
            ValType::F32 => Self::F32(low),
            ValType::F64 => Self::F64(bits),
            ValType::ExternRef => Self::ExternRef(ExternRef::new(bits)),
            ValType::FuncRef => {
                if bits == 0 {
                    Self::FuncRef(None)
                } else {
                    let record = usize::try_from(bits)
                        .map_err(|_| Error::Internal("a function record outside address space"))?;
                    Self::FuncRef(Some(store.func_from_record(record)?))
                }
            }
        })
    }

    /// Encodes a value into its raw 64-bit representation for `store`.
    pub(crate) fn to_bits_in(self, store: &Store) -> Result<u64, Error> {
        Ok(match self {
            Self::I32(value) => u64::from(value.cast_unsigned()),
            Self::I64(value) => value.cast_unsigned(),
            Self::F32(bits) => u64::from(bits),
            Self::F64(bits) => bits,
            Self::ExternRef(value) => value.map_or(0, ExternRef::raw),
            Self::FuncRef(None) => 0,
            Self::FuncRef(Some(func)) => {
                let record = store.func(func.0)?.record;
                u64::try_from(record)
                    .map_err(|_| Error::Internal("a function record outside 64 bits"))?
            }
        })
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
    pub(crate) fn of_in(store: &Store, value: &Val) -> Result<Self, Error> {
        Ok(Self([value.to_bits_in(store)?, 0]))
    }

    /// Reads a value compiled code stored. It wrote as many bytes as the type has, so the
    /// rest of the word is whatever was there.
    pub(crate) fn get_in(&self, store: &Store, ty: ValType) -> Result<Val, Error> {
        let [bits, _] = self.0;
        Val::from_bits_in(store, ty, bits)
    }
}

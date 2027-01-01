//! The types of the module model (`docs/wasm-engine.md` §2).
//!
//! These are the specification's types for the part of Wasm the engine accepts.

use std::fmt;

/// The type of a reference value (`funcref`, `externref` or `exnref`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RefType {
    /// A reference to a function, or null.
    FuncRef,
    /// An opaque host reference, or null.
    ExternRef,
    /// A reference to an exception, or null. Only a local or a block of a function can
    /// have this type (`docs/wasm-engine.md` §2.3).
    ExnRef,
}

impl RefType {
    /// This reference type as a value type.
    pub fn val_type(self) -> ValType {
        match self {
            Self::FuncRef => ValType::FuncRef,
            Self::ExternRef => ValType::ExternRef,
            Self::ExnRef => ValType::ExnRef,
        }
    }
}

impl fmt::Display for RefType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::FuncRef => "funcref",
            Self::ExternRef => "externref",
            Self::ExnRef => "exnref",
        })
    }
}

/// The type of a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ValType {
    /// A 32-bit integer.
    I32,
    /// A 64-bit integer.
    I64,
    /// A 32-bit float.
    F32,
    /// A 64-bit float.
    F64,
    /// A 128-bit vector.
    V128,
    /// A reference to a function, or null.
    FuncRef,
    /// An opaque host reference, or null.
    ExternRef,
    /// A reference to an exception, or null. Only a local or a block of a function can
    /// have this type (`docs/wasm-engine.md` §2.3).
    ExnRef,
}

impl ValType {
    /// Whether a value of this type is a reference to an exception.
    pub fn is_exception(self) -> bool {
        self == Self::ExnRef
    }
}

impl fmt::Display for ValType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ValType::I32 => "i32",
            ValType::I64 => "i64",
            ValType::F32 => "f32",
            ValType::F64 => "f64",
            ValType::V128 => "v128",
            ValType::FuncRef => "funcref",
            ValType::ExternRef => "externref",
            ValType::ExnRef => "exnref",
        })
    }
}

/// The type of a function: what it takes and what it returns.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FuncType {
    params: Box<[ValType]>,
    results: Box<[ValType]>,
}

impl FuncType {
    /// A function type with the given parameters and results.
    pub fn new(
        params: impl IntoIterator<Item = ValType>,
        results: impl IntoIterator<Item = ValType>,
    ) -> Self {
        Self { params: params.into_iter().collect(), results: results.into_iter().collect() }
    }

    /// The parameter types, in order.
    pub fn params(&self) -> &[ValType] {
        &self.params
    }

    /// The result types, in order.
    pub fn results(&self) -> &[ValType] {
        &self.results
    }

    /// Whether a parameter or a result is a reference to an exception.
    pub fn has_exception(&self) -> bool {
        self.params.iter().chain(self.results.iter()).any(|ty| ty.is_exception())
    }
}

impl fmt::Display for FuncType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let list = |f: &mut fmt::Formatter<'_>, types: &[ValType]| -> fmt::Result {
            f.write_str("(")?;
            for (i, ty) in types.iter().enumerate() {
                if i > 0 {
                    f.write_str(", ")?;
                }
                write!(f, "{ty}")?;
            }
            f.write_str(")")
        };
        list(f, &self.params)?;
        f.write_str(" -> ")?;
        list(f, &self.results)
    }
}

/// The type of an index into a memory or a table: the specification's address type.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum AddrType {
    /// Indexed by `i32`, as every memory and table of WebAssembly 1.0 is.
    #[default]
    I32,
    /// Indexed by `i64` (the `memory64` proposal).
    I64,
}

impl AddrType {
    /// The value type of an index.
    pub fn val_type(self) -> ValType {
        match self {
            Self::I32 => ValType::I32,
            Self::I64 => ValType::I64,
        }
    }
}

/// The least size of a table or memory, and the most it may grow to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Limits {
    /// The size it starts with.
    pub min: u64,
    /// The size it may not grow past, if it has one.
    pub max: Option<u64>,
}

impl Limits {
    /// Whether something with these limits can stand in where `wanted` is imported: it is at
    /// least as large, and it promises not to grow past what the importer allows.
    pub fn satisfies(&self, wanted: &Limits) -> bool {
        if self.min < wanted.min {
            return false;
        }
        match (self.max, wanted.max) {
            (_, None) => true,
            (None, Some(_)) => false,
            (Some(have), Some(want)) => have <= want,
        }
    }
}

/// The type of a table of references. Sizes are in elements.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TableType {
    /// The type of elements the table holds.
    pub element: RefType,
    /// The table's size limits.
    pub limits: Limits,
    /// The type of its indices.
    pub addr: AddrType,
}

impl TableType {
    /// The type of a table indexed by `i32`.
    pub fn new(element: RefType, min: u64, max: Option<u64>) -> Self {
        Self { element, limits: Limits { min, max }, addr: AddrType::I32 }
    }

    /// The type of a table indexed by `i64`.
    pub fn new64(element: RefType, min: u64, max: Option<u64>) -> Self {
        Self { element, limits: Limits { min, max }, addr: AddrType::I64 }
    }

    /// The most elements a table with indices of this type can declare.
    pub fn max_elements(&self) -> u64 {
        match self.addr {
            AddrType::I32 => u64::from(u32::MAX),
            AddrType::I64 => u64::MAX,
        }
    }

    /// Whether a table of this type can stand in where one of type `wanted` is imported.
    pub fn satisfies(&self, wanted: &TableType) -> bool {
        self.element == wanted.element
            && self.addr == wanted.addr
            && self.limits.satisfies(&wanted.limits)
    }
}

/// The type of a memory. Sizes are in pages of 64 KiB.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MemoryType {
    /// The memory's size limits.
    pub limits: Limits,
    /// The type of its indices.
    pub addr: AddrType,
}

impl MemoryType {
    /// The type of a memory indexed by `i32`.
    pub fn new(min: u64, max: Option<u64>) -> Self {
        Self { limits: Limits { min, max }, addr: AddrType::I32 }
    }

    /// The type of a memory indexed by `i64`.
    pub fn new64(min: u64, max: Option<u64>) -> Self {
        Self { limits: Limits { min, max }, addr: AddrType::I64 }
    }

    /// Whether a memory of this type can stand in where one of type `wanted` is imported.
    pub fn satisfies(&self, wanted: &MemoryType) -> bool {
        self.addr == wanted.addr && self.limits.satisfies(&wanted.limits)
    }

    /// The most pages a memory with indices of this type can have: what the indices can
    /// name.
    pub fn max_pages(&self) -> u64 {
        match self.addr {
            AddrType::I32 => MAX_PAGES,
            AddrType::I64 => MAX_PAGES64,
        }
    }
}

/// The type of a global: what it holds and whether it can be written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct GlobalType {
    /// The type of the value.
    pub content: ValType,
    /// Whether `global.set` may write it.
    pub mutable: bool,
}

/// The type of something a module imports or exports.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ExternType {
    /// A function.
    Func(FuncType),
    /// A table.
    Table(TableType),
    /// A memory.
    Memory(MemoryType),
    /// A global.
    Global(GlobalType),
    /// A tag: the type of the values an exception with it carries, as the parameters of a
    /// function type with no results.
    Tag(FuncType),
}

/// The bytes of one page of memory.
pub const PAGE_SIZE: u64 = 65536;

/// The most pages a memory indexed by `i32` can have: 4 GiB.
pub const MAX_PAGES: u64 = 65536;

/// The most pages a memory indexed by `i64` can have: 2^64 bytes.
pub const MAX_PAGES64: u64 = 1 << 48;

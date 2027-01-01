//! The module model: what a module declares, as a structure of our own
//! (`docs/wasm-engine.md` §2).
//!
//! A [`ModuleDesc`] is everything about a module but the bodies of its functions. The parser
//! fills one in from a Wasm binary ([`crate::parse`]); nothing in the compiler or the runtime
//! reads the binary after that.

use crate::types::{ExternType, FuncType, GlobalType, MemoryType, TableType};

/// What kind of thing an import or export is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExternKind {
    /// A function.
    Func,
    /// A table.
    Table,
    /// A memory.
    Memory,
    /// A global.
    Global,
}

/// One import of a module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Import {
    /// The name of the module imported from.
    pub module: String,
    /// The name of the item in that module.
    pub name: String,
    /// What is imported.
    pub kind: ImportKind,
}

/// What an import asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImportKind {
    /// A function of the type with this index in [`ModuleDesc::types`].
    Func(u32),
    /// A table.
    Table(TableType),
    /// A memory.
    Memory(MemoryType),
    /// A global.
    Global(GlobalType),
}

/// One export of a module: a name for an index in one of the index spaces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Export {
    /// The export's name.
    pub name: String,
    /// Which index space `index` is in.
    pub kind: ExternKind,
    /// The index of the exported item.
    pub index: u32,
}

/// A constant expression: the initial value of a global or the offset of a segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConstExpr {
    /// `i32.const`.
    I32(i32),
    /// `i64.const`.
    I64(i64),
    /// `f32.const`, as its bits.
    F32(u32),
    /// `f64.const`, as its bits.
    F64(u64),
    /// `global.get` of an imported global.
    GlobalGet(u32),
}

/// An active element segment: function references written to a table at instantiation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElementSegment {
    /// The table written to.
    pub table: u32,
    /// Where in the table the first reference goes.
    pub offset: ConstExpr,
    /// The functions referred to, by index.
    pub funcs: Vec<u32>,
}

/// An active data segment: bytes written to a memory at instantiation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataSegment {
    /// The memory written to.
    pub memory: u32,
    /// Where in the memory the first byte goes.
    pub offset: ConstExpr,
    /// The bytes.
    pub bytes: Vec<u8>,
}

/// A module, but for the bodies of its functions.
///
/// Every index space lists its imports first, as the specification has it: `funcs[i]` for
/// `i < imported_funcs` is the type of the `i`-th imported function.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ModuleDesc {
    /// The function types the module declares.
    pub types: Vec<FuncType>,
    /// The imports, in the order the module lists them.
    pub imports: Vec<Import>,
    /// The type index of every function, imported ones first.
    pub funcs: Vec<u32>,
    /// Every table, imported ones first.
    pub tables: Vec<TableType>,
    /// Every memory, imported ones first.
    pub memories: Vec<MemoryType>,
    /// Every global, imported ones first.
    pub globals: Vec<GlobalType>,
    /// The initial value of each global the module defines, in order.
    pub global_inits: Vec<ConstExpr>,
    /// The exports.
    pub exports: Vec<Export>,
    /// The function run at the end of instantiation, if there is one.
    pub start: Option<u32>,
    /// The element segments.
    pub elements: Vec<ElementSegment>,
    /// The data segments.
    pub data: Vec<DataSegment>,
    /// How many of `funcs` are imported.
    pub imported_funcs: u32,
    /// How many of `tables` are imported.
    pub imported_tables: u32,
    /// How many of `memories` are imported.
    pub imported_memories: u32,
    /// How many of `globals` are imported.
    pub imported_globals: u32,
}

impl ModuleDesc {
    /// The type of the function with this index, imported or defined.
    pub fn func_type(&self, func: u32) -> Option<&FuncType> {
        let ty = self.funcs.get(usize::try_from(func).ok()?)?;
        self.types.get(usize::try_from(*ty).ok()?)
    }

    /// Whether the function with this index is imported.
    pub fn is_imported_func(&self, func: u32) -> bool {
        func < self.imported_funcs
    }

    /// How many functions the module defines itself.
    pub fn defined_funcs(&self) -> u32 {
        u32::try_from(self.funcs.len()).unwrap_or(u32::MAX).saturating_sub(self.imported_funcs)
    }

    /// The functions this module defines that something other than a direct call can reach:
    /// the exported ones and the ones an element segment names. Sorted, each once.
    ///
    /// An instance keeps a function record for each of these and for no other, so a reference
    /// to a function is the address of its record (`docs/wasm-engine.md` §3.3).
    pub fn escaping_funcs(&self) -> Vec<u32> {
        let exported = self
            .exports
            .iter()
            .filter(|export| export.kind == ExternKind::Func)
            .map(|export| export.index);
        let in_tables = self.elements.iter().flat_map(|segment| segment.funcs.iter().copied());
        let mut funcs: Vec<u32> = exported
            .chain(in_tables)
            .chain(self.start)
            .filter(|func| !self.is_imported_func(*func))
            .collect();
        funcs.sort_unstable();
        funcs.dedup();
        funcs
    }

    /// The type of an export, looked up in the index space it names.
    pub fn export_type(&self, export: &Export) -> Option<ExternType> {
        let index = usize::try_from(export.index).ok()?;
        Some(match export.kind {
            ExternKind::Func => ExternType::Func(self.func_type(export.index)?.clone()),
            ExternKind::Table => ExternType::Table(*self.tables.get(index)?),
            ExternKind::Memory => ExternType::Memory(*self.memories.get(index)?),
            ExternKind::Global => ExternType::Global(*self.globals.get(index)?),
        })
    }

    /// The type an import asks for.
    pub fn import_type(&self, import: &Import) -> Option<ExternType> {
        Some(match &import.kind {
            ImportKind::Func(ty) => {
                ExternType::Func(self.types.get(usize::try_from(*ty).ok()?)?.clone())
            }
            ImportKind::Table(ty) => ExternType::Table(*ty),
            ImportKind::Memory(ty) => ExternType::Memory(*ty),
            ImportKind::Global(ty) => ExternType::Global(*ty),
        })
    }
}

//! The module model: what a module declares, as a structure of our own
//! (`docs/wasm-engine.md` §2).
//!
//! A [`ModuleDesc`] is everything about a module but the bodies of its functions. The parser
//! fills one in from a Wasm binary ([`crate::parse`]); nothing in the compiler or the runtime
//! reads the binary after that.

use crate::types::{ExternType, FuncType, GlobalType, MemoryType, RefType, TableType};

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
    /// A tag.
    Tag,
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
    /// A tag of the type with this index in [`ModuleDesc::types`].
    Tag(u32),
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

/// One instruction of a constant expression.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConstOp {
    /// `i32.const`.
    I32Const(i32),
    /// `i64.const`.
    I64Const(i64),
    /// `f32.const`, as its bits.
    F32Const(u32),
    /// `f64.const`, as its bits.
    F64Const(u64),
    /// `v128.const`, as its 128 little-endian bits.
    V128Const(u128),
    /// `global.get` of an imported immutable global.
    GlobalGet(u32),
    /// `ref.null`.
    RefNull(RefType),
    /// `ref.func`.
    RefFunc(u32),
    /// `i32.add`.
    I32Add,
    /// `i32.sub`.
    I32Sub,
    /// `i32.mul`.
    I32Mul,
    /// `i64.add`.
    I64Add,
    /// `i64.sub`.
    I64Sub,
    /// `i64.mul`.
    I64Mul,
}

/// A constant expression: the initial value of a global, the offset of a segment, or an item
/// of an element segment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConstExpr {
    /// The instructions, in evaluation order, without the terminating `end`.
    pub ops: Vec<ConstOp>,
}

impl ConstExpr {
    /// Every function referenced by `ref.func` in this expression.
    pub fn ref_funcs(&self) -> impl Iterator<Item = u32> + '_ {
        self.ops.iter().filter_map(|op| match *op {
            ConstOp::RefFunc(func) => Some(func),
            _ => None,
        })
    }
}

/// How an element segment behaves at instantiation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ElementKind {
    /// Copied into `table` at `offset` during instantiation, then dropped.
    Active {
        /// The table written to.
        table: u32,
        /// Where in the table the first element goes.
        offset: ConstExpr,
    },
    /// Kept by the instance for `table.init` until `elem.drop`.
    Passive,
    /// Declares function references only; dropped immediately.
    Declared,
}

/// The elements of an element segment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ElementItems {
    /// Function indices.
    Funcs(Vec<u32>),
    /// Constant expressions evaluating to reference values.
    Exprs(Vec<ConstExpr>),
}

/// An element segment: references written to a table at instantiation or by `table.init`,
/// or declared for `ref.func`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElementSegment {
    /// Active, passive, or declarative.
    pub kind: ElementKind,
    /// The element reference type.
    pub ty: RefType,
    /// The items.
    pub items: ElementItems,
}

/// How a data segment behaves at instantiation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DataKind {
    /// Copied into `memory` at `offset` during instantiation, then dropped.
    Active {
        /// The memory written to.
        memory: u32,
        /// Where in the memory the first byte goes.
        offset: ConstExpr,
    },
    /// Kept by the instance for `memory.init` until `data.drop`.
    Passive,
}

/// A data segment: bytes written to a memory at instantiation or by `memory.init`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataSegment {
    /// Active or passive.
    pub kind: DataKind,
    /// The bytes.
    pub bytes: Vec<u8>,
}

/// What a module has that WebAssembly does not (`docs/wasm-engine.md` §2.1). Everything
/// is empty for a module as the specification has it, which is what the parser makes; an
/// embedder switches each on, by [`ModuleOptions`](crate::ModuleOptions) for a Wasm binary
/// or here for a module it describes itself.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Extensions {
    /// The globals whose value belongs to a thread: compiled code reads such a global from
    /// the thread it runs on, not from the instance. Indices into [`ModuleDesc::globals`],
    /// imported or defined; sorted, each once, and each of a mutable global.
    pub thread_globals: Vec<u32>,
    /// Imported thread-scoped globals `first..end` whose cells are one after the other in a
    /// thread's block, in the order of their indices: what a module has that imports, in
    /// their order, the thread-scoped globals another defines. Compiled code then reaches
    /// each from the place of the first, and the runtime refuses to link the module with
    /// globals that are not so (`docs/wasm-engine.md` §3.8). `None`: each has its own place.
    pub thread_run: Option<(u32, u32)>,
    /// Thread-scoped global `.0` is in cell `.1` of every thread's block: what an embedder
    /// says that knows the order in which its stores are given their thread-scoped globals.
    /// Compiled code then reaches that global, and the others whose cells are a known
    /// distance from its cell (the run above, or the ones the module defines), at a
    /// constant distance from the block, and the runtime refuses to instantiate the module
    /// in a store where the global is in another cell (`docs/wasm-engine.md` §3.8).
    /// `None`: every place is read from the instance.
    pub thread_cell: Option<(u32, u32)>,
    /// The function compiled code calls at a safepoint when the embedder asked for a poll:
    /// imported or defined, of type `[] -> []`. `None`: code of this module runs no poll.
    pub poll: Option<u32>,
    /// The functions whose entry runs no poll, whatever was asked for: those that run
    /// before the thread is ready for one. Sorted, each once. Their loops still do.
    pub unpolled: Vec<u32>,
    /// The tables whose active segments are not applied when the module is instantiated but
    /// to each element when it is first called (`docs/wasm-engine.md` §4.4): what a module
    /// with a table of very many functions, few of which an instance ever calls, says of
    /// it. Each is a table of functions the module defines and does not export, so only an
    /// indirect call of the module's own code reaches it, and every segment for it is a
    /// list of functions at a constant offset that fits the table. Sorted, each once.
    pub lazy_tables: Vec<u32>,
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
    /// The type index of every tag, imported ones first: the type's parameters are the
    /// values an exception with the tag carries, and it has no results.
    pub tags: Vec<u32>,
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
    /// How many of `tags` are imported.
    pub imported_tags: u32,
    /// What the module has beyond WebAssembly. Empty unless an embedder asked.
    pub extensions: Extensions,
}

impl ModuleDesc {
    /// The type of the function with this index, imported or defined.
    pub fn func_type(&self, func: u32) -> Option<&FuncType> {
        let ty = self.funcs.get(usize::try_from(func).ok()?)?;
        self.types.get(usize::try_from(*ty).ok()?)
    }

    /// The type of the tag with this index, imported or defined.
    pub fn tag_type(&self, tag: u32) -> Option<&FuncType> {
        let ty = self.tags.get(usize::try_from(tag).ok()?)?;
        self.types.get(usize::try_from(*ty).ok()?)
    }

    /// Whether the segments of table `table` are applied as its elements are first called
    /// ([`Extensions::lazy_tables`]).
    pub fn is_lazy_table(&self, table: u32) -> bool {
        self.extensions.lazy_tables.binary_search(&table).is_ok()
    }

    /// The segments of the tables that are filled lazily, in the order they would be
    /// applied: the table, its first element the segment is for, the functions, and which
    /// segment it is. A segment whose offset is no constant is left out, which validation
    /// refuses.
    pub fn lazy_segments(&self) -> impl Iterator<Item = (u32, u64, &[u32], usize)> {
        self.elements.iter().enumerate().filter_map(|(at, segment)| {
            let ElementKind::Active { table, offset } = &segment.kind else { return None };
            let ElementItems::Funcs(funcs) = &segment.items else { return None };
            let first = match offset.ops.as_slice() {
                [ConstOp::I64Const(first)] => u64::try_from(*first).ok()?,
                [ConstOp::I32Const(first)] => u64::from(first.cast_unsigned()),
                _ => return None,
            };
            self.is_lazy_table(*table).then_some((*table, first, funcs.as_slice(), at))
        })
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
    /// the exported ones, the start function, the ones named in a global initializer, and the
    /// ones an element segment (active, passive, or declarative) names. Sorted, each once.
    ///
    /// An instance keeps a function record for each of these and for no other, so a reference
    /// to a function is the address of its record (`docs/wasm-engine.md` §3.3).
    pub fn escaping_funcs(&self) -> Vec<u32> {
        let mut funcs: Vec<u32> = Vec::new();
        funcs.extend(
            self.exports
                .iter()
                .filter(|export| export.kind == ExternKind::Func)
                .map(|export| export.index),
        );
        funcs.extend(self.start);
        for init in &self.global_inits {
            funcs.extend(init.ref_funcs());
        }
        for segment in &self.elements {
            match &segment.items {
                ElementItems::Funcs(list) => funcs.extend(list.iter().copied()),
                ElementItems::Exprs(exprs) => {
                    for expr in exprs {
                        funcs.extend(expr.ref_funcs());
                    }
                }
            }
        }
        funcs.retain(|func| !self.is_imported_func(*func));
        funcs.sort_unstable();
        funcs.dedup();
        // A table of thousands of elements names few functions, and a layout keeps the list.
        funcs.shrink_to_fit();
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
            ExternKind::Tag => ExternType::Tag(self.tag_type(export.index)?.clone()),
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
            ImportKind::Tag(ty) => {
                ExternType::Tag(self.types.get(usize::try_from(*ty).ok()?)?.clone())
            }
        })
    }
}

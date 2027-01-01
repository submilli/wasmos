//! From a Wasm binary to the module model (`docs/wasm-engine.md` §2.2).
//!
//! `wasmparser` decodes the binary and validates it, with the features of
//! [`FEATURES`] and no other. What it accepts is copied into a [`ModuleDesc`]; the function
//! bodies stay as ranges of the binary, each with the validator that will check it.

use wasmparser::{
    DataKind, ElementItems, ElementKind, ExternalKind, FuncToValidate, FunctionBody, Imports, Parser,
    Payload, TypeRef, ValidPayload, Validator, ValidatorResources, WasmFeatures,
};

use crate::error::CompileError;
use crate::module::{
    ConstExpr, DataSegment, ElementSegment, Export, ExternKind, Import, ImportKind, ModuleDesc,
};
use crate::types::{AddrType, FuncType, GlobalType, Limits, MemoryType, TableType, ValType};

/// What the validator accepts: the MVP and the three proposals of `docs/wasm-engine.md` §1,
/// with every other proposal off. A module that uses another feature is invalid, the import
/// or export of a mutable global included. (`wasmparser` counts floats and its own type
/// representation as features of the MVP.)
///
/// `THREADS` is the atomic instructions and memories declared `shared`; the engine has the
/// first and refuses the second by hand ([`memory_type`]).
pub const FEATURES: WasmFeatures = WasmFeatures::MVP
    .union(WasmFeatures::MEMORY64)
    .union(WasmFeatures::TAIL_CALL)
    .union(WasmFeatures::THREADS);

/// A function body that has not been validated yet.
pub(crate) struct Body<'a> {
    pub(crate) validator: FuncToValidate<ValidatorResources>,
    pub(crate) body: FunctionBody<'a>,
}

/// A module's description and its function bodies, in the order of the code section.
pub(crate) struct Parsed<'a> {
    pub(crate) desc: ModuleDesc,
    pub(crate) bodies: Vec<Body<'a>>,
}

fn unsupported(what: &'static str) -> CompileError {
    CompileError::Invalid { message: format!("{what} is not supported"), offset: 0 }
}

fn val_type(ty: wasmparser::ValType) -> Result<ValType, CompileError> {
    match ty {
        wasmparser::ValType::I32 => Ok(ValType::I32),
        wasmparser::ValType::I64 => Ok(ValType::I64),
        wasmparser::ValType::F32 => Ok(ValType::F32),
        wasmparser::ValType::F64 => Ok(ValType::F64),
        wasmparser::ValType::V128 => Err(unsupported("the type v128")),
        wasmparser::ValType::Ref(_) => Err(unsupported("a reference type as a value")),
    }
}

fn func_type(ty: &wasmparser::FuncType) -> Result<FuncType, CompileError> {
    let params = ty.params().iter().map(|ty| val_type(*ty)).collect::<Result<Vec<_>, _>>()?;
    let results = ty.results().iter().map(|ty| val_type(*ty)).collect::<Result<Vec<_>, _>>()?;
    Ok(FuncType::new(params, results))
}

fn addr_type(index64: bool) -> AddrType {
    if index64 {
        AddrType::I64
    } else {
        AddrType::I32
    }
}

fn table_type(ty: &wasmparser::TableType) -> Result<TableType, CompileError> {
    if ty.shared || ty.element_type != wasmparser::RefType::FUNCREF {
        return Err(unsupported("a table that is not an unshared table of funcref"));
    }
    let limits = Limits { min: ty.initial, max: ty.maximum };
    Ok(TableType { limits, addr: addr_type(ty.table64) })
}

/// The type of a memory. One declared `shared` is of the part of the threads proposal the
/// engine does not have yet, and is refused as a module that is not valid.
fn memory_type(ty: &wasmparser::MemoryType) -> Result<MemoryType, CompileError> {
    if ty.shared || ty.page_size_log2.is_some() {
        return Err(unsupported("a memory that is shared, or not of 64 KiB pages,"));
    }
    let limits = Limits { min: ty.initial, max: ty.maximum };
    Ok(MemoryType { limits, addr: addr_type(ty.memory64) })
}

fn global_type(ty: &wasmparser::GlobalType) -> Result<GlobalType, CompileError> {
    if ty.shared {
        return Err(unsupported("a shared global"));
    }
    Ok(GlobalType { content: val_type(ty.content_type)?, mutable: ty.mutable })
}

fn const_expr(expr: &wasmparser::ConstExpr<'_>) -> Result<ConstExpr, CompileError> {
    let mut reader = expr.get_operators_reader();
    let value = match reader.read().map_err(|e| CompileError::malformed(&e))? {
        wasmparser::Operator::I32Const { value } => ConstExpr::I32(value),
        wasmparser::Operator::I64Const { value } => ConstExpr::I64(value),
        wasmparser::Operator::F32Const { value } => ConstExpr::F32(value.bits()),
        wasmparser::Operator::F64Const { value } => ConstExpr::F64(value.bits()),
        wasmparser::Operator::GlobalGet { global_index } => ConstExpr::GlobalGet(global_index),
        _ => return Err(unsupported("this constant expression")),
    };
    match reader.read().map_err(|e| CompileError::malformed(&e))? {
        wasmparser::Operator::End => Ok(value),
        _ => Err(unsupported("a constant expression of more than one instruction")),
    }
}

fn push_import(desc: &mut ModuleDesc, import: &wasmparser::Import<'_>) -> Result<(), CompileError> {
    let kind = match import.ty {
        TypeRef::Func(ty) => {
            desc.funcs.push(ty);
            desc.imported_funcs = desc.imported_funcs.saturating_add(1);
            ImportKind::Func(ty)
        }
        TypeRef::Table(ty) => {
            let ty = table_type(&ty)?;
            desc.tables.push(ty);
            desc.imported_tables = desc.imported_tables.saturating_add(1);
            ImportKind::Table(ty)
        }
        TypeRef::Memory(ty) => {
            let ty = memory_type(&ty)?;
            desc.memories.push(ty);
            desc.imported_memories = desc.imported_memories.saturating_add(1);
            ImportKind::Memory(ty)
        }
        TypeRef::Global(ty) => {
            let ty = global_type(&ty)?;
            desc.globals.push(ty);
            desc.imported_globals = desc.imported_globals.saturating_add(1);
            ImportKind::Global(ty)
        }
        _ => return Err(unsupported("this kind of import")),
    };
    desc.imports.push(Import {
        module: import.module.to_string(),
        name: import.name.to_string(),
        kind,
    });
    Ok(())
}

fn push_export(desc: &mut ModuleDesc, export: &wasmparser::Export<'_>) -> Result<(), CompileError> {
    let kind = match export.kind {
        ExternalKind::Func => ExternKind::Func,
        ExternalKind::Table => ExternKind::Table,
        ExternalKind::Memory => ExternKind::Memory,
        ExternalKind::Global => ExternKind::Global,
        _ => return Err(unsupported("this kind of export")),
    };
    desc.exports.push(Export { name: export.name.to_string(), kind, index: export.index });
    Ok(())
}

fn push_element(
    desc: &mut ModuleDesc,
    element: &wasmparser::Element<'_>,
) -> Result<(), CompileError> {
    let ElementKind::Active { table_index, offset_expr } = &element.kind else {
        return Err(unsupported("an element segment that is not active"));
    };
    let ElementItems::Functions(items) = &element.items else {
        return Err(unsupported("an element segment of expressions"));
    };
    let funcs = items
        .clone()
        .into_iter()
        .collect::<Result<Vec<u32>, _>>()
        .map_err(|e| CompileError::malformed(&e))?;
    desc.elements.push(ElementSegment {
        table: table_index.unwrap_or(0),
        offset: const_expr(offset_expr)?,
        funcs,
    });
    Ok(())
}

/// Something of the binary format that a later proposal added and that this release of
/// `wasmparser` reads without asking whether the proposal is on. The MVP has no such thing,
/// so a binary with one is malformed.
fn later(what: &str, offset: u64) -> CompileError {
    CompileError::Malformed { message: format!("{what} is of a proposal that is off"), offset }
}

fn section(desc: &mut ModuleDesc, payload: Payload<'_>) -> Result<(), CompileError> {
    let malformed = |e: wasmparser::BinaryReaderError| CompileError::malformed(&e);
    match payload {
        Payload::TypeSection(reader) => {
            for ty in reader.into_iter_err_on_gc_types() {
                desc.types.push(func_type(&ty.map_err(malformed)?)?);
            }
        }
        Payload::ImportSection(reader) => {
            let at = reader.range().start;
            for group in reader {
                match group.map_err(malformed)? {
                    Imports::Single(_, import) => push_import(desc, &import)?,
                    Imports::Compact1 { .. } | Imports::Compact2 { .. } => {
                        return Err(later("a compact group of imports", at));
                    }
                }
            }
        }
        Payload::DataCountSection { range, .. } => {
            return Err(later("a data count section", range.start));
        }
        Payload::FunctionSection(reader) => {
            for ty in reader {
                desc.funcs.push(ty.map_err(malformed)?);
            }
        }
        Payload::TableSection(reader) => {
            for table in reader {
                desc.tables.push(table_type(&table.map_err(malformed)?.ty)?);
            }
        }
        Payload::MemorySection(reader) => {
            for memory in reader {
                desc.memories.push(memory_type(&memory.map_err(malformed)?)?);
            }
        }
        Payload::GlobalSection(reader) => {
            for global in reader {
                let global = global.map_err(malformed)?;
                desc.globals.push(global_type(&global.ty)?);
                desc.global_inits.push(const_expr(&global.init_expr)?);
            }
        }
        Payload::ExportSection(reader) => {
            for export in reader {
                push_export(desc, &export.map_err(malformed)?)?;
            }
        }
        Payload::StartSection { func, .. } => desc.start = Some(func),
        Payload::ElementSection(reader) => {
            for element in reader {
                push_element(desc, &element.map_err(malformed)?)?;
            }
        }
        Payload::DataSection(reader) => {
            for data in reader {
                let data = data.map_err(malformed)?;
                let DataKind::Active { memory_index, offset_expr } = &data.kind else {
                    return Err(unsupported("a data segment that is not active"));
                };
                desc.data.push(DataSegment {
                    memory: *memory_index,
                    offset: const_expr(offset_expr)?,
                    bytes: data.data.to_vec(),
                });
            }
        }
        // The version, the code section (the validator hands its entries back), custom
        // sections and the end need nothing here. Anything of a component was refused by
        // the validator before this.
        _ => {}
    }
    Ok(())
}

/// Decodes and validates everything of a module but its function bodies.
pub(crate) fn parse(wasm: &[u8]) -> Result<Parsed<'_>, CompileError> {
    let mut validator = Validator::new_with_features(FEATURES);
    let mut desc = ModuleDesc::default();
    let mut bodies = Vec::new();
    for payload in Parser::new(0).parse_all(wasm) {
        let payload = payload.map_err(|e| CompileError::malformed(&e))?;
        match validator.payload(&payload).map_err(|e| CompileError::invalid(&e))? {
            ValidPayload::Func(validator, body) => bodies.push(Body { validator, body }),
            ValidPayload::Parser(_) => return Err(unsupported("a nested module or component")),
            ValidPayload::Ok | ValidPayload::End(_) => {}
        }
        section(&mut desc, payload)?;
    }
    if bodies.len() != usize::try_from(desc.defined_funcs()).unwrap_or(usize::MAX) {
        return Err(CompileError::Internal("the code section does not match the functions"));
    }
    Ok(Parsed { desc, bodies })
}

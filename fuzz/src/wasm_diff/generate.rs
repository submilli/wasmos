//! From bytes to a module of what the engine has and the calls to make in it.
//!
//! `wasm-smith` generates the module, with the proposals the engine has on and every other
//! off, and with a counter that ends every loop and recursion after a while. It is
//! generated without exports, and then given one for every function, the memory and every
//! immutable global, so that everything can be called and looked at. (WebAssembly 1.0 has
//! no export of a mutable global, and `wasm-smith` knows no such rule, which is why it is
//! not asked to export everything.)
//!
//! With exceptions on, `wasm-smith` puts a reference to an exception wherever a reference
//! can be, and this engine has one only in a local and in a block's type
//! (`docs/wasm-engine.md` §2.3). Such a module is made like any other: the engine has to
//! refuse it by saying so, and upstream to take it (`compare_wasm_engines`).
//!
//! With threads on, `wasm-smith` puts atomic instructions on any memory, and declares a
//! quarter of the memories `shared`. The engine has no shared memory yet, so that word is
//! taken out of the module ([`SHARED`]): the atomic instructions are compared on a memory
//! that is not shared, where a `wait` traps and a `notify` wakes nobody in both engines.

use arbitrary::Unstructured;
use wasm_encoder::{EntityType, ExportKind, ExportSection, ImportSection, Section, TypeSection};
use wasmparser::{Imports, Parser, Payload, TypeRef, ValType};

use super::Value;

/// How many steps a module may take, over all calls, before its counter traps.
const FUEL: u32 = 4000;
/// The most calls made in one module.
const MAX_CALLS: usize = 24;

/// What a module can import.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Host {
    /// `host.add: (i32, i32) -> i32`.
    Add,
    /// `host.mix: (i64, f64) -> f64`.
    Mix,
    /// `host.fail: (i32)`, which traps on an odd argument.
    Fail,
    /// `host.k`, an immutable `i64` global.
    K,
    /// `host.t`, a tag of one `i64`.
    T,
}

/// One call: the export, and its arguments.
#[derive(Clone, Debug)]
pub(crate) struct Call {
    pub(crate) export: String,
    pub(crate) args: Vec<Value>,
}

/// A module and what to do with it.
#[derive(Clone, Debug)]
pub(crate) struct Plan {
    pub(crate) wasm: Vec<u8>,
    /// The module's imports, in its order.
    pub(crate) imports: Vec<Host>,
    pub(crate) calls: Vec<Call>,
    /// The export of the memory, if the module has one.
    pub(crate) memory: Option<String>,
    /// The exports of its tables.
    pub(crate) tables: Vec<String>,
    /// The exports of all its globals (mutable and immutable).
    pub(crate) globals: Vec<String>,
    /// The exports of all its tags, imported ones first.
    pub(crate) tags: Vec<String>,
}

/// The module whose imports are what a generated module may import.
fn available_imports() -> Vec<u8> {
    use wasm_encoder::ValType::{F64, I32, I64};
    let mut types = TypeSection::new();
    types.ty().function([I32, I32], [I32]);
    types.ty().function([I64, F64], [F64]);
    types.ty().function([I32], []);
    types.ty().function([I64], []);
    let mut imports = ImportSection::new();
    imports.import("host", "add", EntityType::Function(0));
    imports.import("host", "mix", EntityType::Function(1));
    imports.import("host", "fail", EntityType::Function(2));
    let k = wasm_encoder::GlobalType { val_type: I64, mutable: false, shared: false };
    imports.import("host", "k", EntityType::Global(k));
    let t = wasm_encoder::TagType { kind: wasm_encoder::TagKind::Exception, func_type_idx: 3 };
    imports.import("host", "t", EntityType::Tag(t));
    let mut module = wasm_encoder::Module::new();
    module.section(&types).section(&imports);
    module.finish()
}

/// The flag of a memory's limits that declares it shared.
const SHARED: u8 = 0x02;

/// WebAssembly 1.0 and the proposals the engine has (the small proposals, `memory64`, tail
/// calls, the atomic instructions of threads, fixed-width 128-bit SIMD, and exception
/// handling), small enough to run thousands of.
fn config() -> wasm_smith::Config {
    wasm_smith::Config {
        available_imports: Some(available_imports()),
        bulk_memory_enabled: true,
        compact_imports_enabled: false,
        custom_page_sizes_enabled: false,
        exceptions_enabled: true,
        extended_const_enabled: true,
        gc_enabled: false,
        memory64_enabled: true,
        multi_value_enabled: true,
        reference_types_enabled: true,
        relaxed_simd_enabled: false,
        saturating_float_to_int_enabled: true,
        shared_everything_threads_enabled: false,
        sign_extension_ops_enabled: true,
        simd_enabled: true,
        tail_call_enabled: true,
        threads_enabled: true,
        wide_arithmetic_enabled: false,
        // The two engines may choose different instructions for a float operation, and a NaN
        // that comes out of one has whatever bits the instruction gave it.
        canonicalize_nans: true,
        generate_custom_sections: false,
        allow_start_export: true,
        // Generated without exports so we append one export section covering every function,
        // memory, table and global under predictable names.
        exports: Some(wasm_encoder::Module::new().finish()),
        export_everything: false,
        max_exports: 0,
        min_funcs: 1,
        max_funcs: 24,
        max_imports: 6,
        max_globals: 12,
        max_memories: 1,
        max_tables: 4,
        max_tags: 4,
        max_memory32_bytes: 4 * 65536,
        // A memory indexed by `i64` has a bound of its own, and no more room than the other.
        max_memory64_bytes: 4 * 65536,
        memory_max_size_required: true,
        max_table_elements: 64,
        table_max_size_required: true,
        max_data_segments: 8,
        max_element_segments: 8,
        max_instructions: 200,
        ..wasm_smith::Config::default()
    }
}

/// What of a module the plan is made from.
#[derive(Default)]
struct Shape {
    types: Vec<Vec<ValType>>,
    /// The type of each function, imported ones first.
    funcs: Vec<u32>,
    imports: Vec<Host>,
    tables: u32,
    memories: u32,
    /// Total globals, imported ones first.
    globals: u32,
    /// Total tags, imported ones first.
    tags: u32,
    /// Where in the module the limits of each memory declared `shared` start.
    shared: Vec<usize>,
}

fn shape(wasm: &[u8]) -> Option<Shape> {
    let mut shape = Shape::default();
    for payload in Parser::new(0).parse_all(wasm) {
        match payload.ok()? {
            Payload::TypeSection(reader) => {
                for ty in reader.into_iter_err_on_gc_types() {
                    shape.types.push(ty.ok()?.params().to_vec());
                }
            }
            Payload::ImportSection(reader) => {
                for group in reader {
                    let Imports::Single(_, import) = group.ok()? else { return None };
                    let host = match (import.name, import.ty) {
                        ("add", TypeRef::Func(ty)) => (Host::Add, Some(ty)),
                        ("mix", TypeRef::Func(ty)) => (Host::Mix, Some(ty)),
                        ("fail", TypeRef::Func(ty)) => (Host::Fail, Some(ty)),
                        ("k", TypeRef::Global(_)) => (Host::K, None),
                        ("t", TypeRef::Tag(_)) => (Host::T, None),
                        _ => return None,
                    };
                    shape.imports.push(host.0);
                    match host {
                        (_, Some(ty)) => shape.funcs.push(ty),
                        (Host::T, None) => shape.tags = shape.tags.checked_add(1)?,
                        (_, None) => shape.globals = shape.globals.checked_add(1)?,
                    }
                }
            }
            Payload::FunctionSection(reader) => {
                for ty in reader {
                    shape.funcs.push(ty.ok()?);
                }
            }
            Payload::TableSection(reader) => {
                shape.tables = shape.tables.checked_add(reader.count())?;
            }
            Payload::MemorySection(reader) => {
                shape.memories = reader.count();
                for memory in reader.into_iter_with_offsets() {
                    let (at, memory) = memory.ok()?;
                    if memory.shared {
                        shape.shared.push(usize::try_from(at).ok()?);
                    }
                }
            }
            Payload::GlobalSection(reader) => {
                shape.globals = shape.globals.checked_add(reader.count())?;
            }
            Payload::TagSection(reader) => {
                shape.tags = shape.tags.checked_add(reader.count())?;
            }
            _ => {}
        }
    }
    Some(shape)
}

/// An unsigned LEB128 number at the start of `bytes`: the number, and how many bytes it took.
fn leb(bytes: &[u8]) -> Option<(usize, usize)> {
    let mut value = 0usize;
    for (index, byte) in bytes.iter().take(5).enumerate() {
        let shift = u32::try_from(index.checked_mul(7)?).ok()?;
        value |= usize::from(byte & 0x7f).checked_shl(shift)?;
        if byte & 0x80 == 0 {
            return Some((value, index.checked_add(1)?));
        }
    }
    None
}

/// Where an export section goes in a module that has none: before the first section that
/// comes after it in the order of sections (start=8, element=9, code=10, data=11,
/// data_count=12), or at the end.
fn export_position(wasm: &[u8]) -> Option<usize> {
    let mut at = 8usize;
    while let Some(id) = wasm.get(at) {
        if (8..=12).contains(id) {
            return Some(at);
        }
        let (size, took) = leb(wasm.get(at.checked_add(1)?..)?)?;
        at = at.checked_add(1)?.checked_add(took)?.checked_add(size)?;
    }
    (at == wasm.len()).then_some(at)
}

fn value(u: &mut Unstructured<'_>, ty: ValType) -> Option<Value> {
    Some(match ty {
        ValType::I32 => Value::I32(u.arbitrary().ok()?),
        ValType::I64 => Value::I64(u.arbitrary().ok()?),
        ValType::F32 => Value::F32(u.arbitrary().ok()?),
        ValType::F64 => Value::F64(u.arbitrary().ok()?),
        ValType::V128 => Value::V128(u.arbitrary().ok()?),
        ValType::Ref(r) if r.is_func_ref() => Value::FuncRef(false),
        ValType::Ref(r) if r.is_extern_ref() => Value::ExternRef(false),
        // A reference to an exception: see `plan`.
        ValType::Ref(_) => return None,
    })
}

/// The plan `data` makes, or `None` if it makes no module.
pub(crate) fn plan(data: &[u8]) -> Option<Plan> {
    let mut u = Unstructured::new(data);
    let mut module = wasm_smith::Module::new(config(), &mut u).ok()?;
    module.ensure_termination(FUEL).ok()?;
    let mut bare = module.to_bytes();
    let shape = shape(&bare)?;
    // The limits of a memory start with their flags.
    for at in &shape.shared {
        let flags = bare.get_mut(*at)?;
        *flags &= !SHARED;
    }

    let mut exports = ExportSection::new();
    let mut calls = Vec::new();
    for (index, ty) in shape.funcs.iter().enumerate() {
        let export = format!("f{index}");
        exports.export(&export, ExportKind::Func, u32::try_from(index).ok()?);
        if calls.len() < MAX_CALLS {
            let params = shape.types.get(usize::try_from(*ty).ok()?)?;
            // A function that takes a reference to an exception is not called: no engine
            // gives an embedder one to pass, and this engine refuses the module.
            let args = params.iter().map(|ty| value(&mut u, *ty)).collect::<Option<Vec<_>>>();
            calls.extend(args.map(|args| Call { export, args }));
        }
    }
    let memory = (shape.memories > 0).then(|| "m".to_string());
    if let Some(name) = &memory {
        exports.export(name, ExportKind::Memory, 0);
    }
    let mut tables = Vec::new();
    for index in 0..shape.tables {
        let name = format!("t{index}");
        exports.export(&name, ExportKind::Table, index);
        tables.push(name);
    }
    let mut globals = Vec::new();
    for index in 0..shape.globals {
        let name = format!("g{index}");
        exports.export(&name, ExportKind::Global, index);
        globals.push(name);
    }

    let mut tags = Vec::new();
    for index in 0..shape.tags {
        let name = format!("e{index}");
        exports.export(&name, ExportKind::Tag, index);
        tags.push(name);
    }

    let at = export_position(&bare)?;
    let mut wasm = bare.get(..at)?.to_vec();
    exports.append_to(&mut wasm);
    wasm.extend_from_slice(bare.get(at..)?);
    Some(Plan { wasm, imports: shape.imports, calls, memory, tables, globals, tags })
}

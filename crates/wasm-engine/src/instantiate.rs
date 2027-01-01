//! Instantiation, in the order the specification gives it (`docs/wasm-engine.md` §4.4):
//! match the imports, make the tables and memories, fill in the context, check that every
//! segment fits, write the segments, run the start function.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use wasmos_wasm_compile::layout::{func_ref, instance, GlobalPlace, InstanceLayout};
use wasmos_wasm_compile::{AddrType, ConstExpr, ImportKind, ModuleDesc};

use crate::context::Context;
use crate::entry;
use crate::error::Error;
use crate::func::{Func, FuncData};
use crate::global::{Global, GlobalData};
use crate::instance::{Extern, InstanceData};
use crate::memory::{Memory, MemoryData};
use crate::module::Module;
use crate::store::{Handle, Store};
use crate::table::{Table, TableData};
use crate::thread::{self, Thread};

const LAYOUT: Error = Error::Internal("the instance layout does not match the module");

/// What a module's imports resolved to.
#[derive(Default)]
struct Imports {
    funcs: Vec<(Func, Arc<FuncData>)>,
    tables: Vec<(Table, Arc<TableData>)>,
    memories: Vec<(Memory, Arc<MemoryData>)>,
    globals: Vec<(Global, Arc<GlobalData>)>,
}

fn mismatch(module: &str, name: &str) -> Error {
    Error::Link(format!("incompatible import type for {module}.{name}"))
}

/// Checks each import against what the module declares.
fn resolve(store: &Store, module: &Module, given: &[Extern]) -> Result<Imports, Error> {
    let desc = module.desc();
    if given.len() != desc.imports.len() {
        return Err(Error::Link(format!(
            "the module has {} imports and was given {}",
            desc.imports.len(),
            given.len()
        )));
    }
    let mut imports = Imports::default();
    for (import, given) in desc.imports.iter().zip(given) {
        let wrong = || mismatch(&import.module, &import.name);
        match (&import.kind, given) {
            (ImportKind::Func(ty), Extern::Func(func)) => {
                let data = store.func(func.0)?;
                let wanted = module.type_info(*ty).ok_or(LAYOUT)?;
                if data.ty.id != wanted.id {
                    return Err(wrong());
                }
                imports.funcs.push((*func, data));
            }
            (ImportKind::Table(ty), Extern::Table(table)) => {
                let data = store.table(table.0)?;
                if !data.ty().satisfies(ty) {
                    return Err(wrong());
                }
                imports.tables.push((*table, data));
            }
            (ImportKind::Memory(ty), Extern::Memory(memory)) => {
                let data = store.memory(memory.0)?;
                if !data.ty().satisfies(ty) {
                    return Err(wrong());
                }
                imports.memories.push((*memory, data));
            }
            (ImportKind::Global(ty), Extern::Global(global)) => {
                let data = store.global(global.0)?;
                if data.ty() != *ty {
                    return Err(wrong());
                }
                imports.globals.push((*global, data));
            }
            _ => return Err(wrong()),
        }
    }
    Ok(imports)
}

fn put(context: &Context, offset: Option<i32>, value: usize) -> Result<(), Error> {
    let value = u64::try_from(value).map_err(|_| LAYOUT)?;
    context.set(offset.ok_or(LAYOUT)?, value).ok_or(LAYOUT)
}

fn after(offset: Option<i32>, bytes: i32) -> Option<i32> {
    offset?.checked_add(bytes)
}

fn index(at: usize) -> Result<u32, Error> {
    u32::try_from(at).map_err(|_| LAYOUT)
}

/// The value of a constant expression, as the bits of a cell.
fn constant(expr: &ConstExpr, globals: &[(Global, Arc<GlobalData>)]) -> Result<u64, Error> {
    Ok(match *expr {
        ConstExpr::I32(value) => u64::from(value.cast_unsigned()),
        ConstExpr::I64(value) => value.cast_unsigned(),
        ConstExpr::F32(bits) => u64::from(bits),
        ConstExpr::F64(bits) => bits,
        ConstExpr::GlobalGet(global) => {
            // The validator allows only an imported global here.
            let global = usize::try_from(global).ok().and_then(|global| globals.get(global));
            let value = global.and_then(|(_, data)| data.get());
            value.ok_or(Error::Internal("a constant that reads a global it cannot"))?.to_bits()
        }
    })
}

/// Fills in everything of the context but the word that names its owner.
fn fill(
    context: &Context,
    module: &Module,
    imports: &Imports,
    tables: &[Arc<TableData>],
    memories: &[Arc<MemoryData>],
) -> Result<(), Error> {
    let (desc, layout): (&ModuleDesc, &InstanceLayout) = (module.desc(), module.layout());
    put(context, Some(instance::BUILTINS), entry::builtins_address())?;
    for (at, info) in module.types().iter().enumerate() {
        let offset = layout.type_id(index(at)?).ok_or(LAYOUT)?;
        context.set(offset, info.id).ok_or(LAYOUT)?;
    }
    for (at, (_, func)) in imports.funcs.iter().enumerate() {
        let offset = layout.imported_func(index(at)?);
        put(context, offset, func.code)?;
        put(context, after(offset, 8), func.context)?;
    }
    for (at, table) in tables.iter().enumerate() {
        let offset = layout.table(index(at)?);
        put(context, offset, table.base())?;
        put(context, after(offset, 8), table.length_address())?;
    }
    for (at, memory) in memories.iter().enumerate() {
        let offset = layout.memory(index(at)?);
        put(context, offset, memory.base())?;
        put(context, after(offset, 8), memory.length_address())?;
    }
    for (at, init) in (0..desc.globals.len()).zip(imported_then(&imports.globals, &desc.global_inits)) {
        match (layout.global(index(at)?).ok_or(LAYOUT)?, init) {
            (GlobalPlace::Indirect(offset), Init::Imported(data)) => {
                put(context, Some(offset), data.address().ok_or(LAYOUT)?)?;
            }
            (GlobalPlace::Inline(offset), Init::Defined(expr)) => {
                context.set(offset, constant(expr, &imports.globals)?).ok_or(LAYOUT)?;
            }
            _ => return Err(LAYOUT),
        }
    }
    for func in layout.escaping_funcs() {
        let record = layout.func_ref(*func);
        let ty = module.func_type_info(*func).ok_or(LAYOUT)?;
        put(context, after(record, func_ref::CODE), module.func_address(*func).ok_or(LAYOUT)?)?;
        put(context, after(record, func_ref::CONTEXT), context.address())?;
        context.set(after(record, func_ref::TYPE_ID).ok_or(LAYOUT)?, ty.id).ok_or(LAYOUT)?;
    }
    Ok(())
}

/// How a global of the module gets its cell.
enum Init<'a> {
    Imported(&'a GlobalData),
    Defined(&'a ConstExpr),
}

/// The globals of a module in index order: the imported ones, then the initialisers of the
/// ones it defines.
fn imported_then<'a>(
    imported: &'a [(Global, Arc<GlobalData>)],
    inits: &'a [ConstExpr],
) -> impl Iterator<Item = Init<'a>> {
    imported.iter().map(|(_, data)| Init::Imported(data)).chain(inits.iter().map(Init::Defined))
}

/// A segment with its offset evaluated: where it goes.
struct Placed<'a, T> {
    into: &'a Arc<T>,
    offset: u64,
}

/// Evaluates a segment's offset and checks that `len` items fit at it. `room` gives the
/// size of what the segment goes into and the type of its indices.
fn place<'a, T>(
    targets: &'a [Arc<T>],
    target: u32,
    offset: &ConstExpr,
    len: usize,
    room: impl Fn(&T) -> (u64, AddrType),
    globals: &[(Global, Arc<GlobalData>)],
    what: &str,
) -> Result<Placed<'a, T>, Error> {
    let into = usize::try_from(target).ok().and_then(|target| targets.get(target)).ok_or(LAYOUT)?;
    let (room, addr) = room(into);
    // An offset is a value of the index type, read as unsigned.
    let offset = match addr {
        AddrType::I32 => constant(offset, globals)? & 0xffff_ffff,
        AddrType::I64 => constant(offset, globals)?,
    };
    let end = u64::try_from(len).ok().and_then(|len| offset.checked_add(len));
    if end.is_none_or(|end| end > room) {
        return Err(Error::Link(format!("{what} segment does not fit")));
    }
    Ok(Placed { into, offset })
}

pub(crate) fn instantiate(
    store: &Store,
    module: &Module,
    given: &[Extern],
    thread: &mut Thread,
) -> Result<Handle, Error> {
    if !store.engine().same(module.engine()) || !store.same(thread.store()) {
        return Err(Error::WrongStore);
    }
    let desc = module.desc();
    let imports = resolve(store, module, given)?;

    // Made but not yet the store's: if a segment does not fit, they go with this call.
    let mut tables: Vec<Arc<TableData>> = imports.tables.iter().map(|(_, t)| Arc::clone(t)).collect();
    let mut memories: Vec<Arc<MemoryData>> =
        imports.memories.iter().map(|(_, m)| Arc::clone(m)).collect();
    for ty in desc.tables.iter().skip(imports.tables.len()) {
        tables.push(Arc::new(TableData::new(ty)?));
    }
    let plan = store.engine().compiler().memory_plan();
    for ty in desc.memories.iter().skip(imports.memories.len()) {
        memories.push(Arc::new(MemoryData::new(ty, plan)?));
    }

    let context = Context::new(module.layout().size());
    fill(&context, module, &imports, &tables, &memories)?;

    // Every segment is checked before any is written.
    let mut elements = Vec::with_capacity(desc.elements.len());
    for segment in &desc.elements {
        let room = |table: &TableData| (table.len(), table.ty().addr);
        let len = segment.funcs.len();
        let placed =
            place(&tables, segment.table, &segment.offset, len, room, &imports.globals, "elements")?;
        elements.push((placed, &segment.funcs));
    }
    let mut data = Vec::with_capacity(desc.data.len());
    for segment in &desc.data {
        let len = segment.bytes.len();
        let placed = place(
            &memories,
            segment.memory,
            &segment.offset,
            len,
            |memory: &MemoryData| (memory.len(), memory.ty().addr),
            &imports.globals,
            "data",
        )?;
        data.push((placed, &segment.bytes));
    }

    // From here on the instance is the store's, whatever its start function does.
    let mut table_handles = imports.tables.clone();
    for table in tables.iter().skip(imports.tables.len()) {
        table_handles.push((Table(store.add_table(Arc::clone(table))?), Arc::clone(table)));
    }
    let mut memory_handles = imports.memories.clone();
    for memory in memories.iter().skip(imports.memories.len()) {
        memory_handles.push((Memory(store.add_memory(Arc::clone(memory))?), Arc::clone(memory)));
    }
    let instance = Arc::new(InstanceData {
        module: module.clone(),
        context,
        tables: table_handles,
        memories: memory_handles,
        imported_funcs: imports.funcs,
        imported_globals: imports.globals,
        made: Mutex::new(HashMap::new()),
    });
    put(&instance.context, Some(instance::RESERVED), Arc::as_ptr(&instance) as usize)?;
    let handle = store.add_instance(Arc::clone(&instance))?;

    for (placed, funcs) in elements {
        for (at, func) in funcs.iter().enumerate() {
            let element = u64::try_from(at).ok().and_then(|at| at.checked_add(placed.offset));
            let element = element.ok_or(LAYOUT)?;
            let record = instance.record_of(*func).ok_or(LAYOUT)?;
            placed.into.set(element, record).ok_or(LAYOUT)?;
        }
    }
    for (placed, bytes) in data {
        placed.into.write(placed.offset, bytes).ok_or(LAYOUT)?;
    }

    if let Some(start) = desc.start {
        let start = instance.func_data(start)?;
        thread.run_job(Box::new(move |thread| thread::call(thread, &start, &[])))?;
    }
    Ok(handle)
}

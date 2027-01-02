//! Instantiation, in the order the specification gives it (`docs/wasm-engine.md` §4.4):
//! match the imports, make the tables and memories, fill in the context, evaluate element
//! segments, apply active element and data segments in order (dropping each after), and run
//! the start function.

use std::collections::HashMap;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use wasmos_wasm_compile::layout::{func_ref, imported_func, instance, GlobalPlace, InstanceLayout};
use wasmos_wasm_compile::{
    AddrType, ConstExpr, ConstOp, DataKind, ElementItems, ElementKind, ElementSegment, ModuleDesc,
    TrapCode,
};

use crate::cells::Cells;
use crate::context::Context;
use crate::entry;
use crate::error::Error;
use crate::func::FuncData;
use crate::global::{Global, GlobalData};
use crate::instance::{Extern, InstanceData};
use crate::memory::{Memory, MemoryData};
use crate::module::Module;
use crate::provider::Allocation;
use crate::store::{Handle, Store};
use crate::table::{Table, TableData};
use crate::tag::{Tag, TagData};
use crate::trap::Trap;

mod resolve;

use resolve::{resolve, Imports};

const LAYOUT: Error = Error::Internal("the instance layout does not match the module");

/// `ok_or(LAYOUT)` that makes no error where there is none: it is asked several times for
/// every function of a module, in every instance.
trait OrLayout<T> {
    fn or_layout(self) -> Result<T, Error>;
}

impl<T> OrLayout<T> for Option<T> {
    #[inline]
    fn or_layout(self) -> Result<T, Error> {
        match self {
            Some(value) => Ok(value),
            None => Err(LAYOUT),
        }
    }
}

/// Whether a segment's elements go to its table with no list of them in between: an active
/// segment of functions is dropped once it is applied, and it can be every function of a
/// module, in every instance of it a process has and has again after a fork.
fn written_directly(segment: &ElementSegment) -> bool {
    matches!(segment.kind, ElementKind::Active { .. }) && matches!(segment.items, ElementItems::Funcs(_))
}

fn put(context: &Context, offset: Option<i32>, value: usize) -> Result<(), Error> {
    let value = u64::try_from(value).map_err(|_| LAYOUT)?;
    context.set(offset.or_layout()?, value).or_layout()
}

fn after(offset: Option<i32>, bytes: i32) -> Option<i32> {
    offset?.checked_add(bytes)
}

fn index(at: usize) -> Result<u32, Error> {
    u32::try_from(at).map_err(|_| LAYOUT)
}

/// Evaluates a constant expression to its raw 16-byte little-endian representation.
fn eval_const(
    expr: &ConstExpr,
    global_cell: &impl Fn(u32) -> Option<[u64; 2]>,
    record_of: &impl Fn(u32) -> Option<usize>,
) -> Result<[u64; 2], Error> {
    let bad = || Error::Internal("a constant expression did not produce a value");
    let mut stack: Vec<[u64; 2]> = Vec::new();
    for op in &expr.ops {
        match *op {
            ConstOp::I32Const(value) => stack.push([u64::from(value.cast_unsigned()), 0]),
            ConstOp::I64Const(value) => stack.push([value.cast_unsigned(), 0]),
            ConstOp::F32Const(bits) => stack.push([u64::from(bits), 0]),
            ConstOp::F64Const(bits) => stack.push([bits, 0]),
            ConstOp::V128Const(bits) => {
                stack.push([bits as u64, bits.wrapping_shr(64) as u64]);
            }
            ConstOp::GlobalGet(global) => {
                let cell = global_cell(global)
                    .ok_or(Error::Internal("a constant that reads a global it cannot"))?;
                stack.push(cell);
            }
            ConstOp::RefNull(_) => stack.push([0, 0]),
            ConstOp::RefFunc(func) => {
                let record = record_of(func).or_layout()?;
                stack.push([u64::try_from(record).map_err(|_| LAYOUT)?, 0]);
            }
            ConstOp::I32Add | ConstOp::I32Sub | ConstOp::I32Mul => {
                let (Some([rhs, _]), Some([lhs, _])) = (stack.pop(), stack.pop()) else {
                    return Err(bad());
                };
                let (a, b) = ((lhs & 0xffff_ffff) as u32, (rhs & 0xffff_ffff) as u32);
                let res = match op {
                    ConstOp::I32Add => a.wrapping_add(b),
                    ConstOp::I32Sub => a.wrapping_sub(b),
                    _ => a.wrapping_mul(b),
                };
                stack.push([u64::from(res), 0]);
            }
            ConstOp::I64Add | ConstOp::I64Sub | ConstOp::I64Mul => {
                let (Some([rhs, _]), Some([lhs, _])) = (stack.pop(), stack.pop()) else {
                    return Err(bad());
                };
                let res = match op {
                    ConstOp::I64Add => lhs.wrapping_add(rhs),
                    ConstOp::I64Sub => lhs.wrapping_sub(rhs),
                    _ => lhs.wrapping_mul(rhs),
                };
                stack.push([res, 0]);
            }
        }
    }
    let result = stack.pop().ok_or_else(bad)?;
    if !stack.is_empty() {
        return Err(bad());
    }
    Ok(result)
}

fn record_in(context: &Context, layout: &InstanceLayout, imports: &Imports, func: u32) -> Option<usize> {
    if let Some((_, data)) = usize::try_from(func).ok().and_then(|i| imports.funcs.get(i)) {
        return Some(data.record);
    }
    context.address_of(layout.func_ref(func)?)
}

/// The value of a global a constant expression reads: an imported one that is immutable,
/// so never one of a thread.
fn global_in(
    store: &Store,
    context: &Context,
    layout: &InstanceLayout,
    imports: &Imports,
    global: u32,
) -> Option<[u64; 2]> {
    if let Some((_, data)) = usize::try_from(global).ok().and_then(|i| imports.globals.get(i)) {
        return data.get_cell(store);
    }
    match layout.global(global)? {
        GlobalPlace::Inline(offset) => context.get_pair(offset),
        GlobalPlace::Indirect(_) | GlobalPlace::Thread(_) => None,
    }
}

/// Fills in everything of the context but the word that names its owner.
fn fill(
    store: &Store,
    context: &Context,
    module: &Module,
    imports: &Imports,
    tables: &[Arc<TableData>],
    memories: &[Arc<MemoryData>],
) -> Result<(), Error> {
    let (desc, layout): (&ModuleDesc, &InstanceLayout) = (module.desc(), module.layout());
    put(context, Some(instance::BUILTINS), entry::builtins_address())?;
    for (at, info) in module.types().iter().enumerate() {
        let offset = layout.type_id(index(at)?).or_layout()?;
        context.set(offset, info.id).or_layout()?;
    }
    for (at, (_, func)) in imports.funcs.iter().enumerate() {
        let offset = layout.imported_func(index(at)?);
        put(context, after(offset, imported_func::CODE), func.code)?;
        put(context, after(offset, imported_func::CONTEXT), func.context)?;
        put(context, after(offset, imported_func::RECORD), func.record)?;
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
    // Function records are filled before defined globals so `ref.func` in a global
    // initializer sees them populated.
    for func in layout.escaping_funcs() {
        let record = layout.func_ref(*func);
        let ty = module.func_type_info(*func).or_layout()?;
        put(context, after(record, func_ref::CODE), module.func_address(*func).or_layout()?)?;
        put(context, after(record, func_ref::CONTEXT), context.address())?;
        context.set(after(record, func_ref::TYPE_ID).or_layout()?, ty.id).or_layout()?;
    }
    let global_cell = |g| global_in(store, context, layout, imports, g);
    let record_of = |f| record_in(context, layout, imports, f);
    // The globals of a thread that the module defines: where each has its place, and the
    // value every thread starts with.
    let mut scoped: Vec<(i32, [u64; 2])> = Vec::new();
    for (at, init) in
        (0..desc.globals.len()).zip(imported_then(&imports.globals, &desc.global_inits))
    {
        match (layout.global(index(at)?).or_layout()?, init) {
            // The address of the cell, or for a global of a thread its place in a
            // thread's block.
            (GlobalPlace::Indirect(offset) | GlobalPlace::Thread(offset), Init::Imported(data)) => {
                context.set(offset, data.address().or_layout()?).or_layout()?;
            }
            (GlobalPlace::Inline(offset), Init::Defined(expr)) => {
                let cell = eval_const(expr, &global_cell, &record_of)?;
                context.set_pair(offset, cell).or_layout()?;
            }
            // A global of a thread that the module defines: the store gives it a place
            // below, and every thread of the store starts with its initial value there.
            (GlobalPlace::Thread(offset), Init::Defined(expr)) => {
                scoped.push((offset, eval_const(expr, &global_cell, &record_of)?));
            }
            _ => return Err(LAYOUT),
        }
    }
    // One after the other in a thread's block, in the order of their indices: a body of
    // machine code can reach all of them from the place of the first
    // (`docs/wasm-engine.md` §3.8).
    if !scoped.is_empty() {
        let initial: Vec<[u64; 2]> = scoped.iter().map(|(_, value)| *value).collect();
        let first = store.add_scoped_run(&initial, layout.defined_thread_cell())?;
        for (slot, (offset, _)) in (first..).zip(&scoped) {
            context.set(*offset, Cells::offset(slot)).or_layout()?;
        }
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

fn eval_offset(
    expr: &ConstExpr,
    addr: AddrType,
    global_cell: &impl Fn(u32) -> Option<[u64; 2]>,
    record_of: &impl Fn(u32) -> Option<usize>,
) -> Result<u64, Error> {
    let [raw, _] = eval_const(expr, global_cell, record_of)?;
    Ok(match addr {
        AddrType::I32 => raw & 0xffff_ffff,
        AddrType::I64 => raw,
    })
}

/// Instantiates `module` up to its start function, which is returned for the caller to
/// run on a thread of the store.
pub(crate) fn instantiate(
    store: &Store,
    module: &Module,
    given: &[Extern],
) -> Result<(Handle, Option<Arc<FuncData>>), Error> {
    if !store.engine().same(module.engine()) {
        return Err(Error::WrongStore);
    }
    let desc = module.desc();
    let layout = module.layout();
    let imports = resolve(store, module, given)?;

    // Made before putting anything in the store: allocation failures leave the store intact.
    let mut tables: Vec<Arc<TableData>> =
        imports.tables.iter().map(|(_, t)| Arc::clone(t)).collect();
    let mut memories: Vec<Arc<MemoryData>> =
        imports.memories.iter().map(|(_, m)| Arc::clone(m)).collect();
    // What the instance keeps for as long as the store lives: its context, and a word for
    // each element of a segment it keeps a list of.
    let kept = desc.elements.iter().map(|segment| match &segment.items {
        ElementItems::Funcs(_) if written_directly(segment) => 0,
        ElementItems::Funcs(funcs) => funcs.len() as u64,
        ElementItems::Exprs(exprs) => exprs.len() as u64,
    });
    let kept = kept.fold(u64::from(layout.size()), |sum, len| sum.saturating_add(len.saturating_mul(8)));
    let charge = store.ledger().charge(Allocation::Instance, kept)?;
    for ty in desc.tables.iter().skip(imports.tables.len()) {
        tables.push(Arc::new(TableData::new(ty, 0, store.ledger())?));
    }
    let plan = store.engine().compiler().memory_plan();
    for ty in desc.memories.iter().skip(imports.memories.len()) {
        memories.push(Arc::new(MemoryData::new(ty, plan, store.memory_provider())?));
    }

    let context = Context::new(layout.size());
    fill(store, &context, module, &imports, &tables, &memories)?;
    // Each tag the module defines is a new tag of the store.
    let mut tags = imports.tags.clone();
    for at in tags.len()..desc.tags.len() {
        let ty = desc.tag_type(index(at)?).or_layout()?;
        let data = Arc::new(TagData { ty: ty.clone() });
        tags.push((Tag(store.add_tag(Arc::clone(&data))?), data));
    }
    for (at, (tag, _)) in tags.iter().enumerate() {
        let identity = store.tag_identity(*tag)?;
        context.set(layout.tag(index(at)?).or_layout()?, identity).or_layout()?;
    }

    // Evaluate element segments (active and passive; declarative segments stay empty and dropped).
    let mut elems = Vec::with_capacity(desc.elements.len());
    let mut elem_dropped = Vec::with_capacity(desc.elements.len());
    {
        let global_bits = |g| global_in(store, &context, layout, &imports, g);
        let record_of = |f| record_in(&context, layout, &imports, f);
        for segment in &desc.elements {
            if matches!(segment.kind, ElementKind::Declared) || written_directly(segment) {
                elems.push(Vec::new().into_boxed_slice());
                elem_dropped.push(AtomicBool::new(true));
                continue;
            }
            let values = match &segment.items {
                ElementItems::Funcs(funcs) => {
                    let mut values = Vec::with_capacity(funcs.len());
                    for func in funcs {
                        let Some(record) = record_of(*func) else { return Err(LAYOUT) };
                        values.push(record as u64);
                    }
                    values
                }
                ElementItems::Exprs(exprs) => exprs
                    .iter()
                    .map(|expr| eval_const(expr, &global_bits, &record_of).map(|[bits, _]| bits))
                    .collect::<Result<Vec<u64>, Error>>()?,
            };
            elems.push(values.into_boxed_slice());
            elem_dropped.push(AtomicBool::new(false));
        }
    }
    let data_dropped: Box<[AtomicBool]> =
        (0..desc.data.len()).map(|_| AtomicBool::new(false)).collect();

    // Evaluate active segment offsets before moving `imports` into the instance.
    let mut active_elems = Vec::new();
    let mut active_data = Vec::new();
    {
        let global_bits = |g| global_in(store, &context, layout, &imports, g);
        let record_of = |f| record_in(&context, layout, &imports, f);
        for (seg_idx, segment) in desc.elements.iter().enumerate() {
            if let ElementKind::Active { table, offset } = &segment.kind {
                let table_data = usize::try_from(*table)
                    .ok()
                    .and_then(|i| tables.get(i))
                    .or_layout()?;
                let at = eval_offset(offset, table_data.ty().addr, &global_bits, &record_of)?;
                let len = elems.get(seg_idx).map_or(0, |e| e.len());
                active_elems.push((*table, segment, index(seg_idx)?, at, index(len)?));
            }
        }
        for (seg_idx, segment) in desc.data.iter().enumerate() {
            if let DataKind::Active { memory, offset } = &segment.kind {
                let mem_data = usize::try_from(*memory)
                    .ok()
                    .and_then(|i| memories.get(i))
                    .or_layout()?;
                let at = eval_offset(offset, mem_data.ty().addr, &global_bits, &record_of)?;
                active_data.push((*memory, index(seg_idx)?, at, index(module.data(seg_idx).len())?));
            }
        }
    }

    // Put the instance into the store before applying segments, because an earlier active
    // element segment may place one of this instance's functions into an imported table even
    // if a later segment or the start function traps.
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
        tags,
        elems: elems.into_boxed_slice(),
        elem_dropped: elem_dropped.into_boxed_slice(),
        data_dropped,
        made: Mutex::new(HashMap::new()),
    });
    put(&instance.context, Some(instance::RESERVED), Arc::as_ptr(&instance) as usize)?;
    let handle = store.add_instance(Arc::clone(&instance))?;

    // Apply active element segments in order, then active data segments in order, dropping
    // each segment immediately after it succeeds (WebAssembly 2.0 bulk-memory semantics).
    for (table, segment, seg, offset, len) in active_elems {
        // Applied to each element when it is first called (`lazy.rs`); validation found
        // that it fits.
        if desc.is_lazy_table(table) {
            continue;
        }
        let fits = match &segment.items {
            ElementItems::Funcs(funcs) if written_directly(segment) => {
                instance.init_table_funcs(table, offset, funcs).or_layout()?
            }
            _ => instance.init_table(table, seg, offset, 0, len),
        };
        if !fits {
            return Err(Error::Trap(Trap::new(TrapCode::TableOutOfBounds)));
        }
        instance.drop_elem(seg);
    }
    for (memory, seg, offset, len) in active_data {
        if !instance.init_memory(memory, seg, offset, 0, len) {
            return Err(Error::Trap(Trap::new(TrapCode::MemoryOutOfBounds)));
        }
        instance.drop_data(seg);
    }

    let start = desc.start.map(|start| instance.func_data(start)).transpose()?;
    charge.keep();
    Ok((handle, start))
}

//! Matching what a module imports with what it was given (`docs/wasm-engine.md` §4.4).

use std::sync::Arc;

use wasmos_wasm_compile::layout::GlobalPlace;
use wasmos_wasm_compile::ImportKind;

use super::{index, OrLayout, LAYOUT};
use crate::error::Error;
use crate::func::{Func, FuncData};
use crate::global::{Global, GlobalData};
use crate::instance::Extern;
use crate::memory::{Memory, MemoryData};
use crate::module::Module;
use crate::store::Store;
use crate::table::{Table, TableData};
use crate::tag::{Tag, TagData};

/// What a module's imports resolved to.
#[derive(Default)]
pub(super) struct Imports {
    pub(super) funcs: Vec<(Func, Arc<FuncData>)>,
    pub(super) tables: Vec<(Table, Arc<TableData>)>,
    pub(super) memories: Vec<(Memory, Arc<MemoryData>)>,
    pub(super) globals: Vec<(Global, Arc<GlobalData>)>,
    pub(super) tags: Vec<(Tag, Arc<TagData>)>,
}

fn mismatch(module: &str, name: &str) -> Error {
    Error::Link(format!("incompatible import type for {module}.{name}"))
}

/// Checks each import against what the module declares.
pub(super) fn resolve(store: &Store, module: &Module, given: &[Extern]) -> Result<Imports, Error> {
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
                let wanted = module.type_info(*ty).or_layout()?;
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
                // A global is of a thread or it is not: code that reads the one cannot be
                // given the other (`docs/wasm-engine.md` §3.8).
                let at = index(imports.globals.len())?;
                let scoped = matches!(module.layout().global(at), Some(GlobalPlace::Thread(_)));
                if data.ty() != *ty || data.slot().is_some() != scoped {
                    return Err(wrong());
                }
                imports.globals.push((*global, data));
            }
            (ImportKind::Tag(ty), Extern::Tag(tag)) => {
                let data = store.tag(tag.0)?;
                // A tag is matched by its type, and is then the tag it was given: what it
                // throws, the one that exported it catches.
                if desc.types.get(usize::try_from(*ty).map_err(|_| LAYOUT)?) != Some(&data.ty) {
                    return Err(wrong());
                }
                imports.tags.push((*tag, data));
            }
            _ => return Err(wrong()),
        }
    }
    // Compiled code reaches a run of thread-scoped globals from the place of its first.
    if let Some((first, end)) = module.layout().imported_thread_run() {
        let slot = |global: u32| {
            let (_, data) = imports.globals.get(usize::try_from(global).ok()?)?;
            data.slot()
        };
        let start = slot(first);
        let in_a_row = (first..end).all(|global| {
            let ahead = global.checked_sub(first);
            slot(global).is_some() && slot(global) == start.zip(ahead).and_then(|(start, ahead)| start.checked_add(ahead))
        });
        if !in_a_row {
            return Err(Error::Link(format!(
                "imported globals {first}..{end} are not thread-scoped globals one after the other"
            )));
        }
    }
    // And one whose cell the module states at a constant distance from the block.
    if let Some((global, cell)) = module.layout().imported_thread_cell() {
        let slot = usize::try_from(global).ok().and_then(|global| imports.globals.get(global));
        if slot.and_then(|(_, data)| data.slot()) != Some(cell) {
            return Err(Error::Link(format!("imported global {global} is not in cell {cell} of a thread's block")));
        }
    }
    Ok(imports)
}

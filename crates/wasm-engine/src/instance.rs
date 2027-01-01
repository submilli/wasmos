//! An instance: a module's context, and what it was linked with
//! (`docs/wasm-engine.md` §4.4).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use wasmos_wasm_compile::layout::{func_ref, GlobalPlace};
use wasmos_wasm_compile::ExternKind;

use crate::context::Context;
use crate::error::Error;
use crate::func::{Func, FuncData};
use crate::global::{Global, GlobalData};
use crate::instantiate;
use crate::memory::{Memory, MemoryData};
use crate::module::Module;
use crate::store::{Handle, Store};
use crate::table::{Table, TableData};
use crate::thread::Thread;

/// Something an instance imports or exports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Extern {
    /// A function.
    Func(Func),
    /// A table.
    Table(Table),
    /// A memory.
    Memory(Memory),
    /// A global.
    Global(Global),
}

/// An instance of a store.
pub(crate) struct InstanceData {
    /// Keeps the code.
    pub(crate) module: Module,
    /// The instance context.
    pub(crate) context: Context,
    /// Every table and memory of the instance, imported ones first.
    pub(crate) tables: Vec<(Table, Arc<TableData>)>,
    pub(crate) memories: Vec<(Memory, Arc<MemoryData>)>,
    pub(crate) imported_funcs: Vec<(Func, Arc<FuncData>)>,
    pub(crate) imported_globals: Vec<(Global, Arc<GlobalData>)>,
    /// The handles made so far for functions and globals the instance defines.
    pub(crate) made: Mutex<HashMap<(ExternKind, u32), Handle>>,
}

impl InstanceData {
    pub(crate) fn context(&self) -> &Context {
        &self.context
    }

    /// Whether `address` is inside the instance context.
    pub(crate) fn holds(&self, address: usize) -> bool {
        let start = self.context.address();
        address.checked_sub(start).is_some_and(|offset| offset < self.context.len())
    }

    /// `memory.grow` of compiled code: the size before in pages, or all ones.
    pub(crate) fn grow_memory(&self, memory: u32, delta: u64) -> u64 {
        let memory = usize::try_from(memory).ok().and_then(|index| self.memories.get(index));
        memory.and_then(|(_, memory)| memory.grow(delta)).map_or(u64::MAX, u64::from)
    }

    /// The address of the record of function `func`: what a table element that refers to
    /// it holds.
    pub(crate) fn record_of(&self, func: u32) -> Option<usize> {
        let imported = usize::try_from(func).ok().and_then(|index| self.imported_funcs.get(index));
        match imported {
            Some((_, data)) => Some(data.record),
            None => self.context.address_of(self.module.layout().func_ref(func)?),
        }
    }

    /// What is needed to call function `func`.
    pub(crate) fn func_data(&self, func: u32) -> Result<Arc<FuncData>, Error> {
        let imported = usize::try_from(func).ok().and_then(|index| self.imported_funcs.get(index));
        if let Some((_, data)) = imported {
            return Ok(Arc::clone(data));
        }
        let missing = Error::Internal("a function without a record");
        let ty = self.module.func_type_info(func).ok_or(missing)?;
        let code = self.module.func_address(func);
        let record = self.record_of(func);
        let (Some(code), Some(record)) = (code, record) else {
            return Err(Error::Internal("a function without a record"));
        };
        Ok(Arc::new(FuncData::compiled(Arc::clone(ty), code, self.context.address(), record)))
    }

    fn made(&self, key: (ExternKind, u32)) -> Option<Handle> {
        self.made.lock().unwrap_or_else(PoisonError::into_inner).get(&key).copied()
    }

    fn remember(&self, key: (ExternKind, u32), handle: Handle) -> Handle {
        let mut made = self.made.lock().unwrap_or_else(PoisonError::into_inner);
        *made.entry(key).or_insert(handle)
    }

    /// A handle to function `func`.
    pub(crate) fn func(&self, store: &Store, func: u32) -> Result<Func, Error> {
        let imported = usize::try_from(func).ok().and_then(|index| self.imported_funcs.get(index));
        if let Some((handle, _)) = imported {
            return Ok(*handle);
        }
        let key = (ExternKind::Func, func);
        if let Some(handle) = self.made(key) {
            return Ok(Func(handle));
        }
        let handle = store.add_func(self.func_data(func)?)?;
        Ok(Func(self.remember(key, handle)))
    }

    /// A handle to the function whose record is at `record` in this instance's context.
    pub(crate) fn func_at_record(&self, store: &Store, record: usize) -> Result<Func, Error> {
        let layout = self.module.layout();
        let offset = record.checked_sub(self.context.address());
        let offset = offset.and_then(|offset| i32::try_from(offset).ok());
        let func = layout.escaping_funcs().iter().find(|func| layout.func_ref(**func) == offset);
        let func = func.ok_or(Error::Internal("an address that is no function record"))?;
        self.func(store, *func)
    }

    /// A handle to global `global`.
    fn global(self: &Arc<Self>, store: &Store, global: u32) -> Result<Global, Error> {
        let index = usize::try_from(global).ok();
        if let Some((handle, _)) = index.and_then(|index| self.imported_globals.get(index)) {
            return Ok(*handle);
        }
        let key = (ExternKind::Global, global);
        if let Some(handle) = self.made(key) {
            return Ok(Global(handle));
        }
        let missing = Error::Internal("a global the instance does not have");
        let ty = index.and_then(|index| self.module.desc().globals.get(index));
        let (Some(ty), Some(GlobalPlace::Inline(offset))) = (ty, self.module.layout().global(global))
        else {
            return Err(missing);
        };
        let handle = store.add_global(Arc::new(GlobalData::inline(*ty, self, offset)))?;
        Ok(Global(self.remember(key, handle)))
    }

    /// The export called `name`.
    pub(crate) fn export(self: &Arc<Self>, store: &Store, name: &str) -> Result<Option<Extern>, Error> {
        let Some(export) = self.module.desc().exports.iter().find(|export| export.name == name)
        else {
            return Ok(None);
        };
        let index = usize::try_from(export.index).ok();
        let missing = Error::Internal("an export of something the instance does not have");
        Ok(Some(match export.kind {
            ExternKind::Func => Extern::Func(self.func(store, export.index)?),
            ExternKind::Global => Extern::Global(self.global(store, export.index)?),
            ExternKind::Table => {
                let table = index.and_then(|index| self.tables.get(index)).ok_or(missing)?;
                Extern::Table(table.0)
            }
            ExternKind::Memory => {
                let memory = index.and_then(|index| self.memories.get(index)).ok_or(missing)?;
                Extern::Memory(memory.0)
            }
        }))
    }
}

/// The size of a function record, as the context's arithmetic needs it.
const _: () = assert!(func_ref::SIZE == 32);

/// A handle to an instance of a store.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Instance(pub(crate) Handle);

impl Instance {
    /// Instantiates `module` in `store` with `imports`, one for each import of the module
    /// in the order of [`Module::imports`], and runs its start function on `thread`.
    ///
    /// An import of the wrong type, or a segment that does not fit, is an
    /// [`Error::Link`] and changes nothing. A start function that traps is that trap; what
    /// the instance wrote into tables and memories before stays, as the specification says.
    pub fn new(
        store: &Store,
        module: &Module,
        imports: &[Extern],
        thread: &mut Thread,
    ) -> Result<Self, Error> {
        instantiate::instantiate(store, module, imports, thread).map(Self)
    }

    /// The export called `name`, if the instance has one.
    pub fn export(&self, store: &Store, name: &str) -> Result<Option<Extern>, Error> {
        store.instance(self.0)?.export(store, name)
    }

    /// The exported function called `name`.
    pub fn func(&self, store: &Store, name: &str) -> Result<Option<Func>, Error> {
        Ok(match self.export(store, name)? {
            Some(Extern::Func(func)) => Some(func),
            _ => None,
        })
    }

    /// The exported memory called `name`.
    pub fn memory(&self, store: &Store, name: &str) -> Result<Option<Memory>, Error> {
        Ok(match self.export(store, name)? {
            Some(Extern::Memory(memory)) => Some(memory),
            _ => None,
        })
    }
}

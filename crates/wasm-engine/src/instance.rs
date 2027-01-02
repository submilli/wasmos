//! An instance: a module's context, and what it was linked with
//! (`docs/wasm-engine.md` §4.4).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use wasmos_wasm_compile::layout::{func_ref, GlobalPlace, VALUE_SLOT};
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
use crate::tag::{Tag, TagData};
use crate::thread::{self, Thread};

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
    /// A tag.
    Tag(Tag),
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
    /// Every tag of the instance, imported ones first.
    pub(crate) tags: Vec<(Tag, Arc<TagData>)>,
    /// Evaluated element segments (empty for declarative segments).
    pub(crate) elems: Box<[Box<[u64]>]>,
    /// Whether each element segment has been dropped (starts `true` for declarative ones).
    pub(crate) elem_dropped: Box<[AtomicBool]>,
    /// Whether each data segment has been dropped.
    pub(crate) data_dropped: Box<[AtomicBool]>,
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
        memory.and_then(|(_, memory)| memory.grow(delta)).unwrap_or(u64::MAX)
    }

    /// `memory.copy` of compiled code. Returns `true` on success, `false` to trap.
    pub(crate) fn copy_memory(
        &self,
        dst_mem: u32,
        src_mem: u32,
        dst: u64,
        src: u64,
        len: u64,
    ) -> bool {
        let dst_mem = usize::try_from(dst_mem).ok().and_then(|i| self.memories.get(i));
        let src_mem = usize::try_from(src_mem).ok().and_then(|i| self.memories.get(i));
        let (Some((_, dst_mem)), Some((_, src_mem))) = (dst_mem, src_mem) else {
            return false;
        };
        dst_mem.copy_from(dst, src_mem, src, len)
    }

    /// `memory.fill` of compiled code. Returns `true` on success, `false` to trap.
    pub(crate) fn fill_memory(&self, mem: u32, dst: u64, val: u32, len: u64) -> bool {
        let Some((_, memory)) = usize::try_from(mem).ok().and_then(|i| self.memories.get(i)) else {
            return false;
        };
        memory.fill(dst, (val & 0xff) as u8, len)
    }

    /// `memory.init` of compiled code and active data initialization.
    pub(crate) fn init_memory(&self, mem: u32, seg: u32, dst: u64, src: u32, len: u32) -> bool {
        let Some((_, memory)) = usize::try_from(mem).ok().and_then(|i| self.memories.get(i)) else {
            return false;
        };
        let Some(seg_idx) = usize::try_from(seg).ok() else {
            return false;
        };
        let dropped = self.data_dropped.get(seg_idx).is_none_or(|flag| flag.load(Ordering::Acquire));
        let bytes: &[u8] = if dropped {
            &[]
        } else {
            self.module.data(seg_idx)
        };
        memory.init(dst, bytes, src, len)
    }

    /// `data.drop` of compiled code and after active data initialization.
    pub(crate) fn drop_data(&self, seg: u32) {
        if let Some(flag) = usize::try_from(seg).ok().and_then(|i| self.data_dropped.get(i)) {
            flag.store(true, Ordering::Release);
        }
    }

    /// `table.grow` of compiled code: the size before in elements, or all ones.
    pub(crate) fn grow_table(&self, table: u32, delta: u64, init: u64) -> u64 {
        let table = usize::try_from(table).ok().and_then(|index| self.tables.get(index));
        table.and_then(|(_, table)| table.grow(delta, init)).unwrap_or(u64::MAX)
    }

    /// `table.fill` of compiled code. Returns `true` on success, `false` to trap.
    pub(crate) fn fill_table(&self, table: u32, dst: u64, val: u64, len: u64) -> bool {
        let Some((_, table)) = usize::try_from(table).ok().and_then(|i| self.tables.get(i)) else {
            return false;
        };
        table.fill(dst, val, len)
    }

    /// `table.copy` of compiled code. Returns `true` on success, `false` to trap.
    pub(crate) fn copy_table(
        &self,
        dst_table: u32,
        src_table: u32,
        dst: u64,
        src: u64,
        len: u64,
    ) -> bool {
        let dst_table = usize::try_from(dst_table).ok().and_then(|i| self.tables.get(i));
        let src_table = usize::try_from(src_table).ok().and_then(|i| self.tables.get(i));
        let (Some((_, dst_table)), Some((_, src_table))) = (dst_table, src_table) else {
            return false;
        };
        dst_table.copy(dst, src_table, src, len)
    }

    /// `table.init` of compiled code and active element initialization.
    pub(crate) fn init_table(&self, table: u32, seg: u32, dst: u64, src: u32, len: u32) -> bool {
        let Some((_, table)) = usize::try_from(table).ok().and_then(|i| self.tables.get(i)) else {
            return false;
        };
        let Some(seg_idx) = usize::try_from(seg).ok() else {
            return false;
        };
        let dropped = self.elem_dropped.get(seg_idx).is_none_or(|flag| flag.load(Ordering::Acquire));
        let elems: &[u64] = if dropped {
            &[]
        } else {
            self.elems.get(seg_idx).map_or(&[], Box::as_ref)
        };
        table.init(dst, elems, src, len)
    }

    /// What an active segment of functions does at instantiation: each function's record
    /// goes to its element. `None` if one of them has no record.
    pub(crate) fn init_table_funcs(&self, table: u32, dst: u64, funcs: &[u32]) -> Option<bool> {
        let (_, table) = self.tables.get(usize::try_from(table).ok()?)?;
        // Nearly every one is a function of the module's own, whose record is in the
        // context.
        let (imported, layout) = (self.imported_funcs.len(), self.module.layout());
        let (context, len) = (self.context.address(), self.context.len());
        let imported = u32::try_from(imported).unwrap_or(u32::MAX);
        table.init_with(dst, funcs, move |func| {
            let own = layout.func_ref(func).and_then(|offset| usize::try_from(offset).ok());
            match own {
                Some(offset) if func >= imported && offset < len => {
                    Some(context.wrapping_add(offset) as u64)
                }
                _ => self.record_of(func).map(|record| record as u64),
            }
        })
    }

    /// An indirect call found element `index` of `table` null, a table that is filled
    /// lazily: the function the module's segments put there is written to it now, and its
    /// record returned. Zero, with nothing written, if they put none there.
    pub(crate) fn apply_to(&self, table: u32, index: u64) -> u64 {
        let record = self.module.lazy_func(table, index).and_then(|func| self.record_of(func));
        let written = record.and_then(|record| {
            let (_, table) = self.tables.get(usize::try_from(table).ok()?)?;
            table.set(index, record as u64).map(|()| record as u64)
        });
        written.unwrap_or(0)
    }

    /// `elem.drop` of compiled code and after active element initialization.
    pub(crate) fn drop_elem(&self, seg: u32) {
        if let Some(flag) = usize::try_from(seg).ok().and_then(|i| self.elem_dropped.get(i)) {
            flag.store(true, Ordering::Release);
        }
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
        let func = offset.and_then(|offset| layout.func_of_record(offset));
        let func = func.ok_or(Error::Internal("an address that is no function record"))?;
        self.func(store, func)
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
        let ty = index.and_then(|index| self.module.desc().globals.get(index)).ok_or(missing)?;
        let data = match self.module.layout().global(global) {
            Some(GlobalPlace::Inline(offset)) => GlobalData::inline(*ty, self, offset),
            // The context has where the global is in a thread's block.
            Some(GlobalPlace::Thread(offset)) => {
                let place = self.context.get(offset);
                let slot = place.and_then(|place| place.checked_div(u64::from(VALUE_SLOT)));
                let slot = slot.and_then(|slot| u32::try_from(slot).ok());
                GlobalData::scoped(*ty, slot.ok_or(Error::Internal("a global without its place"))?)
            }
            _ => return Err(Error::Internal("a global the instance does not have")),
        };
        let handle = store.add_global(Arc::new(data))?;
        Ok(Global(self.remember(key, handle)))
    }

    /// The export called `name`.
    pub(crate) fn export(self: &Arc<Self>, store: &Store, name: &str) -> Result<Option<Extern>, Error> {
        let Some(export) = self.module.export(name) else {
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
            ExternKind::Tag => {
                let tag = index.and_then(|index| self.tags.get(index)).ok_or(missing)?;
                Extern::Tag(tag.0)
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
        if !store.same(thread.store()) {
            return Err(Error::WrongStore);
        }
        let (handle, start) = instantiate::instantiate(store, module, imports)?;
        if let Some(start) = start {
            thread.run_job(Box::new(move |thread| thread::call(thread, &start, &[])))?;
        }
        Ok(Self(handle))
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

    /// The exported table called `name`.
    pub fn table(&self, store: &Store, name: &str) -> Result<Option<Table>, Error> {
        Ok(match self.export(store, name)? {
            Some(Extern::Table(table)) => Some(table),
            _ => None,
        })
    }
}

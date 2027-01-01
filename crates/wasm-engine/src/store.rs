//! The store: what owns everything that is instantiated
//! (`docs/wasm-engine.md` §4.3).
//!
//! Compiled code holds addresses: of a memory's first byte, of a function's record, of a
//! global's cell. None of them is counted. They are valid because everything they point at
//! is in a store, a store frees nothing while it lives, and code runs only on a
//! [`Thread`](crate::Thread), which holds its store.
//!
//! What the embedder holds is a handle: a store's number and an index. It is checked
//! against the store it is used with, and is of no use after that store is gone.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::engine::Engine;
use crate::error::Error;
use crate::func::{Func, FuncData};
use crate::global::GlobalData;
use crate::instance::InstanceData;
use crate::memory::MemoryData;
use crate::table::TableData;

/// Every store of the process has its own number, so that a handle cannot be taken for one
/// of a store that came after at the same address.
static NEXT_STORE: AtomicU64 = AtomicU64::new(1);

/// What a handle is: which store, and which of its objects of that kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Handle {
    store: u64,
    index: u32,
}

/// Owns the instances, functions, tables, memories and globals made in it, and frees them
/// when the last clone of it and the last thread of it are dropped. Cheap to clone; every
/// clone is the same store. Nothing about it assumes one host thread.
#[derive(Clone)]
pub struct Store {
    inner: Arc<Inner>,
}

struct Inner {
    id: u64,
    engine: Engine,
    objects: Mutex<Objects>,
}

#[derive(Default)]
struct Objects {
    instances: Vec<Arc<InstanceData>>,
    funcs: Vec<Arc<FuncData>>,
    tables: Vec<Arc<TableData>>,
    memories: Vec<Arc<MemoryData>>,
    globals: Vec<Arc<GlobalData>>,
    /// The handle of each function that has one, by the address of its record.
    by_record: HashMap<usize, Handle>,
}

fn put<T>(id: u64, items: &mut Vec<Arc<T>>, item: Arc<T>) -> Result<Handle, Error> {
    let index =
        u32::try_from(items.len()).map_err(|_| Error::Internal("a store with 2^32 objects"))?;
    items.push(item);
    Ok(Handle { store: id, index })
}

fn take<T>(id: u64, items: &[Arc<T>], handle: Handle) -> Result<Arc<T>, Error> {
    if handle.store != id {
        return Err(Error::WrongStore);
    }
    let item = usize::try_from(handle.index).ok().and_then(|index| items.get(index));
    item.cloned().ok_or(Error::WrongStore)
}

impl Store {
    /// An empty store.
    pub fn new(engine: &Engine) -> Self {
        let id = NEXT_STORE.fetch_add(1, Ordering::Relaxed);
        let inner = Inner { id, engine: engine.clone(), objects: Mutex::default() };
        Self { inner: Arc::new(inner) }
    }

    /// The engine of the store.
    pub fn engine(&self) -> &Engine {
        &self.inner.engine
    }

    /// Whether `other` is this store.
    pub(crate) fn same(&self, other: &Store) -> bool {
        self.inner.id == other.inner.id
    }

    fn objects(&self) -> MutexGuard<'_, Objects> {
        // The lock is held to copy a pointer in or out and never while code runs.
        self.inner.objects.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn add_instance(&self, data: Arc<InstanceData>) -> Result<Handle, Error> {
        put(self.inner.id, &mut self.objects().instances, data)
    }

    pub(crate) fn instance(&self, handle: Handle) -> Result<Arc<InstanceData>, Error> {
        take(self.inner.id, &self.objects().instances, handle)
    }

    /// The instance whose context holds the address `record`, if one does.
    pub(crate) fn instance_with_record(&self, record: usize) -> Option<Arc<InstanceData>> {
        let objects = self.objects();
        objects.instances.iter().find(|instance| instance.holds(record)).cloned()
    }

    /// Adds a function, or returns the handle the function with the same record has.
    pub(crate) fn add_func(&self, data: Arc<FuncData>) -> Result<Handle, Error> {
        let mut objects = self.objects();
        if let Some(handle) = objects.by_record.get(&data.record) {
            return Ok(*handle);
        }
        let record = data.record;
        let handle = put(self.inner.id, &mut objects.funcs, data)?;
        objects.by_record.insert(record, handle);
        Ok(handle)
    }

    pub(crate) fn func(&self, handle: Handle) -> Result<Arc<FuncData>, Error> {
        take(self.inner.id, &self.objects().funcs, handle)
    }

    /// The handle of the function whose record is at `record`, if it has one.
    pub(crate) fn func_by_record(&self, record: usize) -> Option<Handle> {
        self.objects().by_record.get(&record).copied()
    }

    /// The function of this store whose record is at `record`, making a handle for an
    /// instance's function if nothing has asked for one yet.
    pub(crate) fn func_from_record(&self, record: usize) -> Result<Func, Error> {
        if let Some(handle) = self.func_by_record(record) {
            return Ok(Func(handle));
        }
        let instance = self
            .instance_with_record(record)
            .ok_or(Error::Internal("a reference that is no function of the store"))?;
        instance.func_at_record(self, record)
    }

    pub(crate) fn add_table(&self, data: Arc<TableData>) -> Result<Handle, Error> {
        put(self.inner.id, &mut self.objects().tables, data)
    }

    pub(crate) fn table(&self, handle: Handle) -> Result<Arc<TableData>, Error> {
        take(self.inner.id, &self.objects().tables, handle)
    }

    pub(crate) fn add_memory(&self, data: Arc<MemoryData>) -> Result<Handle, Error> {
        put(self.inner.id, &mut self.objects().memories, data)
    }

    pub(crate) fn memory(&self, handle: Handle) -> Result<Arc<MemoryData>, Error> {
        take(self.inner.id, &self.objects().memories, handle)
    }

    pub(crate) fn add_global(&self, data: Arc<GlobalData>) -> Result<Handle, Error> {
        put(self.inner.id, &mut self.objects().globals, data)
    }

    pub(crate) fn global(&self, handle: Handle) -> Result<Arc<GlobalData>, Error> {
        take(self.inner.id, &self.objects().globals, handle)
    }
}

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

use std::any::Any;
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard, Weak};

use crate::cells::Cells;
use crate::engine::Engine;
use crate::error::Error;
use crate::func::{Func, FuncData};
use crate::global::GlobalData;
use crate::instance::InstanceData;
use crate::memory::MemoryData;
use crate::provider::{Ledger, MemoryProvider, StoreOptions};
use crate::stack::Spare;
use crate::table::TableData;
use crate::tag::{Tag, TagData};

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
    /// What the embedder gave the store. The first field, so that the store lets go of it
    /// before it frees anything it owns: what the data shares with a memory of the
    /// store's provider (the pages behind it, say) is then the memory's alone when the
    /// memory is dropped, and the provider can tell.
    data: Option<Arc<dyn Any + Send + Sync>>,
    id: u64,
    engine: Engine,
    objects: RwLock<Objects>,
    /// Who provides the store's memories, if not the engine.
    memory: Option<Arc<dyn MemoryProvider>>,
    /// What the store's limiter allowed.
    ledger: Arc<Ledger>,
    /// The thread-scoped globals of the store, and the threads that have a value of each.
    scoped: Mutex<Scoped>,
    /// The stack of the last of the store's threads to end, for its next one: a program
    /// that starts a thread after another has ended maps no stack for it. One stack, which
    /// goes with the store.
    spare_stack: Mutex<Option<Spare>>,
}

#[derive(Default)]
struct Objects {
    instances: Vec<Arc<InstanceData>>,
    funcs: Vec<Arc<FuncData>>,
    tables: Vec<Arc<TableData>>,
    memories: Vec<Arc<MemoryData>>,
    globals: Vec<Arc<GlobalData>>,
    tags: Vec<Arc<TagData>>,
    /// The handle of each function that has one, by the address of its record.
    by_record: HashMap<usize, Handle, BuildHasherDefault<AddressHasher>>,
}

/// The hash of an address: one multiplication. The keys are the addresses of a store's own
/// records, which nothing outside the engine chooses, and a store is given hundreds of
/// them when it is made, which is at every `fork` of an embedder that has a store for a
/// process.
#[derive(Default)]
struct AddressHasher(u64);

impl Hasher for AddressHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        bytes.iter().for_each(|byte| self.write_u64(u64::from(*byte)));
    }

    fn write_u64(&mut self, word: u64) {
        let mixed = (self.0 ^ word).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        // The table takes its place from the low bits and its tag from the high ones.
        self.0 = mixed ^ (mixed >> 32);
    }

    fn write_usize(&mut self, word: usize) {
        self.write_u64(word as u64);
    }
}

/// The thread-scoped globals of a store (`docs/wasm-engine.md` §3.8).
#[derive(Default)]
struct Scoped {
    /// The value a thread starts with, for each global, by its place in a thread's block.
    initial: Vec<[u64; 2]>,
    /// The block of every thread of the store that is alive.
    threads: Vec<Weak<Cells>>,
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
        Self::with(engine, StoreOptions::default())
    }

    /// An empty store whose memories or whose allocations are the embedder's to decide
    /// (`docs/wasm-engine.md` §4.6).
    pub fn with(engine: &Engine, options: StoreOptions) -> Self {
        let id = NEXT_STORE.fetch_add(1, Ordering::Relaxed);
        let inner = Inner {
            id,
            engine: engine.clone(),
            objects: RwLock::default(),
            memory: options.memory,
            ledger: Arc::new(Ledger::new(options.limiter)),
            scoped: Mutex::default(),
            spare_stack: Mutex::default(),
            data: options.data,
        };
        Self { inner: Arc::new(inner) }
    }

    /// What the store was made with ([`StoreOptions::data`]).
    pub fn data(&self) -> Option<&(dyn Any + Send + Sync)> {
        self.inner.data.as_deref()
    }

    /// Who provides the store's memories, if not the engine.
    pub(crate) fn memory_provider(&self) -> Option<&Arc<dyn MemoryProvider>> {
        self.inner.memory.as_ref()
    }

    /// What the store's limiter is asked through.
    pub(crate) fn ledger(&self) -> &Arc<Ledger> {
        &self.inner.ledger
    }

    fn scoped(&self) -> MutexGuard<'_, Scoped> {
        // Held to copy words, never while code runs.
        self.inner.scoped.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A place for a new thread-scoped global, which every thread of the store, alive or
    /// yet to be made, starts with `initial` in.
    pub(crate) fn add_scoped(&self, initial: [u64; 2]) -> Result<u32, Error> {
        self.add_scoped_run(&[initial], None)
    }

    /// Places for new thread-scoped globals that are one after the other in a thread's
    /// block, in the order of `initial`, whatever else the store is given meanwhile: the
    /// place of the first. All of them, or none. `at`: the place the first has to get,
    /// which compiled code was made for; none are given if it is another.
    pub(crate) fn add_scoped_run(&self, initial: &[[u64; 2]], at: Option<Option<u32>>) -> Result<u32, Error> {
        let mut scoped = self.scoped();
        let first = u32::try_from(scoped.initial.len()).unwrap_or(u32::MAX);
        if at.is_some_and(|at| at != Some(first)) {
            let why = "the module's thread-scoped globals are not in the cells it was compiled for";
            return Err(Error::Link(format!("{why}: the next is cell {first}")));
        }
        let limit = self.inner.engine.config().thread_globals;
        let end = u32::try_from(initial.len()).ok().and_then(|count| first.checked_add(count));
        if end.is_none_or(|end| end > limit) {
            let why = format!("a store can have {limit} thread-scoped globals (`Config::thread_globals`)");
            return Err(Error::Resource(std::io::Error::new(std::io::ErrorKind::OutOfMemory, why)));
        }
        scoped.initial.extend_from_slice(initial);
        scoped.threads.retain(|cells| match cells.upgrade() {
            Some(cells) => (first..).zip(initial).all(|(slot, value)| cells.set(slot, *value).is_some()),
            None => false,
        });
        Ok(first)
    }

    /// The value a new thread starts with in a thread-scoped global.
    pub(crate) fn scoped_initial(&self, slot: u32) -> Option<[u64; 2]> {
        let slot = usize::try_from(slot).ok()?;
        self.scoped().initial.get(slot).copied()
    }

    pub(crate) fn set_scoped_initial(&self, slot: u32, value: [u64; 2]) -> Option<()> {
        let slot = usize::try_from(slot).ok()?;
        *self.scoped().initial.get_mut(slot)? = value;
        Some(())
    }

    /// How many thread-scoped globals the store has.
    pub(crate) fn scoped_count(&self) -> u32 {
        u32::try_from(self.scoped().initial.len()).unwrap_or(u32::MAX)
    }

    /// The block of a new thread: every global at its initial value, and kept up with the
    /// globals the store gets later.
    pub(crate) fn new_cells(&self) -> Result<Arc<Cells>, Error> {
        let cells = Arc::new(Cells::new(self.inner.engine.config().thread_globals)?);
        let mut scoped = self.scoped();
        for (slot, initial) in scoped.initial.iter().enumerate() {
            let slot = u32::try_from(slot).map_err(|_| Error::Internal("thread-scoped globals"))?;
            cells.set(slot, *initial).ok_or(Error::Internal("a global outside a thread's block"))?;
        }
        scoped.threads.push(Arc::downgrade(&cells));
        Ok(cells)
    }

    /// The stack the store keeps for its next thread, which is then the thread's.
    pub(crate) fn take_spare_stack(&self) -> Option<Spare> {
        self.inner.spare_stack.lock().unwrap_or_else(PoisonError::into_inner).take()
    }

    /// Keeps the stack of a thread that ended, in place of the one the store had.
    pub(crate) fn keep_spare_stack(&self, spare: Spare) {
        // The one the store had is freed after the lock is released, at the end of the scope.
        let _before = self.inner.spare_stack.lock().unwrap_or_else(PoisonError::into_inner).replace(spare);
    }

    /// The engine of the store.
    pub fn engine(&self) -> &Engine {
        &self.inner.engine
    }

    /// Whether `other` is this store.
    /// The number that tells this store from every other.
    pub(crate) fn id(&self) -> u64 {
        self.inner.id
    }

    pub(crate) fn same(&self, other: &Store) -> bool {
        self.inner.id == other.inner.id
    }

    /// The objects, to look one up. Either lock is held to copy a pointer in or out and
    /// never while code runs. Looking up is what a host function does many times in a
    /// call, and adding is rare, so the lookups do not wait for each other.
    fn objects(&self) -> RwLockReadGuard<'_, Objects> {
        self.inner.objects.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// The objects, to add one.
    fn objects_mut(&self) -> RwLockWriteGuard<'_, Objects> {
        self.inner.objects.write().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn add_instance(&self, data: Arc<InstanceData>) -> Result<Handle, Error> {
        put(self.inner.id, &mut self.objects_mut().instances, data)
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
        let mut objects = self.objects_mut();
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
        put(self.inner.id, &mut self.objects_mut().tables, data)
    }

    pub(crate) fn table(&self, handle: Handle) -> Result<Arc<TableData>, Error> {
        take(self.inner.id, &self.objects().tables, handle)
    }

    pub(crate) fn add_memory(&self, data: Arc<MemoryData>) -> Result<Handle, Error> {
        put(self.inner.id, &mut self.objects_mut().memories, data)
    }

    pub(crate) fn memory(&self, handle: Handle) -> Result<Arc<MemoryData>, Error> {
        take(self.inner.id, &self.objects().memories, handle)
    }

    pub(crate) fn add_global(&self, data: Arc<GlobalData>) -> Result<Handle, Error> {
        put(self.inner.id, &mut self.objects_mut().globals, data)
    }

    pub(crate) fn global(&self, handle: Handle) -> Result<Arc<GlobalData>, Error> {
        take(self.inner.id, &self.objects().globals, handle)
    }

    pub(crate) fn add_tag(&self, data: Arc<TagData>) -> Result<Handle, Error> {
        put(self.inner.id, &mut self.objects_mut().tags, data)
    }

    pub(crate) fn tag(&self, handle: Handle) -> Result<Arc<TagData>, Error> {
        take(self.inner.id, &self.objects().tags, handle)
    }

    /// The word compiled code knows a tag of this store by (`layout::exception::TAG`):
    /// never zero, and another for every tag.
    pub(crate) fn tag_identity(&self, tag: Tag) -> Result<u64, Error> {
        self.tag(tag.0)?;
        Ok(u64::from(tag.0.index).saturating_add(1))
    }

    /// The tag compiled code knows by `identity`.
    pub(crate) fn tag_by_identity(&self, identity: u64) -> Option<(Tag, Arc<TagData>)> {
        let index = u32::try_from(identity.checked_sub(1)?).ok()?;
        let data = self.objects().tags.get(usize::try_from(index).ok()?).cloned()?;
        Some((Tag(Handle { store: self.inner.id, index }), data))
    }
}

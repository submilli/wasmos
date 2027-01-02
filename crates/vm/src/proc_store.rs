//! A process's store and the thread a host import was called by, as the VM holds them
//! (`docs/arch.md` §3.2, §15).
//!
//! The engine's `Store` is a handle that is not an exclusive borrow, and its `Caller` is a
//! thread. What the VM adds to each is what it knows them by: the [`StoreData`] of the
//! process, the provider of its memory, and a thread of its own for calls that no thread of
//! the guest makes. Everything else is the engine's API, used directly.

#![forbid(unsafe_code)]

use std::io;
use std::ops::Deref;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use wasmos_hostmem::{HostMemoryProvider, Reservation};
use wasmos_wasm_engine::{
    self as engine, Engine, Error as EngineError, Extern, Frame, Func, FuncType, Global, Instance, LinearMemory,
    MemoryLayout, MemoryProvider, MemoryType, Module, RawVal, StoreOptions, Thread, ThreadCell, Val,
};

use crate::fault::{ExecError, ExecResult};
use crate::host::Host;
use crate::os::Os;
use crate::state::{StoreBudgetLimiter, StoreData};

/// Who provides the memories of one process's store: `hostmem` reservations in which the
/// engine commits nothing (the kernel maps each page a process may touch, `docs/arch.md`
/// §6.2), at most as many as the store's limits allow, and growing only while the kernel
/// says so.
pub(crate) struct ProcessMemories {
    host: HostMemoryProvider,
    most: usize,
    made: AtomicUsize,
    may_grow: Arc<AtomicBool>,
}

impl ProcessMemories {
    fn new(host: &Host, most: usize, may_grow: Arc<AtomicBool>) -> Self {
        // A guard before each memory as well as the engine's after it: the page just below
        // a memory is the one native code reads at its safepoints and the ticker takes
        // away (`crate::safepoint`), and nothing of the host's may be mapped there.
        let before = usize::try_from(crate::admission::PROCESS_MEMORY_GUARD_BYTES).unwrap_or(usize::MAX);
        // A process that ends leaves its memory, reset, for the next one of the Host.
        let host = HostMemoryProvider::kernel_managed_in(Arc::clone(host.address_spaces()))
            .with_guard_before(before)
            .with_pool(Arc::clone(host.address_space_pool()));
        Self { host, most, made: AtomicUsize::new(0), may_grow }
    }
}

impl MemoryProvider for ProcessMemories {
    fn new_memory(&self, ty: &MemoryType, layout: MemoryLayout) -> Result<Box<dyn LinearMemory>, EngineError> {
        let counted = self.made.try_update(Ordering::AcqRel, Ordering::Acquire, |made| {
            (made < self.most).then(|| made.saturating_add(1))
        });
        if counted.is_err() {
            return Err(EngineError::Resource(io::Error::other("the process has all the memories it may have")));
        }
        let inner = self.host.new_memory(ty, layout)?;
        Ok(Box::new(ProcessMemory { inner, may_grow: Arc::clone(&self.may_grow) }))
    }
}

/// A memory of a process: the reservation's, but for growing.
struct ProcessMemory {
    inner: Box<dyn LinearMemory>,
    may_grow: Arc<AtomicBool>,
}

impl LinearMemory for ProcessMemory {
    fn base(&self) -> usize {
        self.inner.base()
    }

    fn reservation(&self) -> u64 {
        self.inner.reservation()
    }

    fn guard(&self) -> u64 {
        self.inner.guard()
    }

    fn byte_size(&self) -> u64 {
        self.inner.byte_size()
    }

    /// A guest's `memory.grow` is always refused: the size of a process memory is an address
    /// space, and committed pages are the kernel's to give (`docs/arch.md` §6.2, §6.3).
    fn grow_to(&self, bytes: u64) -> bool {
        self.may_grow.load(Ordering::Acquire) && self.inner.grow_to(bytes)
    }

    fn read(&self, offset: u64, bytes: &mut [u8]) -> bool {
        self.inner.read(offset, bytes)
    }

    fn write(&self, offset: u64, bytes: &[u8]) -> bool {
        self.inner.write(offset, bytes)
    }

    fn fill(&self, offset: u64, byte: u8, len: u64) -> bool {
        self.inner.fill(offset, byte, len)
    }

    fn copy_within(&self, dst: u64, src: u64, len: u64) -> bool {
        self.inner.copy_within(dst, src, len)
    }
}

/// What both a [`Store`] and a [`Caller`] are: a way to the engine's store and to the data of
/// the process it is of.
pub(crate) trait Cx {
    fn engine_store(&self) -> &engine::Store;
    fn data(&self) -> &StoreData;
}

/// The store of one process (`docs/arch.md` §3.2): the engine's, what the process is known
/// by, and where its memory comes from. It derefs to the engine's store, which is what the
/// engine's handles are used with.
///
/// A thread-scoped global read through a store is the value a new thread starts with, not
/// any thread's: a thread's value is read from the thread ([`Thread::global`],
/// [`Caller::global`]).
pub(crate) struct Store {
    /// A thread of the store's own, for the calls that no thread of the guest makes, and for
    /// those made for one that is suspended ([`Self::call_for`]). Made when first asked for,
    /// and again after it became the process's first thread ([`Self::first_thread`]).
    aux: Option<Thread>,
    /// Before the engine's store, which lets go of its own reference before it frees a
    /// memory: the reservation the data holds is then the memory's alone, and the memory
    /// can leave it for the next process (`ProcessMemories`).
    data: Arc<StoreData>,
    engine: engine::Store,
    memories: Arc<ProcessMemories>,
}

impl Store {
    /// A store for `pid` of `os`, with `limiter` asked before the engine allocates for it.
    pub(crate) fn new(os: &Arc<Os>, pid: i32, tid: i32, limiter: StoreBudgetLimiter) -> Self {
        let limiter = Arc::new(limiter);
        let most = limiter.limits().memories;
        let data = Arc::new(StoreData::new(Arc::clone(os), pid, tid, Arc::clone(&limiter)));
        let memories = Arc::new(ProcessMemories::new(&os.host, most, Arc::clone(data.memory_may_grow())));
        let options = StoreOptions {
            memory: Some(Arc::clone(&memories) as Arc<dyn MemoryProvider>),
            limiter: Some(limiter as Arc<dyn engine::Limiter>),
            data: Some(Arc::clone(&data) as Arc<dyn std::any::Any + Send + Sync>),
        };
        Self { aux: None, data, engine: engine::Store::with(os.engine(), options), memories }
    }

    #[must_use]
    pub(crate) fn data(&self) -> &StoreData {
        &self.data
    }

    /// The reservations behind the store's memories, oldest first.
    #[must_use]
    pub(crate) fn reservations(&self) -> Vec<Arc<Reservation>> {
        self.memories.host.reservations()
    }

    /// A new thread of the store, with each thread-scoped global at its initial value.
    pub(crate) fn new_thread(&self) -> Result<Thread, EngineError> {
        Thread::new(&self.engine)
    }

    /// The first thread of the process: the store's own thread, which has the thread-scoped
    /// globals that loading the process's image left there, handed over. A process is then
    /// one thread, with one stack and one block of globals, and not two. The store makes
    /// itself another thread when something next asks for one, and whatever does so after a
    /// process has started gives it a thread's globals first ([`Self::call_for`],
    /// [`Self::copy_own_globals_from`]).
    pub(crate) fn first_thread(&mut self) -> Result<Thread, EngineError> {
        match self.aux.take() {
            Some(own) => Ok(own),
            None => self.new_thread(),
        }
    }

    fn aux(&mut self) -> Result<&mut Thread, EngineError> {
        if self.aux.is_none() {
            self.aux = Some(Thread::new(&self.engine)?);
        }
        self.aux.as_mut().ok_or(EngineError::Internal("the store's own thread is missing"))
    }

    /// Calls `func` on the store's own thread, to the end: it never comes back suspended,
    /// because nothing would resume it.
    pub(crate) fn call(&mut self, func: Func, args: &[Val]) -> ExecResult<Vec<Val>> {
        Ok(self.aux()?.call(func, args)?)
    }

    /// Calls `func` with the thread-scoped globals of `thread`, which is not running, and
    /// leaves `thread` with what the call made of them. This is how a function runs for a
    /// thread that is suspended in the middle of a call of its own.
    ///
    /// It is sound while the threads of a process run one at a time (`docs/arch.md` §4.2).
    pub(crate) fn call_for(&mut self, thread: &Thread, func: Func, args: &[Val]) -> ExecResult<Vec<Val>> {
        let aux = self.aux()?;
        aux.copy_globals_from(thread)?;
        let outcome = aux.call(func, args);
        thread.copy_globals_from(aux)?;
        Ok(outcome?)
    }

    /// Instantiates `module`, its start function on the store's own thread.
    pub(crate) fn instantiate(&mut self, module: &Module, imports: &[Extern]) -> Result<Instance, EngineError> {
        let store = self.engine.clone();
        Instance::new(&store, module, imports, self.aux()?)
    }

    /// The value of `global` as the store's own thread has it: what instantiating a module
    /// or a call of [`Self::call`] left there, which is what the first thread of a process
    /// starts with ([`Self::copy_own_globals_to`]). For a global that is not thread-scoped
    /// it is the global's one value.
    pub(crate) fn global(&mut self, global: Global) -> Result<Val, EngineError> {
        if global.is_thread_scoped(&self.engine)? { self.aux()?.global(global) } else { global.get(&self.engine) }
    }

    /// Changes what [`Self::global`] reads.
    pub(crate) fn set_global(&mut self, global: Global, value: Val) -> Result<(), EngineError> {
        if global.is_thread_scoped(&self.engine)? {
            self.aux()?.set_global(global, value)
        } else {
            global.set(&self.engine, value)
        }
    }

    /// Gives the store's own thread the thread-scoped globals of `thread`.
    pub(crate) fn copy_own_globals_from(&mut self, thread: &Thread) -> Result<(), EngineError> {
        self.aux()?.copy_globals_from(thread)
    }

    /// Gives every thread-scoped global of `thread` the value the store's own thread has:
    /// what a function that was called for the whole process wrote.
    pub(crate) fn copy_own_globals_to(&mut self, thread: &Thread) -> Result<(), EngineError> {
        let aux = self.aux()?;
        thread.copy_globals_from(aux)
    }
}

impl Deref for Store {
    type Target = engine::Store;

    fn deref(&self) -> &engine::Store {
        &self.engine
    }
}

impl Cx for Store {
    fn engine_store(&self) -> &engine::Store {
        &self.engine
    }

    fn data(&self) -> &StoreData {
        &self.data
    }
}

/// The thread of a process that called a host import: the engine's `Caller`, and the data of
/// the process. What it gives of the store and the data is borrowed from the thread, so it
/// can be kept while the `Caller` is used to suspend or to call back.
pub(crate) struct Caller<'a, 'e> {
    engine: &'a mut engine::Caller<'e>,
    data: &'e StoreData,
}

impl<'a, 'e> Caller<'a, 'e> {
    /// The VM's view of `engine`, whose store has to be a process's.
    pub(crate) fn new(engine: &'a mut engine::Caller<'e>) -> Result<Self, EngineError> {
        let data = engine.store().data().and_then(|data| data.downcast_ref::<StoreData>());
        let data = data.ok_or(EngineError::Internal("a host import was called from a store that is no process's"))?;
        Ok(Self { engine, data })
    }

    #[must_use]
    pub(crate) fn data(&self) -> &'e StoreData {
        self.data
    }

    #[must_use]
    pub(crate) fn store(&self) -> &'e engine::Store {
        self.engine.store()
    }

    #[must_use]
    pub(crate) fn engine(&self) -> &'e Engine {
        self.engine.store().engine()
    }

    /// An export of the module that made the call, if the process is one module
    /// ([`StoreData::main_instance`]); the modules of a dynamically linked process export
    /// to each other through the kernel's tables instead.
    pub(crate) fn get_export(&self, name: &str) -> Option<Extern> {
        self.data.main_instance()?.export(self.engine.store(), name).ok().flatten()
    }

    /// Gives the host thread back to the scheduler, and returns when the thread is stepped
    /// again. Nothing that belongs to a host thread may be alive across it: no guard of a
    /// lock, of the kernel's or of [`StoreData::code`].
    pub(crate) fn suspend(&mut self) -> ExecResult<()> {
        Ok(self.engine.suspend()?)
    }

    /// The engine's safepoint, for host code that a region of own code came back to
    /// because the engine's clock had reached the thread's word: the thread has looked
    /// afterwards, and the region runs again. It may give the host thread back as
    /// [`Self::suspend`] does. Whether a poll was asked for, which the caller then sees to.
    pub(crate) fn safepoint(&mut self) -> ExecResult<bool> {
        Ok(self.engine.safepoint()?)
    }

    /// Calls `func` on this thread, from inside the host import.
    pub(crate) fn call(&mut self, func: Func, args: &[Val]) -> ExecResult<Vec<Val>> {
        Ok(self.engine.call(func, args)?)
    }

    /// [`Self::call`] with the results written to `results`: for a call made at every
    /// entry of generated code, which a list of results would cost an allocation each.
    pub(crate) fn call_into(&mut self, func: Func, args: &[Val], results: &mut [Val]) -> ExecResult<()> {
        Ok(self.engine.call_into(func, args, results)?)
    }

    /// Adds `module` to the store, its start function on this thread.
    pub(crate) fn instantiate(&mut self, module: &Module, imports: &[Extern]) -> Result<Instance, EngineError> {
        self.engine.instantiate(module, imports)
    }

    /// This thread's value of `global`, or the global's one value if it is not thread-scoped.
    pub(crate) fn global(&self, global: Global) -> Result<Val, EngineError> {
        let store = self.engine.store();
        if global.is_thread_scoped(store)? { self.engine.global(global) } else { global.get(store) }
    }

    pub(crate) fn set_global(&mut self, global: Global, value: Val) -> Result<(), EngineError> {
        let store = self.engine.store();
        if global.is_thread_scoped(store)? { self.engine.set_global(global, value) } else { global.set(store, value) }
    }

    /// This thread's value of the thread-scoped global of `cell`, as two words.
    pub(crate) fn cell(&self, cell: ThreadCell) -> Result<[u64; 2], EngineError> {
        self.engine.cell(cell)
    }

    pub(crate) fn set_cell(&mut self, cell: ThreadCell, value: [u64; 2]) -> Result<(), EngineError> {
        self.engine.set_cell(cell, value)
    }

    /// The compiled code above the host import, innermost first.
    #[must_use]
    pub(crate) fn frames(&self, frames: usize, stack_words: usize) -> Vec<Frame> {
        self.engine.frames(frames, stack_words)
    }
}

impl Cx for Caller<'_, '_> {
    fn engine_store(&self) -> &engine::Store {
        self.engine.store()
    }

    fn data(&self) -> &StoreData {
        self.data
    }
}

/// The kernel object and the `(pid, tid)` of the task a host import was called by, for host
/// code outside the store glue.
pub(crate) fn caller_task(caller: &Caller<'_, '_>) -> (Arc<Os>, i32, i32) {
    let data = caller.data();
    (Arc::clone(data.os()), data.pid(), data.current_tid())
}

/// An [`ExecError`] as the engine takes it from a host function, with the frames of a fault.
pub(crate) fn into_engine(caller: &Caller<'_, '_>, err: ExecError) -> EngineError {
    err.with_frames(|| caller.frames(crate::host::ENGINE_BACKTRACE_MAX_FRAMES, crate::host::ENGINE_BACKTRACE_STACK_WORDS))
        .into()
}

/// A host function of `store`, given the calling thread as the VM knows it. Its error is the
/// VM's own; a fault it raises leaves with the frames that were above it.
pub(crate) fn host_func<F>(store: &engine::Store, ty: FuncType, func: F) -> Result<Func, EngineError>
where
    F: Fn(&mut Caller<'_, '_>, &[Val], &mut [Val]) -> ExecResult<()> + Send + Sync + 'static,
{
    Func::new(store, ty, move |caller, args, results| {
        let mut caller = Caller::new(caller)?;
        func(&mut caller, args, results).map_err(|err| into_engine(&caller, err))
    })
}

/// [`host_func`] for a function of numbers that is called often: it is given its values as
/// compiled code passes them, arguments first and a result into the first slot.
pub(crate) fn host_func_raw<F>(store: &engine::Store, ty: FuncType, func: F) -> Result<Func, EngineError>
where
    F: Fn(&mut Caller<'_, '_>, &mut [RawVal]) -> ExecResult<()> + Send + Sync + 'static,
{
    Func::new_raw(store, ty, move |caller, slots| {
        let mut caller = Caller::new(caller)?;
        func(&mut caller, slots).map_err(|err| into_engine(&caller, err))
    })
}

/// The 64-bit words of the first `N` slots of a raw call.
pub(crate) fn raw_words<const N: usize>(slots: &[RawVal]) -> [u64; N] {
    let mut words = [0_u64; N];
    for (word, slot) in words.iter_mut().zip(slots) {
        *word = slot.u64();
    }
    words
}

/// `thread`'s value of `global`, or the global's one value if it is not thread-scoped.
pub(crate) fn thread_global(store: &engine::Store, thread: &Thread, global: Global) -> Result<Val, EngineError> {
    if global.is_thread_scoped(store)? { thread.global(global) } else { global.get(store) }
}

/// Changes what [`thread_global`] reads.
pub(crate) fn set_thread_global(store: &engine::Store, thread: &Thread, global: Global, value: Val) -> Result<(), EngineError> {
    if global.is_thread_scoped(store)? { thread.set_global(global, value) } else { global.set(store, value) }
}

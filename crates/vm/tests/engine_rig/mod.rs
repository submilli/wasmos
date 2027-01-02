//! A store of the engine's with one thread and, if asked, memories that are `hostmem`
//! reservations: what a process is made of, without an OS around it. For the tests that show
//! what compiled code does on a memory the kernel protects page by page.

#![allow(dead_code, clippy::panic)]

use std::sync::Arc;

use wasmos_hostmem::{HostMemoryProvider, Reservation};
use wasmos_wasm_engine::{
    Config, Engine, Error, Extern, Instance, Memory, MemoryType, Module, Store, StoreOptions,
    Thread, TrapCode, Val,
};

/// An engine whose `i64` memories are `reservation` bytes followed by `guard` bytes.
pub fn engine(reservation: u64, guard: u64, safepoints: bool) -> Engine {
    let config = Config {
        memory64_reservation: reservation,
        memory_guard: guard,
        safepoints,
        ..Config::default()
    };
    Engine::new(&config).unwrap_or_else(|e| panic!("Engine::new: {e}"))
}

pub fn module(engine: &Engine, wasm: &[u8]) -> Module {
    Module::new(engine, wasm).unwrap_or_else(|e| panic!("Module::new: {e}"))
}

pub struct Proc {
    pub store: Store,
    pub thread: Thread,
    provider: Option<Arc<HostMemoryProvider>>,
}

impl Proc {
    /// A store whose memories the engine maps itself.
    pub fn new(engine: &Engine) -> Self {
        Self::make(Store::new(engine), None)
    }

    /// A store whose memories come from `provider`.
    pub fn on(engine: &Engine, provider: HostMemoryProvider) -> Self {
        let provider = Arc::new(provider);
        let options = StoreOptions { memory: Some(Arc::clone(&provider) as _), limiter: None, data: None };
        Self::make(Store::with(engine, options), Some(provider))
    }

    fn make(store: Store, provider: Option<Arc<HostMemoryProvider>>) -> Self {
        let thread = Thread::new(&store).unwrap_or_else(|e| panic!("Thread::new: {e}"));
        Self { store, thread, provider }
    }

    pub fn try_memory64(&self, pages: u64) -> Result<Memory, Error> {
        Memory::new(&self.store, MemoryType::new64(pages, None))
    }

    pub fn memory64(&self, pages: u64) -> Memory {
        self.try_memory64(pages).unwrap_or_else(|e| panic!("Memory::new: {e}"))
    }

    /// The reservation of the memory the store's provider made last. The engine gives no
    /// address of a memory, so this is how the owner of the provider finds it.
    pub fn reservation(&self) -> Arc<Reservation> {
        let provider = self.provider.as_ref().unwrap_or_else(|| panic!("the store has no provider"));
        provider.reservations().pop().unwrap_or_else(|| panic!("the memory is not a hostmem reservation"))
    }

    pub fn try_instantiate(&mut self, module: &Module, imports: &[Extern]) -> Result<Instance, Error> {
        Instance::new(&self.store, module, imports, &mut self.thread)
    }

    pub fn instantiate(&mut self, module: &Module, imports: &[Extern]) -> Instance {
        self.try_instantiate(module, imports).unwrap_or_else(|e| panic!("Instance::new: {e}"))
    }

    /// Calls the export `name` of `instance`.
    pub fn call(&mut self, instance: Instance, name: &str, args: &[Val]) -> Result<Vec<Val>, Error> {
        let func = instance
            .func(&self.store, name)
            .unwrap_or_else(|e| panic!("{name}: {e}"))
            .unwrap_or_else(|| panic!("no export `{name}`"));
        self.thread.call(func, args)
    }

    /// Calls `name` with `i64` arguments and returns its `i64` result, if it has one.
    pub fn call_i64(&mut self, instance: Instance, name: &str, args: &[i64]) -> Result<Option<i64>, Error> {
        let args: Vec<Val> = args.iter().map(|&a| Val::I64(a)).collect();
        Ok(self.call(instance, name, &args)?.first().and_then(Val::i64))
    }

    /// [`Self::call_i64`] of a function that has to return.
    pub fn ok_i64(&mut self, instance: Instance, name: &str, args: &[i64]) -> i64 {
        match self.call_i64(instance, name, args) {
            Ok(value) => value.unwrap_or(0),
            Err(e) => panic!("{name}{args:x?} must succeed: {e:?}"),
        }
    }
}

/// The trap a call ended in. Any other error is a failure of the test.
pub fn trap_code<T>(result: &Result<T, Error>) -> Option<TrapCode> {
    match result {
        Ok(_) => None,
        Err(e) => Some(e.as_trap().unwrap_or_else(|| panic!("not a trap: {e:?}")).code()),
    }
}

/// Requires `result` to be the trap of an access outside what the memory allows.
pub fn assert_oob<T>(result: &Result<T, Error>, what: &str) {
    assert_eq!(trap_code(result), Some(TrapCode::MemoryOutOfBounds), "{what}: expected MemoryOutOfBounds");
}

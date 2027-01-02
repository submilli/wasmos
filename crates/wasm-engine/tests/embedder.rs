//! What an embedder takes over from a store: its memories and its allocations; and calls
//! from a host function back into compiled code (`docs/wasm-engine.md` §4.6, §6.6).

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
#![allow(clippy::arithmetic_side_effects)]

use std::ops::Range;
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};

use wasmos_wasm_engine::{
    AddrType, Allocation, Config, Engine, Error, Extern, Func, FuncType, Instance, Limiter, Limits,
    LinearMemory, Memory, MemoryLayout, MemoryProvider, MemoryType, Module, Progress, RefType,
    Store, StoreOptions, Table, TableType, Thread, TrapCode, Val, ValType, PAGE_SIZE,
};

/// A small reservation and no guard: compiled code compares every access with the
/// memory's length, so a memory can be plain bytes of the test's.
fn small() -> Config {
    Config { memory_guard: 0, memory64_reservation: 1 << 20, ..Config::default() }
}

/// A memory that is a boxed slice, and refuses the engine a range of itself.
struct Given {
    bytes: Box<[AtomicU8]>,
    size: AtomicU64,
    guard: u64,
    refused: Range<u64>,
    /// What the memory shares with its store's data, if the test gives it something.
    shared: Option<Shared>,
}

/// Something a memory and the data of its store both hold, and where the memory says how
/// many held it when it was dropped.
#[derive(Clone, Default)]
struct Shared {
    held: Arc<()>,
    holders_at_drop: Arc<AtomicU64>,
}

impl Drop for Given {
    fn drop(&mut self) {
        if let Some(shared) = &self.shared {
            shared.holders_at_drop.store(Arc::strong_count(&shared.held) as u64, Ordering::Release);
        }
    }
}

impl Given {
    fn range(&self, offset: u64, len: u64) -> Option<&[AtomicU8]> {
        let end = offset.checked_add(len).filter(|end| *end <= self.size.load(Ordering::Acquire))?;
        if offset < self.refused.end && self.refused.start < end {
            return None;
        }
        self.bytes.get(offset as usize..end as usize)
    }
}

impl LinearMemory for Given {
    fn base(&self) -> usize {
        self.bytes.as_ptr() as usize
    }

    fn reservation(&self) -> u64 {
        self.bytes.len() as u64
    }

    fn guard(&self) -> u64 {
        self.guard
    }

    fn byte_size(&self) -> u64 {
        self.size.load(Ordering::Acquire)
    }

    fn grow_to(&self, bytes: u64) -> bool {
        // The test's memory has room for three pages, whatever its type says.
        bytes <= 3 * PAGE_SIZE && self.size.fetch_max(bytes, Ordering::AcqRel) <= bytes
    }

    fn read(&self, offset: u64, bytes: &mut [u8]) -> bool {
        let Some(range) = self.range(offset, bytes.len() as u64) else { return false };
        range.iter().zip(bytes).for_each(|(from, to)| *to = from.load(Ordering::Relaxed));
        true
    }

    fn write(&self, offset: u64, bytes: &[u8]) -> bool {
        let Some(range) = self.range(offset, bytes.len() as u64) else { return false };
        range.iter().zip(bytes).for_each(|(to, from)| to.store(*from, Ordering::Relaxed));
        true
    }

    fn fill(&self, offset: u64, byte: u8, len: u64) -> bool {
        let Some(range) = self.range(offset, len) else { return false };
        range.iter().for_each(|to| to.store(byte, Ordering::Relaxed));
        true
    }

    fn copy_within(&self, dst: u64, src: u64, len: u64) -> bool {
        let mut buffer = vec![0; len as usize];
        self.read(src, &mut buffer) && self.write(dst, &buffer)
    }
}

/// Gives memories, and keeps what it was asked for and a view of the last it gave.
#[derive(Default)]
struct Provider {
    asked: Mutex<Vec<(MemoryType, MemoryLayout)>>,
    /// The guard it claims: what it was asked for, unless the test wants it wrong.
    short_reservation: bool,
    shared: Option<Shared>,
}

impl MemoryProvider for Provider {
    fn new_memory(&self, ty: &MemoryType, layout: MemoryLayout) -> Result<Box<dyn LinearMemory>, Error> {
        self.asked.lock().unwrap().push((*ty, layout));
        let reserved = if self.short_reservation { layout.reservation / 2 } else { layout.reservation };
        Ok(Box::new(Given {
            bytes: (0..reserved).map(|_| AtomicU8::new(0)).collect(),
            size: AtomicU64::new(ty.limits.min * PAGE_SIZE),
            guard: layout.guard,
            refused: 4096..8192,
            shared: self.shared.clone(),
        }))
    }
}

const MEMORY: &str = r#"(module
  (memory (export "memory") i64 1 4)
  (data (i64.const 16) "given")
  (func (export "load") (param i64) (result i32) (i32.load8_u (local.get 0)))
  (func (export "store") (param i64 i32) (i32.store8 (local.get 0) (local.get 1)))
  (func (export "grow") (param i64) (result i64) (memory.grow (local.get 0)))
  (func (export "size") (result i64) (memory.size))
  (func (export "fill") (param i64 i32 i64)
    (memory.fill (local.get 0) (local.get 1) (local.get 2)))
  (func (export "copy") (param i64 i64 i64)
    (memory.copy (local.get 0) (local.get 1) (local.get 2))))"#;

#[test]
fn a_stores_memories_are_the_providers() {
    let engine = Engine::new(&small()).unwrap();
    let provider = Arc::new(Provider::default());
    let options = StoreOptions { memory: Some(provider.clone()), limiter: None, data: None };
    let store = Store::with(&engine, options);
    let module = Module::new(&engine, &wat::parse_str(MEMORY).unwrap()).unwrap();
    let mut thread = Thread::new(&store).unwrap();
    let instance = Instance::new(&store, &module, &[], &mut thread).unwrap();
    let mut call = |name: &str, args: &[Val]| {
        thread.call(instance.func(&store, name).unwrap().unwrap(), args)
    };
    let trap = |result: Result<Vec<Val>, Error>| result.unwrap_err().as_trap().unwrap().code();

    // It was asked once, for the layout compiled code assumes.
    let limits = Limits { min: 1, max: Some(4) };
    let ty = MemoryType { limits, addr: AddrType::I64 };
    let layout = MemoryLayout { reservation: 1 << 20, guard: 0 };
    assert_eq!(*provider.asked.lock().unwrap(), [(ty, layout)]);

    // The data segment was written through it, and compiled code reads the same bytes.
    let memory = instance.memory(&store, "memory").unwrap().unwrap();
    let mut word = [0; 5];
    memory.read(&store, 16, &mut word).unwrap();
    assert_eq!(&word, b"given");
    assert_eq!(call("load", &[Val::I64(16)]).unwrap(), vec![Val::I32(i32::from(b'g'))]);
    call("store", &[Val::I64(20), Val::I32(i32::from(b'N'))]).unwrap();
    memory.read(&store, 16, &mut word).unwrap();
    assert_eq!(&word, b"giveN");

    // Growing is the provider's to allow: it has three pages, the type says four.
    assert_eq!(trap(call("load", &[Val::I64(65536)])), TrapCode::MemoryOutOfBounds);
    assert_eq!(call("grow", &[Val::I64(2)]).unwrap(), vec![Val::I64(1)]);
    assert_eq!(call("size", &[]).unwrap(), vec![Val::I64(3)]);
    assert_eq!(call("load", &[Val::I64(3 * 65536 - 1)]).unwrap(), vec![Val::I32(0)]);
    assert_eq!(call("grow", &[Val::I64(1)]).unwrap(), vec![Val::I64(-1)]);
    assert_eq!(memory.grow(&store, 1).unwrap(), None);
    assert_eq!(memory.size(&store).unwrap(), 3);

    // What the engine does to the memory itself goes through the provider, which refuses
    // a range: the engine does not touch it, though compiled code can.
    call("fill", &[Val::I64(100), Val::I32(7), Val::I64(50)]).unwrap();
    call("copy", &[Val::I64(200), Val::I64(100), Val::I64(50)]).unwrap();
    assert_eq!(call("load", &[Val::I64(249)]).unwrap(), vec![Val::I32(7)]);
    assert_eq!(trap(call("fill", &[Val::I64(4000), Val::I32(7), Val::I64(200)])), TrapCode::MemoryOutOfBounds);
    assert_eq!(trap(call("copy", &[Val::I64(0), Val::I64(8000), Val::I64(200)])), TrapCode::MemoryOutOfBounds);
    assert!(memory.read(&store, 4096, &mut word).is_err());
    assert!(memory.write(&store, 8191, &word).is_err());
    assert_eq!(call("load", &[Val::I64(4096)]).unwrap(), vec![Val::I32(0)]);

    // A memory the embedder makes is the provider's as well.
    let own = Memory::new(&store, ty).unwrap();
    own.write(&store, 0, b"x").unwrap();
    assert_eq!(provider.asked.lock().unwrap().len(), 2);
}

#[test]
fn a_store_lets_go_of_its_data_before_it_frees_its_memories() {
    // An embedder keeps in the store's data what it needs of a memory at every call, and
    // its provider has to know when a memory is dropped that nothing else holds it.
    let engine = Engine::new(&small()).unwrap();
    let shared = Shared::default();
    let provider = Arc::new(Provider { shared: Some(shared.clone()), ..Provider::default() });
    let data: Arc<dyn std::any::Any + Send + Sync> = Arc::new(Arc::clone(&shared.held));
    let store = Store::with(&engine, StoreOptions { memory: Some(provider.clone()), limiter: None, data: Some(data) });
    let module = Module::new(&engine, &wat::parse_str(MEMORY).unwrap()).unwrap();
    let mut thread = Thread::new(&store).unwrap();
    Instance::new(&store, &module, &[], &mut thread).unwrap();
    let holders = Arc::clone(&shared.holders_at_drop);
    // The provider's copy, the memory's, the data's and this one.
    assert_eq!(Arc::strong_count(&shared.held), 4);
    drop((shared, provider, thread));
    assert_eq!(holders.load(Ordering::Acquire), 0, "the memory lives as long as its store");
    drop(store);
    // The memory, and the provider that made it, which the store lets go of last. Not the data.
    assert_eq!(holders.load(Ordering::Acquire), 2, "the data was released before the memory");
}

#[test]
fn a_memory_of_another_layout_is_refused_where_it_is_given() {
    let engine = Engine::new(&small()).unwrap();
    let provider = Arc::new(Provider { short_reservation: true, ..Provider::default() });
    let store = Store::with(&engine, StoreOptions { memory: Some(provider), limiter: None, data: None });
    let module = Module::new(&engine, &wat::parse_str(MEMORY).unwrap()).unwrap();
    let mut thread = Thread::new(&store).unwrap();
    assert!(matches!(Instance::new(&store, &module, &[], &mut thread), Err(Error::Arguments(_))));
    // With the default plan compiled code leaves bounds to a guard of 4 GiB: a provider
    // that says it has none is refused as well.
    let engine = Engine::new(&Config { memory64_reservation: 1 << 20, ..Config::default() }).unwrap();
    struct Unguarded;
    impl MemoryProvider for Unguarded {
        fn new_memory(&self, ty: &MemoryType, layout: MemoryLayout) -> Result<Box<dyn LinearMemory>, Error> {
            Provider::default().new_memory(ty, MemoryLayout { guard: 0, ..layout })
        }
    }
    let store = Store::with(&engine, StoreOptions { memory: Some(Arc::new(Unguarded)), limiter: None, data: None });
    let limits = Limits { min: 1, max: None };
    let made = Memory::new(&store, MemoryType { limits, addr: AddrType::I64 });
    assert!(matches!(made, Err(Error::Arguments(_))));
}

/// Allows what fits in a budget, and keeps what it was asked.
struct Budget {
    left: AtomicI64,
    asked: Mutex<Vec<(Allocation, u64, bool)>>,
}

impl Budget {
    fn new(bytes: i64) -> Arc<Self> {
        Arc::new(Self { left: AtomicI64::new(bytes), asked: Mutex::default() })
    }

    fn asked(&self, what: Allocation) -> Vec<(u64, bool)> {
        let asked = self.asked.lock().unwrap();
        asked.iter().filter(|(kind, ..)| *kind == what).map(|(_, bytes, ok)| (*bytes, *ok)).collect()
    }
}

impl Limiter for Budget {
    fn allow(&self, what: Allocation, bytes: u64) -> bool {
        let bytes_signed = bytes as i64;
        // The tests ask from one host thread at a time.
        let left = self.left.load(Ordering::Acquire);
        let taken = left >= bytes_signed;
        if taken {
            self.left.store(left - bytes_signed, Ordering::Release);
        }
        self.asked.lock().unwrap().push((what, bytes, taken));
        taken
    }

    fn release(&self, _: Allocation, bytes: u64) {
        self.left.fetch_add(bytes as i64, Ordering::AcqRel);
    }
}

const TABLES: &str = r#"(module
  (table (export "table") 10 funcref)
  (elem func $f $f $f)
  (func $f)
  (func (export "grow") (param i32) (result i32) (table.grow (ref.null func) (local.get 0))))"#;

#[test]
fn the_limiter_is_asked_before_the_engine_allocates_for_a_store() {
    let engine = Engine::new(&Config::default()).unwrap();
    let stack = engine.config().stack_size as u64;
    let start = 2 * stack as i64 + 4096;
    let budget = Budget::new(start);
    let store = Store::with(&engine, StoreOptions { memory: None, limiter: Some(budget.clone()), data: None });

    // A thread's stack, and a second; a third does not fit.
    let mut thread = Thread::new(&store).unwrap();
    let second = Thread::new(&store).unwrap();
    assert!(matches!(Thread::new(&store), Err(Error::Resource(_))));
    assert_eq!(budget.asked(Allocation::Stack), [(stack, true), (stack, true), (stack, false)]);
    // A stack is given back with its thread.
    drop(second);
    assert_eq!(budget.left.load(Ordering::Acquire), 4096 + stack as i64);

    // An instance, and its table.
    let module = Module::new(&engine, &wat::parse_str(TABLES).unwrap()).unwrap();
    let instance = Instance::new(&store, &module, &[], &mut thread).unwrap();
    let asked = budget.asked(Allocation::Instance);
    assert!(matches!(asked[..], [(bytes, true)] if bytes >= 3 * 8), "{asked:?}");
    assert_eq!(budget.asked(Allocation::Table), [(80, true)]);

    // A table's growth, by compiled code and by the embedder; refused, it is the -1 of
    // `table.grow`, and the table is as it was.
    let grow = instance.func(&store, "grow").unwrap().unwrap();
    assert_eq!(thread.call(grow, &[Val::I32(5)]).unwrap(), vec![Val::I32(10)]);
    let table = instance.table(&store, "table").unwrap().unwrap();
    assert_eq!(table.grow(&store, 1, Val::FuncRef(None)).unwrap(), Some(15));
    assert_eq!(thread.call(grow, &[Val::I32(1 << 20)]).unwrap(), vec![Val::I32(-1)]);
    assert_eq!(table.grow(&store, 1 << 40, Val::FuncRef(None)).unwrap(), None);
    assert_eq!(table.size(&store).unwrap(), 16);
    assert_eq!(budget.asked(Allocation::TableGrowth)[..3], [(40, true), (8, true), (8 << 20, false)]);

    // A table of the embedder's is asked for as one of a module is, and a refusal is an
    // error that leaves nothing.
    let limits = Limits { min: 1 << 30, max: None };
    let ty = TableType { element: RefType::FuncRef, limits, addr: AddrType::I32 };
    assert!(matches!(Table::new(&store, ty, Val::FuncRef(None)), Err(Error::Resource(_))));
    assert!(Instance::new(&store, &module, &[], &mut thread).is_ok());
    let fits = budget.left.swap(64, Ordering::AcqRel);
    // The instance fits and its table does not: what was allowed for the one is given back.
    assert!(matches!(Instance::new(&store, &module, &[], &mut thread), Err(Error::Resource(_))));
    assert_eq!(budget.left.swap(fits, Ordering::AcqRel), 64);

    // Everything else is given back with the store.
    let before = budget.left.load(Ordering::Acquire);
    drop(thread);
    drop(store);
    assert!(before < stack as i64 + 4096);
    assert_eq!(budget.left.load(Ordering::Acquire), start);
}

const NESTED: &str = r#"(module
  (import "host" "again" (func $again (param i32) (result i32)))
  (import "host" "pause" (func $pause))
  (func (export "recurse") (param i32) (result i32)
    (if (result i32) (i32.eqz (local.get 0))
      (then (call $pause) (call $leaf))
      (else (i32.add (i32.const 1) (call $again (i32.sub (local.get 0) (i32.const 1)))))))
  (func $leaf (result i32) (i32.const 0)))"#;

/// `again` calls `recurse` with its argument, on the same thread; `pause` suspends the
/// thread if `pausing`, and asks for a yield at the next safepoint.
fn nested(config: &Config, pausing: bool) -> (Store, Func, Thread) {
    let engine = Engine::new(config).unwrap();
    let store = Store::new(&engine);
    let recurse: Arc<Mutex<Option<Func>>> = Arc::default();
    let unary = FuncType::new([ValType::I32], [ValType::I32]);
    let again = {
        let recurse = Arc::clone(&recurse);
        Func::new(&store, unary, move |caller, args, results| {
            let recurse = recurse.lock().unwrap().unwrap();
            results[0] = caller.call(recurse, args)?[0];
            Ok(())
        })
        .unwrap()
    };
    let pause = Func::new(&store, FuncType::new([], []), move |caller, _, _| {
        if pausing {
            caller.suspend()?;
            caller.handle().request_yield();
        }
        Ok(())
    })
    .unwrap();
    let module = Module::new(&engine, &wat::parse_str(NESTED).unwrap()).unwrap();
    let mut thread = Thread::new(&store).unwrap();
    let imports = [Extern::Func(again), Extern::Func(pause)];
    let instance = Instance::new(&store, &module, &imports, &mut thread).unwrap();
    let func = instance.func(&store, "recurse").unwrap().unwrap();
    *recurse.lock().unwrap() = Some(func);
    (store, func, thread)
}

#[test]
fn calls_back_into_compiled_code_nest_up_to_the_cap() {
    let (_store, recurse, mut thread) = nested(&Config { entry_depth: 4, ..Config::default() }, false);
    // The call itself is one entry, and each call back one more.
    assert_eq!(thread.call(recurse, &[Val::I32(3)]).unwrap(), vec![Val::I32(3)]);
    let error = thread.call(recurse, &[Val::I32(4)]).unwrap_err();
    assert_eq!(error.as_trap().unwrap().code(), TrapCode::StackExhausted);
    // The count is put back when a call ends, by a trap as well.
    assert_eq!(thread.call(recurse, &[Val::I32(3)]).unwrap(), vec![Val::I32(3)]);
    // The default is 128.
    let (_store, recurse, mut thread) = nested(&Config::default(), false);
    assert_eq!(Config::default().entry_depth, 128);
    assert_eq!(thread.call(recurse, &[Val::I32(127)]).unwrap(), vec![Val::I32(127)]);
    let error = thread.call(recurse, &[Val::I32(128)]).unwrap_err();
    assert_eq!(error.as_trap().unwrap().code(), TrapCode::StackExhausted);
}

#[test]
fn every_frame_of_a_thread_shares_one_stack() {
    // Without a cap on the calls, what ends them is the stack they all run on.
    let config = Config { entry_depth: u32::MAX, ..Config::default() };
    let (_store, recurse, mut thread) = nested(&config, false);
    let error = thread.call(recurse, &[Val::I32(1_000_000)]).unwrap_err();
    assert_eq!(error.as_trap().unwrap().code(), TrapCode::StackExhausted);
    assert_eq!(thread.call(recurse, &[Val::I32(10)]).unwrap(), vec![Val::I32(10)]);
}

#[test]
fn a_callee_inside_a_host_function_suspends_and_yields() {
    let config = Config { safepoints: true, ..Config::default() };
    let (_store, recurse, mut thread) = nested(&config, true);
    // Five calls deep the innermost suspends; resumed, it asks for a yield, which the
    // entry of the next function finds with all the frames still on the stack.
    assert_eq!(thread.start(recurse, &[Val::I32(5)]).unwrap(), Progress::Suspended);
    let (progress, mut thread) = std::thread::spawn(move || (thread.resume().unwrap(), thread)).join().unwrap();
    assert_eq!(progress, Progress::Yielded);
    let progress = std::thread::spawn(move || thread.resume().unwrap()).join().unwrap();
    assert_eq!(progress, Progress::Returned(vec![Val::I32(5)]));
}

#[test]
fn a_module_keeps_what_the_embedder_attaches_to_it() {
    let engine = Engine::new(&Config::default()).unwrap();
    let module = Module::new(&engine, &wat::parse_str("(module)").unwrap()).unwrap();
    assert!(module.attached().is_none());
    let copy = module.clone();
    assert!(module.attach(Arc::new(String::from("names"))));
    // Once, and for every copy of the module.
    assert!(!copy.attach(Arc::new(7_u32)));
    let kept = copy.attached().and_then(|data| data.downcast_ref::<String>());
    assert_eq!(kept.map(String::as_str), Some("names"));
}

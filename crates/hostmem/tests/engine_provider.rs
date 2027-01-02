//! `HostMemoryProvider` behind the engine: every memory of a store is a reservation.

#![allow(clippy::panic, clippy::arithmetic_side_effects)]

use std::sync::Arc;

use wasmos_hostmem::{Access, HostMemoryProvider, PageState, Reservation};
use wasmos_wasm_engine::{Config, Engine, Error, Instance, Memory, MemoryType, Module, Store, StoreOptions, Thread, Val};

const PAGE: usize = 65_536;
const RESERVATION: usize = 64 * PAGE;
const GUARD: usize = 4 * PAGE;

fn engine() -> Engine {
    let config = Config { memory_guard: GUARD as u64, memory64_reservation: RESERVATION as u64, ..Config::default() };
    Engine::new(&config).unwrap_or_else(|e| panic!("engine: {e}"))
}

fn store(engine: &Engine, provider: &Arc<HostMemoryProvider>) -> Store {
    let options = StoreOptions { memory: Some(Arc::clone(provider) as _), limiter: None, data: None };
    Store::with(engine, options)
}

fn memory(store: &Store, pages: u64) -> Memory {
    Memory::new(store, MemoryType::new64(pages, None)).unwrap_or_else(|e| panic!("Memory::new: {e}"))
}

fn size(store: &Store, memory: Memory) -> u64 {
    memory.size(store).unwrap_or_else(|e| panic!("size: {e}"))
}

fn module(engine: &Engine, text: &str) -> Module {
    let binary = wat::parse_str(text).unwrap_or_else(|e| panic!("wat: {e}"));
    Module::new(engine, &binary).unwrap_or_else(|e| panic!("module: {e}"))
}

/// The reservation of the memory the provider made last.
fn newest(provider: &HostMemoryProvider) -> Arc<Reservation> {
    provider.reservations().pop().unwrap_or_else(|| panic!("the memory did not come from the provider"))
}

#[test]
fn a_stores_memories_come_from_its_provider() {
    let provider = Arc::new(HostMemoryProvider::new());
    let store = store(&engine(), &provider);
    let mem = memory(&store, 2);

    let reservation = newest(&provider);
    assert_eq!(reservation.size(), RESERVATION);
    assert_eq!(reservation.page_size(), PAGE);
    assert_eq!(reservation.guard_after(), GUARD);
    assert_eq!(reservation.guard_before(), 0);
    assert_eq!(reservation.committed_bytes(), 2 * PAGE);
    assert_eq!(size(&store, mem), 2);
    assert_eq!(reservation.is_zero(0, 2 * PAGE).ok(), Some(true));
    assert_eq!(provider.registry().live_count(), 1);
    assert_eq!(provider.registry().reserved_bytes(), RESERVATION as u64);
}

#[test]
fn growing_commits_zeroed_pages_and_keeps_the_base() {
    let provider = Arc::new(HostMemoryProvider::new());
    let store = store(&engine(), &provider);
    let mem = memory(&store, 1);
    let reservation = newest(&provider);
    let base = reservation.base_addr();

    reservation
        .write_from(PAGE - 4, &[1, 2, 3, 4])
        .unwrap_or_else(|e| panic!("write: {e}"));
    assert_eq!(mem.grow(&store, 3).ok(), Some(Some(1)));
    assert_eq!(newest(&provider).base_addr(), base, "a reservation never moves");
    assert_eq!(size(&store, mem), 4);
    assert_eq!(reservation.committed_bytes(), 4 * PAGE);
    // The engine reads what the holder of the reservation wrote, and the other way round.
    let mut kept_bytes = [0_u8; 4];
    mem.read(&store, PAGE as u64 - 4, &mut kept_bytes).unwrap_or_else(|e| panic!("read: {e}"));
    assert_eq!(kept_bytes, [1, 2, 3, 4]);
    assert_eq!(reservation.is_zero(PAGE, 3 * PAGE).ok(), Some(true));
    mem.write(&store, 4 * PAGE as u64 - 1, &[9]).unwrap_or_else(|e| panic!("write to the last byte: {e}"));
    let mut last = [0_u8; 1];
    reservation.read_into(4 * PAGE - 1, &mut last).unwrap_or_else(|e| panic!("read: {e}"));
    assert_eq!(last, [9]);

    for (offset, expected) in [
        (0, PageState::Committed(Access::ReadWrite)),
        (4 * PAGE - 1, PageState::Committed(Access::ReadWrite)),
        (4 * PAGE, PageState::Reserved),
        (RESERVATION - 1, PageState::Reserved),
    ] {
        assert_eq!(reservation.page_state(offset).ok(), Some(expected), "offset {offset:#x}");
    }
    assert!(reservation.check_access(0, 4 * PAGE, Access::ReadWrite).is_ok());
    assert!(reservation.check_access(0, 4 * PAGE + 1, Access::Read).is_err());
}

#[test]
fn growth_stops_at_the_reservation() {
    let provider = Arc::new(HostMemoryProvider::new());
    let store = store(&engine(), &provider);
    let pages = (RESERVATION / PAGE) as u64;
    let mem = memory(&store, pages - 1);
    assert_eq!(mem.grow(&store, 2).ok(), Some(None));
    assert_eq!(size(&store, mem), pages - 1);
    assert_eq!(mem.grow(&store, 1).ok(), Some(Some(pages - 1)));
    assert_eq!(mem.grow(&store, 1).ok(), Some(None));
    assert_eq!(provider.registry().committed_bytes(), RESERVATION as u64);
    // A minimum above the reservation is refused outright: a memory never moves.
    assert!(Memory::new(&store, MemoryType::new64(pages + 1, None)).is_err());
    assert_eq!(provider.registry().live_count(), 1);
}

/// Stores and loads a byte, and touches every kind of bulk operation.
const PROGRAM: &str = r#"(module
    (memory (export "memory") i64 2)
    (data (i64.const 65532) "\01\02\03\04\05\06\07\08")
    (func (export "load") (param i64) (result i32) (i32.load8_u (local.get 0)))
    (func (export "store") (param i64 i32) (i32.store8 (local.get 0) (local.get 1)))
    (func (export "fill") (param i64 i32 i64) (memory.fill (local.get 0) (local.get 1) (local.get 2)))
    (func (export "copy") (param i64 i64 i64) (memory.copy (local.get 0) (local.get 1) (local.get 2))))"#;

struct Program {
    store: Store,
    thread: Thread,
    instance: Instance,
}

fn program(provider: &Arc<HostMemoryProvider>) -> Program {
    let engine = engine();
    let module = module(&engine, PROGRAM);
    let store = store(&engine, provider);
    let mut thread = Thread::new(&store).unwrap_or_else(|e| panic!("thread: {e}"));
    let instance = Instance::new(&store, &module, &[], &mut thread).unwrap_or_else(|e| panic!("instance: {e}"));
    Program { store, thread, instance }
}

impl Program {
    fn call(&mut self, name: &str, args: &[Val]) -> Result<Vec<Val>, Error> {
        let func = self
            .instance
            .func(&self.store, name)
            .unwrap_or_else(|e| panic!("{name}: {e}"))
            .unwrap_or_else(|| panic!("no export {name}"));
        self.thread.call(func, args)
    }
}

#[test]
fn compiled_code_runs_on_a_reservation_and_traps_where_it_has_no_access() {
    let provider = Arc::new(HostMemoryProvider::new());
    let mut program = program(&provider);
    let reservation = newest(&provider);
    // The data segment went in through the provider, across a page boundary.
    let mut segment = [0_u8; 8];
    reservation.read_into(PAGE - 4, &mut segment).unwrap_or_else(|e| panic!("read: {e}"));
    assert_eq!(segment, [1, 2, 3, 4, 5, 6, 7, 8]);
    assert!(matches!(program.call("load", &[Val::I64(PAGE as i64)]).as_deref(), Ok([Val::I32(5)])));
    assert!(program.call("store", &[Val::I64(9), Val::I32(0x5A)]).is_ok());
    assert!(program.call("copy", &[Val::I64(PAGE as i64 + 2), Val::I64(8), Val::I64(4)]).is_ok());
    assert!(program.call("fill", &[Val::I64(0), Val::I32(0x11), Val::I64(8)]).is_ok());
    let mut seen = [0_u8; 10];
    reservation.read_into(0, &mut seen).unwrap_or_else(|e| panic!("read: {e}"));
    assert_eq!(seen, [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0, 0x5A]);
    reservation.read_into(PAGE + 2, &mut seen).unwrap_or_else(|e| panic!("read: {e}"));
    assert_eq!(seen.get(..4), Some(&[0, 0x5A, 0, 0][..]));

    // The holder of the reservation takes a page away: compiled code traps on it, and so
    // does the engine's own work for compiled code, and neither ends the host.
    reservation.protect(PAGE, PAGE, Access::None).unwrap_or_else(|e| panic!("protect: {e}"));
    for (name, args) in [
        ("load", vec![Val::I64(PAGE as i64)]),
        ("store", vec![Val::I64(2 * PAGE as i64 - 1), Val::I32(1)]),
        ("fill", vec![Val::I64(PAGE as i64 - 1), Val::I32(1), Val::I64(2)]),
        ("copy", vec![Val::I64(0), Val::I64(PAGE as i64), Val::I64(1)]),
        ("copy", vec![Val::I64(PAGE as i64), Val::I64(0), Val::I64(1)]),
    ] {
        let result = program.call(name, &args);
        assert!(matches!(result, Err(Error::Trap(_))), "{name}{args:?}: {result:?}");
    }
    // Nothing of a refused fill was written below the page.
    let mut below = [0_u8; 1];
    reservation.read_into(PAGE - 1, &mut below).unwrap_or_else(|e| panic!("read: {e}"));
    assert_eq!(below, [4]);
    reservation.protect(PAGE, PAGE, Access::Read).unwrap_or_else(|e| panic!("protect: {e}"));
    assert!(matches!(program.call("load", &[Val::I64(PAGE as i64)]).as_deref(), Ok([Val::I32(5)])));
    let result = program.call("store", &[Val::I64(PAGE as i64), Val::I32(1)]);
    assert!(matches!(result, Err(Error::Trap(_))), "{result:?}");
}

#[test]
fn compiled_code_of_a_kernel_managed_memory_sees_only_what_its_owner_committed() {
    let provider = Arc::new(HostMemoryProvider::kernel_managed());
    let engine = engine();
    let store = store(&engine, &provider);
    let text = r#"(module
        (import "env" "memory" (memory i64 4))
        (func (export "load") (param i64) (result i32) (i32.load8_u (local.get 0))))"#;
    let module = module(&engine, text);
    let mem = memory(&store, 4);
    let reservation = newest(&provider);
    assert_eq!(reservation.committed_bytes(), 0);
    let mut thread = Thread::new(&store).unwrap_or_else(|e| panic!("thread: {e}"));
    let instance = Instance::new(&store, &module, &[wasmos_wasm_engine::Extern::Memory(mem)], &mut thread).unwrap_or_else(|e| panic!("instance: {e}"));
    let load = instance
        .func(&store, "load")
        .unwrap_or_else(|e| panic!("load: {e}"))
        .unwrap_or_else(|| panic!("no export"));
    assert!(matches!(thread.call(load, &[Val::I64(PAGE as i64)]), Err(Error::Trap(_))));
    reservation.commit(PAGE, PAGE, Access::ReadWrite).unwrap_or_else(|e| panic!("commit: {e}"));
    reservation.write_from(PAGE, &[42]).unwrap_or_else(|e| panic!("write: {e}"));
    assert!(matches!(thread.call(load, &[Val::I64(PAGE as i64)]).as_deref(), Ok([Val::I32(42)])));
    assert!(matches!(thread.call(load, &[Val::I64(0)]), Err(Error::Trap(_))));
    // The engine's own reads are refused the same way.
    assert!(mem.read(&store, 0, &mut [0]).is_err());
    assert!(mem.read(&store, PAGE as u64, &mut [0]).is_ok());
}

#[test]
fn dropping_the_store_releases_every_reservation() {
    let provider = Arc::new(HostMemoryProvider::new());
    let engine = engine();
    let kept = {
        let store = store(&engine, &provider);
        let _a = memory(&store, 1);
        let first = newest(&provider);
        let _b = memory(&store, 3);
        assert_ne!(first.base_addr(), newest(&provider).base_addr());
        assert_eq!(provider.registry().live_count(), 2);
        assert_eq!(provider.registry().committed_bytes(), 4 * PAGE as u64);
        first
    };
    assert_eq!(provider.registry().live_count(), 0);
    assert_eq!(provider.registry().reserved_bytes(), 0);
    // A handle its owner kept leaves the mapping usable after the engine let go.
    assert_eq!(kept.committed_bytes(), PAGE);
    assert!(kept.check_access(0, PAGE, Access::ReadWrite).is_ok());
    assert!(provider.registry().lookup(kept.as_ptr()).is_none());
}

#[test]
fn stores_on_other_threads_get_their_own_reservations() {
    let engine = engine();
    let registry = Arc::clone(HostMemoryProvider::new().registry());
    let handles: Vec<_> = (0..8_u8)
        .map(|i| {
            let engine = engine.clone();
            let registry = Arc::clone(&registry);
            std::thread::spawn(move || {
                let provider = Arc::new(HostMemoryProvider::kernel_managed_in(registry));
                let store = store(&engine, &provider);
                let mem = memory(&store, 1);
                let reservation = newest(&provider);
                reservation.commit(0, PAGE, Access::ReadWrite).unwrap_or_else(|e| panic!("commit: {e}"));
                reservation.write_from(0, &[i]).unwrap_or_else(|e| panic!("write: {e}"));
                assert_eq!(mem.grow(&store, 1).ok(), Some(Some(1)));
                let mut first = [0_u8; 1];
                mem.read(&store, 0, &mut first).unwrap_or_else(|e| panic!("read: {e}"));
                assert_eq!(first, [i]);
            })
        })
        .collect();
    for handle in handles {
        handle.join().unwrap_or_else(|_| panic!("store thread panicked"));
    }
    assert_eq!(registry.live_count(), 0);
}

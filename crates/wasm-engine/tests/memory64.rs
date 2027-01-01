//! Memories and tables indexed by `i64`, as the embedder sees them
//! (`docs/wasm-engine.md` §3.4, §4).

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use wasmos_wasm_engine::{
    AddrType, Config, Engine, Error, Extern, Func, FuncType, Instance, Memory, MemoryType, Module,
    RefType, Store, Table, TableType, Thread, TrapCode, Val, ValType, MAX_PAGES, MAX_PAGES64,
    PAGE_SIZE,
};

const MODULE: &str = r#"(module
  (type $nullary (func (result i64)))
  (memory (export "memory") i64 1)
  (table (export "table") i64 4 8 funcref)
  (elem (i64.const 1) $seven $wrong)
  (data (i64.const 0xfff8) "\01\02\03\04\05\06\07\08")
  (func $seven (type $nullary) (i64.const 7))
  (func $wrong (param i64))
  (func (export "size") (result i64) (memory.size))
  (func (export "grow") (param i64) (result i64) (memory.grow (local.get 0)))
  (func (export "load") (param i64) (result i64) (i64.load (local.get 0)))
  (func (export "load-far") (param i64) (result i64) (i64.load offset=0x7fff_ffff_ffff_fff0 (local.get 0)))
  (func (export "store") (param i64 i64) (i64.store offset=8 (local.get 0) (local.get 1)))
  (func (export "call") (param i64) (result i64) (call_indirect (type $nullary) (local.get 0)))
)"#;

struct Fixture {
    store: Store,
    thread: Thread,
    instance: Instance,
}

impl Fixture {
    fn new(config: &Config) -> Self {
        let engine = Engine::new(config).unwrap();
        let module = Module::new(&engine, &wat::parse_str(MODULE).unwrap()).unwrap();
        let store = Store::new(&engine);
        let mut thread = Thread::new(&store).unwrap();
        let instance = Instance::new(&store, &module, &[], &mut thread).unwrap();
        Self { store, thread, instance }
    }

    fn call(&mut self, name: &str, args: &[u64]) -> Result<Vec<Val>, Error> {
        let args: Vec<Val> = args.iter().map(|arg| Val::I64(arg.cast_signed())).collect();
        let func = self.instance.func(&self.store, name).unwrap().unwrap();
        self.thread.call(func, &args)
    }

    fn value(&mut self, name: &str, args: &[u64]) -> u64 {
        match self.call(name, args).unwrap()[..] {
            [Val::I64(value)] => value.cast_unsigned(),
            ref other => panic!("{name} returned {other:?}"),
        }
    }

    /// The trap of a call, and the address it has.
    fn trap(&mut self, name: &str, args: &[u64]) -> (TrapCode, Option<u64>) {
        match self.call(name, args) {
            Err(Error::Trap(trap)) => (trap.code(), trap.fault_address()),
            other => panic!("{name} did not trap: {other:?}"),
        }
    }

    fn memory(&self) -> Memory {
        self.instance.memory(&self.store, "memory").unwrap().unwrap()
    }
}

const OUT_OF_BOUNDS: TrapCode = TrapCode::MemoryOutOfBounds;

#[test]
fn a_memory_is_indexed_by_64_bits() {
    let mut f = Fixture::new(&Config::default());
    assert_eq!(f.memory().ty(&f.store).unwrap(), MemoryType::new64(1, None));
    // The data segment went to its 64-bit offset.
    assert_eq!(f.value("load", &[0xfff8]), 0x0807_0605_0403_0201);
    f.call("store", &[0x100, 0x1122_3344_5566_7788]).unwrap();
    assert_eq!(f.value("load", &[0x108]), 0x1122_3344_5566_7788);

    // Just past the end the access faults where it was made.
    assert_eq!(f.trap("load", &[0xfff9]), (OUT_OF_BOUNDS, Some(0x1_0000)));
    assert_eq!(f.trap("load", &[0x1_0000]), (OUT_OF_BOUNDS, Some(0x1_0000)));
    assert_eq!(f.trap("store", &[0x1_2340, 0]), (OUT_OF_BOUNDS, Some(0x1_2348)));
    // An index that 32 bits do not hold is not cut to 32 bits: the byte at 2^32 + 8 is
    // not the byte at 8.
    assert_eq!(f.trap("load", &[(1 << 32) + 8]), (OUT_OF_BOUNDS, Some((1 << 32) + 8)));
    // Past the reservation the access is made at the reservation's end, and that is the
    // address the trap has.
    let reservation = Config::default().memory64_reservation;
    for index in [reservation + 8, 1 << 40, 1 << 63, u64::MAX - 7, u64::MAX] {
        assert_eq!(f.trap("load", &[index]), (OUT_OF_BOUNDS, Some(reservation)), "{index:#x}");
        assert_eq!(f.trap("store", &[index, 1]), (OUT_OF_BOUNDS, Some(reservation + 8)));
    }
    // An offset the guard does not cover is compared: no fault, so no address. Neither
    // an index that brings the sum back around to the memory's first bytes gets in.
    assert_eq!(f.trap("load-far", &[0]), (OUT_OF_BOUNDS, None));
    assert_eq!(f.trap("load-far", &[0x8000_0000_0000_0010]), (OUT_OF_BOUNDS, None));
    assert_eq!(f.trap("load-far", &[u64::MAX]), (OUT_OF_BOUNDS, None));
}

#[test]
fn a_memory_grows_to_its_reservation_and_no_further() {
    // Eight pages of reservation.
    let config = Config { memory64_reservation: 8 * PAGE_SIZE, ..Config::default() };
    let mut f = Fixture::new(&config);
    assert_eq!(f.value("size", &[]), 1);
    assert_eq!(f.value("grow", &[3]), 1);
    assert_eq!(f.value("load", &[4 * PAGE_SIZE - 8]), 0);
    assert_eq!(f.trap("load", &[4 * PAGE_SIZE]), (OUT_OF_BOUNDS, Some(4 * PAGE_SIZE)));
    // Not past the reservation, by however much, and -1 is 64 bits of ones.
    for delta in [5, 1 << 32, 1 << 48, u64::MAX] {
        assert_eq!(f.value("grow", &[delta]), u64::MAX, "{delta:#x}");
    }
    assert_eq!(f.value("grow", &[4]), 4);
    assert_eq!(f.value("size", &[]), 8);
    assert_eq!(f.value("grow", &[1]), u64::MAX);
    // The memory fills its reservation now, and the first byte after it is in the guard.
    assert_eq!(f.value("load", &[8 * PAGE_SIZE - 8]), 0);
    assert_eq!(f.trap("load", &[8 * PAGE_SIZE - 7]), (OUT_OF_BOUNDS, Some(8 * PAGE_SIZE)));
    assert_eq!(f.trap("load", &[u64::MAX]), (OUT_OF_BOUNDS, Some(8 * PAGE_SIZE)));
    // The embedder's handle says the same.
    let memory = f.memory();
    assert_eq!(memory.size(&f.store).unwrap(), 8);
    assert_eq!(memory.grow(&f.store, 1).unwrap(), None);
    assert_eq!(memory.grow(&f.store, 0).unwrap(), Some(8));
}

#[test]
fn a_table_is_indexed_by_64_bits() {
    let mut f = Fixture::new(&Config::default());
    assert_eq!(f.value("call", &[1]), 7);
    let code = |f: &mut Fixture, index: u64| f.trap("call", &[index]).0;
    assert_eq!(code(&mut f, 0), TrapCode::UninitializedElement);
    assert_eq!(code(&mut f, 2), TrapCode::IndirectCallTypeMismatch);
    assert_eq!(code(&mut f, 4), TrapCode::UndefinedElement);
    // An index is not cut to 32 bits: element 2^32 + 1 is not element 1.
    assert_eq!(code(&mut f, (1 << 32) + 1), TrapCode::UndefinedElement);
    assert_eq!(code(&mut f, u64::MAX), TrapCode::UndefinedElement);

    let Some(Extern::Table(table)) = f.instance.export(&f.store, "table").unwrap() else {
        panic!("a table");
    };
    assert_eq!(table.ty(&f.store).unwrap(), TableType::new64(RefType::FuncRef, 4, Some(8)));
    assert_eq!(table.size(&f.store).unwrap(), 4);
    let seven = table.get(&f.store, 1).unwrap();
    table.set(&f.store, 3, seven).unwrap();
    assert_eq!(f.value("call", &[3]), 7);
    assert!(table.get(&f.store, 1 << 32).is_err());
}

/// The type of the index is part of the type: a memory or table of one does not stand in
/// for one of the other.
#[test]
fn an_import_has_the_index_type_it_asks_for() {
    let engine = Engine::new(&Config::default()).unwrap();
    let store = Store::new(&engine);
    let mut thread = Thread::new(&store).unwrap();
    let wide = Extern::Memory(Memory::new(&store, MemoryType::new64(1, None)).unwrap());
    let narrow = Extern::Memory(Memory::new(&store, MemoryType::new(1, None)).unwrap());
    let wide_table = Extern::Table(
        Table::new(&store, TableType::new64(RefType::FuncRef, 1, None), Val::FuncRef(None)).unwrap(),
    );
    let narrow_table = Extern::Table(
        Table::new(&store, TableType::new(RefType::FuncRef, 1, None), Val::FuncRef(None)).unwrap(),
    );
    let module = |wat: &str| Module::new(&engine, &wat::parse_str(wat).unwrap()).unwrap();
    let mut links = |wat: &str, import: Extern| {
        match Instance::new(&store, &module(wat), &[import], &mut thread) {
            Ok(_) => true,
            Err(Error::Link(_)) => false,
            Err(other) => panic!("{wat}: {other}"),
        }
    };
    let memory64 = r#"(module (import "m" "m" (memory i64 1)))"#;
    let memory32 = r#"(module (import "m" "m" (memory 1)))"#;
    assert!(links(memory64, wide) && links(memory32, narrow));
    assert!(!links(memory64, narrow) && !links(memory32, wide));
    let table64 = r#"(module (import "m" "t" (table i64 1 funcref)))"#;
    let table32 = r#"(module (import "m" "t" (table 1 funcref)))"#;
    assert!(links(table64, wide_table) && links(table32, narrow_table));
    assert!(!links(table64, narrow_table) && !links(table32, wide_table));
}

/// What compiled code assumes of a memory is checked when the engine is made and when a
/// memory is, and a configuration or a type it cannot have is an error there.
#[test]
fn the_reservation_is_checked_where_it_is_given() {
    for memory64_reservation in [0, 1, PAGE_SIZE / 2, 3 * PAGE_SIZE, (1 << 34) + PAGE_SIZE, u64::MAX] {
        let config = Config { memory64_reservation, ..Config::default() };
        let refused = Engine::new(&config).map(|_| ());
        assert!(matches!(refused, Err(Error::Arguments(_))), "{memory64_reservation:#x}");
    }
    let refused = Engine::new(&Config { memory_guard: u64::MAX, ..Config::default() });
    assert!(matches!(refused.map(|_| ()), Err(Error::Arguments(_))));

    let config = Config { memory64_reservation: 4 * PAGE_SIZE, ..Config::default() };
    let engine = Engine::new(&config).unwrap();
    let store = Store::new(&engine);
    let memory = Memory::new(&store, MemoryType::new64(4, None)).unwrap();
    assert_eq!(memory.grow(&store, 1).unwrap(), None);
    // A minimum the reservation cannot hold is a memory the host does not have.
    let too_large = Memory::new(&store, MemoryType::new64(5, None)).map(|_| ());
    assert!(matches!(too_large, Err(Error::Resource(_))), "{too_large:?}");
    // A declared maximum past it is only a maximum.
    let memory = Memory::new(&store, MemoryType::new64(1, Some(MAX_PAGES64))).unwrap();
    assert_eq!(memory.grow(&store, 3).unwrap(), Some(1));
    assert_eq!(memory.grow(&store, 1).unwrap(), None);
    assert_eq!(memory.ty(&store).unwrap(), MemoryType::new64(4, Some(MAX_PAGES64)));
    // A type that is not one: a maximum below the minimum, or past what an index names.
    for ty in [
        MemoryType::new64(2, Some(1)),
        MemoryType::new64(0, Some(MAX_PAGES64 + 1)),
        MemoryType::new(0, Some(MAX_PAGES + 1)),
    ] {
        assert!(matches!(Memory::new(&store, ty).map(|_| ()), Err(Error::Arguments(_))), "{ty:?}");
    }
    // An `i32` memory is not touched by the setting.
    let narrow = Memory::new(&store, MemoryType::new(5, None)).unwrap();
    assert_eq!(narrow.ty(&store).unwrap().addr, AddrType::I32);
    assert_eq!(narrow.grow(&store, 100).unwrap(), Some(5));
}

/// A module's instance gets the same answer as the embedder: its memory is made with the
/// engine's reservation, and one that cannot be is an error of instantiation.
#[test]
fn a_module_whose_memory_does_not_fit_is_not_instantiated() {
    let config = Config { memory64_reservation: 4 * PAGE_SIZE, ..Config::default() };
    let engine = Engine::new(&config).unwrap();
    let store = Store::new(&engine);
    let mut thread = Thread::new(&store).unwrap();
    let module = Module::new(&engine, &wat::parse_str("(module (memory i64 5))").unwrap()).unwrap();
    let refused = Instance::new(&store, &module, &[], &mut thread).map(|_| ());
    assert!(matches!(refused, Err(Error::Resource(_))), "{refused:?}");
    // A host function is still callable on the thread afterwards.
    let noop = Func::new(&store, FuncType::new([], [ValType::I32]), |_, _, results| {
        results[0] = Val::I32(1);
        Ok(())
    })
    .unwrap();
    assert_eq!(thread.call(noop, &[]).unwrap(), vec![Val::I32(1)]);
}

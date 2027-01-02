//! What the module of `GOT.func` trampolines does, on the engine alone.

#![allow(clippy::panic, clippy::indexing_slicing, clippy::cast_possible_truncation)]

use wasmos_wasm_engine::{
    AddrType, Config, Engine, Error, Extern, Func, Global, GlobalType, Instance, Limits, Module, RefType, Store,
    Table, TableType, Thread, TrapCode, Val, ValType,
};

use super::{Shape, encode, name, section};

/// Three functions to call: `double` and `negate` of `(i64) -> i64`, and `sum` of
/// `(i32, i32) -> i32`.
fn targets() -> Vec<u8> {
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    section(&mut wasm, 1, &[0x02, 0x60, 0x01, 0x7e, 0x01, 0x7e, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f]);
    section(&mut wasm, 3, &[0x03, 0x00, 0x01, 0x00]);
    let mut exports = vec![0x03];
    for (index, export) in ["double", "sum", "negate"].into_iter().enumerate() {
        name(&mut exports, export);
        exports.extend_from_slice(&[0x00, index as u8]);
    }
    section(&mut wasm, 7, &exports);
    let mut code = vec![0x03];
    // local.get 0; i64.const 2; i64.mul
    code.extend_from_slice(&[0x07, 0x00, 0x20, 0x00, 0x42, 0x02, 0x7e, 0x0b]);
    // local.get 0; local.get 1; i32.add
    code.extend_from_slice(&[0x07, 0x00, 0x20, 0x00, 0x20, 0x01, 0x6a, 0x0b]);
    // i64.const 0; local.get 0; i64.sub
    code.extend_from_slice(&[0x07, 0x00, 0x42, 0x00, 0x20, 0x00, 0x7d, 0x0b]);
    section(&mut wasm, 10, &code);
    wasm
}

struct World {
    store: Store,
    thread: Thread,
    table: Table,
    targets: Instance,
}

fn world() -> (Engine, World) {
    let engine = Engine::new(&Config::default()).unwrap_or_else(|e| panic!("engine: {e}"));
    let store = Store::new(&engine);
    let mut thread = Thread::new(&store).unwrap_or_else(|e| panic!("thread: {e}"));
    let module = Module::new(&engine, &targets()).unwrap_or_else(|e| panic!("module: {e}"));
    let targets = Instance::new(&store, &module, &[], &mut thread).unwrap_or_else(|e| panic!("instance: {e}"));
    let ty = TableType { element: RefType::FuncRef, limits: Limits { min: 8, max: None }, addr: AddrType::I64 };
    let table = Table::new(&store, ty, Val::FuncRef(None)).unwrap_or_else(|e| panic!("table: {e}"));
    (engine, World { store, thread, table, targets })
}

impl World {
    fn target(&self, name: &str) -> Func {
        self.targets.func(&self.store, name).ok().flatten().unwrap_or_else(|| panic!("no {name}"))
    }

    fn got(&self) -> Global {
        let ty = GlobalType { content: ValType::I64, mutable: true };
        Global::new(&self.store, ty, Val::I64(0)).unwrap_or_else(|e| panic!("global: {e}"))
    }

    /// The trampolines of `shape` over `gots`, in the order of the module's exports.
    fn trampolines(&mut self, engine: &Engine, shape: &Shape, gots: &[Global]) -> Vec<Func> {
        let module = Module::new(engine, &encode(shape)).unwrap_or_else(|e| panic!("a valid module: {e}"));
        let mut imports = vec![Extern::Table(self.table)];
        imports.extend(gots.iter().map(|got| Extern::Global(*got)));
        let instance = Instance::new(&self.store, &module, &imports, &mut self.thread)
            .unwrap_or_else(|e| panic!("instantiated: {e}"));
        (0..gots.len())
            .map(|n| instance.func(&self.store, &n.to_string()).ok().flatten().unwrap_or_else(|| panic!("no {n}")))
            .collect()
    }

    fn bind(&self, got: Global, slot: u64, to: Option<Func>) {
        if let Some(func) = to {
            self.table.set(&self.store, slot, Val::FuncRef(Some(func))).unwrap_or_else(|e| panic!("set: {e}"));
        }
        got.set(&self.store, Val::I64(slot.cast_signed())).unwrap_or_else(|e| panic!("bound: {e}"));
    }

    fn trap(&mut self, func: Func, args: &[Val]) -> TrapCode {
        match self.thread.call(func, args) {
            Err(Error::Trap(trap)) => trap.code(),
            other => panic!("a trap, not {other:?}"),
        }
    }
}

fn shape() -> Shape {
    // Two of `(i64) -> i64` and one of `(i32, i32) -> i32`, in the order of their bytes.
    vec![((vec![0x7e], vec![0x7e]), 2), ((vec![0x7f, 0x7f], vec![0x7f]), 1)]
}

#[test]
fn a_trampoline_calls_what_its_entry_names_at_the_time_of_the_call() {
    let (engine, mut world) = world();
    let gots = [world.got(), world.got(), world.got()];
    let funcs = world.trampolines(&engine, &shape(), &gots);
    world.bind(gots[0], 3, Some(world.target("double")));
    world.bind(gots[1], 4, Some(world.target("negate")));
    world.bind(gots[2], 5, Some(world.target("sum")));
    let call = |world: &mut World, func: Func, args: &[Val]| {
        world.thread.call(func, args).unwrap_or_else(|e| panic!("called: {e}"))
    };
    assert_eq!(call(&mut world, funcs[0], &[Val::I64(21)]), [Val::I64(42)]);
    assert_eq!(call(&mut world, funcs[1], &[Val::I64(21)]), [Val::I64(-21)]);
    assert_eq!(call(&mut world, funcs[2], &[Val::I32(40), Val::I32(2)]), [Val::I32(42)]);
    // The entry is read at every call: a symbol bound again goes to its new definition.
    world.bind(gots[0], 4, None);
    assert_eq!(call(&mut world, funcs[0], &[Val::I64(21)]), [Val::I64(-21)]);
}

#[test]
fn an_entry_that_names_no_function_of_the_type_traps_where_it_is_called() {
    let (engine, mut world) = world();
    let gots = [world.got(), world.got(), world.got()];
    let funcs = world.trampolines(&engine, &shape(), &gots);
    // Not bound: slot 0, which is never a function.
    assert_eq!(world.trap(funcs[0], &[Val::I64(1)]), TrapCode::UninitializedElement);
    // Outside the table.
    world.bind(gots[0], 1 << 40, None);
    assert_eq!(world.trap(funcs[0], &[Val::I64(1)]), TrapCode::UndefinedElement);
    // A function of another type.
    world.bind(gots[0], 5, Some(world.target("sum")));
    assert_eq!(world.trap(funcs[0], &[Val::I64(1)]), TrapCode::IndirectCallTypeMismatch);
    // Each of them is the signal the host function gave.
    for code in [TrapCode::UninitializedElement, TrapCode::UndefinedElement, TrapCode::IndirectCallTypeMismatch] {
        assert_eq!(crate::fault::trap_to_signal(code), Some(wasmos_kernel::signal::SIGSEGV), "{code:?}");
    }
}

#[test]
fn the_module_of_no_trampolines_and_of_many_is_valid() {
    let engine = Engine::new(&Config::default()).unwrap_or_else(|e| panic!("engine: {e}"));
    for count in [0, 1, 127, 128, 300] {
        let shape: Shape = vec![((vec![0x7e, 0x7c, 0x7b, 0x70], vec![0x7d, 0x6f]), count), ((vec![], vec![]), count)];
        Module::new(&engine, &encode(&shape)).unwrap_or_else(|e| panic!("{count} of each: {e}"));
    }
}

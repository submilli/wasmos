//! Thread-scoped globals: a value for each thread, read from the thread that runs
//! (`docs/wasm-engine.md` §3.8).

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use wasmos_wasm_engine::{
    BodyCx, CompileError, Config, ConstExpr, ConstOp, Engine, Error, Export, Extensions, Extern,
    ExternKind, FuncType, FunctionSource, Global, GlobalType, Import, ImportKind, Instance, Module,
    ModuleDesc, ModuleOptions, Store, Thread, Val, ValType,
};

/// `sp` and `flag` are mutable and become thread-scoped; `base` is immutable and does not.
const OWNER: &str = r#"(module
  (global $sp (export "sp") (mut i64) (i64.const 100))
  (global $base (export "base") i64 (i64.const 1000))
  (global $flag (export "flag") (mut i32) (i32.const 7))
  (table (export "table") 2 funcref)
  (elem (i32.const 0) $get)
  (func $get (export "get") (result i64) (global.get $sp))
  (func (export "set") (param i64) (global.set $sp (local.get 0)))
  (func (export "push") (param i64) (result i64)
    (global.set $sp (i64.sub (global.get $sp) (local.get 0)))
    (i64.add (global.get $sp) (global.get $base)))
  (func (export "get-flag") (result i32) (global.get $flag)))"#;

/// Imports the owner's `sp` and its table, and has nothing thread-scoped of its own.
const USER: &str = r#"(module
  (type $getter (func (result i64)))
  (import "owner" "sp" (global $sp (mut i64)))
  (import "owner" "table" (table 2 funcref))
  (global $mine (export "mine") (mut i64) (i64.const 5))
  (func (export "get") (result i64) (global.get $sp))
  (func (export "set") (param i64) (global.set $sp (local.get 0)))
  (func (export "through-table") (result i64) (call_indirect (type $getter) (i32.const 0)))
  (func (export "get-mine") (result i64) (global.get $mine))
  (func (export "set-mine") (param i64) (global.set $mine (local.get 0))))"#;

fn scoped() -> ModuleOptions {
    ModuleOptions { thread_globals: true, ..ModuleOptions::default() }
}

fn importing() -> ModuleOptions {
    let thread_imports = vec![("owner".to_string(), "sp".to_string())];
    ModuleOptions { thread_imports, ..ModuleOptions::default() }
}

struct Fixture {
    engine: Engine,
    store: Store,
    owner: Instance,
}

impl Fixture {
    fn new() -> Self {
        let engine = Engine::new(&Config::default()).unwrap();
        let store = Store::new(&engine);
        let module = Module::with_options(&engine, &wat::parse_str(OWNER).unwrap(), &scoped()).unwrap();
        let mut thread = Thread::new(&store).unwrap();
        let owner = Instance::new(&store, &module, &[], &mut thread).unwrap();
        Self { engine, store, owner }
    }

    fn global(&self, name: &str) -> Global {
        let Some(Extern::Global(global)) = self.owner.export(&self.store, name).unwrap() else {
            panic!("no global {name}")
        };
        global
    }

    fn user(&self, options: &ModuleOptions) -> Result<Instance, Error> {
        let module = Module::with_options(&self.engine, &wat::parse_str(USER).unwrap(), options)?;
        let imports = [
            Extern::Global(self.global("sp")),
            self.owner.export(&self.store, "table").unwrap().unwrap(),
        ];
        Instance::new(&self.store, &module, &imports, &mut Thread::new(&self.store).unwrap())
    }
}

fn call(thread: &mut Thread, store: &Store, instance: &Instance, name: &str, args: &[Val]) -> Vec<Val> {
    thread.call(instance.func(store, name).unwrap().unwrap(), args).unwrap()
}

#[test]
fn each_thread_has_its_own_value() {
    let f = Fixture::new();
    let (mut a, mut b) = (Thread::new(&f.store).unwrap(), Thread::new(&f.store).unwrap());
    call(&mut a, &f.store, &f.owner, "set", &[Val::I64(1)]);
    assert_eq!(call(&mut b, &f.store, &f.owner, "get", &[]), vec![Val::I64(100)]);
    call(&mut b, &f.store, &f.owner, "set", &[Val::I64(2)]);
    assert_eq!(call(&mut a, &f.store, &f.owner, "get", &[]), vec![Val::I64(1)]);
    assert_eq!(call(&mut b, &f.store, &f.owner, "push", &[Val::I64(2)]), vec![Val::I64(1000)]);
    assert_eq!(call(&mut a, &f.store, &f.owner, "push", &[Val::I64(1)]), vec![Val::I64(1000)]);
    // Every mutable global of the module is scoped, each with its own place.
    assert_eq!(call(&mut a, &f.store, &f.owner, "get-flag", &[]), vec![Val::I32(7)]);
    assert!(f.global("sp").is_thread_scoped(&f.store).unwrap());
    assert!(f.global("flag").is_thread_scoped(&f.store).unwrap());
    assert!(!f.global("base").is_thread_scoped(&f.store).unwrap());
}

#[test]
fn the_embedder_reads_and_sets_a_threads_values() {
    let f = Fixture::new();
    let sp = f.global("sp");
    let (mut parent, mut child) = (Thread::new(&f.store).unwrap(), Thread::new(&f.store).unwrap());
    call(&mut parent, &f.store, &f.owner, "set", &[Val::I64(64)]);
    assert_eq!(parent.global(sp).unwrap(), Val::I64(64));
    // A new thread's values are set before it runs.
    child.set_global(sp, Val::I64(32)).unwrap();
    assert_eq!(call(&mut child, &f.store, &f.owner, "get", &[]), vec![Val::I64(32)]);
    // Or copied from another thread, all of them.
    parent.set_global(f.global("flag"), Val::I32(-1)).unwrap();
    child.copy_globals_from(&parent).unwrap();
    assert_eq!(call(&mut child, &f.store, &f.owner, "get", &[]), vec![Val::I64(64)]);
    assert_eq!(call(&mut child, &f.store, &f.owner, "get-flag", &[]), vec![Val::I32(-1)]);
    // And read after it stops.
    call(&mut child, &f.store, &f.owner, "set", &[Val::I64(8)]);
    assert_eq!(child.global(sp).unwrap(), Val::I64(8));
    assert_eq!(parent.global(sp).unwrap(), Val::I64(64));

    // The global itself is the value a thread starts with.
    assert_eq!(sp.get(&f.store).unwrap(), Val::I64(100));
    sp.set(&f.store, Val::I64(5)).unwrap();
    let mut late = Thread::new(&f.store).unwrap();
    assert_eq!(call(&mut late, &f.store, &f.owner, "get", &[]), vec![Val::I64(5)]);
    assert_eq!(parent.global(sp).unwrap(), Val::I64(64));

    // A value of another type, and a global that is not scoped, are refused.
    assert!(matches!(child.set_global(sp, Val::I32(1)), Err(Error::Arguments(_))));
    assert!(matches!(child.global(f.global("base")), Err(Error::Arguments(_))));
    let other = Store::new(&f.engine);
    let stranger = Thread::new(&other).unwrap();
    assert!(matches!(child.copy_globals_from(&stranger), Err(Error::WrongStore)));
}

#[test]
fn a_threads_cell_is_read_and_written_directly() {
    let f = Fixture::new();
    let (sp, flag) = (f.global("sp"), f.global("flag"));
    let cell = sp.thread_cell(&f.store).unwrap().unwrap();
    let (mut parent, mut child) = (Thread::new(&f.store).unwrap(), Thread::new(&f.store).unwrap());
    call(&mut parent, &f.store, &f.owner, "set", &[Val::I64(-2)]);
    assert_eq!(parent.cell(cell).unwrap(), [u64::MAX - 1, 0]);
    assert_eq!(child.cell(cell).unwrap(), [100, 0]);
    child.set_cell(cell, [32, 0]).unwrap();
    assert_eq!(call(&mut child, &f.store, &f.owner, "get", &[]), vec![Val::I64(32)]);
    assert_eq!(child.global(sp).unwrap(), Val::I64(32));
    assert_eq!(parent.global(sp).unwrap(), Val::I64(-2));
    // Of a narrower number compiled code reads the low bits.
    let narrow = flag.thread_cell(&f.store).unwrap().unwrap();
    child.set_cell(narrow, [0xffff_ffff_0000_0009, 0]).unwrap();
    assert_eq!(call(&mut child, &f.store, &f.owner, "get-flag", &[]), vec![Val::I32(9)]);

    // A global with one value has no cell of a thread, and neither has one of references,
    // whose words are the store's.
    assert_eq!(f.global("base").thread_cell(&f.store).unwrap(), None);
    let ty = GlobalType { content: ValType::FuncRef, mutable: true };
    let reference = Global::new_thread_scoped(&f.store, ty, Val::FuncRef(None)).unwrap();
    assert!(reference.is_thread_scoped(&f.store).unwrap());
    assert_eq!(reference.thread_cell(&f.store).unwrap(), None);
    // A cell is of its store.
    let other = Store::new(&f.engine);
    let stranger = Thread::new(&other).unwrap();
    assert!(matches!(stranger.cell(cell), Err(Error::WrongStore)));
    assert!(matches!(stranger.set_cell(cell, [1, 0]), Err(Error::WrongStore)));
    assert!(matches!(sp.thread_cell(&other), Err(Error::WrongStore)));
}

#[test]
fn a_thread_made_before_the_global_has_its_initial_value() {
    let engine = Engine::new(&Config::default()).unwrap();
    let store = Store::new(&engine);
    let mut early = Thread::new(&store).unwrap();
    let module = Module::with_options(&engine, &wat::parse_str(OWNER).unwrap(), &scoped()).unwrap();
    let owner = Instance::new(&store, &module, &[], &mut Thread::new(&store).unwrap()).unwrap();
    assert_eq!(call(&mut early, &store, &owner, "get", &[]), vec![Val::I64(100)]);
    assert_eq!(call(&mut early, &store, &owner, "get-flag", &[]), vec![Val::I32(7)]);
    // A second instance of the module has globals of its own.
    let second = Instance::new(&store, &module, &[], &mut Thread::new(&store).unwrap()).unwrap();
    call(&mut early, &store, &owner, "set", &[Val::I64(3)]);
    assert_eq!(call(&mut early, &store, &second, "get", &[]), vec![Val::I64(100)]);
}

#[test]
fn an_importing_module_and_a_shared_table_run_on_the_calling_threads_values() {
    let f = Fixture::new();
    let user = f.user(&importing()).unwrap();
    let (mut a, mut b) = (Thread::new(&f.store).unwrap(), Thread::new(&f.store).unwrap());
    call(&mut a, &f.store, &f.owner, "set", &[Val::I64(11)]);
    call(&mut b, &f.store, &user, "set", &[Val::I64(22)]);
    assert_eq!(call(&mut a, &f.store, &user, "get", &[]), vec![Val::I64(11)]);
    assert_eq!(call(&mut b, &f.store, &f.owner, "get", &[]), vec![Val::I64(22)]);
    // The owner's function, reached through the table the two share, reads the value of
    // the thread that called: the one place this differs from instances of their own.
    assert_eq!(call(&mut a, &f.store, &user, "through-table", &[]), vec![Val::I64(11)]);
    assert_eq!(call(&mut b, &f.store, &user, "through-table", &[]), vec![Val::I64(22)]);
    // What the user did not ask to be scoped is one value for every thread.
    call(&mut a, &f.store, &user, "set-mine", &[Val::I64(9)]);
    assert_eq!(call(&mut b, &f.store, &user, "get-mine", &[]), vec![Val::I64(9)]);
}

#[test]
fn a_scoped_global_links_only_with_an_import_that_says_so() {
    let f = Fixture::new();
    // The user's code would read the instance's cell for a global that has none.
    assert!(matches!(f.user(&ModuleOptions::default()), Err(Error::Link(_))));
    // And the other way: a plain global for an import that is read from the thread.
    let engine = &f.engine;
    let module = Module::with_options(engine, &wat::parse_str(USER).unwrap(), &importing()).unwrap();
    let ty = GlobalType { content: ValType::I64, mutable: true };
    let plain = Global::new(&f.store, ty, Val::I64(1)).unwrap();
    let table = f.owner.export(&f.store, "table").unwrap().unwrap();
    let mut thread = Thread::new(&f.store).unwrap();
    let linked = Instance::new(&f.store, &module, &[Extern::Global(plain), table], &mut thread);
    assert!(matches!(linked, Err(Error::Link(_))));
    // One the embedder defines for the store is as good as a module's.
    let own = Global::new_thread_scoped(&f.store, ty, Val::I64(77)).unwrap();
    let user = Instance::new(&f.store, &module, &[Extern::Global(own), table], &mut thread).unwrap();
    assert_eq!(call(&mut thread, &f.store, &user, "get", &[]), vec![Val::I64(77)]);
    thread.set_global(own, Val::I64(78)).unwrap();
    assert_eq!(call(&mut thread, &f.store, &user, "get", &[]), vec![Val::I64(78)]);
    // An immutable global cannot be scoped.
    let fixed = GlobalType { content: ValType::I64, mutable: false };
    assert!(Global::new_thread_scoped(&f.store, fixed, Val::I64(0)).is_err());
}

#[test]
fn every_mutable_global_of_a_named_module_is_scoped_where_it_is_imported() {
    let f = Fixture::new();
    // The embedder names the namespace, not the globals in it. The owner's `base` is
    // immutable, so importing it from the same namespace leaves it an ordinary global.
    let wat = r#"(module
      (import "owner" "sp" (global $sp (mut i64)))
      (import "owner" "base" (global $base i64))
      (func (export "get") (result i64) (i64.add (global.get $sp) (global.get $base)))
      (func (export "set") (param i64) (global.set $sp (local.get 0))))"#;
    let options = ModuleOptions { thread_import_modules: vec!["owner".to_string()], ..ModuleOptions::default() };
    let module = Module::with_options(&f.engine, &wat::parse_str(wat).unwrap(), &options).unwrap();
    let imports = [Extern::Global(f.global("sp")), Extern::Global(f.global("base"))];
    let (mut a, mut b) = (Thread::new(&f.store).unwrap(), Thread::new(&f.store).unwrap());
    let user = Instance::new(&f.store, &module, &imports, &mut a).unwrap();
    call(&mut a, &f.store, &user, "set", &[Val::I64(11)]);
    assert_eq!(call(&mut a, &f.store, &user, "get", &[]), vec![Val::I64(1011)]);
    assert_eq!(call(&mut b, &f.store, &user, "get", &[]), vec![Val::I64(1100)]);
    assert_eq!(call(&mut a, &f.store, &f.owner, "get", &[]), vec![Val::I64(11)]);
}

#[test]
fn a_store_has_room_for_the_globals_it_was_configured_for() {
    let engine = Engine::new(&Config { thread_globals: 2, ..Config::default() }).unwrap();
    let store = Store::new(&engine);
    let ty = GlobalType { content: ValType::I32, mutable: true };
    Global::new_thread_scoped(&store, ty, Val::I32(1)).unwrap();
    Global::new_thread_scoped(&store, ty, Val::I32(2)).unwrap();
    assert!(matches!(Global::new_thread_scoped(&store, ty, Val::I32(3)), Err(Error::Resource(_))));
}

/// A module an embedder describes that imports three thread-scoped globals as a run: one
/// function reads each, and one adds its argument to each.
fn run_user() -> ModuleDesc {
    let ty = GlobalType { content: ValType::I64, mutable: true };
    let mut desc = ModuleDesc {
        types: vec![FuncType::new([], [ValType::I64]), FuncType::new([ValType::I64], [])],
        funcs: vec![0, 0, 0, 1],
        globals: vec![ty; 3],
        imported_globals: 3,
        extensions: Extensions { thread_globals: vec![0, 1, 2], thread_run: Some((0, 3)), ..Extensions::default() },
        ..ModuleDesc::default()
    };
    for (index, name) in ["first", "second", "third"].into_iter().enumerate() {
        desc.imports.push(Import { module: "owner".into(), name: name.into(), kind: ImportKind::Global(ty) });
        desc.exports.push(Export { name: name.into(), kind: ExternKind::Func, index: index as u32 });
    }
    desc.exports.push(Export { name: "add".into(), kind: ExternKind::Func, index: 3 });
    desc
}

struct RunBodies;

impl FunctionSource for RunBodies {
    fn body(&self, func: u32, cx: &mut BodyCx<'_, '_, '_>) -> Result<(), CompileError> {
        use wasmos_wasm_engine::cranelift_codegen::ir::InstBuilder;
        if func < 3 {
            let value = cx.global_get(func)?;
            return cx.return_(&[value]);
        }
        let by = cx.params()[0];
        for global in 0..3 {
            let value = cx.global_get(global)?;
            let more = cx.builder.ins().iadd(value, by);
            cx.global_set(global, more)?;
        }
        cx.return_(&[])
    }
}

/// Code that reaches a run of imported thread-scoped globals from the place of the first
/// reads the cells it was linked with, each thread its own, and is linked only with
/// globals whose cells are one after the other in that order.
#[test]
fn a_run_of_imported_globals_is_reached_from_its_first_and_checked_when_linked() {
    let engine = Engine::new(&Config::default()).unwrap();
    let store = Store::new(&engine);
    let ty = GlobalType { content: ValType::I64, mutable: true };
    let global = |value: i64| Global::new_thread_scoped(&store, ty, Val::I64(value)).unwrap();
    // Another global before them, so that the run does not start a thread's block.
    let (other, first, second, third) = (global(1), global(10), global(20), global(30));
    let module = Module::from_desc(&engine, run_user(), &RunBodies).unwrap();
    let mut thread = Thread::new(&store).unwrap();
    let link = |globals: [Global; 3], thread: &mut Thread| {
        Instance::new(&store, &module, &globals.map(Extern::Global), thread)
    };
    let instance = link([first, second, third], &mut thread).unwrap();
    let read = |thread: &mut Thread| {
        ["first", "second", "third"].map(|name| {
            let func = instance.func(&store, name).unwrap().unwrap();
            thread.call(func, &[]).unwrap()[0]
        })
    };
    assert_eq!(read(&mut thread), [Val::I64(10), Val::I64(20), Val::I64(30)]);
    // What the code writes is what the embedder reads of that thread, global by global.
    let add = instance.func(&store, "add").unwrap().unwrap();
    thread.call(add, &[Val::I64(5)]).unwrap();
    thread.set_global(second, Val::I64(-2)).unwrap();
    assert_eq!(read(&mut thread), [Val::I64(15), Val::I64(-2), Val::I64(35)]);
    assert_eq!(thread.global(third).unwrap(), Val::I64(35));
    assert_eq!(thread.global(other).unwrap(), Val::I64(1));
    // Another thread has its own.
    let mut another = Thread::new(&store).unwrap();
    assert_eq!(read(&mut another), [Val::I64(10), Val::I64(20), Val::I64(30)]);

    // In another order, or with one that is elsewhere, the code would read other cells.
    assert!(matches!(link([first, third, second], &mut thread), Err(Error::Link(_))));
    assert!(matches!(link([other, second, third], &mut thread), Err(Error::Link(_))));
    assert!(link([second, third, global(40)], &mut thread).is_ok());

    // A run is of imported thread-scoped globals only.
    let refused = |run: (u32, u32), scoped: Vec<u32>| {
        let mut desc = run_user();
        desc.extensions = Extensions { thread_globals: scoped, thread_run: Some(run), ..Extensions::default() };
        matches!(Module::from_desc(&engine, desc, &RunBodies), Err(Error::Compile(_)))
    };
    assert!(refused((0, 4), vec![0, 1, 2]));
    assert!(refused((0, 3), vec![0, 2]));
    assert!(refused((2, 2), vec![0, 1, 2]));
}

/// A module that says which cell one of its thread-scoped globals is in reads and writes
/// that cell and the ones of the same run, and is instantiated only where that is the
/// global's cell, imported or defined.
#[test]
fn a_stated_cell_is_where_the_code_reads_and_is_checked_when_instantiated() {
    let engine = Engine::new(&Config::default()).unwrap();
    let ty = GlobalType { content: ValType::I64, mutable: true };
    let with_cell = |mut desc: ModuleDesc, cell: (u32, u32)| {
        desc.extensions.thread_cell = Some(cell);
        Module::from_desc(&engine, desc, &RunBodies).unwrap()
    };
    let read = |store: &Store, instance: &Instance, thread: &mut Thread| {
        ["first", "second", "third"].map(|name| {
            let func = instance.func(store, name).unwrap().unwrap();
            thread.call(func, &[]).unwrap()[0]
        })
    };

    // Imported: the run's first is in cell 1, which is also to say its second is in cell 2.
    let store = Store::new(&engine);
    let global = |value: i64| Global::new_thread_scoped(&store, ty, Val::I64(value)).unwrap();
    let (other, first, second, third, fourth) = (global(1), global(10), global(20), global(30), global(40));
    let mut thread = Thread::new(&store).unwrap();
    for cell in [(0, 1), (1, 2)] {
        let module = with_cell(run_user(), cell);
        let link = |globals: [Global; 3], thread: &mut Thread| {
            Instance::new(&store, &module, &globals.map(Extern::Global), thread)
        };
        let instance = link([first, second, third], &mut thread).unwrap();
        assert_eq!(read(&store, &instance, &mut thread), [Val::I64(10), Val::I64(20), Val::I64(30)]);
        let add = instance.func(&store, "add").unwrap().unwrap();
        thread.call(add, &[Val::I64(5)]).unwrap();
        let mine = [first, second, third].map(|global| thread.global(global).unwrap());
        assert_eq!(mine, [Val::I64(15), Val::I64(25), Val::I64(35)]);
        assert_eq!((thread.global(other).unwrap(), thread.global(fourth).unwrap()), (Val::I64(1), Val::I64(40)));
        let mut another = Thread::new(&store).unwrap();
        assert_eq!(read(&store, &instance, &mut another), [Val::I64(10), Val::I64(20), Val::I64(30)]);
        for (global, value) in [(first, 10), (second, 20), (third, 30)] {
            thread.set_global(global, Val::I64(value)).unwrap();
        }
        // A run in other cells is a run, and not the one the code was compiled for.
        assert!(matches!(link([second, third, fourth], &mut thread), Err(Error::Link(_))));
    }

    // Defined: the module's own three get cells 1, 2 and 3 of a store that gave out one.
    let mut owner = run_user();
    (owner.imports, owner.imported_globals, owner.extensions.thread_run) = (Vec::new(), 0, None);
    owner.global_inits = [10, 20, 30].map(|value| ConstExpr { ops: vec![ConstOp::I64Const(value)] }).into();
    for (given_out, cell, fits) in [(1, (0, 1), true), (1, (2, 3), true), (0, (0, 1), false), (2, (0, 1), false), (1, (2, 1), false)] {
        let store = Store::new(&engine);
        let before: Vec<Global> =
            (0..given_out).map(|_| Global::new_thread_scoped(&store, ty, Val::I64(-1)).unwrap()).collect();
        let mut thread = Thread::new(&store).unwrap();
        let instance = Instance::new(&store, &with_cell(owner.clone(), cell), &[], &mut thread);
        assert_eq!(instance.is_ok(), fits, "{given_out} {cell:?}");
        let Ok(instance) = instance else {
            assert!(matches!(instance, Err(Error::Link(_))));
            continue;
        };
        let add = instance.func(&store, "add").unwrap().unwrap();
        thread.call(add, &[Val::I64(1)]).unwrap();
        assert_eq!(read(&store, &instance, &mut thread), [Val::I64(11), Val::I64(21), Val::I64(31)]);
        assert!(before.iter().all(|global| thread.global(*global).unwrap() == Val::I64(-1)));
    }

    // Only a thread-scoped global has a cell.
    let mut desc = run_user();
    desc.extensions = Extensions { thread_globals: vec![0, 1], thread_cell: Some((2, 1)), ..Extensions::default() };
    assert!(matches!(Module::from_desc(&engine, desc, &RunBodies), Err(Error::Compile(_))));
}

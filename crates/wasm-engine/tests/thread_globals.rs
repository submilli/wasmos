//! Thread-scoped globals: a value for each thread, read from the thread that runs
//! (`docs/wasm-engine.md` §3.8).

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use wasmos_wasm_engine::{
    Config, Engine, Error, Extern, Global, GlobalType, Instance, Module, ModuleOptions, Store,
    Thread, Val, ValType,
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
fn a_store_has_room_for_the_globals_it_was_configured_for() {
    let engine = Engine::new(&Config { thread_globals: 2, ..Config::default() }).unwrap();
    let store = Store::new(&engine);
    let ty = GlobalType { content: ValType::I32, mutable: true };
    Global::new_thread_scoped(&store, ty, Val::I32(1)).unwrap();
    Global::new_thread_scoped(&store, ty, Val::I32(2)).unwrap();
    assert!(matches!(Global::new_thread_scoped(&store, ty, Val::I32(3)), Err(Error::Resource(_))));
}

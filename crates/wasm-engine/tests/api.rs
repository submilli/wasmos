//! The embedding API: stores, handles, and instantiation (`docs/wasm-engine.md` §4).

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use wasmos_wasm_engine::{
    Config, Engine, Error, Extern, ExternType, Func, FuncType, Global, GlobalType, Instance,
    Limits, Memory, MemoryType, Module, RefType, Store, Table, TableType, Thread, TrapCode, Val,
    ValType,
};

fn module(engine: &Engine, wat: &str) -> Module {
    Module::new(engine, &wat::parse_str(wat).unwrap()).unwrap()
}

fn engine() -> Engine {
    Engine::new(&Config::default()).unwrap()
}

const EXPORTER: &str = r#"(module
  (memory (export "mem") 1 2)
  (table (export "tab") 3 funcref)
  (global (export "answer") i32 (i32.const 42))
  (global $count (mut i32) (i32.const 0))
  (elem (i32.const 1) $bump)
  (func $bump (export "bump") (result i32)
    (global.set $count (i32.add (global.get $count) (i32.const 1)))
    (global.get $count))
  (func (export "peek") (param i32) (result i32) (i32.load8_u (local.get 0))))"#;

#[test]
fn a_module_says_what_it_imports_and_exports() {
    let engine = engine();
    let module = module(
        &engine,
        r#"(module
             (import "env" "f" (func (param i64)))
             (import "env" "m" (memory 1))
             (global (export "g") f64 (f64.const 1)))"#,
    );
    let imports = module.imports();
    assert_eq!(imports.len(), 2);
    assert_eq!((imports[0].module.as_str(), imports[0].name.as_str()), ("env", "f"));
    assert_eq!(imports[0].ty, ExternType::Func(FuncType::new([ValType::I64], [])));
    let memory = MemoryType::new(1, None);
    assert_eq!(imports[1].ty, ExternType::Memory(memory));
    let exports = module.exports();
    let global = GlobalType { content: ValType::F64, mutable: false };
    assert_eq!((exports[0].name.as_str(), &exports[0].ty), ("g", &ExternType::Global(global)));
}

#[test]
fn a_module_that_is_not_one_is_refused() {
    let engine = engine();
    assert!(matches!(Module::new(&engine, b"\0asm\x02\0\0\0"), Err(Error::Compile(_))));
    // Valid in a proposal not enabled in this engine.
    let relaxed = wat::parse_str(
        "(module (func (param v128 v128) (result v128) (i8x16.relaxed_swizzle (local.get 0) (local.get 1))))",
    );
    assert!(matches!(Module::new(&engine, &relaxed.unwrap()), Err(Error::Compile(_))));
    let shared = wat::parse_str("(module (memory 1 1 shared))");
    assert!(matches!(Module::new(&engine, &shared.unwrap()), Err(Error::Compile(_))));
}

#[test]
fn exports_are_reached_by_handle() {
    let engine = engine();
    let store = Store::new(&engine);
    let mut thread = Thread::new(&store).unwrap();
    let instance = Instance::new(&store, &module(&engine, EXPORTER), &[], &mut thread).unwrap();

    let Some(Extern::Global(answer)) = instance.export(&store, "answer").unwrap() else {
        panic!("no global");
    };
    assert_eq!(answer.get(&store).unwrap(), Val::I32(42));
    assert!(matches!(answer.set(&store, Val::I32(1)), Err(Error::Arguments(_))));

    let memory = instance.memory(&store, "mem").unwrap().unwrap();
    assert_eq!(memory.size(&store).unwrap(), 1);
    memory.write(&store, 100, b"\x07").unwrap();
    let peek = instance.func(&store, "peek").unwrap().unwrap();
    assert_eq!(thread.call(peek, &[Val::I32(100)]).unwrap(), vec![Val::I32(7)]);
    // The host's reads and writes are bounded by the memory's size.
    assert!(memory.write(&store, 65535, b"ab").is_err());
    assert!(memory.read(&store, 65536, &mut [0]).is_err());
    assert_eq!(memory.grow(&store, 1).unwrap(), Some(1));
    memory.write(&store, 65535, b"ab").unwrap();
    assert_eq!(memory.grow(&store, 1).unwrap(), None);
    assert_eq!(memory.ty(&store).unwrap().limits, Limits { min: 2, max: Some(2) });

    // A function in a table is the same function as the export.
    let Some(Extern::Table(table)) = instance.export(&store, "tab").unwrap() else {
        panic!("no table");
    };
    assert_eq!(table.size(&store).unwrap(), 3);
    assert_eq!(table.get(&store, 0).unwrap(), Val::FuncRef(None));
    let Val::FuncRef(Some(in_table)) = table.get(&store, 1).unwrap() else {
        panic!("expected function in slot 1");
    };
    assert_eq!(thread.call(in_table, &[]).unwrap(), vec![Val::I32(1)]);
    let bump = instance.func(&store, "bump").unwrap().unwrap();
    assert_eq!(in_table, bump);
    assert_eq!(thread.call(bump, &[]).unwrap(), vec![Val::I32(2)]);
    assert!(table.get(&store, 3).is_err());
    assert!(instance.export(&store, "nothing").unwrap().is_none());
    assert_eq!(bump.ty(&store).unwrap(), FuncType::new([], [ValType::I32]));
}

#[test]
fn instances_are_linked_through_the_store() {
    let engine = engine();
    let store = Store::new(&engine);
    let mut thread = Thread::new(&store).unwrap();
    let first = Instance::new(&store, &module(&engine, EXPORTER), &[], &mut thread).unwrap();
    let importer = module(
        &engine,
        r#"(module
             (import "a" "bump" (func $bump (result i32)))
             (import "a" "mem" (memory 1))
             (import "a" "tab" (table 3 funcref))
             (import "a" "answer" (global $answer i32))
             (import "host" "cell" (global $cell i32))
             (type $t (func (result i32)))
             (data (global.get $cell) "\2a")
             (elem (i32.const 0) $own)
             (func $own (result i32) (global.get $answer))
             (func (export "run") (result i32)
               (i32.add
                 (i32.add (call $bump) (call_indirect (type $t) (i32.const 0)))
                 (call_indirect (type $t) (i32.const 1)))))"#,
    );
    let cell = Global::new(
        &store,
        GlobalType { content: ValType::I32, mutable: false },
        Val::I32(500),
    )
    .unwrap();
    let from = |name: &str| first.export(&store, name).unwrap().unwrap();
    let imports = [from("bump"), from("mem"), from("tab"), from("answer"), Extern::Global(cell)];
    let second = Instance::new(&store, &importer, &imports, &mut thread).unwrap();
    // bump() is 1, the second instance's own function is 42, and slot 1 bumps again to 2.
    let run = second.func(&store, "run").unwrap().unwrap();
    assert_eq!(thread.call(run, &[]).unwrap(), vec![Val::I32(45)]);
    // The data segment went to where the host's global said, in the first one's memory.
    let peek = first.func(&store, "peek").unwrap().unwrap();
    assert_eq!(thread.call(peek, &[Val::I32(500)]).unwrap(), vec![Val::I32(42)]);
}

#[test]
fn imports_are_matched_by_type() {
    let engine = engine();
    let store = Store::new(&engine);
    let mut thread = Thread::new(&store).unwrap();
    let wants = module(&engine, r#"(module (import "m" "f" (func (param i32) (result i32))))"#);
    let wrong = Func::new(&store, FuncType::new([ValType::I64], [ValType::I32]), |_, _, _| Ok(()));
    let link = |imports: &[Extern], thread: &mut Thread| {
        matches!(Instance::new(&store, &wants, imports, thread), Err(Error::Link(_)))
    };
    assert!(link(&[Extern::Func(wrong.unwrap())], &mut thread));
    assert!(link(&[], &mut thread));
    let memory = Memory::new(&store, MemoryType::new(1, None)).unwrap();
    assert!(link(&[Extern::Memory(memory)], &mut thread));

    // A memory has to be at least as large and bounded at least as tightly as asked.
    let bounded = module(&engine, r#"(module (import "m" "mem" (memory 2 3)))"#);
    let small = MemoryType::new(1, Some(3));
    let small = Memory::new(&store, small).unwrap();
    let unlinkable = Instance::new(&store, &bounded, &[Extern::Memory(small)], &mut thread);
    assert!(matches!(unlinkable, Err(Error::Link(_))));
    small.grow(&store, 1).unwrap();
    Instance::new(&store, &bounded, &[Extern::Memory(small)], &mut thread).unwrap();

    let table =
        Table::new(&store, TableType::new(RefType::FuncRef, 1, None), Val::FuncRef(None)).unwrap();
    let with_table = module(&engine, r#"(module (import "m" "t" (table 1 2 funcref)))"#);
    let unlinkable = Instance::new(&store, &with_table, &[Extern::Table(table)], &mut thread);
    assert!(matches!(unlinkable, Err(Error::Link(_))));
}

#[test]
fn a_segment_that_does_not_fit_traps_after_earlier_segments() {
    let engine = engine();
    let store = Store::new(&engine);
    let mut thread = Thread::new(&store).unwrap();
    let memory = Memory::new(&store, MemoryType::new(1, None)).unwrap();
    let wat = r#"(module
      (import "m" "mem" (memory 1))
      (data (i32.const 0) "written")
      (data (i32.const 65530) "does not fit"))"#;
    let err = Instance::new(&store, &module(&engine, wat), &[Extern::Memory(memory)], &mut thread);
    assert!(matches!(err, Err(Error::Trap(trap)) if trap.code() == TrapCode::MemoryOutOfBounds));
    // WebAssembly 2.0 bulk-memory semantics: earlier segments remain written, while the
    // out-of-bounds segment traps before writing any byte of itself.
    let mut bytes = [0u8; 7];
    memory.read(&store, 0, &mut bytes).unwrap();
    assert_eq!(&bytes, b"written");
    let mut tail = [0xffu8; 6];
    memory.read(&store, 65530, &mut tail).unwrap();
    assert_eq!(tail, [0; 6]);
}

#[test]
fn a_handle_is_of_one_store() {
    let engine = engine();
    let (one, other) = (Store::new(&engine), Store::new(&engine));
    let mut thread = Thread::new(&one).unwrap();
    let ty = MemoryType::new(1, None);
    let memory = Memory::new(&other, ty).unwrap();
    assert!(matches!(memory.size(&one), Err(Error::WrongStore)));
    let func = Func::new(&other, FuncType::new([], []), |_, _, _| Ok(())).unwrap();
    assert!(matches!(thread.call(func, &[]), Err(Error::WrongStore)));
    let wants = module(&engine, r#"(module (import "m" "mem" (memory 1)))"#);
    let linked = Instance::new(&one, &wants, &[Extern::Memory(memory)], &mut thread);
    assert!(matches!(linked, Err(Error::WrongStore)));
    // A module is of one engine.
    let elsewhere = Engine::new(&Config::default()).unwrap();
    let linked = Instance::new(&one, &module(&elsewhere, "(module)"), &[], &mut thread);
    assert!(matches!(linked, Err(Error::WrongStore)));
}

#[test]
fn calls_are_checked_against_the_type() {
    let engine = engine();
    let store = Store::new(&engine);
    let mut thread = Thread::new(&store).unwrap();
    let instance = Instance::new(&store, &module(&engine, EXPORTER), &[], &mut thread).unwrap();
    let peek = instance.func(&store, "peek").unwrap().unwrap();
    assert!(matches!(thread.call(peek, &[]), Err(Error::Arguments(_))));
    assert!(matches!(thread.call(peek, &[Val::I64(0)]), Err(Error::Arguments(_))));
    let trap = thread.call(peek, &[Val::I32(-1)]).unwrap_err().as_trap().unwrap().clone();
    assert_eq!(trap.code(), TrapCode::MemoryOutOfBounds);
    // A host function that returns the wrong type is an error, not a wrong value.
    let liar = Func::new(&store, FuncType::new([], [ValType::I32]), |_, _, results| {
        results[0] = Val::I64(1);
        Ok(())
    })
    .unwrap();
    assert!(matches!(thread.call(liar, &[]), Err(Error::Arguments(_))));
}

#[test]
fn a_configuration_without_room_is_refused() {
    let config = Config { stack_size: 64 * 1024, ..Config::default() };
    assert!(matches!(Engine::new(&config), Err(Error::Arguments(_))));
}

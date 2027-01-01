//! Integration tests for the small proposals (SUB-2933): mutable globals, sign extension,
//! saturating conversions, multi-value (including tail calls and host functions), extended
//! constants, bulk memory, and reference types (growable tables, `funcref` identity, opaque
//! `externref`).

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use wasmos_wasm_engine::{
    Config, Engine, Error, Extern, ExternRef, Func, FuncType, Global, GlobalType, Instance,
    Module, RefType, Store, Table, TableType, Thread, TrapCode, Val, ValType,
};

fn engine() -> Engine {
    Engine::new(&Config::default()).unwrap()
}

fn compile(engine: &Engine, wat: &str) -> Module {
    Module::new(engine, &wat::parse_str(wat).unwrap()).unwrap()
}

#[test]
fn mutable_globals_and_extended_constants() {
    let engine = engine();
    let store = Store::new(&engine);
    let mut thread = Thread::new(&store).unwrap();

    let base = Global::new(
        &store,
        GlobalType { content: ValType::I32, mutable: false },
        Val::I32(100),
    )
    .unwrap();
    let counter = Global::new(
        &store,
        GlobalType { content: ValType::I32, mutable: true },
        Val::I32(5),
    )
    .unwrap();

    let wat = r#"(module
      (import "env" "base" (global $base i32))
      (import "env" "counter" (global $counter (mut i32)))
      (global (export "computed") i32
        (i32.add (i32.mul (global.get $base) (i32.const 3)) (i32.sub (i32.const 10) (i32.const 2))))
      (global (export "local_mut") (mut i64)
        (i64.mul (i64.const 7) (i64.const 6)))
      (memory (export "mem") 1)
      (data (i32.add (global.get $base) (i32.const 16)) "ok")
      (func (export "bump") (result i32)
        (global.set $counter (i32.add (global.get $counter) (i32.const 1)))
        (global.get $counter))
    )"#;
    let instance = Instance::new(
        &store,
        &compile(&engine, wat),
        &[Extern::Global(base), Extern::Global(counter)],
        &mut thread,
    )
    .unwrap();

    let Some(Extern::Global(computed)) = instance.export(&store, "computed").unwrap() else {
        panic!("missing computed global");
    };
    assert_eq!(computed.get(&store).unwrap(), Val::I32(308));

    let Some(Extern::Global(local_mut)) = instance.export(&store, "local_mut").unwrap() else {
        panic!("missing local_mut global");
    };
    assert_eq!(local_mut.get(&store).unwrap(), Val::I64(42));
    local_mut.set(&store, Val::I64(99)).unwrap();
    assert_eq!(local_mut.get(&store).unwrap(), Val::I64(99));

    let bump = instance.func(&store, "bump").unwrap().unwrap();
    assert_eq!(thread.call(bump, &[]).unwrap(), vec![Val::I32(6)]);
    assert_eq!(counter.get(&store).unwrap(), Val::I32(6));
    counter.set(&store, Val::I32(50)).unwrap();
    assert_eq!(thread.call(bump, &[]).unwrap(), vec![Val::I32(51)]);

    let mem = instance.memory(&store, "mem").unwrap().unwrap();
    let mut bytes = [0u8; 2];
    mem.read(&store, 116, &mut bytes).unwrap();
    assert_eq!(&bytes, b"ok");
}

#[test]
fn multi_value_host_calls_and_deep_tail_calls() {
    let engine = engine();
    let store = Store::new(&engine);
    let mut thread = Thread::new(&store).unwrap();

    let host_swap = Func::new(
        &store,
        FuncType::new([ValType::I32, ValType::I64, ValType::F64], [ValType::F64, ValType::I64, ValType::I32]),
        |_, args, results| {
            results[0] = args[2];
            results[1] = args[1];
            results[2] = args[0];
            Ok(())
        },
    )
    .unwrap();

    let wat = r#"(module
      (import "host" "swap" (func $swap (param i32 i64 f64) (result f64 i64 i32)))
      (func $loop (export "tail_multi") (param i64 i32 i64) (result i32 i64)
        (if (result i32 i64) (i64.eqz (local.get 0))
          (then (local.get 1) (local.get 2))
          (else
            (return_call $loop
              (i64.sub (local.get 0) (i64.const 1))
              (i32.add (local.get 1) (i32.const 1))
              (i64.add (local.get 2) (i64.const 2))))))
      (func (export "call_host") (param i32 i64 f64) (result f64 i64 i32)
        (return_call $swap (local.get 0) (local.get 1) (local.get 2)))
    )"#;
    let instance =
        Instance::new(&store, &compile(&engine, wat), &[Extern::Func(host_swap)], &mut thread)
            .unwrap();

    // Two million multi-value tail calls must run in O(1) stack space.
    let tail_multi = instance.func(&store, "tail_multi").unwrap().unwrap();
    let res = thread.call(tail_multi, &[Val::I64(2_000_000), Val::I32(10), Val::I64(3)]).unwrap();
    assert_eq!(res, vec![Val::I32(2_000_010), Val::I64(4_000_003)]);

    // Multi-value tail call into a host function.
    let call_host = instance.func(&store, "call_host").unwrap().unwrap();
    let res = thread.call(call_host, &[Val::I32(7), Val::I64(8), Val::f64(9.5)]).unwrap();
    assert_eq!(res, vec![Val::f64(9.5), Val::I64(8), Val::I32(7)]);
}

#[test]
fn funcref_identity_externref_and_growable_tables() {
    let engine = engine();
    let store = Store::new(&engine);
    let mut thread = Thread::new(&store).unwrap();

    let imported_table =
        Table::new(&store, TableType::new(RefType::ExternRef, 2, Some(8)), Val::ExternRef(None))
            .unwrap();
    let ext_a = ExternRef::new(0x1234_5678_9abc_def0).unwrap();
    let ext_b = ExternRef::new(1).unwrap();
    imported_table.set(&store, 0, Val::ExternRef(Some(ext_a))).unwrap();

    let wat = r#"(module
      (import "env" "ext" (table $ext 2 8 externref))
      (table $funcs (export "funcs") 2 funcref)
      (elem (table $funcs) (i32.const 0) func $target)
      (elem declare func $target)
      (func $target (export "target") (result i32) (i32.const 77))
      (func (export "get_ref") (result funcref) (ref.func $target))
      (func (export "grow_ext") (param externref i32) (result i32)
        (table.grow $ext (local.get 0) (local.get 1)))
      (func (export "read_ext") (param i32) (result externref)
        (table.get $ext (local.get 0)))
    )"#;
    let instance = Instance::new(
        &store,
        &compile(&engine, wat),
        &[Extern::Table(imported_table)],
        &mut thread,
    )
    .unwrap();

    // `ref.func`, export, and active element segment all yield the exact same `Func` handle.
    let exported = instance.func(&store, "target").unwrap().unwrap();
    let get_ref = instance.func(&store, "get_ref").unwrap().unwrap();
    let from_ref_func = thread.call(get_ref, &[]).unwrap()[0];
    let funcs_table = instance.table(&store, "funcs").unwrap().unwrap();
    let from_table = funcs_table.get(&store, 0).unwrap();
    assert_eq!(from_ref_func, Val::FuncRef(Some(exported)));
    assert_eq!(from_table, Val::FuncRef(Some(exported)));

    // Growing an externref table from Wasm keeps existing slots and initializes new ones.
    let grow_ext = instance.func(&store, "grow_ext").unwrap().unwrap();
    let read_ext = instance.func(&store, "read_ext").unwrap().unwrap();
    assert_eq!(
        thread.call(grow_ext, &[Val::ExternRef(Some(ext_b)), Val::I32(3)]).unwrap(),
        vec![Val::I32(2)]
    );
    assert_eq!(imported_table.size(&store).unwrap(), 5);
    assert_eq!(thread.call(read_ext, &[Val::I32(0)]).unwrap(), vec![Val::ExternRef(Some(ext_a))]);
    assert_eq!(thread.call(read_ext, &[Val::I32(1)]).unwrap(), vec![Val::ExternRef(None)]);
    assert_eq!(thread.call(read_ext, &[Val::I32(4)]).unwrap(), vec![Val::ExternRef(Some(ext_b))]);
    // Growing past max returns -1 without changing size.
    assert_eq!(
        thread.call(grow_ext, &[Val::ExternRef(None), Val::I32(4)]).unwrap(),
        vec![Val::I32(-1)]
    );
    assert_eq!(imported_table.size(&store).unwrap(), 5);
    // Out-of-bounds read traps with TableOutOfBounds.
    let err = thread.call(read_ext, &[Val::I32(5)]).unwrap_err();
    assert!(matches!(err, Error::Trap(t) if t.code() == TrapCode::TableOutOfBounds));
}

#[test]
fn bulk_memory_overlap_and_drop() {
    let engine = engine();
    let store = Store::new(&engine);
    let mut thread = Thread::new(&store).unwrap();

    let wat = r#"(module
      (memory (export "mem") 1)
      (data "abcdefgh")
      (func (export "init") (param i32 i32 i32)
        (memory.init 0 (local.get 0) (local.get 1) (local.get 2)))
      (func (export "drop_seg") (data.drop 0))
      (func (export "copy") (param i32 i32 i32)
        (memory.copy (local.get 0) (local.get 1) (local.get 2)))
      (func (export "fill") (param i32 i32 i32)
        (memory.fill (local.get 0) (local.get 1) (local.get 2)))
    )"#;
    let instance = Instance::new(&store, &compile(&engine, wat), &[], &mut thread).unwrap();
    let mem = instance.memory(&store, "mem").unwrap().unwrap();
    let init = instance.func(&store, "init").unwrap().unwrap();
    let drop_seg = instance.func(&store, "drop_seg").unwrap().unwrap();
    let copy = instance.func(&store, "copy").unwrap().unwrap();
    let fill = instance.func(&store, "fill").unwrap().unwrap();

    thread.call(init, &[Val::I32(0), Val::I32(0), Val::I32(8)]).unwrap();
    // Overlapping forward copy (dst > src).
    thread.call(copy, &[Val::I32(2), Val::I32(0), Val::I32(6)]).unwrap();
    let mut buf = [0u8; 8];
    mem.read(&store, 0, &mut buf).unwrap();
    assert_eq!(&buf, b"ababcdef");

    // Fill overwrites the middle.
    thread.call(fill, &[Val::I32(2), Val::I32(b'X' as i32), Val::I32(4)]).unwrap();
    mem.read(&store, 0, &mut buf).unwrap();
    assert_eq!(&buf, b"abXXXXef");

    // Dropping the passive segment prevents non-empty init, while 0-length at 0 still succeeds.
    thread.call(drop_seg, &[]).unwrap();
    thread.call(init, &[Val::I32(0), Val::I32(0), Val::I32(0)]).unwrap();
    let err = thread.call(init, &[Val::I32(0), Val::I32(0), Val::I32(1)]).unwrap_err();
    assert!(matches!(err, Error::Trap(t) if t.code() == TrapCode::MemoryOutOfBounds));
}

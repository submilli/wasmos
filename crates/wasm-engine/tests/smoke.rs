//! The engine end to end on small modules: compile, instantiate, call.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use wasmos_wasm_engine::{
    Config, Engine, Error, Extern, Func, FuncType, Instance, Module, Store, Thread, TrapCode, Val,
    ValType,
};

fn setup(wat: &str) -> (Store, Thread, Instance) {
    let engine = Engine::new(&Config::default()).unwrap();
    let module = Module::new(&engine, &wat::parse_str(wat).unwrap()).unwrap();
    let store = Store::new(&engine);
    let mut thread = Thread::new(&store).unwrap();
    let instance = Instance::new(&store, &module, &[], &mut thread).unwrap();
    (store, thread, instance)
}

#[test]
fn adds() {
    let (store, mut thread, instance) = setup(
        r#"(module (func (export "add") (param i32 i32) (result i32)
             local.get 0 local.get 1 i32.add))"#,
    );
    let add = instance.func(&store, "add").unwrap().unwrap();
    let result = thread.call(add, &[Val::I32(2), Val::I32(40)]).unwrap();
    assert_eq!(result, vec![Val::I32(42)]);
}

#[test]
fn recursion_and_memory() {
    let (store, mut thread, instance) = setup(
        r#"(module
             (memory (export "memory") 1)
             (data (i32.const 8) "hello")
             (func $fac (export "fac") (param i64) (result i64)
               (if (result i64) (i64.eqz (local.get 0))
                 (then (i64.const 1))
                 (else (i64.mul (local.get 0) (call $fac (i64.sub (local.get 0) (i64.const 1)))))))
             (func (export "load") (param i32) (result i32) (i32.load8_u (local.get 0)))
             (func (export "grow") (param i32) (result i32) (memory.grow (local.get 0))))"#,
    );
    let fac = instance.func(&store, "fac").unwrap().unwrap();
    assert_eq!(thread.call(fac, &[Val::I64(20)]).unwrap(), vec![Val::I64(2_432_902_008_176_640_000)]);
    let load = instance.func(&store, "load").unwrap().unwrap();
    assert_eq!(thread.call(load, &[Val::I32(8)]).unwrap(), vec![Val::I32(i32::from(b'h'))]);
    let grow = instance.func(&store, "grow").unwrap().unwrap();
    assert_eq!(thread.call(grow, &[Val::I32(2)]).unwrap(), vec![Val::I32(1)]);
    let memory = instance.memory(&store, "memory").unwrap().unwrap();
    assert_eq!(memory.size(&store).unwrap(), 3);
    let mut bytes = [0u8; 5];
    memory.read(&store, 8, &mut bytes).unwrap();
    assert_eq!(&bytes, b"hello");
}

#[test]
fn traps_come_back() {
    let (store, mut thread, instance) = setup(
        r#"(module
             (memory 1)
             (func (export "unreachable") unreachable)
             (func (export "div") (param i32 i32) (result i32) (i32.div_s (local.get 0) (local.get 1)))
             (func (export "load") (param i32) (result i32) (i32.load (local.get 0)))
             (func $forever (export "forever") (call $forever)))"#,
    );
    let code = |thread: &mut Thread, name: &str, args: &[Val]| {
        let func = instance.func(&store, name).unwrap().unwrap();
        let trap = thread.call(func, args).unwrap_err().as_trap().unwrap().clone();
        (trap.code(), trap.fault_address())
    };
    assert_eq!(code(&mut thread, "unreachable", &[]), (TrapCode::Unreachable, None));
    assert_eq!(
        code(&mut thread, "div", &[Val::I32(1), Val::I32(0)]),
        (TrapCode::IntegerDivideByZero, None)
    );
    assert_eq!(
        code(&mut thread, "div", &[Val::I32(i32::MIN), Val::I32(-1)]),
        (TrapCode::IntegerOverflow, None)
    );
    assert_eq!(
        code(&mut thread, "load", &[Val::I32(0x2_0000)]),
        (TrapCode::MemoryOutOfBounds, Some(0x2_0000))
    );
    assert_eq!(code(&mut thread, "forever", &[]), (TrapCode::StackExhausted, None));
    // The thread is as good as new after each.
    let div = instance.func(&store, "div").unwrap().unwrap();
    assert_eq!(thread.call(div, &[Val::I32(7), Val::I32(2)]).unwrap(), vec![Val::I32(3)]);
}

#[test]
fn host_functions() {
    let engine = Engine::new(&Config::default()).unwrap();
    let store = Store::new(&engine);
    let mut thread = Thread::new(&store).unwrap();
    let ty = FuncType::new([ValType::I32], [ValType::I32]);
    let double = Func::new(&store, ty.clone(), |_, args, results| {
        let Val::I32(value) = args[0] else { panic!("an i32") };
        results[0] = Val::I32(value * 2);
        Ok(())
    })
    .unwrap();
    let fail = Func::new(&store, ty, |_, _, _| Err(Error::host("no"))).unwrap();
    let module = Module::new(
        &engine,
        &wat::parse_str(
            r#"(module
                 (import "host" "double" (func $double (param i32) (result i32)))
                 (import "host" "fail" (func $fail (param i32) (result i32)))
                 (func (export "twice") (param i32) (result i32)
                   (call $double (call $double (local.get 0))))
                 (func (export "fail") (result i32) (call $fail (i32.const 1))))"#,
        )
        .unwrap(),
    )
    .unwrap();
    let imports = [Extern::Func(double), Extern::Func(fail)];
    let instance = Instance::new(&store, &module, &imports, &mut thread).unwrap();
    let twice = instance.func(&store, "twice").unwrap().unwrap();
    assert_eq!(thread.call(twice, &[Val::I32(5)]).unwrap(), vec![Val::I32(20)]);
    let fail = instance.func(&store, "fail").unwrap().unwrap();
    assert!(matches!(thread.call(fail, &[]), Err(Error::Host(err)) if err.to_string() == "no"));
    // A host function can be called directly, too.
    assert_eq!(thread.call(double, &[Val::I32(4)]).unwrap(), vec![Val::I32(8)]);
}

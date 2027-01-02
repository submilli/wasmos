//! Host functions beyond `Func::new`: one made once for every store, one that takes its
//! values as compiled code passes them, what a host function is told of the store and the
//! thread that called it, and the frames above it (`docs/wasm-engine.md` §4.5).

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
#![allow(clippy::arithmetic_side_effects)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use wasmos_wasm_engine::{
    code_at, Capture, Config, Engine, Error, Extern, Frame, Func, FuncType, Instance, Module,
    SharedFunc, Store, StoreOptions, Thread, Val, ValType,
};

const ADDER: &str = r#"(module
  (import "host" "add" (func $add (param i64 i32) (result i64)))
  (func (export "run") (param i64 i32) (result i64)
    (call $add (local.get 0) (local.get 1))))"#;

fn instantiate(store: &Store, module: &Module, imports: &[Extern]) -> (Instance, Thread) {
    let mut thread = Thread::new(store).unwrap();
    let instance = Instance::new(store, module, imports, &mut thread).unwrap();
    (instance, thread)
}

#[test]
fn a_raw_host_function_is_made_once_and_serves_every_store() {
    let engine = Engine::new(&Config::default()).unwrap();
    let calls = Arc::new(AtomicU64::new(0));
    let ty = FuncType::new([ValType::I64, ValType::I32], [ValType::I64]);
    let add = {
        let calls = Arc::clone(&calls);
        SharedFunc::new_raw(&engine, ty.clone(), move |_, values| {
            calls.fetch_add(1, Ordering::Relaxed);
            assert_eq!(values.len(), 2);
            let sum = values[0].u64().wrapping_add(u64::from(values[1].u32()));
            values[0].set_u64(sum);
            Ok(())
        })
        .unwrap()
    };
    assert_eq!(add.ty(), &ty);
    let module = Module::new(&engine, &wat::parse_str(ADDER).unwrap()).unwrap();
    for round in 0..3i64 {
        let store = Store::new(&engine);
        let func = add.in_store(&store).unwrap();
        // The same function of the same store, however often it is asked for.
        assert_eq!(add.in_store(&store).unwrap(), func);
        assert_eq!(func.ty(&store).unwrap(), ty);
        let (instance, mut thread) = instantiate(&store, &module, &[Extern::Func(func)]);
        let run = instance.func(&store, "run").unwrap().unwrap();
        // The bits above an `i32` are not the value's.
        let got = thread.call(run, &[Val::I64(40 + round), Val::I32(-1)]).unwrap();
        assert_eq!(got, vec![Val::I64(40 + round + i64::from(u32::MAX))]);
    }
    assert_eq!(calls.load(Ordering::Relaxed), 3);

    // It is of its engine only, and it takes numbers only.
    let other = Engine::new(&Config::default()).unwrap();
    assert!(matches!(add.in_store(&Store::new(&other)), Err(Error::WrongStore)));
    let with_ref = FuncType::new([ValType::FuncRef], []);
    assert!(matches!(SharedFunc::new_raw(&engine, with_ref, |_, _| Ok(())), Err(Error::Arguments(_))));
}

#[test]
fn a_raw_host_function_of_one_store_is_called_with_no_value_for_no_arguments() {
    let engine = Engine::new(&Config::default()).unwrap();
    let store = Store::new(&engine);
    let wat = r#"(module
      (import "host" "v" (func $v (result v128)))
      (func (export "run") (result i64) (i64x2.extract_lane 1 (call $v))))"#;
    let module = Module::new(&engine, &wat::parse_str(wat).unwrap()).unwrap();
    let v = Func::new_raw(&store, FuncType::new([], [ValType::V128]), |_, values| {
        // No argument, and still a place for the result.
        assert_eq!(values.len(), 1);
        values[0].set_u128(7 << 64 | 5);
        assert_eq!(values[0].u128(), 7 << 64 | 5);
        Ok(())
    })
    .unwrap();
    let (instance, mut thread) = instantiate(&store, &module, &[Extern::Func(v)]);
    let run = instance.func(&store, "run").unwrap().unwrap();
    assert_eq!(thread.call(run, &[]).unwrap(), vec![Val::I64(7)]);
}

/// What a call saw of its store's data and of its thread's.
type Seen = (Option<u32>, Option<&'static str>);

#[test]
fn a_host_function_is_given_what_its_store_and_its_thread_were_made_with() {
    let engine = Engine::new(&Config::default()).unwrap();
    let seen: Arc<Mutex<Vec<Seen>>> = Arc::default();
    let who = {
        let seen = Arc::clone(&seen);
        SharedFunc::new(&engine, FuncType::new([], []), move |caller, _, _| {
            let store = caller.store().data().and_then(|data| data.downcast_ref::<u32>()).copied();
            let thread = caller.data().and_then(|data| data.downcast_ref::<&'static str>()).copied();
            seen.lock().unwrap().push((store, thread));
            Ok(())
        })
        .unwrap()
    };
    let wat = r#"(module (import "host" "who" (func $who)) (func (export "run") (call $who)))"#;
    let module = Module::new(&engine, &wat::parse_str(wat).unwrap()).unwrap();

    let plain = Store::new(&engine);
    assert!(plain.data().is_none());
    let (instance, mut thread) = instantiate(&plain, &module, &[Extern::Func(who.in_store(&plain).unwrap())]);
    assert!(thread.data().is_none());
    thread.call(instance.func(&plain, "run").unwrap().unwrap(), &[]).unwrap();

    let options = StoreOptions { data: Some(Arc::new(7u32)), ..StoreOptions::default() };
    let store = Store::with(&engine, options);
    let (instance, mut first) = instantiate(&store, &module, &[Extern::Func(who.in_store(&store).unwrap())]);
    let run = instance.func(&store, "run").unwrap().unwrap();
    first.call(run, &[]).unwrap();
    let mut second = Thread::with_data(&store, Arc::new("second")).unwrap();
    assert_eq!(second.data().and_then(|data| data.downcast_ref::<&'static str>()), Some(&"second"));
    second.call(run, &[]).unwrap();

    assert_eq!(*seen.lock().unwrap(), [(None, None), (Some(7), None), (Some(7), Some("second"))]);
}

const DEEP: &str = r#"(module
  (import "host" "look" (func $look))
  (import "host" "again" (func $again))
  (func $inner (call $look))
  (func $middle (call $inner) (nop))
  (func (export "outer") (call $middle) (nop))
  (func (export "through") (call $again) (nop)))"#;

#[test]
fn a_host_function_sees_the_frames_of_the_code_that_called_it() {
    let config = Config { locations: true, capture: Capture::default(), ..Config::default() };
    let engine = Engine::new(&config).unwrap();
    let store = Store::new(&engine);
    let seen: Arc<Mutex<Vec<Vec<Frame>>>> = Arc::default();
    let limits: Arc<Mutex<(usize, usize)>> = Arc::new(Mutex::new((16, 256)));
    let look = {
        let (seen, limits) = (Arc::clone(&seen), Arc::clone(&limits));
        Func::new(&store, FuncType::new([], []), move |caller, _, _| {
            let (frames, words) = *limits.lock().unwrap();
            seen.lock().unwrap().push(caller.frames(frames, words));
            Ok(())
        })
        .unwrap()
    };
    let outer: Arc<Mutex<Option<Func>>> = Arc::default();
    let again = {
        let outer = Arc::clone(&outer);
        Func::new(&store, FuncType::new([], []), move |caller, _, _| {
            let outer = outer.lock().unwrap().unwrap();
            caller.call(outer, &[]).map(|_| ())
        })
        .unwrap()
    };
    let module = Module::new(&engine, &wat::parse_str(DEEP).unwrap()).unwrap();
    let (instance, mut thread) = instantiate(&store, &module, &[Extern::Func(look), Extern::Func(again)]);
    let outer_func = instance.func(&store, "outer").unwrap().unwrap();
    *outer.lock().unwrap() = Some(outer_func);

    thread.call(outer_func, &[]).unwrap();
    let frames = seen.lock().unwrap().pop().unwrap();
    // `$inner`, `$middle`, `outer`: functions 2, 3 and 4 of the module, innermost first.
    let funcs: Vec<Option<u32>> = frames.iter().map(|frame| frame.func).collect();
    assert_eq!(funcs, [Some(2), Some(3), Some(4)]);
    for frame in &frames {
        assert_eq!(frame.module, Some(module.id()));
        assert!(frame.location.is_some(), "{frame:?}");
        assert!(frame.sp <= frame.fp && frame.pc != 0);
        // The frame's own words, from its lowest to the two its callee's prologue pushed.
        assert_eq!(frame.words.len() as u64, (frame.fp + 16 - frame.sp) / 8);
        // A frame is where its call returns to, and the call is the instruction before.
        let place = code_at(frame.pc - 1).unwrap();
        assert_eq!((place.module, place.func, place.offset), (frame.module, frame.func, frame.offset));
    }
    assert!(frames.windows(2).all(|pair| pair[0].fp < pair[1].fp));

    // The frames end at the host: those before a host function that called back are not
    // among them.
    thread.call(instance.func(&store, "through").unwrap().unwrap(), &[]).unwrap();
    let frames = seen.lock().unwrap().pop().unwrap();
    assert_eq!(frames.iter().map(|frame| frame.func).collect::<Vec<_>>(), [Some(2), Some(3), Some(4)]);

    // No more frames and no more words than were asked for.
    *limits.lock().unwrap() = (2, 3);
    thread.call(outer_func, &[]).unwrap();
    let frames = seen.lock().unwrap().pop().unwrap();
    assert_eq!(frames.len(), 2);
    assert_eq!(frames.iter().map(|frame| frame.words.len()).sum::<usize>(), 3);

    // An address of no engine's code is nowhere.
    assert_eq!(code_at(1), None);
    let local = 0u64;
    assert_eq!(code_at(&raw const local as u64), None);
}

#[test]
fn a_host_function_called_straight_from_the_host_has_no_frames_above_it() {
    let engine = Engine::new(&Config::default()).unwrap();
    let store = Store::new(&engine);
    let count = Arc::new(AtomicU64::new(u64::MAX));
    let look = {
        let count = Arc::clone(&count);
        Func::new(&store, FuncType::new([], []), move |caller, _, _| {
            count.store(caller.frames(8, 64).len() as u64, Ordering::Relaxed);
            Ok(())
        })
        .unwrap()
    };
    let mut thread = Thread::new(&store).unwrap();
    thread.call(look, &[]).unwrap();
    assert_eq!(count.load(Ordering::Relaxed), 0);
}

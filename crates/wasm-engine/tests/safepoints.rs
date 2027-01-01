//! Safepoints: a deadline and what is asked of a thread, found at function entries and
//! loop headers (`docs/wasm-engine.md` §3.7).

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
#![allow(clippy::arithmetic_side_effects)]

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use wasmos_wasm_engine::{
    Config, Engine, Error, Extern, Func, FuncType, Instance, Module, ModuleOptions, Progress,
    Store, Thread, TrapCode, Val,
};

const GUEST: &str = r#"(module
  (import "host" "tick" (func $tick))
  (global $polls (export "polls") (mut i32) (i32.const 0))
  (func (export "poll") (global.set $polls (i32.add (global.get $polls) (i32.const 1))))
  (func (export "spin") (loop (br 0)))
  (func (export "leaf") (result i32) (i32.const 1))
  (func (export "count") (param i64) (result i64) (local i64)
    (loop $next
      (local.set 1 (i64.add (local.get 1) (i64.const 1)))
      (br_if $next (i64.lt_u (local.get 1) (local.get 0))))
    (local.get 1))
  (func (export "ticking") (param i32) (result i32) (local i32)
    (loop $next
      (call $tick)
      (local.set 1 (i32.add (local.get 1) (i32.const 1)))
      (br_if $next (i32.lt_u (local.get 1) (local.get 0))))
    (local.get 1)))"#;

struct Fixture {
    engine: Engine,
    store: Store,
    instance: Instance,
    ticks: Arc<AtomicU32>,
}

impl Fixture {
    /// `tick` advances the engine's epoch and gives its thread a deadline of one more.
    fn new(safepoints: bool, options: &ModuleOptions) -> Self {
        let engine = Engine::new(&Config { safepoints, ..Config::default() }).unwrap();
        let store = Store::new(&engine);
        let ticks = Arc::new(AtomicU32::new(0));
        let tick = {
            let (engine, ticks) = (engine.clone(), Arc::clone(&ticks));
            Func::new(&store, FuncType::new([], []), move |caller, _, _| {
                ticks.fetch_add(1, Ordering::Relaxed);
                caller.yield_after(Some(1));
                engine.increment_epoch();
                Ok(())
            })
            .unwrap()
        };
        let module = Module::with_options(&engine, &wat::parse_str(GUEST).unwrap(), options).unwrap();
        let mut thread = Thread::new(&store).unwrap();
        let instance = Instance::new(&store, &module, &[Extern::Func(tick)], &mut thread).unwrap();
        Self { engine, store, instance, ticks }
    }

    fn func(&self, name: &str) -> Func {
        self.instance.func(&self.store, name).unwrap().unwrap()
    }

    fn polls(&self) -> Val {
        let Some(Extern::Global(polls)) = self.instance.export(&self.store, "polls").unwrap() else {
            panic!("no global")
        };
        polls.get(&self.store).unwrap()
    }
}

fn poll() -> ModuleOptions {
    ModuleOptions { poll: Some("poll".to_string()), ..ModuleOptions::default() }
}

#[test]
fn a_deadline_that_has_passed_yields_at_the_entry() {
    let f = Fixture::new(true, &ModuleOptions::default());
    let mut thread = Thread::new(&f.store).unwrap();
    thread.yield_after(Some(0));
    let progress = thread.start(f.func("count"), &[Val::I64(10)]).unwrap();
    assert_eq!(progress, Progress::Yielded);
    // A deadline is for once.
    assert_eq!(thread.resume().unwrap(), Progress::Returned(vec![Val::I64(10)]));
    // One that has not passed does nothing.
    thread.yield_after(Some(1));
    assert_eq!(thread.call(f.func("count"), &[Val::I64(3)]).unwrap(), vec![Val::I64(3)]);
    assert_eq!(f.engine.epoch(), 0);
}

#[test]
fn a_loop_yields_each_time_the_epoch_passes_and_resumes_on_other_host_threads() {
    let f = Fixture::new(true, &ModuleOptions::default());
    let mut thread = Thread::new(&f.store).unwrap();
    let mut progress = thread.start(f.func("ticking"), &[Val::I32(25)]).unwrap();
    let mut yields = 0;
    while progress == Progress::Yielded {
        yields += 1;
        let (next, back) = std::thread::spawn(move || {
            let next = thread.resume().unwrap();
            (next, thread)
        })
        .join()
        .unwrap();
        (progress, thread) = (next, back);
    }
    assert_eq!(progress, Progress::Returned(vec![Val::I32(25)]));
    // Every call of `tick` made the deadline pass; the loop header after the last one is
    // not reached.
    assert_eq!((yields, f.ticks.load(Ordering::Relaxed)), (24, 25));
    assert_eq!(f.engine.epoch(), 25);
}

#[test]
fn a_loop_that_never_ends_is_stopped_from_another_host_thread() {
    let f = Fixture::new(true, &ModuleOptions::default());
    let mut thread = Thread::new(&f.store).unwrap();
    let handle = thread.handle();
    let spin = f.func("spin");
    let running = std::thread::spawn(move || {
        let progress = thread.start(spin, &[]).unwrap();
        (progress, thread)
    });
    std::thread::sleep(Duration::from_millis(20));
    handle.request_yield();
    let (progress, mut thread) = running.join().unwrap();
    assert_eq!(progress, Progress::Yielded);

    let running = std::thread::spawn(move || thread.resume().unwrap_err());
    std::thread::sleep(Duration::from_millis(20));
    handle.request_trap();
    let error = running.join().unwrap();
    assert_eq!(error.as_trap().unwrap().code(), TrapCode::Interrupted);
    // The thread is gone: asking does nothing.
    handle.request_trap();
}

#[test]
fn a_thread_that_yielded_in_a_loop_can_be_dropped() {
    let f = Fixture::new(true, &ModuleOptions::default());
    let mut thread = Thread::new(&f.store).unwrap();
    thread.yield_after(Some(0));
    assert_eq!(thread.start(f.func("spin"), &[]).unwrap(), Progress::Yielded);
    drop(thread);
    // And the store still runs.
    let mut thread = Thread::new(&f.store).unwrap();
    assert_eq!(thread.call(f.func("count"), &[Val::I64(2)]).unwrap(), vec![Val::I64(2)]);
}

#[test]
fn a_poll_calls_the_function_the_embedder_named() {
    let f = Fixture::new(true, &poll());
    let mut thread = Thread::new(&f.store).unwrap();
    assert_eq!(thread.call(f.func("count"), &[Val::I64(5)]).unwrap(), vec![Val::I64(5)]);
    assert_eq!(f.polls(), Val::I32(0));
    // Asked once, it runs once, at the entry.
    thread.handle().request_poll();
    assert_eq!(thread.call(f.func("count"), &[Val::I64(5)]).unwrap(), vec![Val::I64(5)]);
    assert_eq!(f.polls(), Val::I32(1));
    assert_eq!(thread.call(f.func("count"), &[Val::I64(5)]).unwrap(), vec![Val::I64(5)]);
    assert_eq!(f.polls(), Val::I32(1));
    // The poll function is one that can be called, and it does not poll itself.
    thread.handle().request_poll();
    thread.call(f.func("poll"), &[]).unwrap();
    assert_eq!(f.polls(), Val::I32(2));
    thread.call(f.func("count"), &[Val::I64(1)]).unwrap();
    assert_eq!(f.polls(), Val::I32(3));
}

#[test]
fn a_function_named_unpolled_runs_no_poll_at_its_entry() {
    let unpolled = vec!["leaf".to_string(), "count".to_string()];
    let f = Fixture::new(true, &ModuleOptions { unpolled, ..poll() });
    let mut thread = Thread::new(&f.store).unwrap();
    thread.handle().request_poll();
    assert_eq!(thread.call(f.func("leaf"), &[]).unwrap(), vec![Val::I32(1)]);
    assert_eq!(f.polls(), Val::I32(0));
    // Its loops do, and the poll that waited is run by the first of them.
    assert_eq!(thread.call(f.func("count"), &[Val::I64(3)]).unwrap(), vec![Val::I64(3)]);
    assert_eq!(f.polls(), Val::I32(1));
    // Anything else that is asked is still found at such an entry.
    thread.handle().request_trap();
    let error = thread.call(f.func("leaf"), &[]).unwrap_err();
    assert_eq!(error.as_trap().unwrap().code(), TrapCode::Interrupted);
}

#[test]
fn a_poll_with_nothing_to_run_it_waits() {
    // The module has no poll function: the request stays, and nothing else changes.
    let f = Fixture::new(true, &ModuleOptions::default());
    let mut thread = Thread::new(&f.store).unwrap();
    thread.handle().request_poll();
    assert_eq!(thread.call(f.func("count"), &[Val::I64(1000)]).unwrap(), vec![Val::I64(1000)]);
    assert_eq!(f.polls(), Val::I32(0));
    // A trap that is asked for is still found.
    thread.handle().request_trap();
    let error = thread.call(f.func("count"), &[Val::I64(1)]).unwrap_err();
    assert_eq!(error.as_trap().unwrap().code(), TrapCode::Interrupted);
}

#[test]
fn a_trap_that_was_asked_for_ends_the_call_and_not_the_thread() {
    let f = Fixture::new(true, &ModuleOptions::default());
    let mut thread = Thread::new(&f.store).unwrap();
    thread.handle().request_trap();
    let error = thread.call(f.func("count"), &[Val::I64(1)]).unwrap_err();
    assert!(matches!(&error, Error::Trap(trap) if trap.code() == TrapCode::Interrupted));
    assert_eq!(thread.call(f.func("count"), &[Val::I64(7)]).unwrap(), vec![Val::I64(7)]);
}

#[test]
fn without_safepoints_compiled_code_looks_at_nothing() {
    let f = Fixture::new(false, &poll());
    let mut thread = Thread::new(&f.store).unwrap();
    thread.yield_after(Some(0));
    thread.handle().request_trap();
    thread.handle().request_poll();
    assert_eq!(thread.call(f.func("ticking"), &[Val::I32(9)]).unwrap(), vec![Val::I32(9)]);
    assert_eq!(f.polls(), Val::I32(0));
    assert_eq!(f.ticks.load(Ordering::Relaxed), 9);
}

#[test]
fn a_poll_that_is_unknown_or_of_another_type_asks_for_nothing() {
    // `count` takes a parameter: it cannot be called at a safepoint.
    for name in ["no-such-export", "count"] {
        let options = ModuleOptions { poll: Some(name.to_string()), ..ModuleOptions::default() };
        let f = Fixture::new(true, &options);
        let mut thread = Thread::new(&f.store).unwrap();
        thread.handle().request_poll();
        assert_eq!(thread.call(f.func("count"), &[Val::I64(4)]).unwrap(), vec![Val::I64(4)]);
        assert_eq!(f.polls(), Val::I32(0));
    }
}

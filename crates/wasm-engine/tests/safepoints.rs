//! Safepoints: a deadline and what is asked of a thread, found at function entries and
//! loop headers (`docs/wasm-engine.md` §3.7).

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
#![allow(clippy::arithmetic_side_effects)]

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use wasmos_wasm_engine::{
    Config, Engine, Error, Extern, Func, FuncType, Instance, Module, ModuleOptions, Progress,
    Store, Thread, TrapCode, Val, ValType,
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
  ;; A loop with a value of every kind alive in it, and no call.
  (func (export "mix") (param i64) (result i64)
    (local $i i64) (local $a i64) (local $b i64) (local $c i64) (local $x f64) (local $y f32) (local $v v128)
    (local.set $a (i64.const 1))
    (local.set $x (f64.const 1.5))
    (loop $next
      (local.set $a (i64.add (i64.mul (local.get $a) (i64.const 6364136223846793005)) (local.get $i)))
      (local.set $b (i64.xor (local.get $b) (i64.rotl (local.get $a) (i64.const 13))))
      (local.set $c (i64.add (local.get $c) (local.get $b)))
      (local.set $x (f64.add (local.get $x) (f64.const 0.5)))
      (local.set $y (f32.add (local.get $y) (f32.const 0.125)))
      (local.set $v (i64x2.add (local.get $v) (i64x2.replace_lane 1 (i64x2.splat (local.get $a)) (local.get $b))))
      (local.set $i (i64.add (local.get $i) (i64.const 1)))
      (br_if $next (i64.lt_u (local.get $i) (local.get 0))))
    (i64.xor
      (i64.xor (local.get $c) (i64.xor (i64x2.extract_lane 0 (local.get $v)) (i64x2.extract_lane 1 (local.get $v))))
      (i64.add (i64.trunc_sat_f64_s (local.get $x)) (i64.trunc_sat_f32_s (local.get $y)))))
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

/// A loop keeps what it compares the clock with in a register, and still finds what is
/// asked of its thread while it runs, without a tick and without a call.
#[test]
fn a_loop_that_makes_no_call_runs_a_poll_asked_for_meanwhile() {
    let f = Fixture::new(true, &poll());
    let mut thread = Thread::new(&f.store).unwrap();
    let handle = thread.handle();
    let count = f.func("count");
    let running = std::thread::spawn(move || thread.call(count, &[Val::I64(-1)]).unwrap_err());
    for asked in 1..=3 {
        std::thread::sleep(Duration::from_millis(5));
        handle.request_poll();
        let seen = (0..2000).any(|_| {
            std::thread::sleep(Duration::from_millis(1));
            f.polls() == Val::I32(asked)
        });
        assert!(seen, "poll {asked}");
    }
    handle.request_trap();
    assert_eq!(running.join().unwrap().as_trap().unwrap().code(), TrapCode::Interrupted);
}

/// The slow half of a safepoint is reached by a call that preserves every register, and
/// runs the poll function from there: whatever the loop had in registers, of every kind,
/// is what it goes on with, also when the thread comes back on another stack of the host.
#[test]
fn what_a_loop_has_in_registers_is_there_after_a_poll_and_a_yield() {
    let f = Fixture::new(true, &poll());
    let rounds = Val::I64(20_000_000);
    let mut quiet = Thread::new(&f.store).unwrap();
    let expected = quiet.call(f.func("mix"), std::slice::from_ref(&rounds)).unwrap();
    // Until a run was interrupted both ways: the host decides when the other thread runs.
    for _ in 0..50 {
        let mut thread = Thread::new(&f.store).unwrap();
        let (handle, before) = (thread.handle(), f.polls());
        let done = Arc::new(AtomicU32::new(0));
        let asking = {
            let done = Arc::clone(&done);
            std::thread::spawn(move || {
                while done.load(Ordering::Relaxed) == 0 {
                    handle.request_poll();
                    handle.request_yield();
                    std::thread::sleep(Duration::from_micros(200));
                }
            })
        };
        let mut progress = thread.start(f.func("mix"), std::slice::from_ref(&rounds)).unwrap();
        let mut yields = 0;
        while progress == Progress::Yielded {
            yields += 1;
            let (moved, func) = (thread, f.func("count"));
            // The thread goes on from another host thread, which ran compiled code before.
            let resumed = std::thread::spawn(move || {
                let mut other = Thread::new(moved.store()).unwrap();
                other.call(func, &[Val::I64(1000)]).unwrap();
                let mut moved = moved;
                (moved.resume().unwrap(), moved)
            });
            (progress, thread) = resumed.join().unwrap();
        }
        done.store(1, Ordering::Relaxed);
        asking.join().unwrap();
        assert_eq!(progress, Progress::Returned(expected.clone()));
        if yields > 1 && f.polls() != before {
            return;
        }
    }
    panic!("no run was interrupted");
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
fn a_host_function_takes_a_safepoint_of_its_own() {
    // `look` asks something of its own thread, then takes two safepoints and says what
    // each found of a poll.
    const LOOKING: &str = r#"(module
      (import "host" "look" (func $look (param i32) (result i32)))
      (func (export "run") (param i32) (result i32) (call $look (local.get 0))))"#;
    let engine = Engine::new(&Config { safepoints: true, ..Config::default() }).unwrap();
    let store = Store::new(&engine);
    let ty = FuncType::new([ValType::I32], [ValType::I32]);
    let look = Func::new(&store, ty, move |caller, args, results| {
        match args[0] {
            Val::I32(1) => caller.handle().request_poll(),
            Val::I32(2) => caller.handle().request_yield(),
            Val::I32(3) => caller.handle().request_trap(),
            Val::I32(4) => caller.yield_after(Some(0)),
            _ => {}
        }
        let first = caller.safepoint()?;
        let second = caller.safepoint()?;
        results[0] = Val::I32(i32::from(first) | i32::from(second) << 1);
        Ok(())
    })
    .unwrap();
    let module = Module::new(&engine, &wat::parse_str(LOOKING).unwrap()).unwrap();
    let mut thread = Thread::new(&store).unwrap();
    let instance = Instance::new(&store, &module, &[Extern::Func(look)], &mut thread).unwrap();
    let run = instance.func(&store, "run").unwrap().unwrap();

    // Nothing asked: nothing found. A poll is found once, and is then the host function's.
    assert_eq!(thread.call(run, &[Val::I32(0)]).unwrap(), vec![Val::I32(0)]);
    assert_eq!(thread.call(run, &[Val::I32(1)]).unwrap(), vec![Val::I32(1)]);
    assert_eq!(thread.call(run, &[Val::I32(0)]).unwrap(), vec![Val::I32(0)]);
    // A yield that was asked for, and a deadline that has passed, are taken inside the host
    // function, which goes on when the thread is resumed.
    for how in [2, 4] {
        assert_eq!(thread.start(run, &[Val::I32(how)]).unwrap(), Progress::Yielded);
        assert_eq!(thread.resume().unwrap(), Progress::Returned(vec![Val::I32(0)]));
    }
    // A trap that was asked for is the error the host function returns.
    let error = thread.call(run, &[Val::I32(3)]).unwrap_err();
    assert!(matches!(&error, Error::Trap(trap) if trap.code() == TrapCode::Interrupted));
    assert_eq!(thread.call(run, &[Val::I32(0)]).unwrap(), vec![Val::I32(0)]);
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

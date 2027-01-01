//! Threads: stacks of their own, suspended and resumed, on any host thread
//! (`docs/wasm-engine.md` §6).

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;

use wasmos_wasm_engine::{
    Config, Engine, Error, Extern, Func, FuncType, Instance, Module, Progress, Store, Thread,
    TrapCode, Val, ValType,
};

fn is_send<T: Send>() {}
fn is_sync<T: Sync>() {}

#[test]
fn what_crosses_host_threads() {
    is_send::<Engine>();
    is_sync::<Engine>();
    is_send::<Module>();
    is_sync::<Module>();
    is_send::<Store>();
    is_sync::<Store>();
    // A thread is used by one host thread at a time, and can be handed to another.
    is_send::<Thread>();
}

const GUEST: &str = r#"(module
  (import "host" "yield" (func $yield (param i32) (result i32)))
  (import "host" "back" (func $back (param i32) (result i32)))
  (memory 1)
  (func (export "sum") (param i32) (result i32) (local i32)
    (block $done
      (loop $next
        (br_if $done (i32.eqz (local.get 0)))
        (local.set 1 (i32.add (local.get 1) (call $yield (local.get 0))))
        (local.set 0 (i32.sub (local.get 0) (i32.const 1)))
        (br $next)))
    (local.get 1))
  (func (export "via-host") (param i32) (result i32) (call $back (local.get 0)))
  (func (export "trap") (param i32) (result i32) (i32.load (i32.const -1)))
  (func (export "square") (param i32) (result i32) (i32.mul (local.get 0) (local.get 0))))"#;

struct Fixture {
    store: Store,
    instance: Instance,
    cancelled: Arc<AtomicBool>,
    yields: Arc<AtomicU32>,
}

/// `yield` suspends the thread and returns its argument. `back` calls the export its
/// argument selects, on the same thread: 0 is `square(7)`, 1 is `trap`, 2 panics.
fn fixture() -> Fixture {
    let engine = Engine::new(&Config::default()).unwrap();
    let store = Store::new(&engine);
    let cancelled = Arc::new(AtomicBool::new(false));
    let yields = Arc::new(AtomicU32::new(0));
    let ty = FuncType::new([ValType::I32], [ValType::I32]);
    let yield_ = {
        let (cancelled, yields) = (Arc::clone(&cancelled), Arc::clone(&yields));
        Func::new(&store, ty.clone(), move |caller, args, results| {
            yields.fetch_add(1, Ordering::Relaxed);
            if let Err(err) = caller.suspend() {
                cancelled.store(true, Ordering::Relaxed);
                return Err(err);
            }
            results[0] = args[0];
            Ok(())
        })
        .unwrap()
    };
    // `back` needs the instance's exports, which exist only after it is linked.
    let exports: Arc<std::sync::OnceLock<(Func, Func)>> = Arc::default();
    let back = {
        let exports = Arc::clone(&exports);
        Func::new(&store, ty, move |caller, args, results| {
            let (square, trap) = *exports.get().unwrap();
            match args[0] {
                Val::I32(0) => results[0] = caller.call(square, &[Val::I32(7)])?[0],
                Val::I32(1) => results[0] = caller.call(trap, &[Val::I32(0)])?[0],
                _ => panic!("the host function panicked"),
            }
            Ok(())
        })
        .unwrap()
    };
    let module = Module::new(&engine, &wat::parse_str(GUEST).unwrap()).unwrap();
    let mut thread = Thread::new(&store).unwrap();
    let imports = [Extern::Func(yield_), Extern::Func(back)];
    let instance = Instance::new(&store, &module, &imports, &mut thread).unwrap();
    let export = |name: &str| instance.func(&store, name).unwrap().unwrap();
    exports.set((export("square"), export("trap"))).unwrap();
    Fixture { store, instance, cancelled, yields }
}

impl Fixture {
    fn func(&self, name: &str) -> Func {
        self.instance.func(&self.store, name).unwrap().unwrap()
    }
}

#[test]
fn suspends_and_resumes() {
    let f = fixture();
    let mut thread = Thread::new(&f.store).unwrap();
    assert!(!thread.is_suspended());
    assert_eq!(thread.start(f.func("sum"), &[Val::I32(3)]).unwrap(), Progress::Suspended);
    assert!(thread.is_suspended());
    // A thread in the middle of a call takes no other.
    assert!(matches!(thread.start(f.func("square"), &[Val::I32(2)]), Err(Error::Busy)));
    assert_eq!(thread.resume().unwrap(), Progress::Suspended);
    assert_eq!(thread.resume().unwrap(), Progress::Suspended);
    assert_eq!(thread.resume().unwrap(), Progress::Returned(vec![Val::I32(6)]));
    assert!(matches!(thread.resume(), Err(Error::Busy)));
    assert_eq!(f.yields.load(Ordering::Relaxed), 3);
    // `call` goes through every suspension.
    assert_eq!(thread.call(f.func("sum"), &[Val::I32(4)]).unwrap(), vec![Val::I32(10)]);
}

#[test]
fn resumes_on_another_host_thread() {
    let f = fixture();
    let mut thread = Thread::new(&f.store).unwrap();
    assert_eq!(thread.start(f.func("sum"), &[Val::I32(40)]).unwrap(), Progress::Suspended);
    // Each step on a host thread of its own: the frames of the call move with the stack.
    let mut steps = 1;
    let result = loop {
        let (progress, back) = std::thread::spawn(move || {
            let progress = thread.resume().unwrap();
            (progress, thread)
        })
        .join()
        .unwrap();
        thread = back;
        match progress {
            Progress::Suspended => steps += 1,
            Progress::Yielded => panic!("a thread without a deadline yielded"),
            Progress::Returned(values) => break values,
        }
    };
    assert_eq!(steps, 40);
    assert_eq!(result, vec![Val::I32((1..=40).sum())]);
}

#[test]
fn threads_of_one_store_run_at_the_same_time() {
    let f = fixture();
    let square = f.func("square");
    let sum = f.func("sum");
    std::thread::scope(|scope| {
        for worker in 0..8i32 {
            let store = &f.store;
            scope.spawn(move || {
                let mut thread = Thread::new(store).unwrap();
                for round in 0..200i32 {
                    let value = worker * 1000 + round;
                    let squared = thread.call(square, &[Val::I32(value)]).unwrap();
                    assert_eq!(squared, vec![Val::I32(value.wrapping_mul(value))]);
                }
                assert_eq!(thread.call(sum, &[Val::I32(10)]).unwrap(), vec![Val::I32(55)]);
            });
        }
    });
}

#[test]
fn a_host_function_calls_back_into_the_guest() {
    let f = fixture();
    let mut thread = Thread::new(&f.store).unwrap();
    let via_host = f.func("via-host");
    assert_eq!(thread.call(via_host, &[Val::I32(0)]).unwrap(), vec![Val::I32(49)]);
    // A trap of the inner call goes out through the host function and the outer call.
    let trap = thread.call(via_host, &[Val::I32(1)]).unwrap_err().as_trap().unwrap().clone();
    assert_eq!(trap.code(), TrapCode::MemoryOutOfBounds);
    assert_eq!(trap.fault_address(), Some(0xffff_ffff));
    assert_eq!(thread.call(via_host, &[Val::I32(0)]).unwrap(), vec![Val::I32(49)]);
}

#[test]
fn a_panic_of_a_host_function_reaches_the_embedder() {
    let f = fixture();
    let mut thread = Thread::new(&f.store).unwrap();
    let via_host = f.func("via-host");
    let panic = catch_unwind(AssertUnwindSafe(|| thread.call(via_host, &[Val::I32(2)])));
    let panic = panic.unwrap_err();
    assert_eq!(*panic.downcast_ref::<&str>().unwrap(), "the host function panicked");
    // The thread is not left in the call.
    assert!(!thread.is_suspended());
    assert_eq!(thread.call(via_host, &[Val::I32(0)]).unwrap(), vec![Val::I32(49)]);
}

#[test]
fn dropping_a_suspended_thread_ends_its_call() {
    let f = fixture();
    let mut thread = Thread::new(&f.store).unwrap();
    assert_eq!(thread.start(f.func("sum"), &[Val::I32(1000)]).unwrap(), Progress::Suspended);
    assert!(!f.cancelled.load(Ordering::Relaxed));
    drop(thread);
    // The host function saw that the thread was going, and its frames were unwound.
    assert!(f.cancelled.load(Ordering::Relaxed));
    assert_eq!(f.yields.load(Ordering::Relaxed), 1);
}

#[test]
fn a_thread_that_never_ran_costs_no_switch() {
    let f = fixture();
    drop(Thread::new(&f.store).unwrap());
}

#[test]
fn many_threads_are_suspended_at_once() {
    let f = fixture();
    let sum = f.func("sum");
    let mut threads: Vec<(i32, Thread)> = (1..=32)
        .map(|n| {
            let mut thread = Thread::new(&f.store).unwrap();
            assert_eq!(thread.start(sum, &[Val::I32(n)]).unwrap(), Progress::Suspended);
            (n, thread)
        })
        .collect();
    // Round robin until each has finished.
    while !threads.is_empty() {
        threads.retain_mut(|(n, thread)| match thread.resume().unwrap() {
            Progress::Suspended => true,
            Progress::Yielded => panic!("a thread without a deadline yielded"),
            Progress::Returned(values) => {
                assert_eq!(values, vec![Val::I32((1..=*n).sum())]);
                false
            }
        });
    }
}

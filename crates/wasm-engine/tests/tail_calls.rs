//! Tail calls: `return_call` and `return_call_indirect` give the caller's frame to the
//! callee, so a chain of them is as deep as one call (`docs/wasm-engine.md` §3.3).

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use wasmos_wasm_engine::{
    Config, Engine, Error, Extern, Func, FuncType, Instance, Module, Progress, Store, Thread,
    TrapCode, Val, ValType,
};

/// `$deep` counts how far an ordinary recursion gets, and the rest are chains of tail
/// calls of every kind: to the same function, between two, through the table, with more
/// arguments than the caller has and with fewer, and out of the module.
const MODULE: &str = r#"(module
  (type $count (func (param i64 i64) (result i64)))
  (type $wide (func (param i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64) (result i64)))
  (import "host" "add" (func $host_add (type $count)))
  (import "other" "count" (func $other_count (type $count)))
  (table 4 funcref)
  (elem (i32.const 0) $through_table $wide $host_add)
  (global $depth (mut i64) (i64.const 0))
  (memory 1)

  ;; count(n, acc) = n + acc, one call for each of the n.
  (func $count (export "count") (type $count)
    (if (i64.eqz (local.get 0)) (then (return (local.get 1))))
    (return_call $count (i64.sub (local.get 0) (i64.const 1)) (i64.add (local.get 1) (i64.const 1))))

  (func $even (export "even") (type $count)
    (if (i64.eqz (local.get 0)) (then (return (local.get 1))))
    (return_call $odd (i64.sub (local.get 0) (i64.const 1)) (i64.add (local.get 1) (i64.const 1))))
  (func $odd (type $count)
    (if (i64.eqz (local.get 0)) (then (return (i64.sub (i64.const 0) (local.get 1)))))
    (return_call $even (i64.sub (local.get 0) (i64.const 1)) (i64.add (local.get 1) (i64.const 1))))

  (func $through_table (export "through-table") (type $count)
    (if (i64.eqz (local.get 0)) (then (return (local.get 1))))
    (return_call_indirect (type $count)
      (i64.sub (local.get 0) (i64.const 1)) (i64.add (local.get 1) (i64.const 1)) (i32.const 0)))

  ;; Two arguments, then twelve, then two: most of the twelve are on the stack.
  (func $narrow (export "widening") (type $count)
    (if (i64.eqz (local.get 0)) (then (return (local.get 1))))
    (return_call_indirect (type $wide)
      (i64.sub (local.get 0) (i64.const 1)) (local.get 1)
      (i64.const 1) (i64.const 2) (i64.const 3) (i64.const 4) (i64.const 5)
      (i64.const 6) (i64.const 7) (i64.const 8) (i64.const 9) (i64.const 10)
      (i32.const 1)))
  (func $wide (type $wide)
    (return_call $narrow (local.get 0)
      (i64.add (local.get 1)
        (i64.add (i64.add (i64.add (local.get 2) (local.get 3)) (i64.add (local.get 4) (local.get 5)))
          (i64.add (i64.add (local.get 6) (local.get 7))
            (i64.add (i64.add (local.get 8) (local.get 9)) (i64.add (local.get 10) (local.get 11))))))))

  ;; Out of the module: the host function, directly and through the table, and another
  ;; instance's function.
  (func (export "to-host") (type $count) (return_call $host_add (local.get 0) (local.get 1)))
  (func (export "to-host-through-table") (type $count)
    (return_call_indirect (type $count) (local.get 0) (local.get 1) (i32.const 2)))
  (func (export "to-other") (type $count) (return_call $other_count (local.get 0) (local.get 1)))

  ;; A tail call of each element: the function, one of another type, one that is not
  ;; there, and one past the end.
  (func (export "element") (param i32) (result i64)
    (return_call_indirect (type $count) (i64.const 3) (i64.const 4) (local.get 0)))

  ;; How deep calls go, when every level also makes a chain of tail calls.
  (func $deep (export "deep") (param i64) (result i64)
    (global.set $depth (i64.add (global.get $depth) (i64.const 1)))
    (drop (call $count (local.get 0) (i64.const 0)))
    (i64.add (call $deep (local.get 0)) (i64.const 1)))
  (func (export "depth") (result i64) (global.get $depth))
  (func (export "reset") (global.set $depth (i64.const 0)))

  ;; A chain that ends in a trap, and one that ends in a recursion without end.
  (func $then_trap (export "then-trap") (type $count)
    (if (i64.eqz (local.get 0)) (then (return (i64.load (i32.const -8)))))
    (return_call $then_trap (i64.sub (local.get 0) (i64.const 1)) (local.get 1)))
  (func $then_deep (export "then-deep") (type $count)
    (if (i64.eqz (local.get 0)) (then (return_call $deep (i64.const 0))))
    (return_call $then_deep (i64.sub (local.get 0) (i64.const 1)) (local.get 1)))
)"#;

/// The other instance: its `count` is the same chain, and it counts its calls in a global
/// of its own, which it can only reach with its own context.
const OTHER: &str = r#"(module
  (type $count (func (param i64 i64) (result i64)))
  (global $calls (mut i64) (i64.const 0))
  (func $count (export "count") (type $count)
    (global.set $calls (i64.add (global.get $calls) (i64.const 1)))
    (if (i64.eqz (local.get 0)) (then (return (local.get 1))))
    (return_call $count (i64.sub (local.get 0) (i64.const 1)) (i64.add (local.get 1) (i64.const 1))))
  (func (export "calls") (result i64) (global.get $calls)))"#;

struct Fixture {
    store: Store,
    thread: Thread,
    instance: Instance,
    other: Instance,
    host_calls: Arc<AtomicU64>,
}

fn fixture() -> Fixture {
    let engine = Engine::new(&Config::default()).unwrap();
    let store = Store::new(&engine);
    let mut thread = Thread::new(&store).unwrap();
    let host_calls = Arc::new(AtomicU64::new(0));
    let ty = FuncType::new([ValType::I64, ValType::I64], [ValType::I64]);
    let add = {
        let host_calls = Arc::clone(&host_calls);
        Func::new(&store, ty, move |caller, args, results| {
            host_calls.fetch_add(1, Ordering::Relaxed);
            let (Val::I64(a), Val::I64(b)) = (args[0], args[1]) else { panic!("two i64") };
            // A negative sum is a request to be suspended first.
            if a.wrapping_add(b) < 0 {
                caller.suspend()?;
            }
            results[0] = Val::I64(a.wrapping_add(b));
            Ok(())
        })
        .unwrap()
    };
    let module = |wat: &str| Module::new(&engine, &wat::parse_str(wat).unwrap()).unwrap();
    let other = Instance::new(&store, &module(OTHER), &[], &mut thread).unwrap();
    let count = other.func(&store, "count").unwrap().unwrap();
    let imports = [Extern::Func(add), Extern::Func(count)];
    let instance = Instance::new(&store, &module(MODULE), &imports, &mut thread).unwrap();
    Fixture { store, thread, instance, other, host_calls }
}

impl Fixture {
    fn func(&self, name: &str) -> Func {
        self.instance.func(&self.store, name).unwrap().unwrap()
    }

    fn call(&mut self, name: &str, args: &[i64]) -> Result<i64, Error> {
        let args: Vec<Val> = args.iter().map(|arg| Val::I64(*arg)).collect();
        let func = self.func(name);
        match self.thread.call(func, &args)?[..] {
            [Val::I64(value)] => Ok(value),
            ref other => panic!("{name} returned {other:?}"),
        }
    }

    fn trap(&mut self, name: &str, args: &[i64]) -> TrapCode {
        match self.call(name, args) {
            Err(Error::Trap(trap)) => trap.code(),
            other => panic!("{name} did not trap: {other:?}"),
        }
    }

    /// How many frames of `$deep` fit the stack, when each makes a chain of `chain` tail
    /// calls on its way down.
    fn deepest(&mut self, chain: i64) -> i64 {
        let reset = self.func("reset");
        self.thread.call(reset, &[]).unwrap();
        assert_eq!(self.trap("deep", &[chain]), TrapCode::StackExhausted);
        let depth = self.func("depth");
        let Val::I64(depth) = self.thread.call(depth, &[]).unwrap()[0] else { panic!("an i64") };
        depth
    }
}

/// Far more calls than frames fit the stack, in every kind of chain.
const LONG: i64 = 5_000_000;

#[test]
fn a_chain_of_tail_calls_uses_no_stack() {
    let mut f = fixture();
    // The stack holds some thousands of frames, and each chain is millions of calls.
    let frames = f.deepest(0);
    assert!(frames > 1000 && frames < LONG / 10, "{frames} frames");
    assert_eq!(f.call("count", &[LONG, 7]).unwrap(), LONG + 7);
    assert_eq!(f.call("even", &[LONG, 0]).unwrap(), LONG);
    assert_eq!(f.call("even", &[LONG + 1, 0]).unwrap(), -(LONG + 1));
    assert_eq!(f.call("through-table", &[LONG, 1]).unwrap(), LONG + 1);
}

/// A callee with more arguments than its caller takes more of the stack for them, and
/// gives it back: the chain goes between two and twelve arguments without growing.
#[test]
fn arguments_on_the_stack_come_and_go() {
    let mut f = fixture();
    assert_eq!(f.call("widening", &[1, 100]).unwrap(), 155);
    assert_eq!(f.call("widening", &[LONG, 0]).unwrap(), LONG * 55);
}

/// The frames a chain went through are gone, so it costs an ordinary recursion nothing:
/// it gets as deep with a chain at every level as without.
#[test]
fn the_stack_limit_is_where_it_was() {
    let mut f = fixture();
    let plain = f.deepest(0);
    assert_eq!(f.deepest(3), plain);
    assert_eq!(f.deepest(1000), plain);
    // A chain that ends in a recursion without end exhausts the stack there, and the
    // thread is whole afterwards.
    assert_eq!(f.trap("then-deep", &[LONG, 0]), TrapCode::StackExhausted);
    assert_eq!(f.call("count", &[10, 0]).unwrap(), 10);
}

#[test]
fn a_trap_after_a_chain_unwinds_to_the_embedder() {
    let mut f = fixture();
    let func = f.func("then-trap");
    for chain in [0, 1, 2, LONG] {
        let err = f.thread.call(func, &[Val::I64(chain), Val::I64(0)]).unwrap_err();
        let trap = err.as_trap().unwrap().clone();
        assert_eq!(trap.code(), TrapCode::MemoryOutOfBounds);
        assert_eq!(trap.fault_address(), Some(0xffff_fff8));
        assert_eq!(f.call("count", &[3, 0]).unwrap(), 3);
    }
}

/// The element is checked by the function that makes the call, as for `call_indirect`.
#[test]
fn a_tail_call_through_the_table_is_checked() {
    let mut f = fixture();
    let element = f.func("element");
    let mut call = |index: i32| f.thread.call(element, &[Val::I32(index)]);
    assert_eq!(call(0).unwrap(), vec![Val::I64(7)]);
    assert_eq!(call(2).unwrap(), vec![Val::I64(7)]);
    let code = |result: Result<Vec<Val>, Error>| result.unwrap_err().as_trap().unwrap().code();
    assert_eq!(code(call(1)), TrapCode::IndirectCallTypeMismatch);
    assert_eq!(code(call(3)), TrapCode::UninitializedElement);
    assert_eq!(code(call(4)), TrapCode::UndefinedElement);
    assert_eq!(code(call(-1)), TrapCode::UndefinedElement);
}

#[test]
fn a_tail_call_leaves_the_module() {
    let mut f = fixture();
    // To a host function, whose result is the caller's.
    assert_eq!(f.call("to-host", &[40, 2]).unwrap(), 42);
    assert_eq!(f.call("to-host-through-table", &[1, 2]).unwrap(), 3);
    assert_eq!(f.host_calls.load(Ordering::Relaxed), 2);
    // To another instance's function, which runs with that instance's context: it counts
    // in its own global, in a chain of its own.
    assert_eq!(f.call("to-other", &[LONG, 5]).unwrap(), LONG + 5);
    let calls = f.other.func(&f.store, "calls").unwrap().unwrap();
    assert_eq!(f.thread.call(calls, &[]).unwrap(), vec![Val::I64(LONG + 1)]);
}

/// A host function that was reached by a tail call suspends the thread like any other.
#[test]
fn a_thread_suspends_in_a_tail_call() {
    let mut f = fixture();
    let to_host = f.func("to-host");
    let started = f.thread.start(to_host, &[Val::I64(-5), Val::I64(2)]).unwrap();
    assert_eq!(started, Progress::Suspended);
    assert_eq!(f.thread.resume().unwrap(), Progress::Returned(vec![Val::I64(-3)]));
}

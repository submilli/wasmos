//! Exceptions: tags, `throw`, `throw_ref` and `try_table`, what comes back to the embedder
//! of an exception nothing caught, and an exception that crosses a host function
//! (`docs/wasm-engine.md` §7.6).

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::sync::{Arc, Mutex};

use wasmos_wasm_engine::{
    CompileError, Config, Engine, Error, Exception, Extern, Func, FuncType, Global, GlobalType,
    Instance, Module, ModuleOptions, RefType, Store, Table, TableType, Tag, Thread,
    TrapCode, Val, ValType,
};

fn module(engine: &Engine, wat: &str) -> Module {
    Module::new(engine, &wat::parse_str(wat).unwrap()).unwrap()
}

fn tag_of(instance: &Instance, store: &Store, name: &str) -> Tag {
    match instance.export(store, name).unwrap() {
        Some(Extern::Tag(tag)) => tag,
        _ => panic!("no tag {name}"),
    }
}

const BASIC: &str = r#"(module
  (tag $a (export "a") (param i32 i64))
  (tag $b (export "b"))
  (table 2 funcref)
  (elem (i32.const 0) $throw_a $throw_b)
  (type $thrower (func (param i32)))
  (func $throw_a (export "throw-a") (param i32)
    (throw $a (local.get 0) (i64.const 0x1_0000_0000)))
  (func $throw_b (param i32) (throw $b))

  ;; What each kind of clause gives the code, for an exception of this function's own.
  (func (export "here") (param i32) (result i64)
    (local i64)
    (block $all
      (block $one (result i32 i64)
        (try_table (catch $a $one) (catch_all $all)
          (if (local.get 0) (then (throw $a (local.get 0) (i64.const 5))))
          (throw $b))
        (unreachable))
      (local.set 1)
      (return (i64.add (i64.extend_i32_u) (local.get 1))))
    (i64.const -1))

  ;; The same for an exception of a function it calls, directly and through the table,
  ;; from under a `try_table` that takes neither.
  (func (export "called") (param i32 i32) (result i64)
    (local i64)
    (block $none
      (block $one (result i32 i64)
        (try_table (catch $a $one) (catch $b $none)
          (try_table (catch $b 0)
            (if (local.get 1)
              (then (call_indirect (type $thrower) (local.get 0) (i32.const 0)))
              (else (call $throw_a (local.get 0))))))
        (return (i64.const 0)))
      (local.set 2)
      (return (i64.add (i64.extend_i32_u) (local.get 2))))
    (i64.const -1))

  ;; A reference is what `throw_ref` throws again, here out of the function.
  (func (export "again") (param i32) (local exnref)
    (block $caught (result exnref)
      (try_table (catch_all_ref $caught) (call $throw_a (local.get 0)))
      (return))
    (local.set 1)
    (throw_ref (local.get 1)))
  (func (export "null") (local exnref) (throw_ref (local.get 0)))
)"#;

struct Fixture {
    store: Store,
    thread: Thread,
    instance: Instance,
}

fn fixture(wat: &str, imports: &[Extern]) -> Fixture {
    let engine = Engine::new(&Config::default()).unwrap();
    let store = Store::new(&engine);
    let mut thread = Thread::new(&store).unwrap();
    let instance = Instance::new(&store, &module(&engine, wat), imports, &mut thread).unwrap();
    Fixture { store, thread, instance }
}

impl Fixture {
    fn call(&mut self, name: &str, args: &[Val]) -> Result<Vec<Val>, Error> {
        let func = self.instance.func(&self.store, name).unwrap().unwrap();
        self.thread.call(func, args)
    }

    fn thrown(&mut self, name: &str, args: &[Val]) -> Exception {
        match self.call(name, args) {
            Err(Error::Exception(exception)) => exception,
            other => panic!("{name} did not throw: {other:?}"),
        }
    }
}

#[test]
fn a_clause_takes_the_exception_of_its_tag() {
    let mut f = fixture(BASIC, &[]);
    assert_eq!(f.call("here", &[Val::I32(7)]).unwrap(), vec![Val::I64(12)]);
    assert_eq!(f.call("here", &[Val::I32(0)]).unwrap(), vec![Val::I64(-1)]);
    for through_table in [0, 1] {
        let args = [Val::I32(3), Val::I32(through_table)];
        assert_eq!(f.call("called", &args).unwrap(), vec![Val::I64(0x1_0000_0003)]);
    }
}

#[test]
fn an_exception_nothing_catches_comes_back_with_its_tag_and_values() {
    let mut f = fixture(BASIC, &[]);
    let a = tag_of(&f.instance, &f.store, "a");
    for name in ["throw-a", "again"] {
        let exception = f.thrown(name, &[Val::I32(9)]);
        assert_eq!(exception.tag(), a);
        assert_eq!(exception.values(), [Val::I32(9), Val::I64(0x1_0000_0000)]);
    }
    assert_eq!(f.thread.exceptions_kept(), 0);
    // The thread is as good as before.
    assert_eq!(f.call("here", &[Val::I32(1)]).unwrap(), vec![Val::I64(6)]);
}

/// A module whose calls out go through the host: `relay` calls the function it was told
/// to, in the same instance, and gives back whatever came of it; `fail` throws.
const THROUGH_HOST: &str = r#"(module
  (import "host" "t" (tag $t (param i32)))
  (import "host" "relay" (func $relay (param i32)))
  (import "host" "swallow" (func $swallow (param i32)))
  (import "host" "fail" (func $fail (param i32)))
  (tag $own (param i32))
  (global $after (mut i32) (i32.const 0))
  (func (export "after") (result i32) (global.get $after))
  (func (export "thrower") (param i32)
    (if (i32.lt_s (local.get 0) (i32.const 0)) (then (throw $own (local.get 0))))
    (if (i32.gt_u (local.get 0) (i32.const 100))
      (then (call $relay (i32.sub (local.get 0) (i32.const 1)))))
    (throw $t (local.get 0)))

  ;; The code that called the host function catches what the code under it threw.
  (func (export "caught") (param i32) (result i32)
    (block $h (result i32)
      (try_table (catch $t $h) (call $relay (local.get 0)))
      (global.set $after (i32.const 1))
      (i32.const -1)))
  (func (export "uncaught") (param i32)
    (call $relay (local.get 0))
    (global.set $after (i32.const 1)))
  (func (export "swallowed") (param i32) (result i32)
    (block $h (result i32)
      (try_table (catch $t $h) (call $swallow (local.get 0)))
      (i32.const -1)))
  (func (export "from-host") (param i32) (result i32)
    (block $h (result i32)
      (try_table (catch $t $h) (call $fail (local.get 0)))
      (i32.const -1)))
  (func (export "from-host-uncaught") (param i32) (call $fail (local.get 0)))
)"#;

struct Hosted {
    f: Fixture,
    tag: Tag,
}

fn hosted() -> Hosted {
    let engine = Engine::new(&Config::default()).unwrap();
    let store = Store::new(&engine);
    let mut thread = Thread::new(&store).unwrap();
    let unary = || FuncType::new([ValType::I32], []);
    let tag = Tag::new(&store, unary()).unwrap();
    let thrower: Arc<Mutex<Option<Func>>> = Arc::default();
    let call = |swallow: bool| {
        let thrower = Arc::clone(&thrower);
        Func::new(&store, unary(), move |caller, args, _| {
            let func = thrower.lock().unwrap().unwrap();
            match caller.call(func, args) {
                Err(Error::Exception(_)) if swallow => Ok(()),
                other => other.map(|_| ()),
            }
        })
        .unwrap()
    };
    let fail = Func::new(&store, unary(), move |caller, args, _| {
        Err(Error::Exception(Exception::new(caller.store(), tag, args)?))
    })
    .unwrap();
    let imports =
        [Extern::Tag(tag), Extern::Func(call(false)), Extern::Func(call(true)), Extern::Func(fail)];
    let module = module(&engine, THROUGH_HOST);
    let instance = Instance::new(&store, &module, &imports, &mut thread).unwrap();
    *thrower.lock().unwrap() = instance.func(&store, "thrower").unwrap();
    Hosted { f: Fixture { store, thread, instance }, tag }
}

#[test]
fn an_exception_crosses_a_host_function() {
    let Hosted { mut f, tag } = hosted();
    // One host function between the throw and the clause, and then three.
    for depth in [7, 103] {
        assert_eq!(f.call("caught", &[Val::I32(depth)]).unwrap(), vec![Val::I32(depth.min(100))]);
        assert_eq!(f.call("after", &[]).unwrap(), vec![Val::I32(0)]);
    }
    // With no clause above the host function it is the embedder's.
    let exception = f.thrown("uncaught", &[Val::I32(103)]);
    assert_eq!((exception.tag(), exception.values()), (tag, &[Val::I32(100)][..]));
    assert_eq!(f.call("after", &[]).unwrap(), vec![Val::I32(0)]);
    // A clause for another tag is not one: the module's own tag is not the imported one.
    let exception = f.thrown("caught", &[Val::I32(-5)]);
    assert_ne!(exception.tag(), tag);
    assert_eq!(exception.values(), [Val::I32(-5)]);
    assert_eq!(exception.tag().ty(&f.store).unwrap(), FuncType::new([ValType::I32], []));
    // A host function that does not return the error ends the exception.
    assert_eq!(f.call("swallowed", &[Val::I32(3)]).unwrap(), vec![Val::I32(-1)]);
    assert_eq!(f.thread.exceptions_kept(), 0);
}

#[test]
fn a_host_function_throws() {
    let Hosted { mut f, tag } = hosted();
    assert_eq!(f.call("from-host", &[Val::I32(11)]).unwrap(), vec![Val::I32(11)]);
    let exception = f.thrown("from-host-uncaught", &[Val::I32(12)]);
    assert_eq!((exception.tag(), exception.values()), (tag, &[Val::I32(12)][..]));
    // The values have to be the tag's.
    assert!(matches!(Exception::new(&f.store, tag, &[Val::I64(1)]), Err(Error::Arguments(_))));
    assert!(matches!(Exception::new(&f.store, tag, &[]), Err(Error::Arguments(_))));
}

/// A tag is matched by its type when it is imported, and is then the tag it was given:
/// two instances of one module have a tag each, and one that imports the other's has that.
#[test]
fn tags_are_imported_by_type_and_are_what_they_were_given() {
    let engine = Engine::new(&Config::default()).unwrap();
    let store = Store::new(&engine);
    let mut thread = Thread::new(&store).unwrap();
    let defines = module(
        &engine,
        r#"(module (tag $t (export "t") (param i64))
             (func (export "throw") (param i64) (throw $t (local.get 0))))"#,
    );
    let uses = module(
        &engine,
        r#"(module
             (import "m" "t" (tag $t (param i64)))
             (import "m" "throw" (func $throw (param i64)))
             (export "t" (tag $t))
             (func (export "catch") (param i64) (result i64)
               (block $h (result i64)
                 (try_table (catch $t $h) (call $throw (local.get 0)))
                 (i64.const -1))))"#,
    );
    let first = Instance::new(&store, &defines, &[], &mut thread).unwrap();
    let second = Instance::new(&store, &defines, &[], &mut thread).unwrap();
    let tag = |instance: &Instance| tag_of(instance, &store, "t");
    assert_ne!(tag(&first), tag(&second));
    let throw = |instance: &Instance| Extern::Func(instance.func(&store, "throw").unwrap().unwrap());

    let same = [Extern::Tag(tag(&first)), throw(&first)];
    let same = Instance::new(&store, &uses, &same, &mut thread).unwrap();
    assert_eq!(tag(&same), tag(&first));
    let catch = same.func(&store, "catch").unwrap().unwrap();
    assert_eq!(thread.call(catch, &[Val::I64(4)]).unwrap(), vec![Val::I64(4)]);

    let other = [Extern::Tag(tag(&first)), throw(&second)];
    let other = Instance::new(&store, &uses, &other, &mut thread).unwrap();
    let catch = other.func(&store, "catch").unwrap().unwrap();
    let Err(Error::Exception(exception)) = thread.call(catch, &[Val::I64(4)]) else { panic!() };
    assert_eq!(exception.tag(), tag(&second));

    // Another type, another kind, and a tag of another store.
    let narrow = Tag::new(&store, FuncType::new([ValType::I32], [])).unwrap();
    let wrong = [Extern::Tag(narrow), throw(&first)];
    assert!(matches!(Instance::new(&store, &uses, &wrong, &mut thread), Err(Error::Link(_))));
    let wrong = [throw(&first), throw(&first)];
    assert!(matches!(Instance::new(&store, &uses, &wrong, &mut thread), Err(Error::Link(_))));
    let elsewhere = Store::new(&engine);
    let foreign = Tag::new(&elsewhere, FuncType::new([ValType::I64], [])).unwrap();
    let wrong = [Extern::Tag(foreign), throw(&first)];
    assert!(Instance::new(&store, &uses, &wrong, &mut thread).is_err());
    assert!(Tag::new(&store, FuncType::new([], [ValType::I32])).is_err());
}

/// What a reference to an exception can be the type of: a local and a block. Anywhere
/// else the module is refused, and the refusal says that this is why.
#[test]
fn a_reference_that_leaves_its_function_is_refused() {
    let engine = Engine::new(&Config::default()).unwrap();
    let refused = |wat: &str| match Module::new(&engine, &wat::parse_str(wat).unwrap()) {
        Err(Error::Compile(CompileError::ExceptionEscapes(place))) => place,
        other => panic!("{wat}: {:?}", other.map(|_| ())),
    };
    assert_eq!(refused("(module (global exnref (ref.null exn)))"), "a global");
    assert_eq!(refused(r#"(module (import "m" "g" (global (mut exnref))))"#), "a global");
    assert_eq!(refused("(module (table 1 exnref))"), "a table");
    assert_eq!(refused(r#"(module (import "m" "t" (table 1 exnref)))"#), "a table");
    let signature = "a function's parameters or results";
    assert_eq!(refused("(module (func (param exnref)))"), signature);
    assert_eq!(refused("(module (func (result exnref) (ref.null exn)))"), signature);
    assert_eq!(refused(r#"(module (import "m" "f" (func (param i32 exnref))))"#), signature);
    assert_eq!(refused("(module (tag (param exnref)))"), "a tag's parameters");
    assert_eq!(refused(r#"(module (import "m" "t" (tag (param i32 exnref))))"#), "a tag's parameters");
    // A module that is invalid as well is invalid.
    let both = "(module (global exnref (ref.null exn)) (func (result i32)))";
    let both = Module::new(&engine, &wat::parse_str(both).unwrap());
    assert!(matches!(both, Err(Error::Compile(CompileError::Invalid { .. }))));

    // A type that is only the type of a block is none of these.
    module(
        &engine,
        r#"(module
             (type $block (func (param exnref) (result exnref)))
             (func (local exnref)
               local.get 0
               block (type $block) end
               local.set 0
               block (result exnref) ref.null exn end
               i32.const 1
               if (param exnref) drop else throw_ref end))"#,
    );

    // The same of what an embedder makes.
    let store = Store::new(&engine);
    let escapes = |made: Result<(), Error>| {
        assert!(matches!(made, Err(Error::Compile(CompileError::ExceptionEscapes(_)))));
    };
    let ty = GlobalType { content: ValType::ExnRef, mutable: false };
    escapes(Global::new(&store, ty, Val::ExnRef).map(|_| ()));
    let ty = TableType::new(RefType::ExnRef, 1, None);
    escapes(Table::new(&store, ty, Val::ExnRef).map(|_| ()));
    escapes(Tag::new(&store, FuncType::new([ValType::ExnRef], [])).map(|_| ()));
    let ty = FuncType::new([], [ValType::ExnRef]);
    escapes(Func::new(&store, ty, |_, _, _| Ok(())).map(|_| ()));
}

/// The instructions exceptions had before `try_table` are no part of the engine.
#[test]
fn the_older_instructions_are_refused() {
    let engine = Engine::new(&Config::default()).unwrap();
    for body in [
        "try nop catch $e end",
        "try nop catch_all end",
        "try nop delegate 0",
        "try nop catch $e rethrow 0 end",
    ] {
        let wat = format!("(module (tag $e) (func {body}))");
        let refused = Module::new(&engine, &wat::parse_str(&wat).unwrap());
        assert!(matches!(refused, Err(Error::Compile(CompileError::Invalid { .. }))), "{body}");
    }
}

/// What a thread keeps of the exceptions its code caught a reference to.
const KEEPING: &str = r#"(module
  (import "host" "kept" (func $kept (result i32)))
  (import "host" "back" (func $back (result i32)))
  (tag $t (param i32))
  (func $throw (param i32) (throw $t (local.get 0)))

  ;; The shape a compiler gives a `catch` in a loop: a reference caught into a local, over
  ;; and over. The one the local had before is freed when the next is caught.
  (func (export "in-a-local") (param i32) (result i32) (local $e exnref) (local $n i32)
    (loop $next
      (block $h (result exnref)
        (try_table (catch_all_ref $h) (call $throw (local.get $n)))
        (unreachable))
      (local.set $e)
      (local.set $n (i32.add (local.get $n) (i32.const 1)))
      (br_if $next (i32.lt_u (local.get $n) (local.get 0))))
    (call $kept))

  ;; The same with a value under the label that the engine cannot tell from a reference:
  ;; nothing of the frame's is freed until it returns.
  (func $on_the_stack (export "on-the-stack") (param i32) (result i32)
    (local $e exnref) (local $n i32)
    i64.const 0
    loop $next
      block $h (result exnref)
        try_table (catch_all_ref $h) (call $throw (local.get $n)) end
        unreachable
      end
      local.set $e
      (local.set $n (i32.add (local.get $n) (i32.const 1)))
      (br_if $next (i32.lt_u (local.get $n) (local.get 0)))
    end
    drop
    call $kept)

  ;; A frame that has returned holds nothing: the next exception that leaves a frame
  ;; finds that out. That one is what is left, until the throw after it.
  (func (export "after-a-return") (param i32) (result i32)
    (drop (call $on_the_stack (local.get 0)))
    (drop (block $h (result i32)
      (try_table (catch $t $h) (call $throw (i32.const 0)))
      (i32.const 0)))
    (call $kept))

  ;; A reference that is thrown again is still the exception it was.
  (func (export "rethrown") (param i32) (result i32) (local $e exnref)
    (block $h (result i32)
      (try_table (catch $t $h)
        (block $r (result exnref)
          (try_table (catch_all_ref $r) (call $throw (local.get 0)))
          (unreachable))
        (local.set $e)
        (block $other (try_table (catch_all $other) (call $throw (i32.const -1))))
        (throw_ref (local.get $e)))
      (unreachable)))

  ;; A call back from a host function catches one and returns: what is above stays, two
  ;; while the call back has its own and one after it.
  (func (export "over-a-call-back") (param i32) (result i32) (local $e exnref)
    (block $h (result i32)
      (try_table (catch $t $h)
        (block $r (result exnref)
          (try_table (catch_all_ref $r) (call $throw (local.get 0)))
          (unreachable))
        (local.set $e)
        (if (i32.ne (i32.add (call $back) (call $kept)) (i32.const 3)) (then (unreachable)))
        (throw_ref (local.get $e)))
      (unreachable)))
)"#;

#[test]
fn a_thread_keeps_the_exceptions_a_frame_still_has() {
    let engine = Engine::new(&Config::default()).unwrap();
    let store = Store::new(&engine);
    let mut thread = Thread::new(&store).unwrap();
    let kept = Func::new(&store, FuncType::new([], [ValType::I32]), |caller, _, results| {
        results[0] = Val::I32(caller.exceptions_kept() as i32);
        Ok(())
    })
    .unwrap();
    let again: Arc<Mutex<Option<Func>>> = Arc::default();
    let inner = Arc::clone(&again);
    let back = Func::new(&store, FuncType::new([], [ValType::I32]), move |caller, _, results| {
        let func = inner.lock().unwrap().unwrap();
        results.clone_from_slice(&caller.call(func, &[Val::I32(1)])?);
        Ok(())
    })
    .unwrap();
    let module = module(&engine, KEEPING);
    let imports = [Extern::Func(kept), Extern::Func(back)];
    let instance = Instance::new(&store, &module, &imports, &mut thread).unwrap();
    *again.lock().unwrap() = instance.func(&store, "in-a-local").unwrap();
    let mut f = Fixture { store, thread, instance };
    // The last one, and the one the local still had when the last was caught.
    assert_eq!(f.call("in-a-local", &[Val::I32(1000)]).unwrap(), vec![Val::I32(2)]);
    assert_eq!(f.thread.exceptions_kept(), 0);
    assert_eq!(f.call("on-the-stack", &[Val::I32(1000)]).unwrap(), vec![Val::I32(1000)]);
    assert_eq!(f.thread.exceptions_kept(), 0);
    assert_eq!(f.call("after-a-return", &[Val::I32(1000)]).unwrap(), vec![Val::I32(1)]);
    assert_eq!(f.thread.exceptions_kept(), 0);
    assert_eq!(f.call("rethrown", &[Val::I32(42)]).unwrap(), vec![Val::I32(42)]);
    assert_eq!(f.call("over-a-call-back", &[Val::I32(43)]).unwrap(), vec![Val::I32(43)]);
}

/// A safepoint's poll is a call like any other (`docs/wasm-engine.md` §3.7): what it
/// throws, the `try_table` it is in catches.
#[test]
fn a_poll_inside_a_try_table_throws_to_it() {
    let wat = r#"(module
      (import "host" "ask" (func $ask))
      (tag $stop (param i32))
      (global $polls (mut i32) (i32.const 0))
      (func (export "poll")
        (global.set $polls (i32.add (global.get $polls) (i32.const 1)))
        (throw $stop (global.get $polls)))
      (func (export "spin") (result i32)
        (block $h (result i32)
          (try_table (catch $stop $h) (call $ask) (loop $again (br $again)))
          (unreachable))))"#;
    let config = Config { safepoints: true, ..Config::default() };
    let engine = Engine::new(&config).unwrap();
    let store = Store::new(&engine);
    let mut thread = Thread::new(&store).unwrap();
    let options = ModuleOptions { poll: Some("poll".to_string()), ..ModuleOptions::default() };
    let module = Module::with_options(&engine, &wat::parse_str(wat).unwrap(), &options).unwrap();
    let ask = Func::new(&store, FuncType::new([], []), |caller, _, _| {
        caller.handle().request_poll();
        Ok(())
    })
    .unwrap();
    let instance = Instance::new(&store, &module, &[Extern::Func(ask)], &mut thread).unwrap();
    let spin = instance.func(&store, "spin").unwrap().unwrap();
    assert_eq!(thread.call(spin, &[]).unwrap(), vec![Val::I32(1)]);
    // Asked for before the function is in its `try_table`, it is not that one's to catch.
    thread.handle().request_poll();
    let Err(Error::Exception(exception)) = thread.call(spin, &[]) else { panic!() };
    assert_eq!(exception.values(), [Val::I32(2)]);
}

#[test]
fn a_null_reference_thrown_is_a_trap() {
    let mut f = fixture(BASIC, &[]);
    let trap = f.call("null", &[]).unwrap_err();
    assert_eq!(trap.as_trap().unwrap().code(), TrapCode::NullException);
}

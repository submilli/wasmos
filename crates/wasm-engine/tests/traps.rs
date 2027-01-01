//! Each trap, as the embedder sees it: which trap, and for an access outside a memory the
//! address (`docs/wasm-engine.md` §7). These run on every host the engine supports; what
//! differs between hosts is how the fault reaches the engine, not what comes out.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use wasmos_wasm_engine::{
    Config, Engine, Error, Extern, Func, FuncType, Instance, Memory, Module, Store, Thread, Trap,
    TrapCode, Val, ValType,
};

const MODULE: &str = r#"(module
  (type $binary (func (param i32 i32) (result i32)))
  (memory (export "memory") 1 4)
  (table 4 funcref)
  (elem (i32.const 0) $add $unary)
  (func $add (type $binary) (i32.add (local.get 0) (local.get 1)))
  (func $unary (param i32) (result i32) (local.get 0))

  (func (export "unreachable") unreachable)
  (func (export "load") (param i32) (result i32) (i32.load (local.get 0)))
  (func (export "load-far") (param i32) (result i64) (i64.load offset=0xfffffff0 (local.get 0)))
  (func (export "store") (param i32 i64) (i64.store (local.get 0) (local.get 1)))
  (func (export "div_s") (param i32 i32) (result i32) (i32.div_s (local.get 0) (local.get 1)))
  (func (export "div_u") (param i32 i32) (result i32) (i32.div_u (local.get 0) (local.get 1)))
  (func (export "rem_s") (param i64 i64) (result i64) (i64.rem_s (local.get 0) (local.get 1)))
  (func (export "rem_u") (param i64 i64) (result i64) (i64.rem_u (local.get 0) (local.get 1)))
  (func (export "div64_s") (param i64 i64) (result i64) (i64.div_s (local.get 0) (local.get 1)))
  (func (export "trunc") (param f64) (result i32) (i32.trunc_f64_s (local.get 0)))
  (func (export "trunc_u") (param f32) (result i64) (i64.trunc_f32_u (local.get 0)))
  (func (export "indirect") (param i32) (result i32)
    (call_indirect (type $binary) (i32.const 1) (i32.const 2) (local.get 0)))
  (func $deep (export "deep") (param i32) (result i32)
    (i32.add (call $deep (local.get 0)) (i32.const 1)))
  (func (export "grow") (param i32) (result i32) (memory.grow (local.get 0)))
  (func (export "atomic-add") (param i32) (result i32)
    (i32.atomic.rmw.add (local.get 0) (i32.const 1)))
  (func (export "wait") (param i32) (result i32)
    (memory.atomic.wait32 (local.get 0) (i32.const 0) (i64.const 0)))
  (func (export "table-get") (param i32) (result funcref)
    (table.get (local.get 0)))
  (func (export "table-fill") (param i32 i32)
    (table.fill (local.get 0) (ref.null func) (local.get 1)))
  (func (export "memory-copy") (param i32 i32 i32)
    (memory.copy (local.get 0) (local.get 1) (local.get 2)))
  (func (export "throw-null") (local exnref) (throw_ref (local.get 0)))
  (func (export "throw-null-inside") (result i32)
    (block $caught
      (try_table (catch_all $caught) (throw_ref (ref.null exn)))
      (return (i32.const 0)))
    (i32.const 1))
)"#;

struct Fixture {
    store: Store,
    thread: Thread,
    instance: Instance,
}

impl Fixture {
    fn new(config: &Config) -> Self {
        let engine = Engine::new(config).unwrap();
        let module = Module::new(&engine, &wat::parse_str(MODULE).unwrap()).unwrap();
        let store = Store::new(&engine);
        let mut thread = Thread::new(&store).unwrap();
        let instance = Instance::new(&store, &module, &[], &mut thread).unwrap();
        Self { store, thread, instance }
    }

    fn call(&mut self, name: &str, args: &[Val]) -> Result<Vec<Val>, Error> {
        let func = self.instance.func(&self.store, name).unwrap().unwrap();
        self.thread.call(func, args)
    }

    fn trap(&mut self, name: &str, args: &[Val]) -> Trap {
        match self.call(name, args) {
            Err(Error::Trap(trap)) => trap,
            other => panic!("{name} did not trap: {other:?}"),
        }
    }

    fn code(&mut self, name: &str, args: &[Val]) -> TrapCode {
        self.trap(name, args).code()
    }

    fn memory(&self) -> Memory {
        self.instance.memory(&self.store, "memory").unwrap().unwrap()
    }
}

fn fixture() -> Fixture {
    Fixture::new(&Config::default())
}

#[test]
fn unreachable() {
    let mut f = fixture();
    let trap = f.trap("unreachable", &[]);
    assert_eq!((trap.code(), trap.fault_address()), (TrapCode::Unreachable, None));
    assert_eq!(trap.to_string(), "unreachable");
}

#[test]
fn memory_out_of_bounds_has_the_address() {
    let mut f = fixture();
    // One page: the last whole word is at 0xfffc.
    assert_eq!(f.call("load", &[Val::I32(0xfffc)]).unwrap(), vec![Val::I32(0)]);
    for index in [0x1_0000u32, 0x2_3456, 0x7fff_fff0, 0xffff_fffc] {
        let trap = f.trap("load", &[Val::I32(index.cast_signed())]);
        assert_eq!(trap.code(), TrapCode::MemoryOutOfBounds);
        // The address is a field of the trap, not text to be parsed.
        assert_eq!(trap.fault_address(), Some(u64::from(index)), "index {index:#x}");
    }
    // An index and an offset that together pass 4 GiB land in the guard, not in what
    // follows the memory.
    let trap = f.trap("load-far", &[Val::I32(0x20)]);
    assert_eq!(trap.code(), TrapCode::MemoryOutOfBounds);
    assert_eq!(trap.fault_address(), Some(0x1_0000_0010));
}

#[test]
fn a_store_across_the_end_writes_nothing() {
    let mut f = fixture();
    let memory = f.memory();
    memory.write(&f.store, 0xfff8, &[0x11; 8]).unwrap();
    let trap = f.trap("store", &[Val::I32(0xfffc), Val::I64(-1)]);
    assert_eq!(trap.code(), TrapCode::MemoryOutOfBounds);
    assert_eq!(trap.fault_address(), Some(0x1_0000));
    let mut bytes = [0u8; 8];
    memory.read(&f.store, 0xfff8, &mut bytes).unwrap();
    assert_eq!(bytes, [0x11; 8], "a store that trapped changed the memory");
}

#[test]
fn growing_moves_the_bound() {
    let mut f = fixture();
    assert_eq!(f.code("load", &[Val::I32(0x1_0000)]), TrapCode::MemoryOutOfBounds);
    assert_eq!(f.call("grow", &[Val::I32(1)]).unwrap(), vec![Val::I32(1)]);
    assert_eq!(f.call("load", &[Val::I32(0x1_0000)]).unwrap(), vec![Val::I32(0)]);
    assert_eq!(f.trap("load", &[Val::I32(0x2_0000)]).fault_address(), Some(0x2_0000));
    // Past the maximum of four pages it does not grow, and says so with -1.
    assert_eq!(f.call("grow", &[Val::I32(3)]).unwrap(), vec![Val::I32(-1)]);
    assert_eq!(f.memory().size(&f.store).unwrap(), 2);
}

#[test]
fn a_small_guard_is_checked_by_comparison() {
    // With 64 KiB of guard an offset of almost 4 GiB cannot be left to the guard.
    let config = Config { memory_guard: 0x1_0000, ..Config::default() };
    let mut f = Fixture::new(&config);
    let trap = f.trap("load-far", &[Val::I32(0x20)]);
    // The comparison refuses the access before it is made, so there is no fault.
    assert_eq!((trap.code(), trap.fault_address()), (TrapCode::MemoryOutOfBounds, None));
    // A small offset is still left to the guard.
    assert_eq!(f.trap("load", &[Val::I32(0x1_0000)]).fault_address(), Some(0x1_0000));
    assert_eq!(f.call("load", &[Val::I32(0xfffc)]).unwrap(), vec![Val::I32(0)]);
}

#[test]
fn unaligned_atomic() {
    let mut f = fixture();
    let trap = f.trap("atomic-add", &[Val::I32(2)]);
    assert_eq!((trap.code(), trap.fault_address()), (TrapCode::UnalignedAtomic, None));
    assert_eq!(trap.to_string(), "unaligned atomic");
    // It is a test that comes before the access: nothing was added.
    assert_eq!(f.call("atomic-add", &[Val::I32(0)]).unwrap(), vec![Val::I32(0)]);
    assert_eq!(f.call("atomic-add", &[Val::I32(4)]).unwrap(), vec![Val::I32(0)]);
    // An aligned address outside the memory is a fault, like that of any access.
    let trap = f.trap("atomic-add", &[Val::I32(0x1_0000)]);
    assert_eq!((trap.code(), trap.fault_address()), (TrapCode::MemoryOutOfBounds, Some(0x1_0000)));
}

#[test]
fn expected_shared_memory() {
    let mut f = fixture();
    // The module's memory is not shared, so nothing could ever wake a `wait` on it.
    let trap = f.trap("wait", &[Val::I32(8)]);
    assert_eq!((trap.code(), trap.fault_address()), (TrapCode::ExpectedSharedMemory, None));
    assert_eq!(trap.to_string(), "expected shared memory");
    assert_eq!(f.code("wait", &[Val::I32(0x1_0000)]), TrapCode::MemoryOutOfBounds);
    assert_eq!(f.code("wait", &[Val::I32(1)]), TrapCode::UnalignedAtomic);
}

#[test]
fn integer_divide_by_zero() {
    let mut f = fixture();
    assert_eq!(f.code("div_s", &[Val::I32(1), Val::I32(0)]), TrapCode::IntegerDivideByZero);
    assert_eq!(f.code("div_u", &[Val::I32(1), Val::I32(0)]), TrapCode::IntegerDivideByZero);
    assert_eq!(f.code("rem_s", &[Val::I64(1), Val::I64(0)]), TrapCode::IntegerDivideByZero);
    assert_eq!(f.code("rem_u", &[Val::I64(1), Val::I64(0)]), TrapCode::IntegerDivideByZero);
    assert_eq!(f.trap("div_s", &[Val::I32(1), Val::I32(0)]).fault_address(), None);
}

#[test]
fn integer_overflow() {
    let mut f = fixture();
    assert_eq!(f.code("div_s", &[Val::I32(i32::MIN), Val::I32(-1)]), TrapCode::IntegerOverflow);
    assert_eq!(f.code("div64_s", &[Val::I64(i64::MIN), Val::I64(-1)]), TrapCode::IntegerOverflow);
    // The remainder of the same operands is zero, not a trap.
    assert_eq!(f.call("rem_s", &[Val::I64(i64::MIN), Val::I64(-1)]).unwrap(), vec![Val::I64(0)]);
    // A float too large for the integer.
    assert_eq!(f.code("trunc", &[Val::f64(3e9)]), TrapCode::IntegerOverflow);
    assert_eq!(f.code("trunc_u", &[Val::f32(-1.0)]), TrapCode::IntegerOverflow);
}

#[test]
fn invalid_conversion_to_integer() {
    let mut f = fixture();
    assert_eq!(f.code("trunc", &[Val::f64(f64::NAN)]), TrapCode::InvalidConversionToInteger);
    assert_eq!(f.code("trunc_u", &[Val::f32(f32::NAN)]), TrapCode::InvalidConversionToInteger);
    assert_eq!(f.call("trunc", &[Val::f64(-7.9)]).unwrap(), vec![Val::I32(-7)]);
}

#[test]
fn indirect_calls() {
    let mut f = fixture();
    assert_eq!(f.call("indirect", &[Val::I32(0)]).unwrap(), vec![Val::I32(3)]);
    assert_eq!(f.code("indirect", &[Val::I32(1)]), TrapCode::IndirectCallTypeMismatch);
    assert_eq!(f.code("indirect", &[Val::I32(2)]), TrapCode::UninitializedElement);
    assert_eq!(f.code("indirect", &[Val::I32(4)]), TrapCode::UndefinedElement);
    assert_eq!(f.code("indirect", &[Val::I32(-1)]), TrapCode::UndefinedElement);
}

#[test]
fn table_and_bulk_memory_out_of_bounds() {
    let mut f = fixture();
    let trap = f.trap("table-get", &[Val::I32(4)]);
    assert_eq!((trap.code(), trap.fault_address()), (TrapCode::TableOutOfBounds, None));
    assert_eq!(trap.to_string(), "out of bounds table access");
    assert_eq!(f.code("table-fill", &[Val::I32(2), Val::I32(3)]), TrapCode::TableOutOfBounds);
    let trap = f.trap("memory-copy", &[Val::I32(0xfff0), Val::I32(0), Val::I32(0x20)]);
    assert_eq!((trap.code(), trap.fault_address()), (TrapCode::MemoryOutOfBounds, None));
}

/// `throw_ref` of the null reference. It is a trap, so no clause takes it.
#[test]
fn null_exception() {
    let mut f = fixture();
    for name in ["throw-null", "throw-null-inside"] {
        let trap = f.trap(name, &[]);
        assert_eq!((trap.code(), trap.fault_address()), (TrapCode::NullException, None));
        assert_eq!(trap.to_string(), "null exception reference");
    }
}

#[test]
fn stack_exhaustion() {
    let mut f = fixture();
    let trap = f.trap("deep", &[Val::I32(0)]);
    assert_eq!((trap.code(), trap.fault_address()), (TrapCode::StackExhausted, None));
    // The stack is whole again.
    assert_eq!(f.call("div_s", &[Val::I32(9), Val::I32(3)]).unwrap(), vec![Val::I32(3)]);
    assert_eq!(f.code("deep", &[Val::I32(0)]), TrapCode::StackExhausted);
}

/// A host function that is called at the deepest point compiled code can reach still has
/// the stack the configuration promises it.
#[test]
fn a_host_function_has_its_stack_at_the_limit() {
    let engine = Engine::new(&Config::default()).unwrap();
    let store = Store::new(&engine);
    let mut thread = Thread::new(&store).unwrap();
    let probe = Func::new(&store, FuncType::new([], []), |_, _, _| {
        // Half of what is kept for the host, touched from end to end.
        let mut frame = [0u8; 256 * 1024];
        for (index, byte) in frame.iter_mut().enumerate() {
            *byte = u8::try_from(index % 251).unwrap();
        }
        std::hint::black_box(&frame);
        Ok(())
    })
    .unwrap();
    // `descend(n)` goes n levels down, counting them, and calls the host at the bottom.
    let wat = r#"(module
      (import "host" "probe" (func $probe))
      (global $depth (mut i32) (i32.const 0))
      (func $descend (export "descend") (param i32)
        (global.set $depth (i32.add (global.get $depth) (i32.const 1)))
        (if (i32.eqz (local.get 0))
          (then (call $probe))
          (else (call $descend (i32.sub (local.get 0) (i32.const 1))))))
      (func (export "depth") (result i32) (global.get $depth))
      (func (export "reset") (global.set $depth (i32.const 0))))"#;
    let module = Module::new(&engine, &wat::parse_str(wat).unwrap()).unwrap();
    let instance = Instance::new(&store, &module, &[Extern::Func(probe)], &mut thread).unwrap();
    let export = |name: &str| instance.func(&store, name).unwrap().unwrap();
    let (descend, depth, reset) = (export("descend"), export("depth"), export("reset"));

    // How deep the stack goes: descend until it is exhausted.
    let trap = thread.call(descend, &[Val::I32(i32::MAX)]).unwrap_err().as_trap().unwrap().clone();
    assert_eq!(trap.code(), TrapCode::StackExhausted);
    let Val::I32(deepest) = thread.call(depth, &[]).unwrap()[0] else { panic!("an i32") };
    assert!(deepest > 1000, "only {deepest} frames fit");
    // Then to a few frames short of that, and into the host from there.
    thread.call(reset, &[]).unwrap();
    thread.call(descend, &[Val::I32(deepest - 8)]).unwrap();
    assert_eq!(thread.call(depth, &[]).unwrap(), vec![Val::I32(deepest - 7)]);
}

#[test]
fn a_host_function_raises_a_trap_or_an_error() {
    let engine = Engine::new(&Config::default()).unwrap();
    let store = Store::new(&engine);
    let mut thread = Thread::new(&store).unwrap();
    let ty = FuncType::new([ValType::I32], []);
    let raise = Func::new(&store, ty, |_, args, _| match args[0] {
        Val::I32(0) => Err(Trap::new(TrapCode::Unreachable).into()),
        Val::I32(1) => Err(Error::host("the host says no")),
        _ => Ok(()),
    })
    .unwrap();
    let wat = r#"(module
      (import "host" "raise" (func $raise (param i32)))
      (global $after (mut i32) (i32.const 0))
      (func (export "run") (param i32) (result i32)
        (call $raise (local.get 0))
        (global.set $after (i32.const 1))
        (i32.const 7))
      (func (export "after") (result i32) (global.get $after)))"#;
    let module = Module::new(&engine, &wat::parse_str(wat).unwrap()).unwrap();
    let instance = Instance::new(&store, &module, &[Extern::Func(raise)], &mut thread).unwrap();
    let run = instance.func(&store, "run").unwrap().unwrap();
    let after = instance.func(&store, "after").unwrap().unwrap();

    let trap = thread.call(run, &[Val::I32(0)]).unwrap_err().as_trap().unwrap().clone();
    assert_eq!(trap.code(), TrapCode::Unreachable);
    assert!(matches!(thread.call(run, &[Val::I32(1)]), Err(Error::Host(err)) if err.to_string() == "the host says no"));
    // Neither went on past the call.
    assert_eq!(thread.call(after, &[]).unwrap(), vec![Val::I32(0)]);
    assert_eq!(thread.call(run, &[Val::I32(2)]).unwrap(), vec![Val::I32(7)]);
    assert_eq!(thread.call(after, &[]).unwrap(), vec![Val::I32(1)]);
}

#[test]
fn a_start_function_that_traps() {
    let engine = Engine::new(&Config::default()).unwrap();
    let store = Store::new(&engine);
    let mut thread = Thread::new(&store).unwrap();
    let wat = r#"(module (memory 1) (func $start (drop (i32.load (i32.const -4)))) (start $start))"#;
    let module = Module::new(&engine, &wat::parse_str(wat).unwrap()).unwrap();
    let trap = match Instance::new(&store, &module, &[], &mut thread) {
        Err(Error::Trap(trap)) => trap,
        other => panic!("the start function did not trap: {:?}", other.map(|_| ())),
    };
    assert_eq!(trap.code(), TrapCode::MemoryOutOfBounds);
    assert_eq!(trap.fault_address(), Some(0xffff_fffc));
}

/// The rounding instructions, on the least processor of the architecture: on x86-64 that
/// one has no instruction for them and compiled code calls the runtime.
#[test]
fn rounding_on_a_baseline_processor() {
    let config = Config { baseline: true, ..Config::default() };
    let engine = Engine::new(&config).unwrap();
    let store = Store::new(&engine);
    let mut thread = Thread::new(&store).unwrap();
    let wat = r#"(module
      (func (export "ceil") (param f64) (result f64) (f64.ceil (local.get 0)))
      (func (export "floor") (param f32) (result f32) (f32.floor (local.get 0)))
      (func (export "trunc") (param f64) (result f64) (f64.trunc (local.get 0)))
      (func (export "nearest") (param f32) (result f32) (f32.nearest (local.get 0))))"#;
    let module = Module::new(&engine, &wat::parse_str(wat).unwrap()).unwrap();
    let instance = Instance::new(&store, &module, &[], &mut thread).unwrap();
    let mut call = |name: &str, arg: Val| {
        let func = instance.func(&store, name).unwrap().unwrap();
        thread.call(func, &[arg]).unwrap()[0]
    };
    assert_eq!(call("ceil", Val::f64(1.25)), Val::f64(2.0));
    assert_eq!(call("ceil", Val::f64(-0.5)), Val::f64(-0.0));
    assert_eq!(call("floor", Val::f32(-1.25)), Val::f32(-2.0));
    assert_eq!(call("trunc", Val::f64(-1.75)), Val::f64(-1.0));
    assert_eq!(call("nearest", Val::f32(2.5)), Val::f32(2.0));
    assert_eq!(call("nearest", Val::f32(3.5)), Val::f32(4.0));
}

#[test]
fn a_trap_the_embedder_asks_for_at_a_safepoint() {
    let engine = Engine::new(&Config { safepoints: true, ..Config::default() }).unwrap();
    let store = Store::new(&engine);
    let module = Module::new(&engine, &wat::parse_str(MODULE).unwrap()).unwrap();
    let mut thread = Thread::new(&store).unwrap();
    let instance = Instance::new(&store, &module, &[], &mut thread).unwrap();
    let div = instance.func(&store, "div_u").unwrap().unwrap();
    thread.handle().request_trap();
    let error = thread.call(div, &[Val::I32(6), Val::I32(3)]).unwrap_err();
    let trap = error.as_trap().unwrap();
    assert_eq!((trap.code(), trap.fault_address()), (TrapCode::Interrupted, None));
    assert_eq!(trap.to_string(), "interrupted");
    // It was asked once: the thread runs again, and its own traps are its own.
    assert_eq!(thread.call(div, &[Val::I32(6), Val::I32(3)]).unwrap(), vec![Val::I32(2)]);
    let error = thread.call(div, &[Val::I32(6), Val::I32(0)]).unwrap_err();
    assert_eq!(error.as_trap().unwrap().code(), TrapCode::IntegerDivideByZero);
}

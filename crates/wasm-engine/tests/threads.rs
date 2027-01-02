//! Threads: stacks of their own, suspended and resumed, on any host thread
//! (`docs/wasm-engine.md` §6).

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod common;

use std::hint::black_box;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::Arc;

use wasmos_wasm_engine::cranelift_codegen::ir::InstBuilder;
use wasmos_wasm_engine::{
    BodyCx, CompileError, Config, Engine, Error, Extern, Func, FuncType, FunctionSource, Instance,
    MachineCode, MachineCx, Module, Progress, Store, Thread, TrapCode, Val, ValType,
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
    /// Where on its stack the thread that last called `yield` was.
    at: Arc<AtomicUsize>,
}

/// `yield` suspends the thread and returns its argument. `back` calls the export its
/// argument selects, on the same thread: 0 is `square(7)`, 1 is `trap`, 2 panics.
fn fixture() -> Fixture {
    let engine = Engine::new(&Config::default()).unwrap();
    let store = Store::new(&engine);
    let cancelled = Arc::new(AtomicBool::new(false));
    let yields = Arc::new(AtomicU32::new(0));
    let at = Arc::new(AtomicUsize::new(0));
    let ty = FuncType::new([ValType::I32], [ValType::I32]);
    let yield_ = {
        let (cancelled, yields, at) = (Arc::clone(&cancelled), Arc::clone(&yields), Arc::clone(&at));
        Func::new(&store, ty.clone(), move |caller, args, results| {
            yields.fetch_add(1, Ordering::Relaxed);
            let here = 0u8;
            at.store(black_box(std::ptr::from_ref(&here)) as usize, Ordering::Relaxed);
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
    Fixture { store, instance, cancelled, yields, at }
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

/// A store keeps the stack of the last of its threads to end and gives it to its next one,
/// however the thread ended. On Linux and macOS that shows: the same call is at the same
/// address. (On Windows a stack is a fiber, which is not kept.)
#[test]
fn a_store_gives_its_next_thread_the_stack_of_the_last_one_to_end() {
    let f = fixture();
    let sum = f.func("sum");
    // Where `sum` calls `yield` on a new thread of the store.
    let runs = |thread: &mut Thread| {
        assert_eq!(thread.call(sum, &[Val::I32(3)]).unwrap(), vec![Val::I32(6)]);
        f.at.load(Ordering::Relaxed)
    };
    let mut first = Thread::new(&f.store).unwrap();
    let at = runs(&mut first);
    drop(first);

    type End<'a> = (&'a str, &'a dyn Fn(&mut Thread));
    let ends: [End; 5] = [
        ("returned", &|thread| assert_eq!(thread.call(sum, &[Val::I32(2)]).unwrap(), vec![Val::I32(3)])),
        ("trapped", &|thread| {
            let err = thread.call(f.func("trap"), &[Val::I32(0)]).unwrap_err();
            assert_eq!(err.as_trap().unwrap().code(), TrapCode::MemoryOutOfBounds);
        }),
        ("was dropped in a call", &|thread| {
            assert_eq!(thread.start(sum, &[Val::I32(9)]).unwrap(), Progress::Suspended);
        }),
        ("panicked", &|thread| {
            let call = AssertUnwindSafe(|| thread.call(f.func("via-host"), &[Val::I32(2)]));
            assert!(catch_unwind(call).is_err());
        }),
        ("never ran", &|_| ()),
    ];
    for (how, end) in ends {
        let mut thread = Thread::new(&f.store).unwrap();
        end(&mut thread);
        drop(thread);
        let mut next = Thread::new(&f.store).unwrap();
        let next_at = runs(&mut next);
        if cfg!(unix) {
            assert_eq!(next_at, at, "after a thread that {how}");
        }
    }

    // One stack is kept, and it is one thread's at a time.
    let (mut one, mut other) = (Thread::new(&f.store).unwrap(), Thread::new(&f.store).unwrap());
    assert_eq!(one.start(sum, &[Val::I32(2)]).unwrap(), Progress::Suspended);
    let one_at = f.at.load(Ordering::Relaxed);
    assert_eq!(other.start(sum, &[Val::I32(2)]).unwrap(), Progress::Suspended);
    assert_ne!(f.at.load(Ordering::Relaxed), one_at);
    assert_eq!(one.resume().unwrap(), Progress::Suspended);
    assert_eq!(other.resume().unwrap(), Progress::Suspended);
    assert_eq!(one.resume().unwrap(), Progress::Returned(vec![Val::I32(3)]));
    assert_eq!(other.resume().unwrap(), Progress::Returned(vec![Val::I32(3)]));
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

// A module of two functions: `truncate` is machine code that sets the processor's rounding
// mode to "toward zero" and returns, and `divide` is a division, compiled like any other.
const TRUNCATE: u32 = 0;

struct Modes;

impl FunctionSource for Modes {
    fn machine_code(&self, func: u32, cx: &MachineCx<'_>) -> Result<Option<MachineCode>, CompileError> {
        if func != TRUNCATE {
            return Ok(None);
        }
        let bytes: &[u8] = match cx.isa().name() {
            // movz x9, #0xc0, lsl #16 (`FPCR.RMode` = 0b11); msr fpcr, x9; ret
            "aarch64" => &[0x09, 0x18, 0xa0, 0xd2, 0x09, 0x44, 0x1b, 0xd5, 0xc0, 0x03, 0x5f, 0xd6],
            // push 0x7f80 (`MXCSR.RC` = 0b11); ldmxcsr [rsp]; add rsp, 8; ret
            "x64" => &[0x68, 0x80, 0x7f, 0x00, 0x00, 0x0f, 0xae, 0x14, 0x24, 0x48, 0x83, 0xc4, 0x08, 0xc3],
            other => return Err(CompileError::Body(format!("no code for {other}"))),
        };
        Ok(Some(MachineCode { bytes: bytes.to_vec(), ..MachineCode::default() }))
    }

    fn body(&self, _: u32, cx: &mut BodyCx<'_, '_, '_>) -> Result<(), CompileError> {
        let (a, b) = (cx.params()[0], cx.params()[1]);
        let quotient = cx.builder.ins().fdiv(a, b);
        cx.return_(&[quotient])
    }
}

#[test]
fn a_thread_has_floating_point_modes_of_its_own() {
    // A tenth is not a binary fraction: to nearest it is rounded up, toward zero it is cut.
    let nearest = Val::F64(0x3fb9_9999_9999_999a);
    let cut = Val::F64(0x3fb9_9999_9999_9999);
    let here = || Val::F64((black_box(1.0_f64) / black_box(10.0_f64)).to_bits());
    assert_eq!(here(), nearest);

    let engine = Engine::new(&Config::default()).unwrap();
    let store = Store::new(&engine);
    let types = vec![
        FuncType::new([], []),
        FuncType::new([ValType::F64, ValType::F64], [ValType::F64]),
    ];
    let desc = common::desc(types, &[("truncate", 0), ("divide", 1)]);
    let module = Module::from_desc(&engine, desc, &Modes).unwrap();
    let mut first = Thread::new(&store).unwrap();
    let instance = Instance::new(&store, &module, &[], &mut first).unwrap();
    let truncate = instance.func(&store, "truncate").unwrap().unwrap();
    let divide = instance.func(&store, "divide").unwrap().unwrap();
    let tenth = [Val::F64(1.0_f64.to_bits()), Val::F64(10.0_f64.to_bits())];

    assert_eq!(first.call(divide, &tenth).unwrap(), [nearest]);
    first.call(truncate, &[]).unwrap();
    // The mode stayed on the thread's stack: the host thread that ran it has its own.
    assert_eq!(here(), nearest);
    assert_eq!(first.call(divide, &tenth).unwrap(), [cut]);
    // Another thread starts with the modes compiled code assumes, whoever ran before it.
    let mut second = Thread::new(&store).unwrap();
    assert_eq!(second.call(divide, &tenth).unwrap(), [nearest]);
    assert_eq!(first.call(divide, &tenth).unwrap(), [cut]);
    // And the thread takes its modes to whatever host thread runs it next.
    let (first, moved) = std::thread::spawn(move || {
        let quotient = first.call(divide, &tenth).unwrap();
        (first, quotient)
    })
    .join()
    .unwrap();
    assert_eq!(moved, [cut]);
    assert_eq!(here(), nearest);
    drop(first);
}

//! The atomic instructions on a memory that is not shared (`docs/wasm-engine.md` §3.4):
//! they are the host's atomic operations, so what several host threads do to one memory
//! with them adds up; an address that is not aligned is a trap; `wait` traps and `notify`
//! wakes nobody.
//!
//! What each instruction computes is tested from the threads proposal's own script
//! (`tests/spec/partial.rs`), and its bounds in `tests/bounds.rs`.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use wasmos_wasm_engine::{
    Config, Engine, Error, Func, Instance, Memory, Module, Store, Thread, TrapCode, Val,
};

/// The same functions over a memory indexed by `i32` and one indexed by `i64`.
fn module(index: &str) -> String {
    format!(
        r#"(module
  (memory (export "memory") {index} 1)
  ;; `rounds` atomic additions of one to the word at 8.
  (func (export "add") (param $rounds i32)
    (loop $next
      (drop (i32.atomic.rmw.add ({index}.const 8) (i32.const 1)))
      (br_if $next (local.tee $rounds (i32.sub (local.get $rounds) (i32.const 1))))))
  ;; `rounds` additions of one to the word at 24 that are not atomic, each made while
  ;; holding the lock at 16, which is taken with a compare-exchange and given back with
  ;; an atomic store.
  (func (export "locked") (param $rounds i32)
    (loop $next
      (loop $spin
        (br_if $spin (i32.atomic.rmw.cmpxchg ({index}.const 16) (i32.const 0) (i32.const 1))))
      (i64.store ({index}.const 24) (i64.add (i64.load ({index}.const 24)) (i64.const 1)))
      (i32.atomic.store ({index}.const 16) (i32.const 0))
      (br_if $next (local.tee $rounds (i32.sub (local.get $rounds) (i32.const 1))))))
  ;; A byte at a time: each thread sets one bit of the byte at 32 and clears it again.
  (func (export "bits") (param $bit i32) (param $rounds i32)
    (loop $next
      (drop (i32.atomic.rmw8.or_u ({index}.const 32) (local.get $bit)))
      (drop (i32.atomic.rmw8.xor_u ({index}.const 33) (local.get $bit)))
      (br_if $next (local.tee $rounds (i32.sub (local.get $rounds) (i32.const 1))))))

  (func (export "load") (param {index}) (result i64) (i64.atomic.load (local.get 0)))
  (func (export "load16") (param {index}) (result i32) (i32.atomic.load16_u offset=1 (local.get 0)))
  (func (export "cmpxchg16") (param {index} i64 i64) (result i64)
    (i64.atomic.rmw16.cmpxchg_u (local.get 0) (local.get 1) (local.get 2)))
  (func (export "fence") (result i32) (atomic.fence) (i32.const 1))
  (func (export "notify") (param {index}) (result i32)
    (memory.atomic.notify (local.get 0) (i32.const -1)))
  (func (export "wait32") (param {index}) (result i32)
    (memory.atomic.wait32 (local.get 0) (i32.const 0) (i64.const -1)))
  (func (export "wait64") (param {index}) (result i32)
    (memory.atomic.wait64 (local.get 0) (i64.const 0) (i64.const 0)))
)"#
    )
}

struct Fixture {
    wide: bool,
    store: Store,
    thread: Thread,
    instance: Instance,
}

impl Fixture {
    fn new(wide: bool) -> Self {
        let engine = Engine::new(&Config::default()).unwrap();
        let wat = module(if wide { "i64" } else { "i32" });
        let module = Module::new(&engine, &wat::parse_str(&wat).unwrap()).unwrap();
        let store = Store::new(&engine);
        let mut thread = Thread::new(&store).unwrap();
        let instance = Instance::new(&store, &module, &[], &mut thread).unwrap();
        Self { wide, store, thread, instance }
    }

    fn func(&self, name: &str) -> Func {
        self.instance.func(&self.store, name).unwrap().unwrap()
    }

    fn memory(&self) -> Memory {
        self.instance.memory(&self.store, "memory").unwrap().unwrap()
    }

    fn index(&self, index: u32) -> Val {
        if self.wide {
            Val::I64(i64::from(index))
        } else {
            Val::I32(index.cast_signed())
        }
    }

    fn at(&mut self, name: &str, index: u32) -> Result<Vec<Val>, Error> {
        let (func, index) = (self.func(name), self.index(index));
        self.thread.call(func, &[index])
    }

    fn word(&self, at: u64) -> u64 {
        let mut bytes = [0u8; 8];
        self.memory().read(&self.store, at, &mut bytes).unwrap();
        u64::from_le_bytes(bytes)
    }
}

fn both(test: impl Fn(Fixture)) {
    test(Fixture::new(false));
    test(Fixture::new(true));
}

const WORKERS: i32 = 8;
const ROUNDS: i32 = 50_000;

/// Eight host threads, each with a thread of the store, on one memory.
fn in_parallel(f: &Fixture, name: &str, args: impl Fn(i32) -> Vec<Val> + Sync) {
    let func = f.func(name);
    std::thread::scope(|scope| {
        for worker in 0..WORKERS {
            let (store, args) = (&f.store, &args);
            scope.spawn(move || {
                let mut thread = Thread::new(store).unwrap();
                thread.call(func, &args(worker)).unwrap();
            });
        }
    });
}

#[test]
fn additions_from_several_host_threads_add_up() {
    both(|f| {
        in_parallel(&f, "add", |_| vec![Val::I32(ROUNDS)]);
        assert_eq!(f.word(8), u64::try_from(WORKERS * ROUNDS).unwrap());
    });
}

#[test]
fn a_compare_exchange_is_a_lock() {
    both(|f| {
        in_parallel(&f, "locked", |_| vec![Val::I32(ROUNDS)]);
        assert_eq!(f.word(24), u64::try_from(WORKERS * ROUNDS).unwrap());
        assert_eq!(f.word(16), 0, "the lock was given back");
    });
}

/// An operation on a byte changes that byte atomically and no other: each thread's bit
/// ends set in one byte and, having been flipped an even number of times, clear in the
/// next.
#[test]
fn a_narrow_operation_is_atomic_and_stays_in_its_bytes() {
    both(|f| {
        f.memory().write(&f.store, 34, &[0xa5; 6]).unwrap();
        in_parallel(&f, "bits", |worker| vec![Val::I32(1 << worker), Val::I32(ROUNDS)]);
        assert_eq!(f.word(32).to_le_bytes(), [0xff, 0, 0xa5, 0xa5, 0xa5, 0xa5, 0xa5, 0xa5]);
    });
}

#[test]
fn a_narrow_compare_exchange_compares_what_is_in_memory() {
    both(|mut f| {
        f.memory().write(&f.store, 64, &0x1111_2222_3333_4444u64.to_le_bytes()).unwrap();
        let cmpxchg = f.func("cmpxchg16");
        let index = f.index(64);
        let mut call = |expected: i64, replacement: i64| {
            f.thread.call(cmpxchg, &[index, Val::I64(expected), Val::I64(replacement)]).unwrap()
        };
        // An expected value that differs above the 16 bits is compared by its 16 bits,
        // and what was there comes back extended with zeros.
        assert_eq!(call(0x7fff_ffff_ffff_4444, -1), vec![Val::I64(0x4444)]);
        assert_eq!(call(0x4444, 0), vec![Val::I64(0xffff)]);
        assert_eq!(f.word(64), 0x1111_2222_3333_ffff);
        assert_eq!(f.at("load", 64).unwrap(), vec![Val::I64(0x1111_2222_3333_ffffu64.cast_signed())]);
    });
}

#[test]
fn an_address_that_is_not_aligned_is_a_trap() {
    both(|mut f| {
        for index in [1, 2, 4, 7, 0xffff] {
            let trap = f.at("load", index).unwrap_err().as_trap().unwrap().clone();
            // It is found by a test, not by a fault, so it has no address.
            assert_eq!((trap.code(), trap.fault_address()), (TrapCode::UnalignedAtomic, None));
            assert_eq!(trap.to_string(), "unaligned atomic");
        }
        // The offset is part of the address: an odd index and an offset of one are even.
        assert_eq!(f.at("load16", 1).unwrap(), vec![Val::I32(0)]);
        let code = |result: Result<Vec<Val>, Error>| result.unwrap_err().as_trap().unwrap().code();
        assert_eq!(code(f.at("load16", 2)), TrapCode::UnalignedAtomic);
        // Alignment is looked at before the bounds are, as the specification has it.
        assert_eq!(code(f.at("load", 0x1_0001)), TrapCode::UnalignedAtomic);
        assert_eq!(code(f.at("load", 0x1_0000)), TrapCode::MemoryOutOfBounds);
        assert_eq!(code(f.at("load", 0xfffc)), TrapCode::UnalignedAtomic);
        assert_eq!(f.at("load", 0xfff8).unwrap(), vec![Val::I64(0)]);
    });
}

/// Nothing can wait on a memory that is not shared: a `wait` is a trap, and a `notify`
/// finds nobody. Both still look at their address first.
#[test]
fn wait_traps_and_notify_wakes_nobody() {
    both(|mut f| {
        assert_eq!(f.at("notify", 0).unwrap(), vec![Val::I32(0)]);
        assert_eq!(f.at("notify", 0xfffc).unwrap(), vec![Val::I32(0)]);
        let trap = |result: Result<Vec<Val>, Error>| result.unwrap_err().as_trap().unwrap().clone();
        for wait in ["wait32", "wait64"] {
            let unshared = trap(f.at(wait, 0));
            let expected = (TrapCode::ExpectedSharedMemory, None);
            assert_eq!((unshared.code(), unshared.fault_address()), expected);
            assert_eq!(unshared.to_string(), "expected shared memory");
            assert_eq!(trap(f.at(wait, 0x1_0000)).code(), TrapCode::MemoryOutOfBounds);
            assert_eq!(trap(f.at(wait, 2)).code(), TrapCode::UnalignedAtomic);
        }
        assert_eq!(trap(f.at("wait64", 4)).code(), TrapCode::UnalignedAtomic);
        assert_eq!(trap(f.at("wait32", 4)).code(), TrapCode::ExpectedSharedMemory);
        let outside = trap(f.at("notify", 0x1_0000));
        assert_eq!(outside.code(), TrapCode::MemoryOutOfBounds);
        assert_eq!(outside.fault_address(), Some(0x1_0000));
        assert_eq!(trap(f.at("notify", 2)).code(), TrapCode::UnalignedAtomic);
        let fence = f.func("fence");
        assert_eq!(f.thread.call(fence, &[]).unwrap(), vec![Val::I32(1)]);
    });
}

/// A memory declared `shared` is one the engine does not have yet.
#[test]
fn a_shared_memory_is_refused() {
    let engine = Engine::new(&Config::default()).unwrap();
    for wat in ["(module (memory 1 1 shared))", r#"(module (import "m" "m" (memory 1 1 shared)))"#] {
        let refused = Module::new(&engine, &wat::parse_str(wat).unwrap());
        assert!(matches!(refused, Err(Error::Compile(_))), "{wat}");
    }
}

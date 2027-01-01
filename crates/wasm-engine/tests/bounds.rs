//! An access outside a memory ends as a trap, whatever offset the module names
//! (`docs/wasm-engine.md` §3.4, §9.2).
//!
//! The address of every access is made by one function of the translator, which has two
//! forms: one that leaves an access past the memory's length to the guard, and one that
//! compares. Which it takes depends on the offset, the guard, and the type of the index.
//! This test goes along every edge of that choice: offsets and indices on both sides of
//! the memory's length, the guard, the reservation, 2^32 and 2^64, with every kind of
//! access and every size, for a memory indexed by `i32` and one indexed by `i64`, under
//! each layout a configuration can give. What has to come out is what the specification
//! says, which knows no guard and no reservation: a trap if `index + offset + size` is
//! past the memory's length, and the access otherwise. It runs on every host.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
#![allow(clippy::arithmetic_side_effects)]

use std::fmt::Write;

use wasmos_wasm_engine::{
    AddrType, Config, Engine, Error, Func, Instance, Module, Store, Thread, TrapCode, Val,
    PAGE_SIZE,
};

#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    Load,
    Store,
    SimdLoad,
    SimdStore,
    SimdLoadExtend,
    SimdLoadSplat,
    SimdLoadZero,
    SimdLoadLane,
    SimdStoreLane,
    AtomicLoad,
    AtomicStore,
    AtomicRmw,
    AtomicCmpxchg,
    Notify,
    Wait,
}

#[derive(Clone, Copy, Debug)]
struct Access {
    kind: Kind,
    size: u8,
    offset: u64,
}

impl Access {
    /// The body of a function that makes the access at the index it is given. A store
    /// writes ones; the others that write leave what was there.
    fn body(&self) -> String {
        let offset = self.offset;
        // `i64.load8_u`, `i64.store16`, `i64.atomic.rmw32.add_u`, ...
        let (bits, whole) = (u32::from(self.size) * 8, self.size == 8);
        let narrow = |op: &str| if whole { op.to_string() } else { format!("{op}{bits}") };
        let unsigned = if whole { "" } else { "_u" };
        let at = format!("offset={offset} (local.get 0)");
        match self.kind {
            Kind::Load => format!("(drop (i64.{}{unsigned} {at}))", narrow("load")),
            Kind::Store => format!("(i64.{} {at} (i64.const -1))", narrow("store")),
            Kind::SimdLoad => format!("(drop (v128.load {at}))"),
            Kind::SimdStore => format!("(v128.store {at} (v128.const i64x2 -1 -1))"),
            Kind::SimdLoadExtend => format!("(drop (v128.load8x8_u {at}))"),
            Kind::SimdLoadSplat => format!("(drop (v128.load{bits}_splat {at}))"),
            Kind::SimdLoadZero => format!("(drop (v128.load{bits}_zero {at}))"),
            Kind::SimdLoadLane => {
                format!("(drop (v128.load{bits}_lane offset={offset} 0 (local.get 0) (v128.const i64x2 0 0)))")
            }
            Kind::SimdStoreLane => {
                format!("(v128.store{bits}_lane offset={offset} 0 (local.get 0) (v128.const i64x2 -1 -1))")
            }
            Kind::AtomicLoad => format!("(drop (i64.atomic.{}{unsigned} {at}))", narrow("load")),
            Kind::AtomicStore => format!("(i64.atomic.{} {at} (i64.const -1))", narrow("store")),
            Kind::AtomicRmw => {
                format!("(drop (i64.atomic.{}.add{unsigned} {at} (i64.const 0)))", narrow("rmw"))
            }
            Kind::AtomicCmpxchg => format!(
                "(drop (i64.atomic.{}.cmpxchg{unsigned} {at} (i64.const 0) (i64.const 0)))",
                narrow("rmw")
            ),
            Kind::Notify => format!("(drop (memory.atomic.notify {at} (i32.const 1)))"),
            Kind::Wait if whole => {
                format!("(drop (memory.atomic.wait64 {at} (i64.const 0) (i64.const 0)))")
            }
            Kind::Wait => format!("(drop (memory.atomic.wait32 {at} (i32.const 0) (i64.const 0)))"),
        }
    }

    fn is_atomic(&self) -> bool {
        matches!(
            self.kind,
            Kind::AtomicLoad
                | Kind::AtomicStore
                | Kind::AtomicRmw
                | Kind::AtomicCmpxchg
                | Kind::Notify
                | Kind::Wait
        )
    }

    fn writes_ones(&self) -> bool {
        matches!(self.kind, Kind::Store | Kind::SimdStore | Kind::SimdStoreLane | Kind::AtomicStore)
    }

    /// What the specification says of the access at `index` in a memory of `length` bytes:
    /// `None` if it is made.
    fn trap(&self, index: u64, length: u64) -> Option<TrapCode> {
        let start = u128::from(index) + u128::from(self.offset);
        if self.is_atomic() && !start.is_multiple_of(u128::from(self.size)) {
            return Some(TrapCode::UnalignedAtomic);
        }
        if start + u128::from(self.size) > u128::from(length) {
            return Some(TrapCode::MemoryOutOfBounds);
        }
        (self.kind == Kind::Wait).then_some(TrapCode::ExpectedSharedMemory)
    }
}

/// Values within a vector of `edge`, on both sides, that 64 bits hold: aligned for every
/// size of access and for none.
fn around(edge: u128) -> impl Iterator<Item = u64> {
    [-16i128, -8, -4, -2, -1, 0, 1, 2, 4, 8, 16]
        .into_iter()
        .filter_map(move |step| u64::try_from(edge.cast_signed() + step).ok())
}

/// The values on both sides of every edge the translator or the memory knows.
fn edges(config: &Config, addr: AddrType) -> Vec<u64> {
    let reservation = match addr {
        AddrType::I32 => 1 << 32,
        AddrType::I64 => u128::from(config.memory64_reservation),
    };
    let guard = u128::from(config.memory_guard);
    let page = u128::from(PAGE_SIZE);
    let edges = [0, page, 2 * page, guard, reservation, reservation + guard, 1 << 32, 1 << 63, 1 << 64];
    let mut values: Vec<u64> = edges.into_iter().flat_map(around).collect();
    values.extend([0x1234, 1 << 31, 1 << 40, 1 << 48]);
    // An `i32` memory's index and offset are of 32 bits.
    if addr == AddrType::I32 {
        values.retain(|value| u32::try_from(*value).is_ok());
    }
    values.sort_unstable();
    values.dedup();
    values
}

struct Fixture {
    config: Config,
    addr: AddrType,
    store: Store,
    thread: Thread,
    instance: Instance,
    accesses: Vec<(Access, Func)>,
    /// What the memory has to hold.
    model: Vec<u8>,
}

impl Fixture {
    fn new(config: &Config, addr: AddrType) -> Self {
        let mut accesses = Vec::new();
        for offset in edges(config, addr) {
            for size in [1u8, 2, 4, 8] {
                for kind in [
                    Kind::Load,
                    Kind::Store,
                    Kind::AtomicLoad,
                    Kind::AtomicStore,
                    Kind::AtomicRmw,
                    Kind::AtomicCmpxchg,
                ] {
                    accesses.push(Access { kind, size, offset });
                }
            }
            accesses.push(Access { kind: Kind::SimdLoad, size: 16, offset });
            accesses.push(Access { kind: Kind::SimdStore, size: 16, offset });
            accesses.push(Access { kind: Kind::SimdLoadExtend, size: 8, offset });
            accesses.push(Access { kind: Kind::SimdLoadSplat, size: 4, offset });
            accesses.push(Access { kind: Kind::SimdLoadZero, size: 8, offset });
            accesses.push(Access { kind: Kind::SimdLoadLane, size: 2, offset });
            accesses.push(Access { kind: Kind::SimdStoreLane, size: 2, offset });
            accesses.push(Access { kind: Kind::Notify, size: 4, offset });
            accesses.push(Access { kind: Kind::Wait, size: 4, offset });
            accesses.push(Access { kind: Kind::Wait, size: 8, offset });
        }
        let index = match addr {
            AddrType::I32 => "i32",
            AddrType::I64 => "i64",
        };
        let mut wat = format!("(module (memory (export \"memory\") {index} 1 2)\n");
        for (number, access) in accesses.iter().enumerate() {
            writeln!(wat, "(func (export \"{number}\") (param {index}) {})", access.body()).unwrap();
        }
        wat.push(')');

        let engine = Engine::new(config).unwrap();
        let module = Module::new(&engine, &wat::parse_str(&wat).unwrap()).unwrap();
        let store = Store::new(&engine);
        let mut thread = Thread::new(&store).unwrap();
        let instance = Instance::new(&store, &module, &[], &mut thread).unwrap();
        let accesses = accesses
            .into_iter()
            .enumerate()
            .map(|(number, access)| {
                (access, instance.func(&store, &number.to_string()).unwrap().unwrap())
            })
            .collect();
        let model = vec![0; usize::try_from(PAGE_SIZE).unwrap()];
        Self { config: *config, addr, store, thread, instance, accesses, model }
    }

    /// Where the fault of an access that is left to the guard can be: the access is made
    /// at the index, or at the reservation if the index is past it. `None` for an access
    /// the translator compares, which is refused before it is made.
    fn fault(&self, access: &Access, index: u64) -> Option<std::ops::Range<u128>> {
        let end = u128::from(access.offset) + u128::from(access.size);
        if end > u128::from(self.config.memory_guard) {
            return None;
        }
        let index = match self.addr {
            AddrType::I32 => index,
            AddrType::I64 => index.min(self.config.memory64_reservation),
        };
        let start = u128::from(index) + u128::from(access.offset);
        Some(start..start + u128::from(access.size))
    }

    /// Every access at every index, against a memory of the length it has now.
    fn check(&mut self) -> usize {
        let length = u64::try_from(self.model.len()).unwrap();
        let indices = edges(&self.config, self.addr);
        let mut traps = 0;
        for (access, func) in &self.accesses {
            for index in &indices {
                let arg = match self.addr {
                    AddrType::I32 => Val::I32(u32::try_from(*index).unwrap().cast_signed()),
                    AddrType::I64 => Val::I64(index.cast_signed()),
                };
                let what = format!("{access:x?} at {index:#x} in {length:#x} bytes");
                let wanted = access.trap(*index, length);
                let trap = match self.thread.call(*func, &[arg]) {
                    Ok(_) => None,
                    Err(Error::Trap(trap)) => Some(trap),
                    Err(other) => panic!("{what}: {other}"),
                };
                assert_eq!(trap.as_ref().map(|trap| trap.code()), wanted, "{what}");
                traps += usize::from(trap.is_some());
                let address = trap.and_then(|trap| trap.fault_address());
                match (wanted, self.fault(access, *index)) {
                    (Some(TrapCode::MemoryOutOfBounds), Some(within)) => {
                        let address = address.unwrap_or_else(|| panic!("{what}: no address"));
                        assert!(within.contains(&u128::from(address)), "{what}: {address:#x}");
                    }
                    _ => assert_eq!(address, None, "{what}"),
                }
                if wanted.is_none() && access.writes_ones() {
                    let start = usize::try_from(index + access.offset).unwrap();
                    self.model[start..start + usize::from(access.size)].fill(0xff);
                }
            }
        }
        // A store that trapped wrote nothing, and one that did not wrote where it said.
        let memory = self.instance.memory(&self.store, "memory").unwrap().unwrap();
        let mut bytes = vec![0; self.model.len()];
        memory.read(&self.store, 0, &mut bytes).unwrap();
        assert!(bytes == self.model, "the memory is not what the stores made it");
        traps
    }

    fn run(config: &Config, addr: AddrType) {
        let mut f = Self::new(config, addr);
        let calls = f.accesses.len() * edges(config, addr).len();
        let traps = f.check();
        println!("{addr:?} with {config:x?}: {calls} calls, {traps} traps");
        // Most of these are outside one page, and some of every kind are inside.
        assert!(traps > calls / 2 && traps < calls, "{traps} traps of {calls} calls");
        // The bound is the memory's length now, not the one the module declared.
        let memory = f.instance.memory(&f.store, "memory").unwrap().unwrap();
        assert_eq!(memory.grow(&f.store, 1).unwrap(), Some(1));
        f.model.resize(f.model.len() * 2, 0);
        assert!(f.check() < traps);
    }
}

fn both(config: &Config) {
    Fixture::run(config, AddrType::I32);
    Fixture::run(config, AddrType::I64);
}

/// 4 GiB and a page of guard: an `i32` index is never compared, an `i64` one is clamped.
#[test]
fn with_the_default_layout() {
    both(&Config::default());
}

/// A page of guard: an offset past it is compared.
#[test]
fn with_a_small_guard() {
    both(&Config { memory_guard: PAGE_SIZE, ..Config::default() });
}

/// No guard at all: every access is compared.
#[test]
fn with_no_guard() {
    both(&Config { memory_guard: 0, ..Config::default() });
}

/// A reservation the memory fills, so that the clamp and the length meet.
#[test]
fn with_a_reservation_of_two_pages() {
    let small = Config { memory64_reservation: 2 * PAGE_SIZE, ..Config::default() };
    Fixture::run(&small, AddrType::I64);
    Fixture::run(&Config { memory_guard: PAGE_SIZE, ..small }, AddrType::I64);
    Fixture::run(&Config { memory_guard: 8, ..small }, AddrType::I64);
}

/// The largest reservation a test can ask every host for.
#[test]
fn with_a_large_reservation() {
    let large = Config { memory64_reservation: 1 << 36, ..Config::default() };
    Fixture::run(&large, AddrType::I64);
}

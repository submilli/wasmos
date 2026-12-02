//! M3-03: every class of instruction that touches linear memory, run against pages the host
//! cannot touch (`docs/arch.md` §6.2, §15).
//!
//! The engine has the settings of `Host` that decide how memory instructions are compiled and
//! run, so the memory is a `hostmem` reservation, as for a process. Access is then removed from
//! single pages behind the engine's back, which is what enforced protection (M3-04) will do. Each instruction must end in a `MemoryOutOfBounds` trap
//! or succeed, according to the page it touches, and the `Store` must stay usable.
//!
//! A failure of the fork changes these tests are for does not show as a failed assertion: the
//! fault is taken in host code, or at an instruction the engine does not know can trap, and
//! the test process dies of it.

#![allow(clippy::panic, clippy::arithmetic_side_effects)]

use std::sync::Arc;

use wasmos_hostmem::{Access, HostMemoryCreator, Reservation};
use wasmtime::{Config, Engine, Extern, Instance, Memory, MemoryCreator, Module, Store, Trap, Val};

#[path = "protected_pages/bulk.rs"]
mod bulk;
#[path = "protected_pages/encode.rs"]
mod encode;
#[path = "protected_pages/ops.rs"]
mod ops;

use encode::{T_ADDR, TestModule, local, section, vector};
use ops::{DATA_LEN, DROP, Effect, Ty, konst, single_address_ops};

/// An engine set up as `Host::build` sets up its own, as far as memory is concerned: every
/// memory comes from `creator`, never moves, and is compiled with epoch checks.
fn engine(creator: &Arc<HostMemoryCreator>) -> Engine {
    let mut cfg = Config::new();
    cfg.wasm_memory64(true);
    cfg.wasm_bulk_memory(true);
    cfg.wasm_simd(true);
    cfg.wasm_threads(true);
    cfg.wasm_function_references(true);
    cfg.wasm_gc(true);
    cfg.epoch_interruption(true);
    cfg.memory_reservation(1 << 30);
    cfg.memory_may_move(false);
    cfg.with_host_memory(Arc::clone(creator) as Arc<dyn MemoryCreator>);
    cfg.gc_heap_reservation(64 << 20);
    cfg.gc_heap_may_move(false);
    Engine::new(&cfg).unwrap_or_else(|e| panic!("engine: {e:?}"))
}

pub(crate) const PAGE: u64 = 65_536;
/// Pages of the test memory. Pages 2, 4 and 6 lose access, their neighbours keep it, and
/// pages 8 and up are scratch space.
pub(crate) const PAGES: u64 = 16;
pub(crate) const SCRATCH: u64 = 8 * PAGE;

/// What the host may do with a page, and the address of the page that is in that state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    ReadWrite,
    /// Committed, no access: `PROT_NONE`.
    NoAccess,
    ReadOnly,
    /// Decommitted: a hole in the middle of the memory.
    Reserved,
}

impl Kind {
    pub(crate) const ALL: [Self; 4] = [Self::ReadWrite, Self::NoAccess, Self::ReadOnly, Self::Reserved];
    pub(crate) const PROTECTED: [Self; 3] = [Self::NoAccess, Self::ReadOnly, Self::Reserved];

    pub(crate) const fn addr(self) -> u64 {
        match self {
            Self::ReadWrite => PAGE,
            Self::NoAccess => 2 * PAGE,
            Self::ReadOnly => 4 * PAGE,
            Self::Reserved => 6 * PAGE,
        }
    }

    const fn readable(self) -> bool {
        matches!(self, Self::ReadWrite | Self::ReadOnly)
    }

    const fn writable(self) -> bool {
        matches!(self, Self::ReadWrite)
    }
}

/// A `Store` with one memory laid out as [`Kind::addr`] describes.
pub(crate) struct Space {
    pub(crate) store: Store<()>,
    pub(crate) memory: Memory,
    _reservation: Arc<Reservation>,
    engine: Engine,
}

impl Space {
    pub(crate) fn new() -> Self {
        let creator = Arc::new(HostMemoryCreator::new());
        let engine = engine(&creator);
        let mut store = Store::new(&engine, ());
        store.set_epoch_deadline(1 << 40);
        // The memory belongs to an instance of its own and is imported by the modules under
        // test, which is how the modules of a process see theirs.
        let mut owner = b"\0asm\x01\0\0\0".to_vec();
        section(&mut owner, 5, &vector(&[vec![0x04, u8::try_from(PAGES).unwrap_or(0)]]));
        section(&mut owner, 7, &vector(&[[&[6][..], b"memory", &[0x02, 0]].concat()]));
        let memory = Module::new(&engine, &owner)
            .and_then(|module| Instance::new(&mut store, &module, &[]))
            .unwrap_or_else(|e| panic!("memory: {e:?}"))
            .get_memory(&mut store, "memory")
            .unwrap_or_else(|| panic!("the owner exports no memory"));
        let reservation = creator
            .registry()
            .lookup(memory.data_ptr(&store))
            .unwrap_or_else(|| panic!("the memory is not a hostmem reservation"));
        let page = usize::try_from(PAGE).unwrap_or(usize::MAX);
        let at = |kind: Kind| usize::try_from(kind.addr()).unwrap_or(usize::MAX);
        let fail = |e| panic!("protect: {e}");
        reservation.protect(at(Kind::NoAccess), page, Access::None).unwrap_or_else(fail);
        reservation.protect(at(Kind::ReadOnly), page, Access::Read).unwrap_or_else(fail);
        reservation.decommit(at(Kind::Reserved), page).unwrap_or_else(fail);
        Self { store, memory, _reservation: reservation, engine }
    }

    /// Compiles `wasm` on the engine directly, without the loader's checks, and instantiates
    /// it with the memory as its only import.
    pub(crate) fn try_load(&mut self, wasm: &[u8]) -> wasmtime::Result<Instance> {
        let module = Module::new(&self.engine, wasm)?;
        Instance::new(&mut self.store, &module, &[Extern::Memory(self.memory)])
    }

    pub(crate) fn load(&mut self, wasm: &[u8]) -> Instance {
        self.try_load(wasm).unwrap_or_else(|e| panic!("instantiate: {e:?}"))
    }

    /// Calls the export `name` with `i64` arguments and returns its `i64` result, if any.
    pub(crate) fn call(
        &mut self,
        instance: Instance,
        name: &str,
        args: &[u64],
    ) -> wasmtime::Result<Option<u64>> {
        let func = instance
            .get_func(&mut self.store, name)
            .unwrap_or_else(|| panic!("no export `{name}`"));
        let args: Vec<Val> = args.iter().map(|&a| Val::I64(a.cast_signed())).collect();
        let mut results = vec![Val::I64(0); func.ty(&self.store).results().len()];
        func.call(&mut self.store, &args, &mut results)?;
        Ok(results.first().and_then(Val::i64).map(i64::cast_unsigned))
    }

    /// Calls `name` and requires it to succeed.
    pub(crate) fn ok(&mut self, instance: Instance, name: &str, args: &[u64]) -> u64 {
        match self.call(instance, name, args) {
            Ok(value) => value.unwrap_or(0),
            Err(e) => panic!("{name}{args:x?} must succeed: {e:?}"),
        }
    }
}

/// What a call did, reduced to what the tests compare.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Done,
    Trapped(Trap),
}

pub(crate) const FAULT: Outcome = Outcome::Trapped(Trap::MemoryOutOfBounds);

pub(crate) fn outcome<T>(result: &wasmtime::Result<T>) -> Outcome {
    match result {
        Ok(_) => Outcome::Done,
        Err(e) => match e.downcast_ref::<Trap>() {
            Some(&trap) => Outcome::Trapped(trap),
            None => panic!("not a trap: {e:?}"),
        },
    }
}

#[test]
fn every_memory_instruction_traps_on_a_protected_page_and_the_store_stays_usable() {
    let ops = single_address_ops();
    let mut module = TestModule::default().with_peek_and_poke();
    module.passive_data.push(vec![0x77; DATA_LEN as usize]);
    for (name, body, _) in &ops {
        module.func(T_ADDR, name.clone(), body.clone());
    }
    let mut space = Space::new();
    let instance = space.load(&module.encode());

    let mut wrong = Vec::new();
    for (name, _, effect) in &ops {
        for kind in Kind::ALL {
            let expected = match effect {
                Effect::Read if kind.readable() => Outcome::Done,
                Effect::Write if kind.writable() => Outcome::Done,
                Effect::Read | Effect::Write => FAULT,
                Effect::NoTouch => Outcome::Done,
                Effect::Traps(trap) => Outcome::Trapped(*trap),
            };
            let got = outcome(&space.call(instance, name, &[kind.addr()]));
            if got != expected {
                wrong.push(format!("{name} on a {kind:?} page: {got:?}, expected {expected:?}"));
            }
            // The store still runs code, and still reaches the memory.
            space.ok(instance, "poke", &[SCRATCH + 4096, 7]);
            assert_eq!(space.ok(instance, "peek", &[SCRATCH + 4096]), 7, "after {name}");
        }
    }
    assert!(wrong.is_empty(), "{} of {} instructions:\n{}", wrong.len(), ops.len(), wrong.join("\n"));
    assert!(ops.len() > 140, "the table lost instructions: {}", ops.len());
    // Nothing reached the read-only page: it still holds the zeros it was committed with.
    assert_eq!(space.ok(instance, "peek", &[Kind::ReadOnly.addr()]), 0);
    assert_eq!(space.ok(instance, "peek", &[Kind::ReadOnly.addr() + PAGE - 8]), 0);
}

#[test]
fn an_access_that_straddles_into_or_out_of_a_protected_page_traps() {
    let mut module = TestModule::default().with_peek_and_poke();
    let v128 = konst(Ty::V128, false);
    module.func(T_ADDR, "i64.load", [&local(0)[..], &[0x29, 0, 0, DROP]].concat());
    module.func(T_ADDR, "i64.store", [&local(0)[..], &konst(Ty::I64, false), &[0x37, 0, 0]].concat());
    module.func(T_ADDR, "v128.load", [&local(0)[..], &[0xfd, 0x00, 0, 0, DROP]].concat());
    module.func(T_ADDR, "v128.store", [&local(0)[..], &v128, &[0xfd, 0x0b, 0, 0]].concat());
    let mut space = Space::new();
    let instance = space.load(&module.encode());

    for kind in Kind::PROTECTED {
        let (start, end) = (kind.addr(), kind.addr() + PAGE);
        for (name, width) in [("i64.load", 8), ("i64.store", 8), ("v128.load", 16), ("v128.store", 16)] {
            let reads = name.ends_with("load");
            let inside = if reads && kind == Kind::ReadOnly { Outcome::Done } else { FAULT };
            for inside_bytes in 1..width {
                // The first `width - inside_bytes` bytes lie in the page before, then the last
                // `inside_bytes` bytes of the access lie in the page after.
                let into = start - (width - inside_bytes);
                let out_of = end - inside_bytes;
                for addr in [into, out_of] {
                    let got = outcome(&space.call(instance, name, &[addr]));
                    assert_eq!(got, inside, "{name} at {addr:#x} ({kind:?} page)");
                }
            }
            // Flush against the page on either side is an ordinary access.
            for addr in [start - width, end] {
                assert_eq!(outcome(&space.call(instance, name, &[addr])), Outcome::Done, "{name} at {addr:#x}");
            }
        }
    }
}

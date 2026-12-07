//! `HostMemoryCreator` behind a real engine (`docs/arch-plan.md` M3-02).
//!
//! `host_created_memories_come_from_the_creator` fails against an unpatched Wasmtime, which
//! ignores the configured creator for `Memory::new` (`docs/arch.md` §15).

#![allow(clippy::panic, clippy::arithmetic_side_effects)]

use std::sync::Arc;

use wasmos_hostmem::{Access, HostMemoryCreator, PageState};
use wasmtime::{Config, Engine, Memory, MemoryType, Store};

const PAGE: usize = 65_536;
const RESERVATION: usize = 64 * PAGE;
const GUARD: usize = 4 * PAGE;

fn engine(creator: &Arc<HostMemoryCreator>) -> Engine {
    let mut cfg = Config::new();
    cfg.wasm_memory64(true);
    cfg.memory_reservation(RESERVATION as u64);
    cfg.memory_guard_size(GUARD as u64);
    cfg.memory_may_move(false);
    cfg.with_host_memory(Arc::clone(creator) as Arc<dyn wasmtime::MemoryCreator>);
    Engine::new(&cfg).unwrap_or_else(|e| panic!("engine: {e}"))
}

fn memory(store: &mut Store<()>, pages: u64) -> Memory {
    Memory::new(&mut *store, MemoryType::new64(pages, None))
        .unwrap_or_else(|e| panic!("Memory::new: {e}"))
}

#[test]
fn host_created_memories_come_from_the_creator() {
    let creator = Arc::new(HostMemoryCreator::new());
    let engine = engine(&creator);
    let mut store = Store::new(&engine, ());
    let mem = memory(&mut store, 2);

    let reservation = creator
        .registry()
        .lookup(mem.data_ptr(&store))
        .unwrap_or_else(|| panic!("Memory::new did not go through the configured memory creator"));
    assert_eq!(reservation.size(), RESERVATION);
    assert_eq!(reservation.page_size(), PAGE);
    assert_eq!(reservation.guard_after(), GUARD);
    assert_eq!(reservation.guard_before(), GUARD);
    assert_eq!(reservation.committed_bytes(), 2 * PAGE);
    assert_eq!(mem.data_size(&store), 2 * PAGE);
    assert_eq!(reservation.is_zero(0, 2 * PAGE).ok(), Some(true));
    assert_eq!(creator.registry().live_count(), 1);
    assert_eq!(creator.registry().reserved_bytes(), RESERVATION as u64);
}

#[test]
fn growing_commits_zeroed_pages_and_keeps_the_base() {
    let creator = Arc::new(HostMemoryCreator::new());
    let engine = engine(&creator);
    let mut store = Store::new(&engine, ());
    let mem = memory(&mut store, 1);
    let base = mem.data_ptr(&store);
    let reservation = creator
        .registry()
        .lookup(base)
        .unwrap_or_else(|| panic!("memory is not a reservation"));

    reservation
        .write_from(PAGE - 4, &[1, 2, 3, 4])
        .unwrap_or_else(|e| panic!("write: {e}"));
    assert_eq!(mem.grow(&mut store, 3).ok(), Some(1));
    assert_eq!(mem.data_ptr(&store), base, "a reservation never moves");
    assert_eq!(mem.data_size(&store), 4 * PAGE);
    assert_eq!(reservation.committed_bytes(), 4 * PAGE);
    let mut kept_bytes = [0_u8; 4];
    reservation
        .read_into(PAGE - 4, &mut kept_bytes)
        .unwrap_or_else(|e| panic!("read: {e}"));
    assert_eq!(kept_bytes, [1, 2, 3, 4]);
    assert_eq!(reservation.is_zero(PAGE, 3 * PAGE).ok(), Some(true));
    reservation
        .write_from(4 * PAGE - 1, &[9])
        .unwrap_or_else(|e| panic!("write to the last byte: {e}"));

    for (offset, expected) in [
        (0, PageState::Committed(Access::ReadWrite)),
        (4 * PAGE - 1, PageState::Committed(Access::ReadWrite)),
        (4 * PAGE, PageState::Reserved),
        (RESERVATION - 1, PageState::Reserved),
    ] {
        assert_eq!(reservation.page_state(offset).ok(), Some(expected), "offset {offset:#x}");
    }
    assert!(reservation.check_access(0, 4 * PAGE, Access::ReadWrite).is_ok());
    assert!(reservation.check_access(0, 4 * PAGE + 1, Access::Read).is_err());
}

#[test]
fn growth_stops_at_the_reservation() {
    let creator = Arc::new(HostMemoryCreator::new());
    let engine = engine(&creator);
    let mut store = Store::new(&engine, ());
    let pages = (RESERVATION / PAGE) as u64;
    let mem = memory(&mut store, pages - 1);
    assert!(mem.grow(&mut store, 2).is_err());
    assert_eq!(mem.size(&store), pages - 1);
    assert_eq!(mem.grow(&mut store, 1).ok(), Some(pages - 1));
    assert!(mem.grow(&mut store, 1).is_err());
    assert_eq!(creator.registry().committed_bytes(), RESERVATION as u64);
    // A minimum above the reservation is refused outright for an immovable memory.
    assert!(Memory::new(&mut store, MemoryType::new64(pages + 1, None)).is_err());
    assert_eq!(creator.registry().live_count(), 1);
}

#[test]
fn dropping_the_store_releases_every_reservation() {
    let creator = Arc::new(HostMemoryCreator::new());
    let engine = engine(&creator);
    let kept = {
        let mut store = Store::new(&engine, ());
        let a = memory(&mut store, 1);
        let b = memory(&mut store, 3);
        assert_ne!(a.data_ptr(&store), b.data_ptr(&store));
        assert_eq!(creator.registry().live_count(), 2);
        assert_eq!(creator.registry().committed_bytes(), 4 * PAGE as u64);
        creator.registry().lookup(a.data_ptr(&store))
    };
    assert_eq!(creator.registry().live_count(), 0);
    assert_eq!(creator.registry().reserved_bytes(), 0);
    // A handle taken from the registry keeps its mapping usable after the engine let go.
    let kept = kept.unwrap_or_else(|| panic!("memory is not a reservation"));
    assert_eq!(kept.committed_bytes(), PAGE);
    assert!(kept.check_access(0, PAGE, Access::ReadWrite).is_ok());
    assert!(creator.registry().lookup(kept.as_ptr()).is_none());
}

#[test]
fn stores_on_other_threads_get_their_own_reservations() {
    let creator = Arc::new(HostMemoryCreator::new());
    let engine = engine(&creator);
    let handles: Vec<_> = (0..8_u8)
        .map(|i| {
            let engine = engine.clone();
            let creator = Arc::clone(&creator);
            std::thread::spawn(move || {
                let mut store = Store::new(&engine, ());
                let mem = memory(&mut store, 1);
                let reservation = creator
                    .registry()
                    .lookup(mem.data_ptr(&store))
                    .unwrap_or_else(|| panic!("memory is not a reservation"));
                reservation
                    .write_from(0, &[i])
                    .unwrap_or_else(|e| panic!("write: {e}"));
                assert_eq!(mem.grow(&mut store, 1).ok(), Some(1));
                let mut first = [0_u8; 1];
                reservation
                    .read_into(0, &mut first)
                    .unwrap_or_else(|e| panic!("read: {e}"));
                assert_eq!(first, [i]);
            })
        })
        .collect();
    for handle in handles {
        handle.join().unwrap_or_else(|_| panic!("store thread panicked"));
    }
    assert_eq!(creator.registry().live_count(), 0);
}

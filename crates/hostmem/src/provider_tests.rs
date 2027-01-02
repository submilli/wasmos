//! Unit tests for [`super::HostMemoryProvider`] and the memories it makes.

#![allow(clippy::panic, clippy::arithmetic_side_effects)]

use super::*;
use crate::access::PageState;
use crate::sys::probe::host_access;
use std::ptr::NonNull;

const PAGE: usize = 65_536;

fn layout(reservation: usize, guard: usize) -> MemoryLayout {
    MemoryLayout { reservation: reservation as u64, guard: guard as u64 }
}

fn create(c: &HostMemoryProvider, min: usize, reservation: usize, guard: usize) -> ReservedMemory {
    c.create(min as u64, layout(reservation, guard)).unwrap_or_else(|e| panic!("create: {e}"))
}

fn host_at(mem: &ReservedMemory, offset: isize) -> Access {
    let ptr = NonNull::new(mem.reservation.as_ptr().wrapping_offset(offset))
        .unwrap_or_else(|| panic!("null memory pointer"));
    host_access(ptr)
}

#[test]
fn a_new_memory_commits_its_minimum_and_reserves_the_rest_with_a_guard_after_it() {
    let c = HostMemoryProvider::new();
    let mem = create(&c, 2 * PAGE, 8 * PAGE, PAGE);
    assert_eq!(mem.byte_size(), 2 * PAGE as u64);
    assert_eq!(LinearMemory::reservation(&mem), 8 * PAGE as u64);
    assert_eq!(mem.guard(), PAGE as u64);
    assert_eq!(mem.base(), mem.reservation.base_addr());
    let r = &mem.reservation;
    assert_eq!((r.page_size(), r.guard_before(), r.guard_after()), (PAGE, 0, PAGE));
    assert_eq!(r.committed_bytes(), 2 * PAGE);
    assert_eq!(host_at(&mem, 0), Access::ReadWrite);
    assert_eq!(host_at(&mem, 2 * PAGE as isize - 1), Access::ReadWrite);
    assert_eq!(host_at(&mem, 2 * PAGE as isize), Access::None);
    assert_eq!(host_at(&mem, 8 * PAGE as isize), Access::None);
    assert!(c.registry().lookup(r.as_ptr()).is_some_and(|got| Arc::ptr_eq(&got, r)));
    assert!(c.reservations().first().is_some_and(|got| Arc::ptr_eq(got, r)));
    assert_eq!(c.registry().live_count(), 1);
    drop(mem);
    assert_eq!(c.registry().live_count(), 0);
    assert!(c.reservations().is_empty());
}

#[test]
fn a_provider_can_keep_address_space_before_its_memories() {
    let c = HostMemoryProvider::kernel_managed().with_guard_before(1);
    let mem = create(&c, PAGE, 4 * PAGE, PAGE);
    let host_page = host_page_size();
    assert_eq!(mem.reservation.guard_before(), host_page);
    assert_eq!(host_at(&mem, -1), Access::None);
    // The page before the memory is the one a safepoint is armed on.
    mem.reservation.set_safepoint(false).unwrap_or_else(|e| panic!("disarm: {e}"));
    assert_eq!(host_at(&mem, -1), Access::Read);
    mem.reservation.set_safepoint(true).unwrap_or_else(|e| panic!("arm: {e}"));
    assert_eq!(host_at(&mem, -1), Access::None);
    assert!(create(&HostMemoryProvider::new(), PAGE, 4 * PAGE, PAGE).reservation.set_safepoint(true).is_err());
}

#[test]
fn an_empty_memory_commits_nothing() {
    let c = HostMemoryProvider::new();
    let mem = create(&c, 0, 4 * PAGE, 0);
    assert_eq!(mem.byte_size(), 0);
    assert_eq!(mem.reservation.committed_bytes(), 0);
    assert_eq!(host_at(&mem, 0), Access::None);
    assert!(mem.grow_to(PAGE as u64));
    assert_eq!(host_at(&mem, 0), Access::ReadWrite);
}

#[test]
fn create_refuses_what_it_cannot_represent() {
    let c = HostMemoryProvider::new();
    for (min, reservation, guard) in [
        (2 * PAGE as u64, PAGE as u64, 0),
        (0, PAGE as u64 + 1, 0),
        (0, 0, 0),
        (u64::MAX, u64::MAX, 0),
        (0, PAGE as u64, u64::MAX),
    ] {
        assert!(
            matches!(c.create(min, MemoryLayout { reservation, guard }), Err(HostMemError::InvalidSpec(_))),
            "({min:#x}, {reservation:#x}, {guard:#x})"
        );
    }
    assert_eq!(c.registry().live_count(), 0);
    assert!(c.reservations().is_empty());
}

#[test]
fn grow_commits_up_to_the_new_size_and_checks_both_bounds() {
    let c = HostMemoryProvider::new();
    let mem = create(&c, PAGE, 4 * PAGE, PAGE);
    assert!(mem.grow_to(3 * PAGE as u64));
    assert_eq!(mem.byte_size(), 3 * PAGE as u64);
    assert_eq!(mem.reservation.committed_bytes(), 3 * PAGE);
    assert_eq!(host_at(&mem, 3 * PAGE as isize - 1), Access::ReadWrite);
    assert_eq!(host_at(&mem, 3 * PAGE as isize), Access::None);
    // Growing to the current size is a no-op.
    assert!(mem.grow_to(3 * PAGE as u64));
    for bad in [0, PAGE as u64, 3 * PAGE as u64 - 1, 4 * PAGE as u64 + 1, 5 * PAGE as u64, u64::MAX] {
        assert!(!mem.grow_to(bad), "grow to {bad:#x} must be refused");
        assert_eq!(mem.byte_size(), 3 * PAGE as u64);
        assert_eq!(mem.reservation.committed_bytes(), 3 * PAGE);
    }
    assert!(mem.grow_to(4 * PAGE as u64));
    assert_eq!(host_at(&mem, 4 * PAGE as isize - 1), Access::ReadWrite);
    assert_eq!(host_at(&mem, 4 * PAGE as isize), Access::None);
}

#[test]
fn the_engines_accesses_are_the_permission_tables_answer() {
    let c = HostMemoryProvider::new();
    let mem = create(&c, 4 * PAGE, 8 * PAGE, PAGE);
    let r = &mem.reservation;
    // Page 0 read-write, 1 read-only, 2 no access, 3 read-write, 4 and up reserved.
    r.protect(PAGE, PAGE, Access::Read).unwrap_or_else(|e| panic!("protect: {e}"));
    r.protect(2 * PAGE, PAGE, Access::None).unwrap_or_else(|e| panic!("protect: {e}"));
    for (offset, len, read, write) in [
        (0, PAGE, true, true),
        (PAGE - 1, 1, true, true),
        (PAGE, 1, true, false),
        (PAGE - 1, 2, true, false),
        (0, 2 * PAGE, true, false),
        (2 * PAGE - 1, 1, true, false),
        (2 * PAGE - 1, 2, false, false),
        (2 * PAGE, 1, false, false),
        (3 * PAGE - 1, 2, false, false),
        (3 * PAGE, PAGE, true, true),
        (0, 4 * PAGE, false, false),
        // Above the committed extent, at the end of the reservation, and past it.
        (4 * PAGE - 1, 2, false, false),
        (4 * PAGE, 1, false, false),
        (8 * PAGE - 1, 1, false, false),
        (8 * PAGE, 1, false, false),
    ] {
        let mut bytes = vec![0_u8; len];
        assert_eq!(mem.read(offset as u64, &mut bytes), read, "read ({offset:#x}, {len:#x})");
        assert_eq!(mem.write(offset as u64, &bytes), write, "write ({offset:#x}, {len:#x})");
        assert_eq!(mem.fill(offset as u64, 0, len as u64), write, "fill ({offset:#x}, {len:#x})");
        // Page 3 is the one range a copy can be written to.
        if len <= PAGE {
            assert_eq!(mem.copy_within(3 * PAGE as u64, offset as u64, len as u64), read, "copy from ({offset:#x}, {len:#x})");
        }
        assert_eq!(mem.copy_within(offset as u64, 0, len as u64), write, "copy to ({offset:#x}, {len:#x})");
    }
    for (offset, len) in [(3 * PAGE as u64, u64::MAX), (u64::MAX, 2)] {
        assert!(!mem.fill(offset, 0, len));
        assert!(!mem.copy_within(3 * PAGE as u64, offset, len));
        assert!(!mem.copy_within(offset, 0, len));
    }
    assert!(!mem.read(u64::MAX, &mut [0; 2]));
    assert!(!mem.write(u64::MAX, &[0; 2]));
    // Restoring access is seen at once.
    r.protect(PAGE, 2 * PAGE, Access::ReadWrite).unwrap_or_else(|e| panic!("protect: {e}"));
    assert!(mem.fill(0, 0, 4 * PAGE as u64));
}

#[test]
fn fill_and_copy_go_through_the_memory_in_pieces_and_keep_an_overlap() {
    let c = HostMemoryProvider::new();
    let mem = create(&c, 4 * PAGE, 4 * PAGE, PAGE);
    let len = 2 * PAGE + 77;
    let pattern: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
    assert!(mem.fill(3, 0xAB, len as u64));
    let mut seen = vec![0_u8; len + 2];
    assert!(mem.read(2, &mut seen));
    assert_eq!(seen.first(), Some(&0));
    assert_eq!(seen.last(), Some(&0));
    assert!(seen.iter().skip(1).take(len).all(|&b| b == 0xAB));
    // Forward and backward overlapping moves, each longer than one piece.
    for (src, dst) in [(100_usize, 40_usize), (40, 100), (0, PAGE), (PAGE, 0), (7, 7)] {
        assert!(mem.write(src as u64, &pattern));
        assert!(mem.copy_within(dst as u64, src as u64, len as u64));
        let mut moved = vec![0_u8; len];
        assert!(mem.read(dst as u64, &mut moved));
        assert!(moved == pattern, "copy {src:#x} -> {dst:#x}");
    }
    assert!(mem.copy_within(0, 0, 0));
    assert!(mem.fill(4 * PAGE as u64, 1, 0), "an empty range at the end needs no access");
}

#[test]
fn a_kernel_managed_memory_commits_nothing_at_creation_or_on_growth() {
    let c = HostMemoryProvider::kernel_managed();
    let mem = create(&c, 2 * PAGE, 8 * PAGE, PAGE);
    assert_eq!(mem.byte_size(), 2 * PAGE as u64);
    assert_eq!(LinearMemory::reservation(&mem), 8 * PAGE as u64);
    assert_eq!(mem.reservation.committed_bytes(), 0);
    for offset in [0, PAGE as isize, 2 * PAGE as isize - 1] {
        assert_eq!(host_at(&mem, offset), Access::None);
    }
    assert!(!mem.read(0, &mut [0]));
    assert!(mem.write(0, &[]), "an empty range needs no access");
    assert!(mem.grow_to(4 * PAGE as u64));
    assert_eq!(mem.byte_size(), 4 * PAGE as u64);
    assert_eq!(mem.reservation.committed_bytes(), 0);
    assert_eq!(host_at(&mem, 3 * PAGE as isize), Access::None);
    // Size and capacity are still checked.
    for bad in [PAGE as u64, 8 * PAGE as u64 + 1, u64::MAX] {
        assert!(!mem.grow_to(bad));
    }
    assert!(c.registry().lookup(mem.reservation.as_ptr()).is_some());
}

#[test]
fn a_kernel_managed_provider_can_share_a_registry() {
    let registry = Arc::new(ReservationRegistry::new());
    let (a, b) = (
        HostMemoryProvider::kernel_managed_in(Arc::clone(&registry)),
        HostMemoryProvider::kernel_managed_in(Arc::clone(&registry)),
    );
    let (first, second) = (create(&a, PAGE, 2 * PAGE, 0), create(&b, PAGE, 2 * PAGE, 0));
    assert_eq!(registry.live_count(), 2);
    // Each provider knows only what it made.
    assert!(a.reservations().iter().all(|r| Arc::ptr_eq(r, &first.reservation)));
    assert!(b.reservations().iter().all(|r| Arc::ptr_eq(r, &second.reservation)));
    assert_eq!((a.reservations().len(), b.reservations().len()), (1, 1));
    drop((first, second));
    assert_eq!(registry.live_count(), 0);
}

#[test]
fn the_owner_of_a_kernel_managed_memory_decides_what_is_accessible() {
    let c = HostMemoryProvider::kernel_managed();
    let mem = create(&c, 4 * PAGE, 8 * PAGE, PAGE);
    let r = Arc::clone(mem.reservation());
    // Page 0 stays unmapped, page 1 is read-write, page 2 read-only.
    r.commit(PAGE, PAGE, Access::ReadWrite).unwrap_or_else(|e| panic!("commit: {e}"));
    r.commit(2 * PAGE, PAGE, Access::Read).unwrap_or_else(|e| panic!("commit: {e}"));
    assert_eq!(host_at(&mem, 0), Access::None);
    assert_eq!(host_at(&mem, PAGE as isize), Access::ReadWrite);
    assert_eq!(host_at(&mem, 2 * PAGE as isize), Access::Read);
    assert!(!mem.read(0, &mut [0]));
    assert!(mem.fill(PAGE as u64, 7, PAGE as u64));
    assert!(mem.read(PAGE as u64, &mut vec![0; 2 * PAGE]));
    assert!(!mem.fill(PAGE as u64, 7, 2 * PAGE as u64));
    // Growing leaves the owner's pages alone, and the owner may commit above the old size
    // before or after the engine raises it.
    r.commit(5 * PAGE, PAGE, Access::ReadWrite).unwrap_or_else(|e| panic!("commit: {e}"));
    assert!(mem.grow_to(6 * PAGE as u64));
    assert_eq!(r.committed_bytes(), 3 * PAGE);
    assert_eq!(host_at(&mem, 4 * PAGE as isize), Access::None);
    assert_eq!(host_at(&mem, 5 * PAGE as isize), Access::ReadWrite);
    r.decommit(PAGE, PAGE).unwrap_or_else(|e| panic!("decommit: {e}"));
    assert_eq!(host_at(&mem, PAGE as isize), Access::None);
    assert!(!mem.read(PAGE as u64, &mut [0]));
    assert_eq!(r.page_state(PAGE).ok(), Some(PageState::Reserved));
}

fn pooled(pool: &Arc<ReservationPool>) -> HostMemoryProvider {
    HostMemoryProvider::kernel_managed().with_guard_before(PAGE).with_pool(Arc::clone(pool))
}

#[test]
fn providers_that_share_a_pool_reuse_each_others_memories_clean() {
    let pool = ReservationPool::new(4);
    let (first, second) = (pooled(&pool), pooled(&pool));
    let mem = create(&first, 2 * PAGE, 8 * PAGE, PAGE);
    let base = mem.base();
    mem.reservation.commit(PAGE, PAGE, Access::ReadWrite).unwrap_or_else(|e| panic!("commit: {e}"));
    mem.reservation.write_from(PAGE, b"stale").unwrap_or_else(|e| panic!("write: {e}"));
    drop(mem);
    assert_eq!((first.registry().live_count(), pool.len()), (0, 1));

    // Another provider, as another process's store has.
    let reused = create(&second, PAGE, 8 * PAGE, PAGE);
    assert_eq!(reused.base(), base, "the pooled reservation is the one that is reused");
    assert_eq!((pool.len(), reused.byte_size()), (0, PAGE as u64));
    assert_eq!(reused.reservation.committed_bytes(), 0);
    assert_eq!(host_at(&reused, PAGE as isize), Access::None);
    assert_eq!(second.registry().live_count(), 1);
    assert_eq!(second.reservations().len(), 1);
    reused.reservation.commit(PAGE, PAGE, Access::ReadWrite).unwrap_or_else(|e| panic!("commit again: {e}"));
    let mut bytes = [0xaa_u8; 5];
    reused.reservation.read_into(PAGE, &mut bytes).unwrap_or_else(|e| panic!("read: {e}"));
    assert_eq!(bytes, [0; 5], "a reused page holds nothing of the memory before it");

    // Another shape is not the pool's to give.
    drop(reused);
    assert_eq!(pool.len(), 1);
    let other = create(&second, PAGE, 4 * PAGE, PAGE);
    assert_ne!(other.base(), base);
    assert_eq!(pool.len(), 1);
    pool.drain();
    assert!(pool.is_empty());
}

#[test]
fn a_handle_from_a_memorys_former_life_never_reaches_the_reused_one() {
    let pool = ReservationPool::new(4);
    let provider = pooled(&pool);
    let mem = create(&provider, PAGE, 8 * PAGE, PAGE);
    let (base, stale) = (mem.base(), Arc::downgrade(&mem.reservation));
    drop(mem);
    assert_eq!(pool.len(), 1);
    let reused = create(&provider, PAGE, 8 * PAGE, PAGE);
    assert_eq!(reused.base(), base);
    assert!(stale.upgrade().is_none(), "the weak reference died with the memory it was made for");

    // One that is upgraded while the reservation lies in the pool holds what is empty, and
    // keeps it from being anyone's memory.
    let stale = Arc::downgrade(&reused.reservation);
    drop(reused);
    let held = stale.upgrade().unwrap_or_else(|| panic!("the pool holds it"));
    assert_eq!(held.committed_bytes(), 0);
    let fresh = create(&provider, PAGE, 8 * PAGE, PAGE);
    assert_ne!(fresh.base(), held.base_addr());
    assert!(pool.is_empty());
}

#[test]
fn only_a_memory_nothing_else_holds_goes_to_the_pool() {
    let pool = ReservationPool::new(4);
    let provider = pooled(&pool);
    let mem = create(&provider, PAGE, 8 * PAGE, PAGE);
    let held = Arc::clone(&mem.reservation);
    drop(mem);
    assert!(pool.is_empty(), "a reservation someone still holds is not reset under them");
    drop(held);

    // A provider that commits for the engine takes nothing from a pool and gives nothing.
    let committing = HostMemoryProvider::new().with_pool(Arc::clone(&pool));
    drop(create(&committing, PAGE, 8 * PAGE, PAGE));
    assert!(pool.is_empty());

    // A pool that keeps nothing.
    let none = ReservationPool::new(0);
    drop(create(&pooled(&none), PAGE, 8 * PAGE, PAGE));
    assert!(none.is_empty());
}

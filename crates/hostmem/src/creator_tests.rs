//! Unit tests for [`super::HostMemoryCreator`] and the memories it creates.

#![allow(clippy::panic, clippy::arithmetic_side_effects)]

use super::*;
use crate::access::PageState;
use crate::sys::probe::host_access;
use std::ptr::NonNull;

const WASM_PAGE: u64 = 65_536;
const PAGE: usize = 65_536;

fn create(c: &HostMemoryCreator, page: u64, min: usize, reserved: Option<usize>, guard: usize) -> ReservedMemory {
    c.create(c.policy_for(true), page, min, reserved, guard)
        .unwrap_or_else(|e| panic!("create: {e}"))
}

fn host_at(mem: &ReservedMemory, offset: isize) -> Access {
    let ptr = NonNull::new(mem.as_ptr().wrapping_offset(offset))
        .unwrap_or_else(|| panic!("null memory pointer"));
    host_access(ptr)
}

#[test]
fn a_new_memory_commits_its_minimum_and_reserves_the_rest_with_guards() {
    let c = HostMemoryCreator::new();
    let mem = create(&c, WASM_PAGE, 2 * PAGE, Some(8 * PAGE), PAGE);
    assert_eq!(mem.byte_size(), 2 * PAGE);
    assert_eq!(mem.byte_capacity(), 8 * PAGE);
    let r = &mem.reservation;
    assert_eq!((r.page_size(), r.guard_before(), r.guard_after()), (PAGE, PAGE, PAGE));
    assert_eq!(r.committed_bytes(), 2 * PAGE);
    assert_eq!(host_at(&mem, 0), Access::ReadWrite);
    assert_eq!(host_at(&mem, 2 * PAGE as isize - 1), Access::ReadWrite);
    assert_eq!(host_at(&mem, 2 * PAGE as isize), Access::None);
    assert_eq!(host_at(&mem, 8 * PAGE as isize), Access::None);
    assert_eq!(host_at(&mem, -1), Access::None);
    assert!(c.registry().lookup(mem.as_ptr()).is_some_and(|got| Arc::ptr_eq(&got, r)));
    assert_eq!(c.registry().live_count(), 1);
    drop(mem);
    assert_eq!(c.registry().live_count(), 0);
}

#[test]
fn an_empty_memory_commits_nothing() {
    let c = HostMemoryCreator::new();
    let mut mem = create(&c, WASM_PAGE, 0, Some(4 * PAGE), 0);
    assert_eq!(mem.byte_size(), 0);
    assert_eq!(mem.reservation.committed_bytes(), 0);
    assert_eq!(host_at(&mem, 0), Access::None);
    mem.grow(PAGE).unwrap_or_else(|e| panic!("grow: {e}"));
    assert_eq!(host_at(&mem, 0), Access::ReadWrite);
}

#[test]
fn the_reservation_covers_a_minimum_larger_than_the_requested_size() {
    let c = HostMemoryCreator::new();
    for reserved in [None, Some(0), Some(PAGE)] {
        let mem = create(&c, WASM_PAGE, 3 * PAGE, reserved, 0);
        assert_eq!(mem.byte_capacity(), 3 * PAGE);
        assert_eq!(mem.reservation.committed_bytes(), 3 * PAGE);
    }
    // Even an empty request reserves one page, so the base pointer is always valid.
    let mem = create(&c, WASM_PAGE, 0, None, 0);
    assert_eq!(mem.byte_capacity(), PAGE);
}

#[test]
fn create_rejects_page_sizes_and_sizes_it_cannot_represent() {
    let c = HostMemoryCreator::new();
    for page in [0, 3, WASM_PAGE + 1] {
        assert!(matches!(
            c.create(CommitPolicy::Engine, page, 0, Some(PAGE), 0),
            Err(HostMemError::InvalidSpec(_))
        ));
    }
    for (min, reserved) in [(usize::MAX, None), (0, Some(usize::MAX)), (usize::MAX - 1, Some(PAGE))] {
        assert!(matches!(
            c.create(CommitPolicy::Engine, WASM_PAGE, min, reserved, 0),
            Err(HostMemError::InvalidSpec(_))
        ));
    }
    assert!(matches!(
        c.create(CommitPolicy::Engine, WASM_PAGE, 0, Some(PAGE), usize::MAX),
        Err(HostMemError::InvalidSpec(_))
    ));
    assert_eq!(c.registry().live_count(), 0);
}

#[test]
fn grow_commits_up_to_the_new_size_and_checks_both_bounds() {
    let c = HostMemoryCreator::new();
    let mut mem = create(&c, WASM_PAGE, PAGE, Some(4 * PAGE), PAGE);
    mem.grow(3 * PAGE).unwrap_or_else(|e| panic!("grow: {e}"));
    assert_eq!(mem.byte_size(), 3 * PAGE);
    assert_eq!(mem.reservation.committed_bytes(), 3 * PAGE);
    assert_eq!(host_at(&mem, 3 * PAGE as isize - 1), Access::ReadWrite);
    assert_eq!(host_at(&mem, 3 * PAGE as isize), Access::None);
    // Growing to the current size is a no-op.
    mem.grow(3 * PAGE).unwrap_or_else(|e| panic!("grow: {e}"));
    for bad in [0, PAGE, 3 * PAGE - 1, 4 * PAGE + 1, 5 * PAGE, usize::MAX] {
        assert!(
            matches!(mem.grow(bad), Err(HostMemError::OutOfRange { .. })),
            "grow to {bad:#x} must be refused"
        );
        assert_eq!(mem.byte_size(), 3 * PAGE);
        assert_eq!(mem.reservation.committed_bytes(), 3 * PAGE);
    }
    mem.grow(4 * PAGE).unwrap_or_else(|e| panic!("grow: {e}"));
    assert_eq!(host_at(&mem, 4 * PAGE as isize - 1), Access::ReadWrite);
    assert_eq!(host_at(&mem, 4 * PAGE as isize), Access::None);
}

#[test]
fn is_accessible_is_the_permission_tables_answer() {
    let c = HostMemoryCreator::new();
    let mem = create(&c, WASM_PAGE, 4 * PAGE, Some(8 * PAGE), PAGE);
    assert!(mem.is_accessible(0, 4 * PAGE, true));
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
        (3 * PAGE - 1, 1, false, false),
        (3 * PAGE - 1, 2, false, false),
        (3 * PAGE, PAGE, true, true),
        (0, 4 * PAGE, false, false),
        // Above the committed extent, at the end of the reservation, and past it.
        (4 * PAGE - 1, 2, false, false),
        (4 * PAGE, 1, false, false),
        (8 * PAGE - 1, 1, false, false),
        (8 * PAGE, 1, false, false),
        (3 * PAGE, usize::MAX, false, false),
        (usize::MAX, 2, false, false),
    ] {
        assert_eq!(mem.is_accessible(offset, len, false), read, "read ({offset:#x}, {len:#x})");
        assert_eq!(mem.is_accessible(offset, len, true), write, "write ({offset:#x}, {len:#x})");
    }
    // Restoring access is seen at once, and so is committing above the extent by growing.
    r.protect(PAGE, 2 * PAGE, Access::ReadWrite).unwrap_or_else(|e| panic!("protect: {e}"));
    assert!(mem.is_accessible(0, 4 * PAGE, true));
}

#[test]
fn a_byte_granular_memory_commits_whole_host_pages() {
    let host_page = host_page_size();
    let c = HostMemoryCreator::new();
    let mut mem = create(&c, 1, 10, Some(4 * host_page), host_page);
    assert_eq!(mem.reservation.page_size(), host_page);
    assert_eq!(mem.byte_size(), 10);
    assert_eq!(mem.reservation.committed_bytes(), host_page);
    mem.grow(host_page - 1).unwrap_or_else(|e| panic!("grow: {e}"));
    assert_eq!(mem.reservation.committed_bytes(), host_page, "same host page");
    mem.grow(host_page + 1).unwrap_or_else(|e| panic!("grow: {e}"));
    assert_eq!(mem.reservation.committed_bytes(), 2 * host_page);
    assert_eq!(mem.byte_size(), host_page + 1);
    mem.grow(4 * host_page).unwrap_or_else(|e| panic!("grow: {e}"));
    assert_eq!(mem.reservation.committed_bytes(), 4 * host_page);
    assert!(mem.grow(4 * host_page + 1).is_err());
    assert_eq!(
        mem.reservation.page_state(4 * host_page - 1).ok(),
        Some(PageState::Committed(Access::ReadWrite))
    );
}

#[test]
fn a_kernel_managed_memory_commits_nothing_at_creation_or_on_growth() {
    let c = HostMemoryCreator::kernel_managed();
    let mut mem = create(&c, WASM_PAGE, 2 * PAGE, Some(8 * PAGE), PAGE);
    assert_eq!(mem.byte_size(), 2 * PAGE);
    assert_eq!(mem.byte_capacity(), 8 * PAGE);
    assert_eq!(mem.reservation.committed_bytes(), 0);
    for offset in [0, PAGE as isize, 2 * PAGE as isize - 1] {
        assert_eq!(host_at(&mem, offset), Access::None);
    }
    assert!(!mem.is_accessible(0, 1, false));
    assert!(mem.is_accessible(0, 0, true), "an empty range needs no access");
    mem.grow(4 * PAGE).unwrap_or_else(|e| panic!("grow: {e}"));
    assert_eq!(mem.byte_size(), 4 * PAGE);
    assert_eq!(mem.reservation.committed_bytes(), 0);
    assert_eq!(host_at(&mem, 3 * PAGE as isize), Access::None);
    // Size and capacity are still checked.
    for bad in [PAGE, 8 * PAGE + 1, usize::MAX] {
        assert!(matches!(mem.grow(bad), Err(HostMemError::OutOfRange { .. })));
    }
    assert!(c.registry().lookup(mem.as_ptr()).is_some());
}

#[test]
fn a_kernel_managed_creator_still_commits_the_engines_32_bit_memories() {
    let c = HostMemoryCreator::kernel_managed();
    assert_eq!(c.policy_for(true), CommitPolicy::Owner);
    assert_eq!(c.policy_for(false), CommitPolicy::Engine);
    assert_eq!(HostMemoryCreator::new().policy_for(true), CommitPolicy::Engine);
    let mut heap = c
        .create(c.policy_for(false), WASM_PAGE, PAGE, Some(4 * PAGE), PAGE)
        .unwrap_or_else(|e| panic!("create: {e}"));
    assert_eq!(heap.reservation.committed_bytes(), PAGE);
    assert_eq!(host_at(&heap, 0), Access::ReadWrite);
    heap.grow(2 * PAGE).unwrap_or_else(|e| panic!("grow: {e}"));
    assert_eq!(host_at(&heap, 2 * PAGE as isize - 1), Access::ReadWrite);
}

#[test]
fn the_owner_of_a_kernel_managed_memory_decides_what_is_accessible() {
    let c = HostMemoryCreator::kernel_managed();
    let mut mem = create(&c, WASM_PAGE, 4 * PAGE, Some(8 * PAGE), PAGE);
    let r = c
        .registry()
        .lookup(mem.as_ptr())
        .unwrap_or_else(|| panic!("the memory is registered"));
    // Page 0 stays unmapped, page 1 is read-write, page 2 read-only.
    r.commit(PAGE, PAGE, Access::ReadWrite).unwrap_or_else(|e| panic!("commit: {e}"));
    r.commit(2 * PAGE, PAGE, Access::Read).unwrap_or_else(|e| panic!("commit: {e}"));
    assert_eq!(host_at(&mem, 0), Access::None);
    assert_eq!(host_at(&mem, PAGE as isize), Access::ReadWrite);
    assert_eq!(host_at(&mem, 2 * PAGE as isize), Access::Read);
    assert!(!mem.is_accessible(0, 1, false));
    assert!(mem.is_accessible(PAGE, PAGE, true));
    assert!(mem.is_accessible(PAGE, 2 * PAGE, false));
    assert!(!mem.is_accessible(PAGE, 2 * PAGE, true));
    // Growing leaves the owner's pages alone, and the owner may commit above the old size
    // before or after the engine raises it.
    r.commit(5 * PAGE, PAGE, Access::ReadWrite).unwrap_or_else(|e| panic!("commit: {e}"));
    mem.grow(6 * PAGE).unwrap_or_else(|e| panic!("grow: {e}"));
    assert_eq!(mem.reservation.committed_bytes(), 3 * PAGE);
    assert_eq!(host_at(&mem, 4 * PAGE as isize), Access::None);
    assert_eq!(host_at(&mem, 5 * PAGE as isize), Access::ReadWrite);
    r.decommit(PAGE, PAGE).unwrap_or_else(|e| panic!("decommit: {e}"));
    assert_eq!(host_at(&mem, PAGE as isize), Access::None);
    assert!(!mem.is_accessible(PAGE, 1, false));
}

#[test]
fn pooled_kernel_managed_creator_reuses_clean_reservations_and_drains_when_idle() {
    let c = HostMemoryCreator::kernel_managed().with_pool(4);
    let mem = create(&c, WASM_PAGE, 2 * PAGE, Some(8 * PAGE), PAGE);
    let base = mem.as_ptr();
    let r = c
        .registry()
        .lookup(base)
        .unwrap_or_else(|| panic!("the memory is registered"));
    r.commit(PAGE, PAGE, Access::ReadWrite)
        .unwrap_or_else(|e| panic!("commit: {e}"));
    r.write_from(PAGE, b"stale").unwrap_or_else(|e| panic!("write: {e}"));
    drop(r);
    drop(mem);

    assert_eq!(c.registry().live_count(), 0);
    assert_eq!(c.pooled_count(), 1);

    let reused = create(&c, WASM_PAGE, 2 * PAGE, Some(8 * PAGE), PAGE);
    assert_eq!(reused.as_ptr(), base, "pooled reservation should be reused");
    assert_eq!(c.pooled_count(), 0);
    assert_eq!(reused.reservation.committed_bytes(), 0);
    assert_eq!(host_at(&reused, PAGE as isize), Access::None);

    let r2 = c
        .registry()
        .lookup(base)
        .unwrap_or_else(|| panic!("reused memory is registered"));
    r2.commit(PAGE, PAGE, Access::ReadWrite)
        .unwrap_or_else(|e| panic!("recommit: {e}"));
    let mut buf = [0xAA_u8; 5];
    r2.read_into(PAGE, &mut buf).unwrap_or_else(|e| panic!("read: {e}"));
    assert_eq!(&buf, &[0_u8; 5], "reused pages must be zero-filled");
    drop(r2);
    drop(reused);

    assert_eq!(c.pooled_count(), 1);
    c.drain_pool();
    assert_eq!(c.pooled_count(), 0);
    assert_eq!(c.registry().live_count(), 0);
}

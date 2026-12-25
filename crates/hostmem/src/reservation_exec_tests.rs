//! Tests for the execute bit of the permission table: [`Reservation::set_exec`],
//! [`Reservation::check_exec`], and what `protect` and `decommit` do to it.

#![allow(clippy::panic, clippy::arithmetic_side_effects)]

use super::*;
use crate::sys::probe::host_access;

const PAGE: usize = 65_536;

fn reserve(pages: usize) -> Reservation {
    let spec = ReservationSpec { size: pages * PAGE, page_size: PAGE, guard_before: 0, guard_after: 0 };
    Reservation::new(spec).unwrap_or_else(|e| panic!("reserve: {e}"))
}

fn ok(res: Result<(), HostMemError>) {
    res.unwrap_or_else(|e| panic!("unexpected error: {e}"));
}

fn exec(r: &Reservation, page: usize) -> bool {
    r.check_exec(page * PAGE, 1).is_ok()
}

fn not_executable_at(res: Result<(), HostMemError>) -> usize {
    match res {
        Err(HostMemError::NotExecutable { offset }) => offset,
        other => panic!("expected NotExecutable, got {other:?}"),
    }
}

#[test]
fn a_page_is_executable_only_when_set_on_committed_readable_memory() {
    let r = reserve(4);
    ok(r.commit(0, PAGE, Access::Read));
    ok(r.commit(PAGE, PAGE, Access::ReadWrite));
    ok(r.commit(2 * PAGE, PAGE, Access::None));
    assert!((0..4).all(|p| !exec(&r, p)), "nothing is executable after commit");

    // Read-only and read-write pages can be made executable; their access does not change.
    ok(r.set_exec(0, 2 * PAGE, true));
    assert!(exec(&r, 0) && exec(&r, 1));
    assert_eq!(r.page_state(0).ok(), Some(PageState::Committed(Access::Read)));
    assert_eq!(r.page_state(PAGE).ok(), Some(PageState::Committed(Access::ReadWrite)));
    ok(r.check_access(PAGE, PAGE, Access::ReadWrite));

    // A page with no access, or with nothing committed, refuses and the range is unchanged.
    assert_eq!(not_executable_at(r.set_exec(PAGE, 2 * PAGE, true)), 2 * PAGE);
    assert_eq!(not_executable_at(r.set_exec(3 * PAGE, PAGE, true)), 3 * PAGE);
    assert!(exec(&r, 1) && !exec(&r, 2) && !exec(&r, 3));

    // Clearing accepts any page in range.
    ok(r.set_exec(0, 4 * PAGE, false));
    assert!((0..4).all(|p| !exec(&r, p)));
}

#[test]
fn check_exec_reports_the_first_byte_that_cannot_be_executed() {
    let r = reserve(3);
    ok(r.commit(0, 3 * PAGE, Access::Read));
    ok(r.set_exec(0, PAGE, true));
    ok(r.set_exec(2 * PAGE, PAGE, true));
    ok(r.check_exec(10, PAGE - 10));
    assert_eq!(not_executable_at(r.check_exec(PAGE - 2, 4)), PAGE);
    assert_eq!(not_executable_at(r.check_exec(PAGE + 7, 2)), PAGE + 7);
    // Reading an executable page needs nothing more than read access.
    ok(r.check_access(0, PAGE, Access::Read));
    assert!(matches!(r.check_exec(3 * PAGE, 1), Err(HostMemError::OutOfRange { .. })));
    assert!(matches!(r.set_exec(1, PAGE, true), Err(HostMemError::Unaligned { .. })));
}

#[test]
fn protect_keeps_the_bit_while_readable_and_decommit_clears_it() {
    let r = reserve(2);
    ok(r.commit(0, 2 * PAGE, Access::ReadWrite));
    ok(r.set_exec(0, 2 * PAGE, true));

    ok(r.protect(0, 2 * PAGE, Access::Read));
    assert!(exec(&r, 0) && exec(&r, 1), "read-only keeps execute");
    ok(r.protect(PAGE, PAGE, Access::None));
    assert!(exec(&r, 0) && !exec(&r, 1), "no access drops execute");
    ok(r.protect(PAGE, PAGE, Access::Read));
    assert!(!exec(&r, 1), "access given back does not bring execute back");

    ok(r.decommit(0, PAGE));
    assert_eq!(r.page_state(0).ok(), Some(PageState::Reserved));
    ok(r.commit(0, PAGE, Access::Read));
    assert!(!exec(&r, 0), "a page committed again starts without execute");
}

#[test]
fn the_host_never_maps_an_executable_page_with_more_than_its_access() {
    let r = reserve(2);
    ok(r.commit(0, PAGE, Access::Read));
    ok(r.commit(PAGE, PAGE, Access::ReadWrite));
    ok(r.set_exec(0, 2 * PAGE, true));
    for (page, access) in [(0, Access::Read), (1, Access::ReadWrite)] {
        let ptr = std::ptr::NonNull::new(r.as_ptr().wrapping_add(page * PAGE))
            .unwrap_or_else(|| panic!("null data pointer"));
        assert_eq!(host_access(ptr), access, "page {page}");
    }
}

#[test]
fn safepoint_page_toggles_between_none_and_read() {
    let no_guard = reserve(1);
    assert!(matches!(no_guard.set_safepoint(false), Err(HostMemError::InvalidSpec(_))));

    let host_page = host_page_size();
    let spec = ReservationSpec {
        size: PAGE,
        page_size: PAGE,
        guard_before: 2 * host_page,
        guard_after: host_page,
    };
    let r = Reservation::new(spec).unwrap_or_else(|e| panic!("reserve: {e}"));
    let sp_ptr = std::ptr::NonNull::new(r.as_ptr().wrapping_sub(8))
        .unwrap_or_else(|| panic!("null safepoint pointer"));
    let below_sp = std::ptr::NonNull::new(r.as_ptr().wrapping_sub(host_page + 8))
        .unwrap_or_else(|| panic!("null guard pointer"));

    assert_eq!(host_access(sp_ptr), Access::None);
    assert_eq!(host_access(below_sp), Access::None);

    // Disarming makes only the single page below `base` readable (not writable).
    ok(r.set_safepoint(false));
    ok(r.set_safepoint(false));
    assert_eq!(host_access(sp_ptr), Access::Read);
    assert_eq!(host_access(below_sp), Access::None);
    assert_eq!(r.page_state(0).ok(), Some(PageState::Reserved));

    // Re-arming makes it unreadable again.
    ok(r.set_safepoint(true));
    ok(r.set_safepoint(true));
    assert_eq!(host_access(sp_ptr), Access::None);

    // Disarming again restores read access.
    ok(r.set_safepoint(false));
    assert_eq!(host_access(sp_ptr), Access::Read);
}

//! Tests for [`Reservation`]: every range check, and agreement between the permission table and
//! the protection the host really enforces.

#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use std::ptr::NonNull;
use std::sync::Arc;

use super::*;
use crate::sys::probe::{host_access, peek, poke};

const PAGE: usize = 65_536;

fn reserve(pages: usize) -> Reservation {
    reserve_with_guards(pages, 0, 0)
}

fn reserve_with_guards(pages: usize, guard_before: usize, guard_after: usize) -> Reservation {
    let spec = ReservationSpec { size: pages * PAGE, page_size: PAGE, guard_before, guard_after };
    Reservation::new(spec).unwrap_or_else(|e| panic!("reserve: {e}"))
}

/// Pointer to data offset `offset`, which may also lie in a guard.
fn at(r: &Reservation, offset: isize) -> NonNull<u8> {
    NonNull::new(r.as_ptr().wrapping_offset(offset)).unwrap_or_else(|| panic!("null data pointer"))
}

fn ok(res: Result<(), HostMemError>) {
    res.unwrap_or_else(|e| panic!("unexpected error: {e}"));
}

fn state(r: &Reservation, page: usize) -> PageState {
    r.page_state(page * PAGE).unwrap_or_else(|e| panic!("page_state: {e}"))
}

/// Asserts that, for every page, the host enforces exactly the access the table records, on
/// both the first and the last host page of the guest page.
fn assert_table_matches_host(r: &Reservation) {
    let host_page = crate::host_page_size();
    for page in 0..r.page_count() {
        let recorded = state(r, page).access();
        let first = (page * PAGE) as isize;
        let last = first + (PAGE - host_page) as isize;
        for offset in [first, last] {
            assert_eq!(host_access(at(r, offset)), recorded, "page {page} at {offset:#x}");
        }
    }
}

/// Ranges that every aligned-range operation must refuse, for a reservation of four pages.
fn bad_ranges() -> Vec<(usize, usize, bool)> {
    let top = usize::MAX & !(PAGE - 1);
    let host_page = crate::host_page_size();
    // (offset, len, is_alignment_error)
    let mut ranges = vec![
        (1, PAGE, true),
        (PAGE, 1, true),
        (PAGE - 1, PAGE + 1, true),
        (0, 5 * PAGE, false),
        (4 * PAGE, PAGE, false),
        (5 * PAGE, 0, false),
        (3 * PAGE, 2 * PAGE, false),
        (PAGE, top, false),
        (top, PAGE, false),
        (top, top, false),
    ];
    if host_page < PAGE {
        // Aligned for the host but not for the reservation's own page size.
        ranges.push((host_page, PAGE, true));
        ranges.push((0, host_page, true));
    }
    ranges
}

fn assert_refused(res: Result<(), HostMemError>, alignment: bool, what: &str) {
    match res {
        Err(HostMemError::Unaligned { page_size, .. }) if alignment => assert_eq!(page_size, PAGE),
        Err(HostMemError::OutOfRange { size, .. }) if !alignment => assert_eq!(size, 4 * PAGE),
        other => panic!("{what}: expected a range error, got {other:?}"),
    }
}

#[test]
fn new_rejects_an_invalid_spec() {
    for size in [PAGE + 1, 0, usize::MAX & !(PAGE - 1)] {
        let spec = ReservationSpec { size, page_size: PAGE, guard_before: 0, guard_after: 0 };
        assert!(matches!(Reservation::new(spec), Err(HostMemError::InvalidSpec(_))), "size {size:#x}");
    }
}

#[test]
fn a_new_reservation_has_nothing_accessible() {
    let host_page = crate::host_page_size();
    let r = reserve_with_guards(4, PAGE, 2 * PAGE);
    assert_eq!(r.size(), 4 * PAGE);
    assert_eq!(r.page_size(), PAGE);
    assert_eq!(r.page_count(), 4);
    assert_eq!(r.guard_before(), PAGE);
    assert_eq!(r.guard_after(), 2 * PAGE);
    assert_eq!(r.committed_bytes(), 0);
    assert_eq!(r.base_addr(), r.as_ptr().addr());
    assert_eq!(r.base_addr() % host_page, 0);
    for page in 0..4 {
        assert_eq!(state(&r, page), PageState::Reserved);
    }
    assert_table_matches_host(&r);
    // Both guards, at each of their ends.
    for offset in [-(PAGE as isize), -(host_page as isize), 4 * PAGE as isize, (6 * PAGE - host_page) as isize] {
        assert_eq!(host_access(at(&r, offset)), Access::None, "guard at {offset:#x}");
    }
}

#[test]
fn a_task_sized_reservation_costs_address_space_only() {
    // 256 GiB, the default `TASK_SIZE`, with the guards the engine asks for.
    let size = 256_usize << 30;
    let guard = 32 << 20;
    let spec = ReservationSpec { size, page_size: PAGE, guard_before: guard, guard_after: guard };
    let r = Reservation::new(spec).unwrap_or_else(|e| panic!("reserve 256 GiB: {e}"));
    assert_eq!(r.page_count(), size / PAGE);
    assert_eq!(r.committed_bytes(), 0);
    // The far end is usable, and its table entry is where the lookup expects it.
    ok(r.commit(size - PAGE, PAGE, Access::ReadWrite));
    assert!(poke(at(&r, (size - 1) as isize), 0x5A));
    assert_eq!(peek(at(&r, (size - 1) as isize)), Some(0x5A));
    assert_eq!(r.page_state(size - 1).ok(), Some(PageState::Committed(Access::ReadWrite)));
    assert_eq!(r.page_state(size - PAGE - 1).ok(), Some(PageState::Reserved));
    assert_eq!(host_access(at(&r, size as isize)), Access::None);
    assert_eq!(host_access(at(&r, (size - PAGE - 1) as isize)), Access::None);
}

#[test]
fn commit_checks_its_range_before_touching_anything() {
    let r = reserve(4);
    for (offset, len, alignment) in bad_ranges() {
        assert_refused(r.commit(offset, len, Access::ReadWrite), alignment, "commit");
    }
    assert_eq!(r.committed_bytes(), 0);
    assert_table_matches_host(&r);
    ok(r.commit(4 * PAGE, 0, Access::ReadWrite));
    ok(r.commit(0, 0, Access::ReadWrite));
    assert_eq!(r.committed_bytes(), 0);
}

#[test]
fn commit_grants_exactly_the_requested_pages_zero_filled() {
    let r = reserve_with_guards(4, PAGE, PAGE);
    ok(r.commit(PAGE, 2 * PAGE, Access::ReadWrite));
    assert_eq!(state(&r, 0), PageState::Reserved);
    assert_eq!(state(&r, 1), PageState::Committed(Access::ReadWrite));
    assert_eq!(state(&r, 2), PageState::Committed(Access::ReadWrite));
    assert_eq!(state(&r, 3), PageState::Reserved);
    assert_eq!(r.committed_bytes(), 2 * PAGE);
    assert_table_matches_host(&r);
    for offset in [PAGE, PAGE + 1, 2 * PAGE - 1, 3 * PAGE - 1] {
        assert_eq!(peek(at(&r, offset as isize)), Some(0));
    }
    // Committing at either edge leaves the guards closed.
    ok(r.commit(0, PAGE, Access::Read));
    ok(r.commit(3 * PAGE, PAGE, Access::None));
    assert_eq!(state(&r, 0), PageState::Committed(Access::Read));
    assert_eq!(state(&r, 3), PageState::Committed(Access::None));
    assert_eq!(r.committed_bytes(), 4 * PAGE);
    assert_table_matches_host(&r);
    assert_eq!(host_access(at(&r, -1)), Access::None);
    assert_eq!(host_access(at(&r, 4 * PAGE as isize)), Access::None);
}

#[test]
fn commit_refuses_a_range_holding_a_committed_page_and_changes_nothing() {
    let r = reserve(4);
    ok(r.commit(2 * PAGE, PAGE, Access::Read));
    assert!(!poke(at(&r, 2 * PAGE as isize), 7));
    for (offset, len) in [(0, 4 * PAGE), (2 * PAGE, PAGE), (PAGE, 2 * PAGE), (2 * PAGE, 2 * PAGE)] {
        match r.commit(offset, len, Access::ReadWrite) {
            Err(HostMemError::AlreadyCommitted { offset: at }) => assert_eq!(at, 2 * PAGE),
            other => panic!("expected AlreadyCommitted, got {other:?}"),
        }
    }
    assert_eq!(state(&r, 0), PageState::Reserved);
    assert_eq!(state(&r, 1), PageState::Reserved);
    assert_eq!(state(&r, 2), PageState::Committed(Access::Read));
    assert_eq!(state(&r, 3), PageState::Reserved);
    assert_eq!(r.committed_bytes(), PAGE);
    assert_table_matches_host(&r);
    // A committed page with no access is still committed.
    ok(r.protect(2 * PAGE, PAGE, Access::None));
    assert!(matches!(
        r.commit(2 * PAGE, PAGE, Access::ReadWrite),
        Err(HostMemError::AlreadyCommitted { .. })
    ));
}

#[test]
fn protect_checks_its_range_before_touching_anything() {
    let r = reserve(4);
    ok(r.commit(0, 4 * PAGE, Access::ReadWrite));
    for (offset, len, alignment) in bad_ranges() {
        assert_refused(r.protect(offset, len, Access::None), alignment, "protect");
    }
    for page in 0..4 {
        assert_eq!(state(&r, page), PageState::Committed(Access::ReadWrite));
    }
    assert_table_matches_host(&r);
    ok(r.protect(4 * PAGE, 0, Access::None));
}

#[test]
fn protect_changes_access_and_keeps_content() {
    let r = reserve(4);
    ok(r.commit(0, 4 * PAGE, Access::ReadWrite));
    let p = at(&r, (PAGE + 123) as isize);
    assert!(poke(p, 0xAB));
    ok(r.protect(PAGE, 2 * PAGE, Access::Read));
    assert_eq!(state(&r, 0), PageState::Committed(Access::ReadWrite));
    assert_eq!(state(&r, 1), PageState::Committed(Access::Read));
    assert_eq!(state(&r, 2), PageState::Committed(Access::Read));
    assert_eq!(state(&r, 3), PageState::Committed(Access::ReadWrite));
    assert_table_matches_host(&r);
    assert_eq!(peek(p), Some(0xAB));
    assert!(!poke(p, 0xCD));

    ok(r.protect(PAGE, PAGE, Access::None));
    assert_eq!(state(&r, 1), PageState::Committed(Access::None));
    assert_table_matches_host(&r);
    assert_eq!(peek(p), None);

    ok(r.protect(PAGE, PAGE, Access::ReadWrite));
    assert_table_matches_host(&r);
    assert_eq!(peek(p), Some(0xAB), "content survives a round trip through no access");
    assert_eq!(r.committed_bytes(), 4 * PAGE, "protect never changes what is committed");
    // A range of mixed levels ends uniform.
    ok(r.protect(0, 4 * PAGE, Access::Read));
    for page in 0..4 {
        assert_eq!(state(&r, page), PageState::Committed(Access::Read));
    }
    assert_table_matches_host(&r);
}

#[test]
fn protect_refuses_a_range_holding_a_reserved_page_and_changes_nothing() {
    let r = reserve(4);
    ok(r.commit(0, PAGE, Access::ReadWrite));
    ok(r.commit(2 * PAGE, 2 * PAGE, Access::ReadWrite));
    for (offset, len, first_reserved) in [(0, 4 * PAGE, PAGE), (PAGE, PAGE, PAGE), (PAGE, 3 * PAGE, PAGE)] {
        match r.protect(offset, len, Access::None) {
            Err(HostMemError::NotCommitted { offset: at }) => assert_eq!(at, first_reserved),
            other => panic!("expected NotCommitted, got {other:?}"),
        }
    }
    assert_eq!(state(&r, 0), PageState::Committed(Access::ReadWrite));
    assert_eq!(state(&r, 1), PageState::Reserved);
    assert_eq!(state(&r, 2), PageState::Committed(Access::ReadWrite));
    assert_eq!(state(&r, 3), PageState::Committed(Access::ReadWrite));
    assert_table_matches_host(&r);
}

#[test]
fn decommit_checks_its_range_before_touching_anything() {
    let r = reserve(4);
    ok(r.commit(0, 4 * PAGE, Access::ReadWrite));
    for (offset, len, alignment) in bad_ranges() {
        assert_refused(r.decommit(offset, len), alignment, "decommit");
    }
    assert_eq!(r.committed_bytes(), 4 * PAGE);
    assert_table_matches_host(&r);
    ok(r.decommit(4 * PAGE, 0));
    assert_eq!(r.committed_bytes(), 4 * PAGE);
}

#[test]
fn decommit_discards_content_and_is_idempotent() {
    let r = reserve_with_guards(4, PAGE, PAGE);
    ok(r.commit(0, 3 * PAGE, Access::ReadWrite));
    for page in 0..3 {
        assert!(poke(at(&r, (page * PAGE + 9) as isize), 0x11 + page as u8));
    }
    ok(r.protect(2 * PAGE, PAGE, Access::None));
    // Covers a read-write page, a no-access page and a reserved page.
    ok(r.decommit(PAGE, 3 * PAGE));
    assert_eq!(state(&r, 0), PageState::Committed(Access::ReadWrite));
    for page in 1..4 {
        assert_eq!(state(&r, page), PageState::Reserved);
    }
    assert_eq!(r.committed_bytes(), PAGE);
    assert_table_matches_host(&r);
    assert_eq!(peek(at(&r, 9)), Some(0x11), "the neighbour keeps its content");

    ok(r.decommit(PAGE, 3 * PAGE));
    assert_eq!(r.committed_bytes(), PAGE, "decommitting reserved pages changes nothing");

    ok(r.commit(PAGE, 2 * PAGE, Access::ReadWrite));
    assert_eq!(peek(at(&r, (PAGE + 9) as isize)), Some(0));
    assert_eq!(peek(at(&r, (2 * PAGE + 9) as isize)), Some(0));
    assert_eq!(r.committed_bytes(), 3 * PAGE);
    assert_table_matches_host(&r);
    assert_eq!(host_access(at(&r, -1)), Access::None);
    assert_eq!(host_access(at(&r, 4 * PAGE as isize)), Access::None);
}

#[test]
fn page_state_checks_bounds() {
    let r = reserve(4);
    ok(r.commit(3 * PAGE, PAGE, Access::Read));
    assert_eq!(r.page_state(0).ok(), Some(PageState::Reserved));
    assert_eq!(r.page_state(3 * PAGE - 1).ok(), Some(PageState::Reserved));
    assert_eq!(r.page_state(3 * PAGE).ok(), Some(PageState::Committed(Access::Read)));
    assert_eq!(r.page_state(4 * PAGE - 1).ok(), Some(PageState::Committed(Access::Read)));
    for offset in [4 * PAGE, 4 * PAGE + 1, usize::MAX] {
        assert!(matches!(
            r.page_state(offset),
            Err(HostMemError::OutOfRange { size, .. }) if size == 4 * PAGE
        ));
    }
}

#[test]
fn check_access_checks_bounds_for_every_level() {
    let r = reserve(4);
    ok(r.commit(0, 4 * PAGE, Access::ReadWrite));
    for required in [Access::None, Access::Read, Access::ReadWrite] {
        for (offset, len) in [
            (4 * PAGE, 1),
            (4 * PAGE + 1, 0),
            (4 * PAGE - 1, 2),
            (0, 4 * PAGE + 1),
            (1, usize::MAX),
            (usize::MAX, 1),
            (usize::MAX, usize::MAX),
        ] {
            assert!(
                matches!(r.check_access(offset, len, required), Err(HostMemError::OutOfRange { .. })),
                "({offset:#x}, {len:#x}) with {required:?}"
            );
        }
        ok(r.check_access(0, 4 * PAGE, required));
        ok(r.check_access(4 * PAGE - 1, 1, required));
        ok(r.check_access(4 * PAGE, 0, required));
    }
}

#[test]
fn check_access_reports_the_first_byte_without_access() {
    let r = reserve(6);
    // Pages: 0 reserved, 1 RW, 2 R, 3 committed/none, 4 RW, 5 reserved.
    ok(r.commit(PAGE, PAGE, Access::ReadWrite));
    ok(r.commit(2 * PAGE, PAGE, Access::Read));
    ok(r.commit(3 * PAGE, PAGE, Access::None));
    ok(r.commit(4 * PAGE, PAGE, Access::ReadWrite));

    let denied = |offset: usize, len: usize, required: Access| match r.check_access(offset, len, required) {
        Err(HostMemError::AccessDenied { offset, required: got, actual }) => {
            assert_eq!(got, required);
            Some((offset, actual))
        }
        Ok(()) => None,
        Err(other) => panic!("unexpected error: {other}"),
    };

    assert_eq!(denied(PAGE, PAGE, Access::ReadWrite), None);
    assert_eq!(denied(PAGE, 2 * PAGE, Access::Read), None);
    assert_eq!(denied(PAGE + 5, 2 * PAGE - 5, Access::Read), None);
    // An empty range and a range needing no access pass even over reserved pages.
    assert_eq!(denied(17, 0, Access::ReadWrite), None);
    assert_eq!(denied(0, 6 * PAGE, Access::None), None);

    // The failing byte is the range start when the first page already fails...
    assert_eq!(denied(5, 10, Access::Read), Some((5, PageState::Reserved)));
    assert_eq!(denied(2 * PAGE + 7, 1, Access::ReadWrite), Some((2 * PAGE + 7, PageState::Committed(Access::Read))));
    // ...and the start of the first failing page otherwise.
    assert_eq!(denied(PAGE, 2 * PAGE, Access::ReadWrite), Some((2 * PAGE, PageState::Committed(Access::Read))));
    assert_eq!(denied(PAGE + 1, 3 * PAGE, Access::Read), Some((3 * PAGE, PageState::Committed(Access::None))));
    assert_eq!(denied(4 * PAGE, PAGE + 1, Access::Read), Some((5 * PAGE, PageState::Reserved)));
    // One byte either side of a boundary.
    assert_eq!(denied(2 * PAGE - 1, 1, Access::ReadWrite), None);
    assert_eq!(denied(2 * PAGE - 1, 2, Access::ReadWrite), Some((2 * PAGE, PageState::Committed(Access::Read))));
    assert_eq!(denied(PAGE - 1, 2, Access::Read), Some((PAGE - 1, PageState::Reserved)));
}

/// Deterministic xorshift64 so the model test needs no dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % bound as u64) as usize
    }
}

#[test]
fn random_operations_keep_table_host_and_model_in_agreement() {
    const PAGES: usize = 12;
    let levels = [Access::None, Access::Read, Access::ReadWrite];
    let r = reserve_with_guards(PAGES, PAGE, PAGE);
    let mut model = [PageState::Reserved; PAGES];
    let mut content = [0_u8; PAGES];
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for step in 0..400 {
        let start = rng.next(PAGES);
        let count = 1 + rng.next(PAGES - start);
        let range = start..start + count;
        let access = levels[rng.next(3)];
        let (offset, len) = (start * PAGE, count * PAGE);
        match rng.next(4) {
            0 => {
                let res = r.commit(offset, len, access);
                if model[range.clone()].iter().all(|s| *s == PageState::Reserved) {
                    ok(res);
                    model[range.clone()].fill(PageState::Committed(access));
                    content[range].fill(0);
                } else {
                    assert!(matches!(res, Err(HostMemError::AlreadyCommitted { .. })), "step {step}");
                }
            }
            1 => {
                let res = r.protect(offset, len, access);
                if model[range.clone()].iter().all(|s| *s != PageState::Reserved) {
                    ok(res);
                    model[range].fill(PageState::Committed(access));
                } else {
                    assert!(matches!(res, Err(HostMemError::NotCommitted { .. })), "step {step}");
                }
            }
            2 => {
                ok(r.decommit(offset, len));
                model[range.clone()].fill(PageState::Reserved);
                content[range].fill(0);
            }
            _ => {
                let byte = 1 + (step % 250) as u8;
                for page in range {
                    let wrote = poke(at(&r, (page * PAGE + 31) as isize), byte);
                    assert_eq!(wrote, model[page].access() == Access::ReadWrite, "step {step}");
                    if wrote {
                        content[page] = byte;
                    }
                }
            }
        }
        for page in 0..PAGES {
            assert_eq!(state(&r, page), model[page], "step {step} page {page}");
            let seen = peek(at(&r, (page * PAGE + 31) as isize));
            let readable = model[page].access() != Access::None;
            assert_eq!(seen, readable.then_some(content[page]), "step {step} page {page}");
        }
        let committed = model.iter().filter(|s| **s != PageState::Reserved).count();
        assert_eq!(r.committed_bytes(), committed * PAGE, "step {step}");
        if step % 20 == 0 {
            assert_table_matches_host(&r);
            assert_eq!(host_access(at(&r, -1)), Access::None);
            assert_eq!(host_access(at(&r, (PAGES * PAGE) as isize)), Access::None);
        }
    }
    assert_table_matches_host(&r);
}

#[test]
fn writers_on_separate_ranges_do_not_disturb_each_other() {
    const THREADS: usize = 4;
    const PAGES_EACH: usize = 4;
    let r = Arc::new(reserve(THREADS * PAGES_EACH));
    let handles: Vec<_> = (0..THREADS)
        .map(|t| {
            let r = Arc::clone(&r);
            std::thread::spawn(move || {
                let (offset, len) = (t * PAGES_EACH * PAGE, PAGES_EACH * PAGE);
                for _ in 0..50 {
                    ok(r.commit(offset, len, Access::ReadWrite));
                    ok(r.check_access(offset, len, Access::ReadWrite));
                    ok(r.protect(offset, PAGE, Access::Read));
                    assert!(r.check_access(offset, len, Access::ReadWrite).is_err());
                    ok(r.decommit(offset, len));
                }
                ok(r.commit(offset, len, Access::Read));
            })
        })
        .collect();
    for handle in handles {
        handle.join().unwrap_or_else(|_| panic!("writer thread panicked"));
    }
    assert_eq!(r.committed_bytes(), THREADS * PAGES_EACH * PAGE);
    for page in 0..THREADS * PAGES_EACH {
        assert_eq!(state(&r, page), PageState::Committed(Access::Read));
    }
    assert_table_matches_host(&r);
}

#[test]
fn large_range_decommit_and_for_each_run_agree_with_host() {
    const PAGES: usize = 34; // 1 guard + 32-page (2 MiB) stack + 1 trailing guard
    let r = reserve_with_guards(PAGES, PAGE, PAGE);
    ok(r.commit(PAGE, 32 * PAGE, Access::ReadWrite));
    assert_eq!(r.committed_bytes(), 32 * PAGE);
    assert!(poke(at(&r, (PAGE + 17) as isize), 0xA1));
    assert!(poke(at(&r, (33 * PAGE - 64) as isize), 0xB2));
    let mut runs = Vec::new();
    ok(r.for_each_run::<()>(0, PAGES * PAGE, |off, len, st| {
        runs.push((off, len, st));
        Ok(())
    })
    .and_then(|inner| inner.map_err(|()| HostMemError::InvalidSpec("unreachable"))));
    assert_eq!(
        runs,
        vec![
            (0, PAGE, PageState::Reserved),
            (PAGE, 32 * PAGE, PageState::Committed(Access::ReadWrite)),
            (33 * PAGE, PAGE, PageState::Reserved),
        ]
    );
    ok(r.decommit(PAGE, 32 * PAGE));
    assert_eq!(r.committed_bytes(), 0);
    assert_table_matches_host(&r);
    ok(r.commit(PAGE, 32 * PAGE, Access::Read));
    assert_eq!(peek(at(&r, (PAGE + 17) as isize)), Some(0));
    assert_eq!(peek(at(&r, (33 * PAGE - 64) as isize)), Some(0));
}

#[test]
fn reservation_is_send_and_sync_and_debug_names_its_geometry() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Reservation>();
    let r = reserve(2);
    let text = format!("{r:?}");
    assert!(text.contains("Reservation") && text.contains("page_size: 65536"), "{text}");
}

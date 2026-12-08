//! Unit tests for [`SharedObject`] creation, platform descriptors, monotonic growth, the
//! never-shrink rule, and range/state validation of [`Reservation::map_shared`] and
//! [`Reservation::unmap_shared`] (`docs/arch.md` I10, §11; `docs/arch-plan.md` M6-01).

#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing)]

#[cfg(unix)]
use std::sync::Arc;

#[cfg(unix)]
use crate::access::{Access, PageState};
use crate::error::HostMemError;
#[cfg(unix)]
use crate::layout::ReservationSpec;
#[cfg(unix)]
use crate::reservation::Reservation;
use crate::shared::SharedObject;
use crate::sys::host_page_size;
#[cfg(unix)]
use crate::sys::probe::{host_access, peek, poke, shm_fd_info};

const PAGE: usize = 65_536;

#[cfg(unix)]
fn reserve(pages: usize) -> Reservation {
    let spec = ReservationSpec {
        size: pages * PAGE,
        page_size: PAGE,
        guard_before: PAGE,
        guard_after: PAGE,
    };
    Reservation::new(spec).unwrap_or_else(|e| panic!("reserve: {e}"))
}

#[cfg(unix)]
fn shared_object(size: usize) -> SharedObject {
    SharedObject::new(size).unwrap_or_else(|e| panic!("SharedObject::new({size:#x}): {e}"))
}

#[cfg(unix)]
fn at(r: &Reservation, offset: usize) -> std::ptr::NonNull<u8> {
    std::ptr::NonNull::new(r.as_ptr().wrapping_add(offset))
        .unwrap_or_else(|| panic!("null data pointer"))
}

#[cfg(unix)]
fn ok(res: Result<(), HostMemError>) {
    res.unwrap_or_else(|e| panic!("unexpected error: {e}"));
}

#[cfg(unix)]
fn state(r: &Reservation, page: usize) -> PageState {
    r.page_state(page * PAGE)
        .unwrap_or_else(|e| panic!("page_state: {e}"))
}

#[cfg(unix)]
fn assert_table_matches_host(r: &Reservation) {
    let host_page = host_page_size();
    for page in 0..r.page_count() {
        let recorded = state(r, page).access();
        let first = page * PAGE;
        let last = first + PAGE - host_page;
        for offset in [first, last] {
            assert_eq!(host_access(at(r, offset)), recorded, "page {page} at {offset:#x}");
        }
    }
}

#[test]
fn new_validates_alignment_and_overflow_before_touching_the_host() {
    let host_page = host_page_size();
    for bad in [1, host_page - 1, host_page + 1, PAGE + 7] {
        match SharedObject::new(bad) {
            Err(HostMemError::Unaligned {
                offset: 0,
                len,
                page_size,
            }) => {
                assert_eq!(len, bad);
                assert_eq!(page_size, host_page);
            }
            other => panic!("expected Unaligned for {bad:#x}, got {other:?}"),
        }
    }
    let over_isize = (usize::MAX / 2 + 1) & !(host_page - 1);
    for huge in [over_isize, usize::MAX & !(host_page - 1)] {
        assert!(
            matches!(SharedObject::new(huge), Err(HostMemError::InvalidSpec(_))),
            "size {huge:#x} must be rejected as InvalidSpec"
        );
    }
}

#[cfg(windows)]
#[test]
fn windows_reports_shared_objects_as_unsupported_after_spec_checks() {
    match SharedObject::new(PAGE) {
        Err(HostMemError::Host {
            op: "shm_create",
            source,
        }) => {
            assert_eq!(source.kind(), std::io::ErrorKind::Unsupported);
        }
        other => panic!("expected Host(Unsupported), got {other:?}"),
    }
}

#[cfg(unix)]
#[test]
fn unix_backing_sets_cloexec_zero_links_and_platform_backing_kind() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<SharedObject>();

    let empty = shared_object(0);
    assert_eq!(empty.size(), 0);
    assert!(empty.is_empty());
    assert!(!empty.is_mapped());
    assert_eq!(empty.mapped_bytes(), 0);
    let (size0, unlinked0, cloexec0) = shm_fd_info(empty.raw_fd_for_test());
    assert_eq!(size0, 0);
    assert!(cloexec0, "FD_CLOEXEC must be set on every shared object descriptor");

    let obj = shared_object(2 * PAGE);
    assert_eq!(obj.size(), 2 * PAGE);
    assert!(!obj.is_empty());
    let (size, unlinked, cloexec) = shm_fd_info(obj.raw_fd_for_test());
    assert_eq!(size, (2 * PAGE) as u64);
    assert!(cloexec);
    let dbg = format!("{obj:?}");
    assert!(dbg.contains("SharedObject") && dbg.contains("mapped_bytes: 0"), "{dbg}");

    #[cfg(target_os = "linux")]
    {
        let _ = (unlinked0, unlinked);
        let link = std::fs::read_link(format!("/proc/self/fd/{}", obj.raw_fd_for_test()))
            .unwrap_or_else(|e| panic!("read_link memfd: {e}"));
        let text = link.to_string_lossy();
        assert!(text.starts_with("/memfd:wasmos-shm"), "expected memfd on Linux, got {text}");
    }
    #[cfg(not(target_os = "linux"))]
    {
        assert!(unlinked0, "macOS backing file must be unlinked before return");
        assert!(unlinked, "macOS backing file must be unlinked before return");
    }
}

#[cfg(unix)]
#[test]
fn never_shrink_rule_refuses_every_smaller_size_mapped_or_unmapped() {
    let host_page = host_page_size();
    let obj = shared_object(0);
    ok(obj.grow(0));
    ok(obj.grow(2 * PAGE));
    assert_eq!(obj.size(), 2 * PAGE);

    let r1 = reserve(4);
    let r2 = reserve(4);
    ok(r1.map_shared(0, 2 * PAGE, &obj, 0, Access::ReadWrite));
    ok(r2.map_shared(PAGE, 2 * PAGE, &obj, 0, Access::Read));
    assert!(poke(at(&r1, PAGE + 77), 0x5A));
    assert_eq!(peek(at(&r2, 2 * PAGE + 77)), Some(0x5A));

    for smaller in [0, host_page, PAGE, 2 * PAGE - host_page, 100, 2 * PAGE - 1] {
        match obj.grow(smaller) {
            Err(HostMemError::CannotShrink { current, requested }) => {
                assert_eq!(current, 2 * PAGE);
                assert_eq!(requested, smaller);
            }
            other => panic!("expected CannotShrink for {smaller:#x}, got {other:?}"),
        }
    }
    assert_eq!(obj.size(), 2 * PAGE);
    assert_eq!(shm_fd_info(obj.raw_fd_for_test()).0, (2 * PAGE) as u64);
    assert_eq!(peek(at(&r2, 2 * PAGE + 77)), Some(0x5A));

    ok(r1.unmap_shared(0, 2 * PAGE));
    ok(r2.unmap_shared(PAGE, 2 * PAGE));
    assert!(!obj.is_mapped());
    assert!(matches!(
        obj.grow(PAGE),
        Err(HostMemError::CannotShrink { current, requested: PAGE }) if current == 2 * PAGE
    ));
    assert!(matches!(obj.grow(2 * PAGE + 1), Err(HostMemError::Unaligned { .. })));
    let over_isize = (usize::MAX / 2 + 1) & !(host_page - 1);
    assert!(matches!(obj.grow(over_isize), Err(HostMemError::InvalidSpec(_))));
    ok(obj.grow(2 * PAGE));

    ok(obj.grow(4 * PAGE));
    assert_eq!(obj.size(), 4 * PAGE);
    ok(r1.map_shared(0, 4 * PAGE, &obj, 0, Access::ReadWrite));
    assert_eq!(peek(at(&r1, PAGE + 77)), Some(0x5A));
    assert_eq!(peek(at(&r1, 3 * PAGE + 19)), Some(0));
    assert!(poke(at(&r1, 3 * PAGE + 19), 0xC3));
    ok(r2.map_shared(0, 2 * PAGE, &obj, 2 * PAGE, Access::Read));
    assert_eq!(peek(at(&r2, PAGE + 19)), Some(0xC3));
}

#[cfg(unix)]
#[test]
fn concurrent_growth_is_monotonic_and_never_shrinks_the_backing_file() {
    let obj = Arc::new(shared_object(0));
    let targets = [PAGE, 4 * PAGE, 2 * PAGE, 3 * PAGE];
    let handles: Vec<_> = targets
        .into_iter()
        .map(|target| {
            let obj = Arc::clone(&obj);
            std::thread::spawn(move || match obj.grow(target) {
                Ok(()) => assert!(obj.size() >= target),
                Err(HostMemError::CannotShrink { current, requested }) => {
                    assert_eq!(requested, target);
                    assert!(current > target);
                }
                Err(other) => panic!("unexpected grow error: {other}"),
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap_or_else(|_| panic!("grow thread panicked"));
    }
    assert_eq!(obj.size(), 4 * PAGE);
    assert_eq!(shm_fd_info(obj.raw_fd_for_test()).0, (4 * PAGE) as u64);
}

#[cfg(unix)]
#[test]
fn map_and_unmap_shared_validate_every_range_and_page_state() {
    let host_page = host_page_size();
    let r = reserve(4);
    let empty_obj = shared_object(0);
    let obj = shared_object(2 * PAGE);

    assert!(matches!(
        r.map_shared(1, PAGE, &obj, 0, Access::ReadWrite),
        Err(HostMemError::Unaligned { page_size: PAGE, .. })
    ));
    assert!(matches!(
        r.map_shared(0, PAGE + host_page.clamp(1, PAGE / 2), &obj, 0, Access::ReadWrite),
        Err(HostMemError::Unaligned { page_size: PAGE, .. })
    ));
    assert!(matches!(
        r.map_shared(4 * PAGE, PAGE, &obj, 0, Access::ReadWrite),
        Err(HostMemError::OutOfRange { size, .. }) if size == 4 * PAGE
    ));
    assert!(matches!(
        r.map_shared(0, PAGE, &obj, 1, Access::ReadWrite),
        Err(HostMemError::Unaligned { page_size, .. }) if page_size == host_page
    ));
    for (target, len, obj_off, expected_size) in [
        (&empty_obj, PAGE, 0, 0),
        (&obj, 3 * PAGE, 0, 2 * PAGE),
        (&obj, 2 * PAGE, PAGE, 2 * PAGE),
        (&obj, PAGE, 2 * PAGE, 2 * PAGE),
        (&obj, PAGE, usize::MAX & !(host_page - 1), 2 * PAGE),
        (&obj, 0, 2 * PAGE + host_page, 2 * PAGE),
    ] {
        assert!(
            matches!(
                r.map_shared(0, len, target, obj_off, Access::ReadWrite),
                Err(HostMemError::ObjectOutOfRange { size, .. }) if size == expected_size
            ),
            "len={len:#x}, obj_off={obj_off:#x}"
        );
    }
    assert_eq!(r.shared_bytes(), 0);
    assert_eq!(r.committed_high_water(), 0);
    assert_table_matches_host(&r);

    ok(r.map_shared(0, 0, &empty_obj, 0, Access::ReadWrite));
    ok(r.map_shared(4 * PAGE, 0, &obj, 2 * PAGE, Access::ReadWrite));
    ok(r.unmap_shared(0, 0));
    ok(r.unmap_shared(4 * PAGE, 0));

    ok(r.commit(0, PAGE, Access::Read));
    ok(r.map_shared(PAGE, PAGE, &obj, 0, Access::ReadWrite));
    assert!(matches!(
        r.map_shared(0, 2 * PAGE, &obj, 0, Access::ReadWrite),
        Err(HostMemError::AlreadyCommitted { offset: 0 })
    ));
    assert!(matches!(
        r.map_shared(PAGE, PAGE, &obj, 0, Access::Read),
        Err(HostMemError::AlreadyCommitted { offset: PAGE })
    ));
    assert!(matches!(
        r.commit(PAGE, PAGE, Access::ReadWrite),
        Err(HostMemError::AlreadyCommitted { offset: PAGE })
    ));
    assert!(matches!(
        r.unmap_shared(0, 2 * PAGE),
        Err(HostMemError::NotMapped { offset: 0 })
    ));
    assert!(matches!(
        r.unmap_shared(PAGE, 2 * PAGE),
        Err(HostMemError::NotMapped { offset }) if offset == 2 * PAGE
    ));
    assert_eq!(state(&r, 0), PageState::Committed(Access::Read));
    assert_eq!(state(&r, 1), PageState::Shared(Access::ReadWrite));
    assert_eq!(r.committed_bytes(), PAGE);
    assert_eq!(r.shared_bytes(), PAGE);
    assert_table_matches_host(&r);
}

#[cfg(unix)]
#[test]
fn shared_object_read_write_zero_stay_coherent_with_mapped_reservations() {
    let obj = shared_object(2 * PAGE);
    let r = reserve(4);
    ok(r.map_shared(PAGE, 2 * PAGE, &obj, 0, Access::ReadWrite));

    // 1. Out-of-range checks refuse before touching the host.
    let mut small = [0_u8; 8];
    assert!(matches!(
        obj.read_at(2 * PAGE, &mut small),
        Err(HostMemError::ObjectOutOfRange { size, .. }) if size == 2 * PAGE
    ));
    assert!(matches!(
        obj.write_at(2 * PAGE - 4, &[1_u8; 8]),
        Err(HostMemError::ObjectOutOfRange { size, .. }) if size == 2 * PAGE
    ));
    assert!(matches!(
        obj.zero_range(usize::MAX, 1),
        Err(HostMemError::ObjectOutOfRange { size, .. }) if size == 2 * PAGE
    ));
    ok(obj.read_at(2 * PAGE, &mut []));
    ok(obj.write_at(2 * PAGE, &[]));
    ok(obj.zero_range(2 * PAGE, 0));

    // 2. Write via SharedObject::write_at -> immediately visible through mapped Reservation.
    let msg = b"hello from pread/pwrite page cache!";
    ok(obj.write_at(13, msg));
    let mut from_map = vec![0_u8; msg.len()];
    ok(r.read_into(PAGE + 13, &mut from_map));
    assert_eq!(from_map.as_slice(), msg);

    // 3. Write through mapped Reservation -> immediately visible via SharedObject::read_at.
    let mapped_msg = b"mutated via mmap alias across page boundary!";
    ok(r.write_from(2 * PAGE - 10, mapped_msg));
    let mut from_obj = vec![0_u8; mapped_msg.len()];
    ok(obj.read_at(PAGE - 10, &mut from_obj));
    assert_eq!(from_obj.as_slice(), mapped_msg);

    // 4. zero_range spans >16 KiB chunk boundary and immediately zeroes the mapped alias.
    ok(r.write_from(PAGE + 20_000, &[0xAB_u8; 16]));
    ok(obj.zero_range(10, 24_000));
    let mut after_zero = vec![0xFF_u8; 32];
    ok(r.read_into(PAGE + 13, &mut after_zero));
    assert!(after_zero.iter().all(|&b| b == 0));
    ok(r.read_into(PAGE + 20_000, &mut after_zero[..16]));
    assert!(after_zero[..16].iter().all(|&b| b == 0));
}

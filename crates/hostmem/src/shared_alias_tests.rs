//! Aliasing, protection, partial-unmap, decommit, and randomized model tests for
//! [`SharedObject`] inside [`Reservation`]s (`docs/arch.md` §11; `docs/arch-plan.md` M6-01).

#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing)]

#[cfg(unix)]
mod unix {
    use crate::access::{Access, PageState};
    use crate::error::HostMemError;
    use crate::layout::ReservationSpec;
    use crate::reservation::Reservation;
    use crate::shared::SharedObject;
    use crate::sys::host_page_size;
    use crate::sys::probe::{host_access, peek, poke};

    const PAGE: usize = 65_536;

    fn reserve(pages: usize) -> Reservation {
        let spec = ReservationSpec {
            size: pages * PAGE,
            page_size: PAGE,
            guard_before: PAGE,
            guard_after: PAGE,
        };
        Reservation::new(spec).unwrap_or_else(|e| panic!("reserve: {e}"))
    }

    fn shared_object(size: usize) -> SharedObject {
        SharedObject::new(size).unwrap_or_else(|e| panic!("SharedObject::new({size:#x}): {e}"))
    }

    fn at(r: &Reservation, offset: usize) -> std::ptr::NonNull<u8> {
        std::ptr::NonNull::new(r.as_ptr().wrapping_add(offset))
            .unwrap_or_else(|| panic!("null data pointer"))
    }

    fn ok(res: Result<(), HostMemError>) {
        res.unwrap_or_else(|e| panic!("unexpected error: {e}"));
    }

    fn state(r: &Reservation, page: usize) -> PageState {
        r.page_state(page * PAGE)
            .unwrap_or_else(|e| panic!("page_state: {e}"))
    }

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
    fn two_reservations_alias_protect_exec_partially_unmap_and_drop_cleanly() {
        let host_page = host_page_size();
        let obj = shared_object(3 * PAGE + host_page);
        let r1 = reserve(6);
        let mut r2 = Some(reserve(6));

        ok(r1.map_shared(PAGE, 3 * PAGE, &obj, 0, Access::ReadWrite));
        let r2_ref = r2.as_ref().unwrap_or_else(|| panic!("r2 live"));
        ok(r2_ref.map_shared(2 * PAGE, 2 * PAGE, &obj, PAGE, Access::Read));
        ok(r2_ref.map_shared(5 * PAGE, PAGE, &obj, host_page, Access::ReadWrite));

        assert_eq!(r1.committed_bytes(), 0, "shared mappings are not private committed bytes");
        assert_eq!(r1.shared_bytes(), 3 * PAGE);
        assert_eq!(r1.committed_high_water(), 4 * PAGE);
        assert_eq!(r2_ref.shared_bytes(), 3 * PAGE);
        assert_eq!(obj.mapped_bytes(), 6 * PAGE);
        assert!(obj.is_mapped());
        assert_table_matches_host(&r1);
        assert_table_matches_host(r2_ref);

        assert!(poke(at(&r1, 2 * PAGE + 9), 0x42));
        assert_eq!(peek(at(r2_ref, 2 * PAGE + 9)), Some(0x42));
        assert!(!poke(at(r2_ref, 2 * PAGE + 9), 0x99), "read-only alias refuses writes");
        assert!(poke(at(r2_ref, 5 * PAGE + 5), 0x7E));
        assert_eq!(peek(at(&r1, PAGE + host_page + 5)), Some(0x7E));

        ok(r1.set_exec(PAGE, 2 * PAGE, true));
        ok(r1.check_exec(PAGE, 2 * PAGE));
        ok(r1.protect(PAGE, 2 * PAGE, Access::Read));
        assert_eq!(state(&r1, 1), PageState::Shared(Access::Read));
        ok(r1.check_exec(PAGE, 2 * PAGE));
        assert!(matches!(
            r1.check_access(PAGE + 3, 1, Access::ReadWrite),
            Err(HostMemError::AccessDenied {
                offset,
                required: Access::ReadWrite,
                actual: PageState::Shared(Access::Read),
            }) if offset == PAGE + 3
        ));
        ok(r1.protect(PAGE, PAGE, Access::None));
        assert!(r1.check_exec(PAGE, 1).is_err(), "Access::None clears PERM_EXEC");
        assert_eq!(peek(at(&r1, PAGE + host_page + 5)), None);
        assert_eq!(peek(at(r2_ref, 5 * PAGE + 5)), Some(0x7E), "peer keeps access");

        // Mapping initially at `Access::None` and upgrading via `protect` to `ReadWrite`.
        ok(r1.map_shared(4 * PAGE, PAGE, &obj, 2 * PAGE, Access::None));
        assert_eq!(peek(at(&r1, 4 * PAGE)), None);
        ok(r1.protect(4 * PAGE, PAGE, Access::ReadWrite));
        assert!(poke(at(&r1, 4 * PAGE + 11), 0x33));
        assert_eq!(peek(at(r2_ref, 3 * PAGE + 11)), Some(0x33));
        assert_table_matches_host(&r1);

        // Partial `unmap_shared` splits the 3-page mapping in `r1` (`[PAGE, 4*PAGE)` -> 1 and 3).
        ok(r1.unmap_shared(2 * PAGE, PAGE));
        assert_eq!(state(&r1, 1), PageState::Shared(Access::None));
        assert_eq!(state(&r1, 2), PageState::Reserved);
        assert_eq!(state(&r1, 3), PageState::Shared(Access::ReadWrite));
        assert_eq!(r1.shared_bytes(), 3 * PAGE);
        assert_eq!(obj.mapped_bytes(), 6 * PAGE);
        ok(r1.commit(2 * PAGE, PAGE, Access::ReadWrite));
        assert_eq!(peek(at(&r1, 2 * PAGE + 9)), Some(0));
        assert!(poke(at(&r1, 2 * PAGE + 9), 0x11));
        assert_eq!(peek(at(r2_ref, 2 * PAGE + 9)), Some(0x42), "shared object untouched");

        // `decommit` over a mixed range (`Shared` + `Committed` + `Shared`) detaches and discards.
        ok(r1.decommit(PAGE, 4 * PAGE));
        assert_eq!(r1.committed_bytes(), 0);
        assert_eq!(r1.shared_bytes(), 0);
        assert_eq!(obj.mapped_bytes(), 3 * PAGE);
        assert_table_matches_host(&r1);

        let _ = r2.take();
        assert_eq!(obj.mapped_bytes(), 0);
        assert!(!obj.is_mapped());
    }

    #[test]
    fn dropping_the_caller_handle_keeps_existing_mappings_usable() {
        let r = reserve(2);
        {
            let obj = shared_object(PAGE);
            ok(r.map_shared(0, PAGE, &obj, 0, Access::ReadWrite));
            assert!(poke(at(&r, 64), 0xAE));
        }
        assert_eq!(state(&r, 0), PageState::Shared(Access::ReadWrite));
        assert_eq!(peek(at(&r, 64)), Some(0xAE));
        assert!(poke(at(&r, 65), 0xBF));
        assert_eq!(peek(at(&r, 65)), Some(0xBF));
        ok(r.unmap_shared(0, PAGE));
        assert_eq!(state(&r, 0), PageState::Reserved);
        assert_table_matches_host(&r);
    }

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
    fn random_shared_and_private_operations_keep_tables_host_and_aliases_in_step() {
        const PAGES: usize = 8;
        const OBJ_PAGES: usize = 6;
        let levels = [Access::None, Access::Read, Access::ReadWrite];
        let r = reserve(PAGES);
        let peer = reserve(OBJ_PAGES);
        let obj = shared_object(OBJ_PAGES * PAGE);
        ok(peer.map_shared(0, OBJ_PAGES * PAGE, &obj, 0, Access::ReadWrite));

        let mut model: [PageState; PAGES] = [PageState::Reserved; PAGES];
        let mut priv_data = [0_u8; PAGES];
        let mut shm_data = [0_u8; OBJ_PAGES];
        let mut mapped_in_r: [Option<usize>; PAGES] = [None; PAGES];
        let mut rng = Rng(0xA5A5_5A5A_1234_5678);

        for step in 0..300 {
            let start = rng.next(PAGES);
            let count = 1 + rng.next(PAGES - start);
            let range = start..start + count;
            let access = levels[rng.next(3)];
            let (offset, len) = (start * PAGE, count * PAGE);

            match rng.next(6) {
                0 => {
                    let res = r.commit(offset, len, access);
                    if model[range.clone()].iter().all(|s| *s == PageState::Reserved) {
                        ok(res);
                        model[range.clone()].fill(PageState::Committed(access));
                        priv_data[range].fill(0);
                    } else {
                        assert!(matches!(res, Err(HostMemError::AlreadyCommitted { .. })));
                    }
                }
                1 if count <= OBJ_PAGES => {
                    let obj_start = rng.next(OBJ_PAGES - count + 1);
                    let res = r.map_shared(offset, len, &obj, obj_start * PAGE, access);
                    if model[range.clone()].iter().all(|s| *s == PageState::Reserved) {
                        ok(res);
                        model[range.clone()].fill(PageState::Shared(access));
                        for (i, p) in range.enumerate() {
                            mapped_in_r[p] = Some(obj_start + i);
                        }
                    } else {
                        assert!(matches!(res, Err(HostMemError::AlreadyCommitted { .. })));
                    }
                }
                2 => {
                    let res = r.protect(offset, len, access);
                    if model[range.clone()].iter().all(|s| *s != PageState::Reserved) {
                        ok(res);
                        for s in &mut model[range] {
                            *s = match *s {
                                PageState::Committed(_) => PageState::Committed(access),
                                PageState::Shared(_) => PageState::Shared(access),
                                PageState::Reserved => PageState::Reserved,
                            };
                        }
                    } else {
                        assert!(matches!(res, Err(HostMemError::NotCommitted { .. })));
                    }
                }
                3 => {
                    let res = r.unmap_shared(offset, len);
                    if model[range.clone()].iter().all(|s| matches!(s, PageState::Shared(_))) {
                        ok(res);
                        model[range.clone()].fill(PageState::Reserved);
                        mapped_in_r[range].fill(None);
                    } else {
                        assert!(matches!(res, Err(HostMemError::NotMapped { .. })));
                    }
                }
                4 => {
                    ok(r.decommit(offset, len));
                    model[range.clone()].fill(PageState::Reserved);
                    priv_data[range.clone()].fill(0);
                    mapped_in_r[range].fill(None);
                }
                _ => {
                    let byte = 1 + (step % 250) as u8;
                    for p in range {
                        let wrote = poke(at(&r, p * PAGE + 23), byte);
                        assert_eq!(wrote, model[p].access() == Access::ReadWrite, "step {step}");
                        if wrote {
                            match mapped_in_r[p] {
                                Some(op) => shm_data[op] = byte,
                                None => priv_data[p] = byte,
                            }
                        }
                    }
                }
            }

            for p in 0..PAGES {
                assert_eq!(state(&r, p), model[p], "step {step} page {p}");
                let expected = match (model[p].access() != Access::None, mapped_in_r[p]) {
                    (false, _) => None,
                    (true, Some(op)) => Some(shm_data[op]),
                    (true, None) => Some(priv_data[p]),
                };
                assert_eq!(peek(at(&r, p * PAGE + 23)), expected, "step {step} page {p}");
            }
            for (op, &expected_byte) in shm_data.iter().enumerate() {
                assert_eq!(peek(at(&peer, op * PAGE + 23)), Some(expected_byte), "step {step}");
            }
            let priv_pages = model.iter().filter(|s| matches!(s, PageState::Committed(_))).count();
            let shm_pages = model.iter().filter(|s| matches!(s, PageState::Shared(_))).count();
            assert_eq!(r.committed_bytes(), priv_pages * PAGE, "step {step}");
            assert_eq!(r.shared_bytes(), shm_pages * PAGE, "step {step}");
            assert_eq!(obj.mapped_bytes(), (OBJ_PAGES + shm_pages) * PAGE, "step {step}");
            if step % 25 == 0 {
                assert_table_matches_host(&r);
            }
        }
        assert_table_matches_host(&r);
    }
}

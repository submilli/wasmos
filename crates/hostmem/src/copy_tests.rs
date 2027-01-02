//! Unit and concurrency tests for [`Reservation`]'s race-tolerant copies and atomic word
//! operations (`docs/arch.md` I6, §11.2, §11.3; `docs/arch-plan.md` M6-02).

#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use std::sync::{Arc, Barrier};
use std::thread;

use crate::{Access, HostMemError, PageState, Reservation, ReservationSpec};
#[cfg(unix)]
use crate::SharedObject;

const PAGE: usize = 65_536;

fn reserve(pages: usize) -> Reservation {
    Reservation::new(ReservationSpec {
        size: pages * PAGE,
        page_size: PAGE,
        guard_before: PAGE,
        guard_after: PAGE,
    })
    .unwrap_or_else(|e| panic!("reserve: {e}"))
}

/// A move and a fill of every length around the step they go in, at every distance that
/// makes the two ranges of a move overlap one way or the other, against a model.
#[test]
fn a_move_keeps_an_overlap_and_a_fill_stays_in_its_range_at_every_length() {
    let r = reserve(2);
    r.commit(0, PAGE, Access::ReadWrite).unwrap_or_else(|e| panic!("commit: {e}"));
    let mut model: Vec<u8> = (0..4096_usize).map(|i| (i.wrapping_mul(31) % 251) as u8).collect();
    r.write_from(0, &model).unwrap_or_else(|e| panic!("write: {e}"));
    let same = |r: &Reservation, model: &[u8], what: &str| {
        let mut seen = vec![0_u8; model.len()];
        r.read_into(0, &mut seen).unwrap_or_else(|e| panic!("read: {e}"));
        assert!(seen == model, "{what}");
    };
    for len in [0_usize, 1, 7, 64, 511, 512, 513, 1024, 1500] {
        for (src, dst) in [(100_usize, 100_usize), (100, 101), (101, 100), (100, 611), (611, 100), (0, 2000)] {
            r.move_within(dst, src, len).unwrap_or_else(|e| panic!("move: {e}"));
            model.copy_within(src..src + len, dst);
            same(&r, &model, &format!("move of {len} from {src} to {dst}"));
        }
        r.fill_with(333, len as u8, len).unwrap_or_else(|e| panic!("fill: {e}"));
        model[333..333 + len].fill(len as u8);
        same(&r, &model, &format!("fill of {len}"));
    }
    // What the table refuses changes nothing: a source that cannot be read, a destination
    // that cannot be written, and a range that leaves the reservation.
    assert!(matches!(r.move_within(0, PAGE - 1, 2), Err(HostMemError::AccessDenied { .. })));
    assert!(matches!(r.move_within(PAGE - 1, 0, 2), Err(HostMemError::AccessDenied { .. })));
    assert!(matches!(r.fill_with(PAGE - 600, 9, 601), Err(HostMemError::AccessDenied { .. })));
    assert!(matches!(r.move_within(0, 2 * PAGE - 1, 2), Err(HostMemError::OutOfRange { .. })));
    assert!(!r.host_move(PAGE - 1, 0, 2) && !r.host_fill(PAGE - 600, 9, 601));
    same(&r, &model, "a refusal");
    assert!(r.host_move(0, 8, 600) && r.host_fill(1, 7, 600));
}

#[test]
fn copies_and_atomics_enforce_bounds_permissions_exec_and_alignment() {
    let r = reserve(4);
    // Page 0: Reserved. Page 1: Committed(None). Page 2: Committed(Read). Page 3: Committed(RW).
    r.commit(PAGE, PAGE, Access::None).unwrap_or_else(|e| panic!("commit p1: {e}"));
    r.commit(2 * PAGE, PAGE, Access::Read).unwrap_or_else(|e| panic!("commit p2: {e}"));
    r.commit(3 * PAGE, PAGE, Access::ReadWrite).unwrap_or_else(|e| panic!("commit p3: {e}"));

    // Out-of-bounds and wrapping ranges fail with OutOfRange without touching dst.
    let mut dst = [0xAA_u8; 8];
    for (off, len) in [(4 * PAGE, 1), (4 * PAGE - 4, 8), (usize::MAX - 2, 8), (4 * PAGE + 1, 0)] {
        let mut buf = vec![0xAA_u8; len];
        assert!(matches!(r.read_into(off, &mut buf), Err(HostMemError::OutOfRange { .. })));
        assert!(buf.iter().all(|&b| b == 0xAA));
        assert!(matches!(r.write_from(off, &buf), Err(HostMemError::OutOfRange { .. })));
        assert!(matches!(r.fetch_into(off, &mut buf), Err(HostMemError::OutOfRange { .. })));
        if len > 0 {
            assert!(matches!(r.is_zero(off, len), Err(HostMemError::OutOfRange { .. })));
        }
    }

    // Empty ranges inside or at the exact end of the reservation succeed without access.
    assert!(r.read_into(0, &mut []).is_ok());
    assert!(r.write_from(PAGE, &[]).is_ok());
    assert!(r.fetch_into(4 * PAGE, &mut []).is_ok());
    assert_eq!(r.is_zero(0, 0).ok(), Some(true));

    // Reserved (page 0) and Access::None (page 1) refuse reads, writes, fetches, and atomics.
    for (base, expected_state) in [(0, PageState::Reserved), (PAGE, PageState::Committed(Access::None))] {
        assert!(matches!(
            r.read_into(base, &mut dst),
            Err(HostMemError::AccessDenied { offset, required: Access::Read, actual })
                if offset == base && actual == expected_state
        ));
        assert_eq!(dst, [0xAA; 8], "failed read_into must leave dst untouched");
        assert!(matches!(
            r.write_from(base, &[1, 2, 3, 4]),
            Err(HostMemError::AccessDenied { offset, required: Access::ReadWrite, actual })
                if offset == base && actual == expected_state
        ));
        assert!(matches!(r.is_zero(base, 16), Err(HostMemError::AccessDenied { .. })));
        assert!(matches!(r.atomic_load_u32(base), Err(HostMemError::AccessDenied { .. })));
        assert!(matches!(r.atomic_store_u32(base, 1), Err(HostMemError::AccessDenied { .. })));
        assert!(matches!(r.atomic_cmpxchg_u32(base, 0, 1), Err(HostMemError::AccessDenied { .. })));
        assert!(matches!(r.atomic_load_u64(base), Err(HostMemError::AccessDenied { .. })));
        assert!(matches!(r.atomic_store_u64(base, 1), Err(HostMemError::AccessDenied { .. })));
        assert!(matches!(r.atomic_cmpxchg_u64(base, 0, 1), Err(HostMemError::AccessDenied { .. })));
    }

    // Read-only page (page 2) permits reads, is_zero, and atomic loads, but refuses writes and
    // atomic compare-exchange EVEN WHEN expected != actual (no hardware write fault!).
    assert_eq!(r.is_zero(2 * PAGE, PAGE).ok(), Some(true));
    assert!(r.read_into(2 * PAGE, &mut dst).is_ok());
    assert_eq!(dst, [0; 8]);
    assert_eq!(r.atomic_load_u32(2 * PAGE).ok(), Some(0));
    assert_eq!(r.atomic_load_u64(2 * PAGE).ok(), Some(0));
    assert!(matches!(
        r.write_from(2 * PAGE, &[1]),
        Err(HostMemError::AccessDenied { required: Access::ReadWrite, .. })
    ));
    assert!(matches!(
        r.atomic_store_u32(2 * PAGE, 5),
        Err(HostMemError::AccessDenied { required: Access::ReadWrite, .. })
    ));
    assert!(matches!(
        r.atomic_cmpxchg_u32(2 * PAGE, 999, 5),
        Err(HostMemError::AccessDenied { required: Access::ReadWrite, .. })
    ));
    assert!(matches!(
        r.atomic_cmpxchg_u64(2 * PAGE, 999, 5),
        Err(HostMemError::AccessDenied { required: Access::ReadWrite, .. })
    ));

    // Cross-page write from Read (page 2) into RW (page 3) or RW -> OutOfRange writes nothing.
    assert!(matches!(
        r.write_from(3 * PAGE - 4, &[9; 8]),
        Err(HostMemError::AccessDenied { offset, required: Access::ReadWrite, .. })
            if offset == 3 * PAGE - 4
    ));
    assert_eq!(r.atomic_load_u32(3 * PAGE).ok(), Some(0), "refused cross-page write must not write");

    // `fetch_into` requires PERM_EXEC in addition to PERM_READ.
    r.write_from(3 * PAGE + 16, &[0x13, 0x00, 0x00, 0x00])
        .unwrap_or_else(|e| panic!("write inst: {e}"));
    let mut inst = [0_u8; 4];
    assert!(matches!(
        r.fetch_into(3 * PAGE + 16, &mut inst),
        Err(HostMemError::NotExecutable { offset }) if offset == 3 * PAGE + 16
    ));
    r.set_exec(3 * PAGE, PAGE, true).unwrap_or_else(|e| panic!("set_exec: {e}"));
    r.fetch_into(3 * PAGE + 16, &mut inst).unwrap_or_else(|e| panic!("fetch_into: {e}"));
    assert_eq!(inst, [0x13, 0x00, 0x00, 0x00]);

    // Misaligned atomic word offsets fail with MisalignedAtomic before touching memory (even on
    // reserved page 0 or out-of-range offsets).
    for bad32 in [1, 2, 3, 3 * PAGE + 1, 3 * PAGE + 2, 3 * PAGE + 3, 4 * PAGE + 2] {
        assert!(matches!(
            r.atomic_load_u32(bad32),
            Err(HostMemError::MisalignedAtomic { offset, align: 4 }) if offset == bad32
        ));
        assert!(matches!(
            r.atomic_store_u32(bad32, 1),
            Err(HostMemError::MisalignedAtomic { offset, align: 4 }) if offset == bad32
        ));
        assert!(matches!(
            r.atomic_cmpxchg_u32(bad32, 0, 1),
            Err(HostMemError::MisalignedAtomic { offset, align: 4 }) if offset == bad32
        ));
    }
    for bad64 in [1, 2, 4, 7, 3 * PAGE + 4, 3 * PAGE + 6, 4 * PAGE + 4] {
        assert!(matches!(
            r.atomic_load_u64(bad64),
            Err(HostMemError::MisalignedAtomic { offset, align: 8 }) if offset == bad64
        ));
        assert!(matches!(
            r.atomic_store_u64(bad64, 1),
            Err(HostMemError::MisalignedAtomic { offset, align: 8 }) if offset == bad64
        ));
        assert!(matches!(
            r.atomic_cmpxchg_u64(bad64, 0, 1),
            Err(HostMemError::MisalignedAtomic { offset, align: 8 }) if offset == bad64
        ));
    }
}

#[test]
fn unaligned_peeled_copies_is_zero_and_word_atomics_preserve_exact_bytes() {
    let r = reserve(3);
    r.commit(0, 2 * PAGE, Access::ReadWrite)
        .unwrap_or_else(|e| panic!("commit: {e}"));

    // Exercise every alignment `(0..8)` and every length `(0..=40)` including fast paths (1, 2, 4, 8)
    // and cross-page straddles around `PAGE`.
    for align in 0..8 {
        for len in 0..=40 {
            let base = PAGE - 20 + align;
            let pattern: Vec<u8> = (0..len)
                .map(|i| u8::try_from((i * 37 + align * 13 + len) & 0xFF).unwrap_or(0))
                .collect();
            // Surround with sentinel bytes to catch off-by-one writes.
            r.write_from(base - 1, &[0xEE]).unwrap_or_else(|e| panic!("pre-sentinel: {e}"));
            r.write_from(base + len, &[0xFF]).unwrap_or_else(|e| panic!("post-sentinel: {e}"));
            r.write_from(base, &pattern).unwrap_or_else(|e| panic!("write_from: {e}"));

            let mut out = vec![0_u8; len];
            r.read_into(base, &mut out).unwrap_or_else(|e| panic!("read_into: {e}"));
            assert_eq!(out, pattern, "align={align}, len={len}");

            let mut pre = [0_u8; 1];
            let mut post = [0_u8; 1];
            r.read_into(base - 1, &mut pre).unwrap_or_else(|e| panic!("pre: {e}"));
            r.read_into(base + len, &mut post).unwrap_or_else(|e| panic!("post: {e}"));
            assert_eq!(pre, [0xEE], "align={align}, len={len} clobbered byte before");
            assert_eq!(post, [0xFF], "align={align}, len={len} clobbered byte after");
        }
    }

    // Verify `is_zero` detects a single non-zero byte at every position (head, word body, tail).
    r.decommit(0, PAGE).unwrap_or_else(|e| panic!("decommit: {e}"));
    r.commit(0, PAGE, Access::ReadWrite).unwrap_or_else(|e| panic!("recommit: {e}"));
    assert_eq!(r.is_zero(0, PAGE).ok(), Some(true));
    for off in [0, 1, 2, 3, 7, 8, 15, 16, 23, 31, 63, 4095] {
        r.write_from(off, &[0x80]).unwrap_or_else(|e| panic!("poke: {e}"));
        for start in 0..=off.min(9) {
            let len = (off + 9).saturating_sub(start);
            assert_eq!(r.is_zero(start, len).ok(), Some(false), "start={start}, off={off}");
        }
        r.write_from(off, &[0]).unwrap_or_else(|e| panic!("clear: {e}"));
        assert_eq!(r.is_zero(0, 4120).ok(), Some(true));
    }

    // 8-bit, 16-bit, 32-bit and 64-bit atomic load / store / cmpxchg agree on little-endian byte order.
    r.atomic_store_u8(241, 0xA5).unwrap_or_else(|e| panic!("store8: {e}"));
    assert_eq!(r.atomic_load_u8(241).ok(), Some(0xA5));
    assert!(matches!(
        r.atomic_load_u16(243),
        Err(HostMemError::MisalignedAtomic { offset: 243, align: 2 })
    ));
    assert!(matches!(
        r.atomic_store_u16(245, 0x1234),
        Err(HostMemError::MisalignedAtomic { offset: 245, align: 2 })
    ));
    r.atomic_store_u16(246, 0xBEEF).unwrap_or_else(|e| panic!("store16: {e}"));
    let mut raw2 = [0_u8; 2];
    r.read_into(246, &mut raw2).unwrap_or_else(|e| panic!("read2: {e}"));
    assert_eq!(raw2, [0xEF, 0xBE]);
    assert_eq!(r.atomic_load_u16(246).ok(), Some(0xBEEF));

    let at32 = 256;
    r.atomic_store_u32(at32, 0x1234_5678).unwrap_or_else(|e| panic!("store32: {e}"));
    let mut raw4 = [0_u8; 4];
    r.read_into(at32, &mut raw4).unwrap_or_else(|e| panic!("read4: {e}"));
    assert_eq!(raw4, [0x78, 0x56, 0x34, 0x12]);
    assert_eq!(r.atomic_cmpxchg_u32(at32, 0, 99).ok(), Some(Err(0x1234_5678)));
    assert_eq!(r.atomic_cmpxchg_u32(at32, 0x1234_5678, 0xDEAD_BEEF).ok(), Some(Ok(0x1234_5678)));
    assert_eq!(r.atomic_load_u32(at32).ok(), Some(0xDEAD_BEEF));

    let at64 = 512;
    r.atomic_store_u64(at64, 0x0102_0304_0506_0708).unwrap_or_else(|e| panic!("store64: {e}"));
    let mut raw8 = [0_u8; 8];
    r.read_into(at64, &mut raw8).unwrap_or_else(|e| panic!("read8: {e}"));
    assert_eq!(raw8, [8, 7, 6, 5, 4, 3, 2, 1]);
    assert_eq!(r.atomic_cmpxchg_u64(at64, 0, 1).ok(), Some(Err(0x0102_0304_0506_0708)));
    assert_eq!(
        r.atomic_cmpxchg_u64(at64, 0x0102_0304_0506_0708, 0xCAFE_BABE_FEED_FACE).ok(),
        Some(Ok(0x0102_0304_0506_0708))
    );
    assert_eq!(r.atomic_load_u64(at64).ok(), Some(0xCAFE_BABE_FEED_FACE));
}

#[cfg(unix)]
#[test]
fn concurrent_copies_and_atomics_across_aliased_reservations_are_race_free_and_tear_free() {
    let shm = SharedObject::new(PAGE).unwrap_or_else(|e| panic!("shm: {e}"));
    let res_a = Arc::new(reserve(4));
    let res_b = Arc::new(reserve(4));
    res_a
        .map_shared(PAGE, PAGE, &shm, 0, Access::ReadWrite)
        .unwrap_or_else(|e| panic!("map A: {e}"));
    res_b
        .map_shared(2 * PAGE, PAGE, &shm, 0, Access::ReadWrite)
        .unwrap_or_else(|e| panic!("map B: {e}"));

    // 4 threads (2 on res_a at PAGE, 2 on res_b at 2*PAGE):
    // - CAS increment u32 counter at +0 and u64 counter at +8 (no lost updates!)
    // - Write alternating all-0x5555... / all-0xAAAA... aligned 8-byte words via `write_from` at
    //   +16 while peers read via `read_into` (must never tear an aligned 8-byte word!)
    // - Write overlapping unaligned 73-byte slices at +64 while peers read overlapping 73-byte
    //   slices and `is_zero` checks (exercises mixed-width atomic copies under ThreadSanitizer!).
    let iters: u64 = 10_000;
    let threads: u64 = 4;
    let barrier = Arc::new(Barrier::new(usize::try_from(threads).unwrap_or(4)));

    thread::scope(|s| {
        for t in 0..threads {
            let (res, base) = if t % 2 == 0 {
                (Arc::clone(&res_a), PAGE)
            } else {
                (Arc::clone(&res_b), 2 * PAGE)
            };
            let bar = Arc::clone(&barrier);
            s.spawn(move || {
                bar.wait();
                let pattern_a = 0x5555_5555_5555_5555_u64.to_le_bytes();
                let pattern_b = 0xAAAA_AAAA_AAAA_AAAA_u64.to_le_bytes();
                let blob = [u8::try_from(t + 1).unwrap_or(1); 73];
                let mut read_word = [0_u8; 8];
                let mut read_blob = [0_u8; 73];

                for i in 0..iters {
                    // 32-bit CAS loop at +0.
                    let mut cur32 = res.atomic_load_u32(base).unwrap_or_else(|e| panic!("l32: {e}"));
                    loop {
                        match res
                            .atomic_cmpxchg_u32(base, cur32, cur32.wrapping_add(1))
                            .unwrap_or_else(|e| panic!("cas32: {e}"))
                        {
                            Ok(_) => break,
                            Err(actual) => cur32 = actual,
                        }
                    }

                    // 64-bit CAS loop at +8.
                    let mut cur64 =
                        res.atomic_load_u64(base + 8).unwrap_or_else(|e| panic!("l64: {e}"));
                    loop {
                        match res
                            .atomic_cmpxchg_u64(base + 8, cur64, cur64.wrapping_add(1))
                            .unwrap_or_else(|e| panic!("cas64: {e}"))
                        {
                            Ok(_) => break,
                            Err(actual) => cur64 = actual,
                        }
                    }

                    // Aligned 8-byte `write_from` / `read_into` at +16 must be single-copy atomic.
                    let chosen = if (i + t) % 2 == 0 { &pattern_a } else { &pattern_b };
                    res.write_from(base + 16, chosen).unwrap_or_else(|e| panic!("w8: {e}"));
                    res.read_into(base + 16, &mut read_word).unwrap_or_else(|e| panic!("r8: {e}"));
                    assert!(
                        read_word == pattern_a || read_word == pattern_b,
                        "torn 8-byte aligned copy: {read_word:x?}"
                    );

                    // Unaligned overlapping bulk copies + `is_zero` at +63.
                    res.write_from(base + 63, &blob).unwrap_or_else(|e| panic!("w73: {e}"));
                    res.read_into(base + 63, &mut read_blob).unwrap_or_else(|e| panic!("r73: {e}"));
                    let _ = res.is_zero(base + 63, 73).unwrap_or_else(|e| panic!("z73: {e}"));
                }
            });
        }
    });

    let expected = threads * iters;
    assert_eq!(res_a.atomic_load_u32(PAGE).ok(), u32::try_from(expected).ok());
    assert_eq!(res_b.atomic_load_u32(2 * PAGE).ok(), u32::try_from(expected).ok());
    assert_eq!(res_a.atomic_load_u64(PAGE + 8).ok(), Some(expected));
    assert_eq!(res_b.atomic_load_u64(2 * PAGE + 8).ok(), Some(expected));
}

#[test]
fn concurrent_protect_and_decommit_against_copies_never_fault_host() {
    let res = Arc::new(reserve(2));
    let barrier = Arc::new(Barrier::new(3));
    let rounds = 1_500_usize;

    thread::scope(|s| {
        // Thread 1: repeatedly commits, protects RO / None / RW, and decommits page 0.
        let r1 = Arc::clone(&res);
        let b1 = Arc::clone(&barrier);
        s.spawn(move || {
            b1.wait();
            for _ in 0..rounds {
                r1.commit(0, PAGE, Access::ReadWrite)
                    .unwrap_or_else(|e| panic!("commit: {e}"));
                r1.protect(0, PAGE, Access::Read)
                    .unwrap_or_else(|e| panic!("protect RO: {e}"));
                r1.protect(0, PAGE, Access::None)
                    .unwrap_or_else(|e| panic!("protect None: {e}"));
                r1.protect(0, PAGE, Access::ReadWrite)
                    .unwrap_or_else(|e| panic!("protect RW: {e}"));
                r1.decommit(0, PAGE)
                    .unwrap_or_else(|e| panic!("decommit: {e}"));
            }
        });

        // Thread 2 & 3: hammer `read_into`, `write_from`, `is_zero`, and `atomic_*` on page 0.
        // Every call must either succeed or cleanly return `AccessDenied` — never SIGSEGV/SIGBUS.
        for _ in 0..2 {
            let r2 = Arc::clone(&res);
            let b2 = Arc::clone(&barrier);
            s.spawn(move || {
                b2.wait();
                let mut buf = [0_u8; 128];
                for _ in 0..(rounds * 4) {
                    let _ = r2.read_into(0, &mut buf);
                    let _ = r2.write_from(0, &[0x42; 128]);
                    let _ = r2.is_zero(0, 256);
                    let _ = r2.atomic_load_u32(0);
                    let _ = r2.atomic_cmpxchg_u32(0, 0, 1);
                    let _ = r2.atomic_load_u64(8);
                    let _ = r2.atomic_cmpxchg_u64(8, 0, 1);
                }
            });
        }
    });
}

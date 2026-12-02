//! M3-03: bulk memory operations whose range only partly lies in a protected page, the paths
//! that share their host calls, and the checks that must not get in the way (`docs/arch.md`
//! §6.2, §15). The layout and the harness are in `protected_pages.rs`.

use super::encode::{T_2, T_3, T_GET, TestModule, i32c, i64c, local, sleb};
use super::ops::CONST_LENS;
use super::{FAULT, Kind, Outcome, PAGE, PAGES, SCRATCH, Space, outcome};

/// `memory.copy dst_memory src_memory`
const fn copy(dst_memory: u8, src_memory: u8) -> [u8; 4] {
    [0xfc, 0x0a, dst_memory, src_memory]
}

/// `copy(dst, src, len)`, `fill(dst, len)` and `init(dst, len)` with lengths known only at run
/// time, so each is a host call, plus `peek` and `poke`. The data segment covers three pages.
fn dynamic_bulk_module() -> TestModule {
    let mut module = TestModule::default().with_peek_and_poke();
    module.passive_data.push(vec![0x77; 3 * PAGE as usize]);
    module.func(T_3, "copy", [&local(0)[..], &local(1), &local(2), &copy(0, 0)].concat());
    module.func(T_2, "fill", [&local(0)[..], &i32c(0xaa), &local(1), &[0xfc, 0x0b, 0]].concat());
    // `local.get 1; i32.wrap_i64` is the length.
    module.func(T_2, "init", [&local(0)[..], &i32c(0), &local(1), &[0xa7, 0xfc, 0x08, 0, 0]].concat());
    module
}

#[test]
fn a_bulk_operation_over_a_protected_page_traps_before_it_moves_a_byte() {
    let mut space = Space::new();
    let instance = space.load(&dynamic_bulk_module().encode());
    // Two pages, starting 100 bytes into the page before the protected one: the first and the
    // last byte are accessible and only a page in the middle is not.
    let len = 2 * PAGE;
    for kind in Kind::PROTECTED {
        let range = kind.addr() - PAGE + 100;
        let (first, last) = (range, range + len - 8);
        let (before, after) = (0x1111_0000 + kind.addr(), 0x2222_0000 + kind.addr());
        space.ok(instance, "poke", &[first, before]);
        space.ok(instance, "poke", &[last, after]);
        space.ok(instance, "poke", &[SCRATCH, 0x3333]);

        let reads = if kind == Kind::ReadOnly { Outcome::Done } else { FAULT };
        let got = outcome(&space.call(instance, "copy", &[SCRATCH, range, len]));
        assert_eq!(got, reads, "copy from a range over a {kind:?} page");
        if reads == Outcome::Done {
            assert_eq!(space.ok(instance, "peek", &[SCRATCH]), before);
            assert_eq!(space.ok(instance, "peek", &[SCRATCH + len - 8]), after);
        } else {
            assert_eq!(space.ok(instance, "peek", &[SCRATCH]), 0x3333, "nothing was copied");
        }

        for (name, args) in [
            ("copy", vec![range, SCRATCH + 2 * len, len]),
            ("fill", vec![range, len]),
            ("init", vec![range, len]),
        ] {
            let got = outcome(&space.call(instance, name, &args));
            assert_eq!(got, FAULT, "{name} to a range over a {kind:?} page");
            assert_eq!(space.ok(instance, "peek", &[first]), before, "{name} wrote before the page");
            assert_eq!(space.ok(instance, "peek", &[last]), after, "{name} wrote after the page");
        }
    }
}

#[test]
fn a_bulk_operation_is_checked_to_the_byte() {
    let mut space = Space::new();
    let instance = space.load(&dynamic_bulk_module().encode());
    for kind in Kind::PROTECTED {
        let (start, end) = (kind.addr(), kind.addr() + PAGE);
        let read = if kind == Kind::ReadOnly { Outcome::Done } else { FAULT };
        // (dst or src, len) and whether the range stays out of the page.
        for (at, len, clear) in [
            (start - PAGE, PAGE, true),
            (start - 1, 1, true),
            (end, 1, true),
            (end, PAGE, true),
            (start - 1, 2, false),
            (start - PAGE, PAGE + 1, false),
            (start, 1, false),
            (end - 1, 1, false),
            (end - 1, 2, false),
            (start + 100, 1, false),
        ] {
            let write = if clear { Outcome::Done } else { FAULT };
            let what = format!("at {at:#x} for {len:#x} bytes ({kind:?} page)");
            assert_eq!(outcome(&space.call(instance, "fill", &[at, len])), write, "fill {what}");
            assert_eq!(outcome(&space.call(instance, "init", &[at, len])), write, "init {what}");
            let to = outcome(&space.call(instance, "copy", &[at, SCRATCH, len]));
            assert_eq!(to, write, "copy to {what}");
            let from = outcome(&space.call(instance, "copy", &[SCRATCH, at, len]));
            assert_eq!(from, if clear { Outcome::Done } else { read }, "copy from {what}");
        }
        // An empty range touches nothing, wherever it is.
        for at in [start, start + 100, end - 1] {
            assert_eq!(outcome(&space.call(instance, "fill", &[at, 0])), Outcome::Done);
            assert_eq!(outcome(&space.call(instance, "init", &[at, 0])), Outcome::Done);
            assert_eq!(outcome(&space.call(instance, "copy", &[at, at, 0])), Outcome::Done);
        }
    }
}

#[test]
fn the_check_leaves_the_semantics_of_bulk_operations_alone() {
    let mut space = Space::new();
    let instance = space.load(&dynamic_bulk_module().encode());
    let end = PAGES * PAGE;

    // Out of bounds is still out of bounds, an empty range at the very end is still fine, and
    // one past it is not.
    assert_eq!(outcome(&space.call(instance, "copy", &[end - PAGE, SCRATCH, PAGE + 1])), FAULT);
    assert_eq!(outcome(&space.call(instance, "copy", &[SCRATCH, end - PAGE, PAGE + 1])), FAULT);
    assert_eq!(outcome(&space.call(instance, "fill", &[end - 1, 2])), FAULT);
    assert_eq!(outcome(&space.call(instance, "init", &[SCRATCH, 3 * PAGE + 1])), FAULT);
    assert_eq!(outcome(&space.call(instance, "copy", &[end, end, 0])), Outcome::Done);
    assert_eq!(outcome(&space.call(instance, "fill", &[end, 0])), Outcome::Done);
    assert_eq!(outcome(&space.call(instance, "copy", &[end + 1, end, 0])), FAULT);
    assert_eq!(outcome(&space.call(instance, "fill", &[u64::MAX, 2])), FAULT);

    // A whole accessible page, up to the last byte of the memory.
    assert_eq!(outcome(&space.call(instance, "fill", &[end - PAGE, PAGE])), Outcome::Done);
    assert_eq!(space.ok(instance, "peek", &[end - 8]), 0xaaaa_aaaa_aaaa_aaaa);
    assert_eq!(outcome(&space.call(instance, "init", &[SCRATCH, 3 * PAGE])), Outcome::Done);
    assert_eq!(space.ok(instance, "peek", &[SCRATCH + 3 * PAGE - 8]), 0x7777_7777_7777_7777);

    // Overlapping ranges still copy as if through a buffer, in both directions.
    let words = 1024;
    for i in 0..words {
        space.ok(instance, "poke", &[SCRATCH + 8 * i, i]);
    }
    space.ok(instance, "copy", &[SCRATCH + 8, SCRATCH, 8 * (words - 1)]);
    for i in 1..words {
        assert_eq!(space.ok(instance, "peek", &[SCRATCH + 8 * i]), i - 1, "word {i} moved up");
    }
    space.ok(instance, "copy", &[SCRATCH, SCRATCH + 16, 8 * (words - 2)]);
    for i in 0..words - 2 {
        assert_eq!(space.ok(instance, "peek", &[SCRATCH + 8 * i]), i + 1, "word {i} moved down");
    }
}

#[test]
fn every_chunk_of_an_inlined_copy_can_fault_into_a_trap() {
    let mut module = TestModule::default().with_peek_and_poke();
    for len in CONST_LENS {
        let body = [&local(0)[..], &local(1), &i64c(len), &copy(0, 0)].concat();
        module.func(T_2, format!("copy{len}"), body);
    }
    let mut space = Space::new();
    let instance = space.load(&module.encode());
    for i in 0..256 {
        space.ok(instance, "poke8", &[SCRATCH + i, i % 251]);
    }

    let mut calls = 0;
    for len in CONST_LENS.into_iter().filter(|&len| len <= 129) {
        let name = format!("copy{len}");
        for kind in Kind::PROTECTED {
            let page = kind.addr();
            let read = if kind == Kind::ReadOnly { Outcome::Done } else { FAULT };
            // The copy reaches `inside` bytes into the protected page, from the page before it
            // and from the page after it, so the access that faults is each chunk in turn.
            for inside in 1..=len {
                for at in [page - (len - inside), page + PAGE - inside] {
                    let got = outcome(&space.call(instance, &name, &[SCRATCH + PAGE, at]));
                    assert_eq!(got, read, "{name} from {at:#x} ({kind:?} page)");
                    let got = outcome(&space.call(instance, &name, &[at, SCRATCH]));
                    assert_eq!(got, FAULT, "{name} to {at:#x} ({kind:?} page)");
                    calls += 2;
                }
            }
            // Ending or starting exactly at the page: all of it is copied.
            for at in [page - len, page + PAGE] {
                space.ok(instance, &name, &[at, SCRATCH]);
                space.ok(instance, &name, &[SCRATCH + 2 * PAGE, at]);
                for i in [0, len / 2, len - 1] {
                    let byte = space.ok(instance, "peek", &[SCRATCH + 2 * PAGE + i]) & 0xff;
                    assert_eq!(byte, i % 251, "{name} through {at:#x}, byte {i}");
                }
            }
        }
    }
    assert!(calls > 4000, "{calls}");
}

#[test]
fn an_active_data_segment_over_a_protected_page_fails_instantiation_with_a_trap() {
    let mut space = Space::new();
    let probe = space.load(&TestModule::default().with_peek_and_poke().encode());
    let active = |offset: u64, bytes: &[u8]| {
        let mut module = TestModule::default();
        module.active_data.push((offset, bytes.to_vec()));
        module.encode()
    };

    // The engine writes an active segment while it instantiates. On an accessible page it does.
    space.load(&active(Kind::ReadWrite.addr(), b"12345678"));
    let written = u64::from_le_bytes(*b"12345678");
    assert_eq!(space.ok(probe, "peek", &[Kind::ReadWrite.addr()]), written);

    for kind in Kind::PROTECTED {
        let page = kind.addr();
        space.ok(probe, "poke", &[page - 8, 0x4444]);
        for (offset, bytes) in [
            (page, &b"x"[..]),
            (page + 4096, &[0x61; 300][..]),
            // Starts on the accessible page before, where nothing may be written either.
            (page - 4, &b"12345678"[..]),
            (page - 4, &[0x61; 300][..]),
        ] {
            let got = outcome(&space.try_load(&active(offset, bytes)));
            assert_eq!(got, FAULT, "{} bytes at {offset:#x} ({kind:?} page)", bytes.len());
        }
        assert_eq!(space.ok(probe, "peek", &[page - 8]), 0x4444, "{kind:?}: partly written");
    }
    // Instantiation failed cleanly each time: the store still instantiates and runs.
    space.load(&active(SCRATCH, b"87654321"));
    assert_eq!(space.ok(probe, "peek", &[SCRATCH]), u64::from_le_bytes(*b"87654321"));
}

#[test]
fn each_side_of_a_copy_between_two_memories_is_checked_against_its_own_memory() {
    let mut module = TestModule { own_memory: true, ..TestModule::default() }.with_peek_and_poke();
    module.func(T_3, "export", [&local(0)[..], &local(1), &local(2), &copy(1, 0)].concat());
    module.func(T_3, "import", [&local(0)[..], &local(1), &local(2), &copy(0, 1)].concat());
    module.func(T_3, "within", [&local(0)[..], &local(1), &local(2), &copy(1, 1)].concat());
    module.func(T_2, "fill1", [&local(0)[..], &i32c(0xbb), &local(1), &[0xfc, 0x0b, 1]].concat());
    let mut space = Space::new();
    let instance = space.load(&module.encode());

    // Memory 1 is the module's own single page, all of it accessible. Only the side of a copy
    // that lies in memory 0 can be refused, and only on the pages that are protected there.
    for len in [16, 4096] {
        for kind in Kind::ALL {
            let at = kind.addr();
            let read = if matches!(kind, Kind::ReadWrite | Kind::ReadOnly) { Outcome::Done } else { FAULT };
            let write = if kind == Kind::ReadWrite { Outcome::Done } else { FAULT };
            let what = format!("{len} bytes, {kind:?} page of memory 0");
            assert_eq!(outcome(&space.call(instance, "export", &[0, at, len])), read, "from: {what}");
            assert_eq!(outcome(&space.call(instance, "import", &[at, 0, len])), write, "to: {what}");
        }
        assert_eq!(outcome(&space.call(instance, "within", &[8192, 0, len])), Outcome::Done);
        assert_eq!(outcome(&space.call(instance, "fill1", &[0, len])), Outcome::Done);
    }
    assert_eq!(outcome(&space.call(instance, "fill1", &[0, PAGE])), Outcome::Done);
    assert_eq!(outcome(&space.call(instance, "fill1", &[1, PAGE])), FAULT, "memory 1 is one page");
    // What was filled in memory 1 arrives in memory 0.
    space.ok(instance, "import", &[SCRATCH, 0, 8]);
    assert_eq!(space.ok(instance, "peek", &[SCRATCH]), 0xbbbb_bbbb_bbbb_bbbb);
}

#[test]
fn storage_the_engine_owns_is_never_refused() {
    // `array.fill` and `array.copy` on a byte array reach the same two host calls with
    // addresses in the GC heap, which no linear memory of the instance contains.
    const LEN: u32 = 4096;
    let mut module = TestModule::default();
    module.extra_types.push(vec![0x5e, 0x78, 0x01]); // (array (mut i8))
    let array = 5_u8;
    let mut body = Vec::new();
    for dst in [0, 1] {
        body.extend_from_slice(&[&i32c(LEN)[..], &[0xfb, 0x07, array, 0x21, dst]].concat());
    }
    // array.fill $a (local 0, 0, 0x5a, LEN)
    body.extend_from_slice(&[&local(0)[..], &i32c(0), &i32c(0x5a), &i32c(LEN), &[0xfb, 0x10, array]].concat());
    // array.copy $a $a (local 1, 0, local 0, 0, LEN)
    body.extend_from_slice(
        &[&local(1)[..], &i32c(0), &local(0), &i32c(0), &i32c(LEN), &[0xfb, 0x11, array, array]].concat(),
    );
    // i64.extend_i32_u (array.get_u $a (local 1, LEN - 1))
    body.extend_from_slice(&[&local(1)[..], &i32c(LEN - 1), &[0xfb, 0x0d, array, 0xad]].concat());
    let mut locals = vec![0x01, 0x02, 0x63];
    sleb(&mut locals, i64::from(array));
    module.funcs.push((T_GET, "arrays".to_string(), locals, body));

    let mut space = Space::new();
    let instance = space.load(&module.encode());
    for _ in 0..4 {
        assert_eq!(outcome(&space.call(instance, "arrays", &[])), Outcome::Done);
        assert_eq!(space.ok(instance, "arrays", &[]), 0x5a);
    }
    // A trap of this instance's memory operations is not confused by any of that.
    let probe = space.load(&dynamic_bulk_module().encode());
    assert_eq!(outcome(&space.call(probe, "fill", &[Kind::NoAccess.addr(), 1])), FAULT);
    assert_eq!(space.ok(instance, "arrays", &[]), 0x5a);
}

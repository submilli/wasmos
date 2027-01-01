//! The exclusive and atomic instructions where they differ from what a stub can show
//! natively: when a reservation is lost, addresses that are not aligned, and memory that may
//! not be written. `src/interp/atomic.rs` says what an exclusive store means here.

#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{at, b, b_cond, bl, Machine, BASE, BRK, DATA, NOP, SP, STACK_TOP};
use wasmos_aarch64::{Event, Fault};

const LDXR: u32 = 0xc85f_7c20; // ldxr x0, [x1]
const STXR: u32 = 0xc802_7c23; // stxr w2, x3, [x1]
const LDXR_W: u32 = 0x885f_7c20; // ldxr w0, [x1]
const STXR_W: u32 = 0x8802_7c23; // stxr w2, w3, [x1]
const LDXP: u32 = 0xc87f_1420; // ldxp x0, x5, [x1]
const STXP: u32 = 0xc822_1823; // stxp w2, x3, x6, [x1]
const STR: u32 = 0xf900_0020; // str x0, [x1]
const CAS: u32 = 0xc8a0_7c23; // cas x0, x3, [x1]
const LDADD: u32 = 0xf820_0022; // ldadd x0, x2, [x1]

const OLD: u64 = 0x1111_2222_3333_4444;
const NEW: u64 = 0xaaaa_bbbb_cccc_dddd;

/// A machine with `OLD` at `DATA`, its address in `x1`, and `NEW` in `x3` to store.
fn machine(program: &[u32]) -> Machine {
    let mut m = Machine::new(program);
    m.ram.poke_u64(DATA, OLD);
    m.set_x(1, DATA);
    m.set_x(2, 0xdead);
    m.set_x(3, NEW);
    m
}

#[test]
fn an_exclusive_store_after_its_load_succeeds() {
    let mut m = machine(&[LDXR, STXR]);
    assert_eq!(m.run(2), Event::Budget);
    assert_eq!((m.x(0), m.x(2), m.ram.peek_u64(DATA)), (OLD, 0, NEW));

    let mut m = machine(&[LDXP, STXP]);
    m.ram.poke_u64(DATA + 8, 0x5555);
    m.set_x(6, 0x6666);
    assert_eq!(m.run(2), Event::Budget);
    assert_eq!((m.x(0), m.x(5), m.x(2)), (OLD, 0x5555, 0));
    assert_eq!((m.ram.peek_u64(DATA), m.ram.peek_u64(DATA + 8)), (NEW, 0x6666));
}

#[test]
fn an_exclusive_store_without_a_load_fails() {
    let mut m = machine(&[STXR]);
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!((m.x(2), m.ram.peek_u64(DATA)), (1, OLD));
    // The store used the reservation up: a second store fails. ldxr; stxr; stxr
    let mut m = machine(&[LDXR, STXR, STXR]);
    m.set_x(3, 7);
    assert_eq!(m.run(2), Event::Budget);
    m.set_x(3, 8);
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!((m.x(2), m.ram.peek_u64(DATA)), (1, 7));
}

#[test]
fn an_exclusive_store_must_match_its_load() {
    // Another address: ldxr x0, [x1]; stxr w2, x3, [x4]
    let mut m = machine(&[LDXR, 0xc802_7c83]);
    m.set_x(4, DATA + 8);
    assert_eq!(m.run(2), Event::Budget);
    assert_eq!((m.x(2), m.ram.peek_u64(DATA + 8)), (1, 0));

    // Another size.
    let mut m = machine(&[LDXR, STXR_W]);
    assert_eq!(m.run(2), Event::Budget);
    assert_eq!((m.x(2), m.ram.peek_u64(DATA)), (1, OLD));
    let mut m = machine(&[LDXR_W, STXR]);
    assert_eq!(m.run(2), Event::Budget);
    assert_eq!((m.x(0), m.x(2), m.ram.peek_u64(DATA)), (OLD & 0xffff_ffff, 1, OLD));

    // A pair for a single, and a single for a pair.
    let mut m = machine(&[LDXP, STXR]);
    assert_eq!(m.run(2), Event::Budget);
    assert_eq!((m.x(2), m.ram.peek_u64(DATA)), (1, OLD));
    let mut m = machine(&[LDXR, STXP]);
    assert_eq!(m.run(2), Event::Budget);
    assert_eq!((m.x(2), m.ram.peek_u64(DATA)), (1, OLD));
}

#[test]
fn an_exclusive_store_fails_when_memory_holds_another_value() {
    // ldxr x0, [x1]; str x4, [x1]; stxr w2, x3, [x1]
    let store_x4 = 0xf900_0024;
    let mut m = machine(&[LDXR, store_x4, STXR]);
    m.set_x(4, 0x9999);
    assert_eq!(m.run(3), Event::Budget);
    assert_eq!((m.x(2), m.ram.peek_u64(DATA)), (1, 0x9999));

    // A store that puts the same value back is not noticed: the pair means "memory still
    // holds what the load saw". ldxr; str x0, [x1]; stxr
    let mut m = machine(&[LDXR, STR, STXR]);
    assert_eq!(m.run(3), Event::Budget);
    assert_eq!((m.x(2), m.ram.peek_u64(DATA)), (0, NEW));

    // For a pair either half decides.
    let store_high = 0xf900_0424; // str x4, [x1, #8]
    let mut m = machine(&[LDXP, store_high, STXP]);
    m.set_x(4, 0x9999);
    m.set_x(6, 0x6666);
    assert_eq!(m.run(3), Event::Budget);
    assert_eq!((m.x(2), m.ram.peek_u64(DATA), m.ram.peek_u64(DATA + 8)), (1, OLD, 0x9999));
}

#[test]
fn returning_from_the_executor_drops_the_reservation() {
    let mut m = machine(&[LDXR, STXR]);
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!((m.x(2), m.ram.peek_u64(DATA)), (1, OLD));

    // So does a system call between the two: ldxr; svc #0; stxr
    let mut m = machine(&[LDXR, 0xd400_0001, STXR]);
    assert_eq!(m.go(), Event::Svc);
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!(m.x(2), 1);
}

#[test]
fn calls_returns_and_backward_branches_drop_the_reservation() {
    // b load; store: stxr; brk; load: ldxr; b store
    let mut m = machine(&[b(12), STXR, BRK, LDXR, b(-12)]);
    assert_eq!(m.go(), Event::Brk);
    assert_eq!((m.x(0), m.x(2), m.ram.peek_u64(DATA)), (OLD, 1, OLD));

    // A taken conditional branch backwards: b.al
    let mut m = machine(&[b(12), STXR, BRK, LDXR, b_cond(14, -12)]);
    assert_eq!(m.go(), Event::Brk);
    assert_eq!(m.x(2), 1);

    // ldxr; bl .+4; stxr
    let mut m = machine(&[LDXR, bl(4), STXR]);
    assert_eq!(m.run(3), Event::Budget);
    assert_eq!(m.x(2), 1);

    // ldxr; br x9; stxr, and the same with ret x9
    for jump in [0xd61f_0120, 0xd65f_0120] {
        let mut m = machine(&[LDXR, jump, STXR]);
        m.set_x(9, at(2));
        assert_eq!(m.run(3), Event::Budget);
        assert_eq!(m.x(2), 1);
    }

    // clrex is what says so outright.
    let mut m = machine(&[LDXR, 0xd503_3f5f, STXR]);
    assert_eq!(m.run(3), Event::Budget);
    assert_eq!(m.x(2), 1);
}

#[test]
fn forward_branches_and_other_instructions_keep_the_reservation() {
    // ldxr; b .+8; brk; add x3, x0, #1; stxr
    let mut m = machine(&[LDXR, b(8), BRK, 0x9100_0403, STXR]);
    assert_eq!(m.run(4), Event::Budget);
    assert_eq!((m.x(2), m.ram.peek_u64(DATA)), (0, OLD + 1));

    // A conditional branch that is not taken, backwards or not: b.nv is always taken, so
    // use b.eq with Z clear.
    let mut m = machine(&[NOP, LDXR, b_cond(0, -4), STXR]);
    m.cpu.set_flags(0);
    assert_eq!(m.run(4), Event::Budget);
    assert_eq!(m.x(2), 0);
}

#[test]
fn exclusive_and_atomic_accesses_must_be_aligned() {
    let ldaddh = 0x7820_0022; // ldaddh w0, w2, [x1]
    let casp = 0x4824_7c26; // casp x4, x5, x6, x7, [x1]
    let casp_w = 0x0824_7c26; // casp w4, w5, w6, w7, [x1]
    let ldxp_w = 0x887f_1420; // ldxp w0, w5, [x1]
    for (word, offset) in
        [(LDXR, 1), (LDXR, 4), (LDXR_W, 2), (STXR, 4), (CAS, 4), (LDADD, 2), (ldaddh, 1), (LDXP, 8), (STXP, 8), (ldxp_w, 4), (casp, 8), (casp_w, 4)]
    {
        let mut m = machine(&[word]);
        m.ram.poke_u64(DATA + 8, 0x8888);
        m.set_x(1, DATA + offset);
        let before = m.cpu.clone();
        assert_eq!(m.run(1), Event::Fault(Fault::Misaligned { addr: DATA + offset }), "{word:#010x} at +{offset}");
        assert_eq!(m.cpu, before, "{word:#010x} changed a register");
        assert_eq!((m.ram.peek_u64(DATA), m.ram.peek_u64(DATA + 8)), (OLD, 0x8888));
    }

    // A byte is aligned anywhere: ldxrb w0, [x1]; ldarb w0, [x1]; stlrb w3, [x1]
    for word in [0x085f_7c20_u32, 0x08df_fc20, 0x38bf_c020] {
        let mut m = machine(&[word]);
        m.set_x(1, DATA + 3);
        assert_eq!(m.run(1), Event::Budget, "{word:#010x}");
        assert_eq!(m.x(0), (OLD >> 24) & 0xff, "{word:#010x}");
    }

    // Acquire loads (`ldar`, `ldlar`, `ldapr`) and release stores (`stlr`, `stllr`) also fault
    // when misaligned to their access size (`SIGBUS`).
    let ldar_x = 0xc8df_fc20_u32; // ldar x0, [x1]
    let ldar_w = 0x88df_fc20; // ldar w0, [x1]
    let ldarh = 0x48df_fc20; // ldarh w0, [x1]
    let ldapr_x = 0xf8bf_c020; // ldapr x0, [x1]
    let ldapr_w = 0xb8bf_c020; // ldapr w0, [x1]
    let ldaprh = 0x78bf_c020; // ldaprh w0, [x1]
    let stlr_x = 0xc89f_fc23; // stlr x3, [x1]
    let stlr_w = 0x889f_fc23; // stlr w3, [x1]
    let stlrh = 0x489f_fc23; // stlrh w3, [x1]
    for (word, offset) in [
        (ldar_x, 4),
        (ldar_x, 1),
        (ldar_w, 2),
        (ldarh, 1),
        (ldapr_x, 4),
        (ldapr_w, 2),
        (ldaprh, 1),
        (stlr_x, 4),
        (stlr_w, 2),
        (stlrh, 1),
    ] {
        let mut m = machine(&[word]);
        m.set_x(1, DATA + offset);
        let before = m.cpu.clone();
        assert_eq!(m.run(1), Event::Fault(Fault::Misaligned { addr: DATA + offset }), "{word:#010x} at +{offset}");
        assert_eq!(m.cpu, before, "{word:#010x} changed a register");
        assert_eq!(m.ram.peek_u64(DATA), OLD, "{word:#010x} changed memory");
    }
}

#[test]
fn an_atomic_needs_memory_it_may_read_and_write() {
    // A compare-and-swap that would not store still needs to be allowed to.
    let mut m = machine(&[CAS]);
    m.ram.write = BASE..DATA;
    m.set_x(0, 0x1234);
    assert_eq!(m.run(1), Event::Fault(Fault::Store { addr: DATA }));
    assert_eq!((m.x(0), m.ram.peek_u64(DATA), m.cpu.pc()), (0x1234, OLD, BASE));

    let mut m = machine(&[LDADD]);
    m.ram.write = BASE..DATA;
    m.set_x(0, 1);
    assert_eq!(m.run(1), Event::Fault(Fault::Store { addr: DATA }));
    assert_eq!((m.x(2), m.ram.peek_u64(DATA)), (0xdead, OLD));

    // casp x4, x5, x6, x7, [x1] with values that do not match.
    let mut m = machine(&[0x4824_7c26]);
    m.ram.write = BASE..DATA;
    assert_eq!(m.run(1), Event::Fault(Fault::Store { addr: DATA }));
    assert_eq!((m.x(4), m.x(5)), (0, 0));

    // An exclusive load only reads; the store after it is refused.
    let mut m = machine(&[LDXR, STXR]);
    m.ram.write = BASE..DATA;
    assert_eq!(m.run(2), Event::Fault(Fault::Store { addr: DATA }));
    assert_eq!((m.x(0), m.x(2), m.cpu.pc(), m.ram.peek_u64(DATA)), (OLD, 0xdead, at(1), OLD));

    // Memory that may not be read.
    let mut m = machine(&[LDXR]);
    m.ram.read = BASE..DATA;
    assert_eq!(m.run(1), Event::Fault(Fault::Load { addr: DATA }));
    let mut m = machine(&[LDADD]);
    m.ram.read = BASE..DATA;
    assert_eq!(m.run(1), Event::Fault(Fault::Load { addr: DATA }));
    assert_eq!(m.x(2), 0xdead);
}

#[test]
fn the_stack_pointer_is_a_base_of_exclusives_and_atomics() {
    // ldxr x0, [sp]; stxr w2, x3, [sp]; cas x0, x3, [sp]; ldaddal x0, x2, [sp]
    let mut m = machine(&[0xc85f_7fe0, 0xc802_7fe3, 0xc8a0_7fe3, 0xf8e0_03e2]);
    m.ram.poke_u64(STACK_TOP, OLD);
    assert_eq!(m.run(2), Event::Budget);
    assert_eq!((m.x(0), m.x(2), m.ram.peek_u64(STACK_TOP)), (OLD, 0, NEW));
    // x0 is not what memory holds now, so the swap fails and x0 learns the value.
    m.set_x(3, 5);
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!((m.x(0), m.ram.peek_u64(STACK_TOP)), (NEW, NEW));
    // And now it is.
    m.cpu.set_pc(at(2));
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!((m.x(0), m.ram.peek_u64(STACK_TOP)), (NEW, 5));
    m.set_x(0, 10);
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!((m.x(2), m.ram.peek_u64(STACK_TOP), m.x(SP)), (5, 15, STACK_TOP));
}

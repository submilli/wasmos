//! The A extension: what each `amo*` computes, `lr`/`sc` and the places that drop the
//! reservation, faults, and the retry under a concurrent writer.

// A failed step in a test should stop it with a message; addresses are computed freely.
#![allow(clippy::panic, clippy::arithmetic_side_effects)]

mod common;

use common::*;
use wasmos_rv64::{run, Bus, BusFault, Event, Fault};

const DATA: u64 = BASE + 0x1000;
/// The word next to the one a `.w` instruction works on, which it must leave alone.
const NEIGHBOUR: u32 = 0xa5a5_a5a5;
const ZERO: u8 = 0;

/// The value an `amo*` stores, computed independently of the interpreter at the given width.
fn reference(funct5: u32, dbl: bool, old: u64, b: u64) -> u64 {
    if !dbl {
        let (o, v) = (old as u32, b as u32);
        return u64::from(match funct5 {
            AMOSWAP => v,
            AMOADD => o.wrapping_add(v),
            AMOXOR => o ^ v,
            AMOAND => o & v,
            AMOOR => o | v,
            AMOMIN => (o as i32).min(v as i32) as u32,
            AMOMAX => (o as i32).max(v as i32) as u32,
            AMOMINU => o.min(v),
            _ => o.max(v),
        });
    }
    match funct5 {
        AMOSWAP => b,
        AMOADD => old.wrapping_add(b),
        AMOXOR => old ^ b,
        AMOAND => old & b,
        AMOOR => old | b,
        AMOMIN => (old as i64).min(b as i64) as u64,
        AMOMAX => (old as i64).max(b as i64) as u64,
        AMOMINU => old.min(b),
        _ => old.max(b),
    }
}

#[test]
fn every_amo_returns_the_old_value_and_stores_the_result_at_both_widths() {
    let ops = [AMOSWAP, AMOADD, AMOXOR, AMOAND, AMOOR, AMOMIN, AMOMAX, AMOMINU, AMOMAXU];
    let values: [u64; 9] = [
        0,
        1,
        u64::MAX,
        i64::MIN as u64,
        i64::MAX as u64,
        0x8000_0000,
        0x7fff_ffff,
        0xffff_ffff,
        0x1_0000_0001,
    ];
    for funct5 in ops {
        for dbl in [false, true] {
            for &old in &values {
                for &b in &values {
                    let (mut cpu, mut ram) = machine(&words(&[amo(funct5, dbl, A0, A1, A2), EBREAK]));
                    ram.poke(DATA, &old.to_le_bytes());
                    if !dbl {
                        ram.poke(DATA + 4, &NEIGHBOUR.to_le_bytes());
                    }
                    cpu.set_x(A1, DATA);
                    cpu.set_x(A2, b);
                    assert_eq!(run(&mut cpu, &mut ram, 10), Event::Ebreak);
                    let what = format!("funct5 {funct5:#x} dbl {dbl} old {old:#x} rs2 {b:#x}");
                    let (got_rd, got_mem) = (cpu.x(A0), ram.peek_u64(DATA));
                    if dbl {
                        assert_eq!(got_rd, old, "{what}");
                        assert_eq!(got_mem, reference(funct5, dbl, old, b), "{what}");
                    } else {
                        assert_eq!(got_rd, old as u32 as i32 as i64 as u64, "rd sign-extended: {what}");
                        let expect = reference(funct5, dbl, old, b) | u64::from(NEIGHBOUR) << 32;
                        assert_eq!(got_mem, expect, "{what}");
                    }
                }
            }
        }
    }
}

#[test]
fn amo_with_rd_zero_only_stores() {
    let (mut cpu, mut ram) = machine(&words(&[amo(AMOADD, true, ZERO, A1, A2), EBREAK]));
    ram.poke(DATA, &40_u64.to_le_bytes());
    cpu.set_x(A1, DATA);
    cpu.set_x(A2, 2);
    assert_eq!(run(&mut cpu, &mut ram, 10), Event::Ebreak);
    assert_eq!((cpu.x(ZERO), ram.peek_u64(DATA)), (0, 42));
}

/// Runs `program` with `a1` at `DATA`, holding `value`, and `a2 = 7`, until it stops.
fn lr_sc(program: &[u32], value: u64) -> (wasmos_rv64::Cpu, Ram, Event) {
    let (mut cpu, mut ram) = machine(&words(program));
    ram.poke(DATA, &value.to_le_bytes());
    cpu.set_x(A1, DATA);
    cpu.set_x(A2, 7);
    let event = run(&mut cpu, &mut ram, 100);
    (cpu, ram, event)
}

#[test]
fn sc_after_lr_stores_once() {
    let program = [amo(LR, true, A0, A1, 0), amo(SC, true, T0, A1, A2), amo(SC, true, T1, A1, ZERO), EBREAK];
    let (cpu, ram, event) = lr_sc(&program, 5);
    assert_eq!(event, Event::Ebreak);
    assert_eq!((cpu.x(A0), cpu.x(T0), cpu.x(T1)), (5, 0, 1));
    assert_eq!(ram.peek_u64(DATA), 7);
}

#[test]
fn lr_w_sign_extends_and_sc_w_stores_32_bits() {
    let program = [amo(LR, false, A0, A1, 0), amo(SC, false, T0, A1, A2), EBREAK];
    let (cpu, ram, _) = lr_sc(&program, 0x1234_5678_8000_0000);
    assert_eq!((cpu.x(A0), cpu.x(T0)), (0xffff_ffff_8000_0000, 0));
    assert_eq!(ram.peek_u64(DATA), 0x1234_5678_0000_0007);
}

/// As in translated code, `sc` without a reservation does not touch memory at all, so it
/// fails rather than faults on memory it may not write.
#[test]
fn sc_without_lr_fails_and_does_not_access_memory() {
    let (mut cpu, mut ram) = machine(&words(&[amo(SC, true, T0, A1, A2), EBREAK]));
    ram.write = BASE..DATA;
    cpu.set_x(A1, DATA);
    cpu.set_x(A2, 7);
    assert_eq!(run(&mut cpu, &mut ram, 10), Event::Ebreak);
    assert_eq!((cpu.x(T0), ram.peek_u64(DATA)), (1, 0));
}

#[test]
fn sc_at_another_address_fails_and_uses_up_the_reservation() {
    let program = [
        amo(LR, true, A0, A1, 0),
        addi(T1, A1, 8),
        amo(SC, true, T0, T1, A2),
        amo(SC, true, T1, A1, A2),
        EBREAK,
    ];
    let (cpu, ram, _) = lr_sc(&program, 5);
    assert_eq!((cpu.x(T0), cpu.x(T1)), (1, 1));
    assert_eq!((ram.peek_u64(DATA), ram.peek_u64(DATA + 8)), (5, 0));
}

#[test]
fn sc_fails_when_the_value_changed_but_not_when_it_was_put_back() {
    // lr; sd a2 over it; sc: the value differs from what lr read.
    let changed = [amo(LR, true, A0, A1, 0), sd(A2, A1, 0), amo(SC, true, T0, A1, ZERO), EBREAK];
    let (cpu, ram, _) = lr_sc(&changed, 5);
    assert_eq!((cpu.x(T0), ram.peek_u64(DATA)), (1, 7));
    // lr; sd a2; sd a0 back; sc: the translator compares values, so this one succeeds.
    let put_back =
        [amo(LR, true, A0, A1, 0), sd(A2, A1, 0), sd(A0, A1, 0), amo(SC, true, T0, A1, ZERO), EBREAK];
    let (cpu, ram, _) = lr_sc(&put_back, 5);
    assert_eq!((cpu.x(T0), ram.peek_u64(DATA)), (0, 0));
}

/// The loop compilers emit for a compare-and-exchange: only a forward branch between `lr` and
/// `sc`, and the retry branch after the `sc`.
#[test]
fn the_compiler_cas_loop_succeeds_and_fails_on_a_mismatch() {
    let program = [
        amo(LR, true, A0, A1, 0),
        bne(A0, T0, 12),
        amo(SC, true, T1, A1, A2),
        bne(T1, ZERO, -12),
        EBREAK,
    ];
    for (held, expected, stored) in [(5_u64, 5, 7), (5, 6, 5)] {
        let (mut cpu, mut ram) = machine(&words(&program));
        ram.poke(DATA, &held.to_le_bytes());
        cpu.set_x(A1, DATA);
        cpu.set_x(A2, 7);
        cpu.set_x(T0, expected);
        assert_eq!(run(&mut cpu, &mut ram, 100), Event::Ebreak);
        assert_eq!((cpu.x(A0), ram.peek_u64(DATA)), (held, stored));
    }
}

/// What lies between `lr` (at 0) and `sc` (at 8), and whether the `sc` then succeeds. Each
/// program ends at an `ebreak` with the `sc` result in `t0`.
#[test]
fn the_reservation_is_dropped_by_calls_returns_and_backward_jumps_only() {
    let lr = amo(LR, true, A0, A1, 0);
    let sc = amo(SC, true, T0, A1, A2);
    let cases: [(&str, Vec<u32>, u64); 6] = [
        ("forward branch", vec![lr, beq(ZERO, ZERO, 8), EBREAK, sc, EBREAK], 0),
        ("forward jump", vec![lr, jal(ZERO, 8), EBREAK, sc, EBREAK], 0),
        ("call", vec![lr, jal(RA, 4), sc, EBREAK], 1),
        // `t1` holds the address of the `sc`, set below.
        ("jalr", vec![lr, jalr(ZERO, T1, 0), sc, EBREAK], 1),
        ("backward branch", vec![lr, beq(ZERO, ZERO, 12), sc, EBREAK, beq(ZERO, ZERO, -8)], 1),
        ("backward jump", vec![lr, jal(ZERO, 12), sc, EBREAK, jal(ZERO, -8)], 1),
    ];
    for (what, program, result) in cases {
        let (mut cpu, mut ram) = machine(&words(&program));
        cpu.set_x(A1, DATA);
        cpu.set_x(A2, 7);
        cpu.set_x(T1, BASE + 8);
        assert_eq!(run(&mut cpu, &mut ram, 100), Event::Ebreak, "{what}");
        assert_eq!(cpu.x(T0), result, "{what}");
        assert_eq!(ram.peek_u64(DATA), if result == 0 { 7 } else { 0 }, "{what}");
    }
}

/// `run` returning, for whatever reason, drops it: the caller may let another thread run.
#[test]
fn the_reservation_does_not_survive_run_returning() {
    let program = [amo(LR, true, A0, A1, 0), ECALL, amo(SC, true, T0, A1, A2), EBREAK];
    let (mut cpu, mut ram, event) = lr_sc(&program, 5);
    assert_eq!(event, Event::Ecall);
    assert_eq!(run(&mut cpu, &mut ram, 100), Event::Ebreak);
    assert_eq!((cpu.x(T0), ram.peek_u64(DATA)), (1, 5));

    let (mut cpu, mut ram) = machine(&words(&[amo(LR, true, A0, A1, 0), amo(SC, true, T0, A1, A2), EBREAK]));
    cpu.set_x(A1, DATA);
    cpu.set_x(A2, 7);
    assert_eq!(run(&mut cpu, &mut ram, 1), Event::Budget);
    assert_eq!(run(&mut cpu, &mut ram, 100), Event::Ebreak);
    assert_eq!(cpu.x(T0), 1);
}

#[test]
fn misaligned_atomics_fault_and_change_nothing() {
    for funct5 in [LR, SC, AMOADD, AMOSWAP] {
        for (dbl, offset) in [(false, 2), (true, 4), (true, 1)] {
            // `lr` has no `rs2`: a nonzero one is a reserved encoding.
            let rs2 = if funct5 == LR { ZERO } else { A2 };
            let (mut cpu, mut ram) = machine(&words(&[amo(funct5, dbl, A0, A1, rs2)]));
            cpu.set_x(A1, DATA + offset);
            cpu.set_x(A2, 7);
            let before = cpu.clone();
            let event = run(&mut cpu, &mut ram, 10);
            assert_eq!(event, Event::Fault(Fault::Misaligned { addr: DATA + offset }), "{funct5:#x} {dbl}");
            assert_eq!(cpu, before);
            assert_eq!(ram.peek_u64(DATA), 0);
        }
    }
}

#[test]
fn an_amo_needs_read_and_write_permission() {
    for (read, write) in [(BASE..RAM_END, BASE..DATA), (BASE..DATA, BASE..RAM_END)] {
        let (mut cpu, mut ram) = machine(&words(&[amo(AMOADD, true, A0, A1, A2)]));
        (ram.read, ram.write) = (read, write);
        ram.poke(DATA, &5_u64.to_le_bytes());
        cpu.set_x(A1, DATA);
        cpu.set_x(A2, 1);
        let before = cpu.clone();
        assert_eq!(run(&mut cpu, &mut ram, 10), Event::Fault(Fault::Store { addr: DATA }));
        assert_eq!((cpu, ram.peek_u64(DATA)), (before, 5));
    }
    let (mut cpu, mut ram) = machine(&words(&[amo(LR, true, A0, A1, 0)]));
    ram.read = BASE..DATA;
    cpu.set_x(A1, DATA);
    assert_eq!(run(&mut cpu, &mut ram, 10), Event::Fault(Fault::Load { addr: DATA }));
}

/// `Ram` with another thread that writes `DATA` just before some of the exchanges.
struct Racing {
    ram: Ram,
    /// One entry per `compare_exchange`, in order: what the other thread writes first, if
    /// anything.
    writes: Vec<Option<u64>>,
}

impl Bus for Racing {
    fn fetch(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), BusFault> {
        self.ram.fetch(addr, buf)
    }
    fn load(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), BusFault> {
        self.ram.load(addr, buf)
    }
    fn store(&mut self, addr: u64, bytes: &[u8]) -> Result<(), BusFault> {
        self.ram.store(addr, bytes)
    }
    fn compare_exchange(&mut self, addr: u64, old: &mut [u8], new: &[u8]) -> Result<bool, BusFault> {
        if !self.writes.is_empty() {
            if let Some(value) = self.writes.remove(0) {
                self.ram.poke(DATA, &value.to_le_bytes());
            }
        }
        self.ram.compare_exchange(addr, old, new)
    }
    fn time(&mut self) -> u64 {
        0
    }
}

#[test]
fn an_amo_retries_until_no_other_thread_got_in_between() {
    let (mut cpu, mut ram) = machine(&words(&[amo(AMOADD, true, A0, A1, A2), EBREAK]));
    ram.poke(DATA, &5_u64.to_le_bytes());
    cpu.set_x(A1, DATA);
    cpu.set_x(A2, 1);
    // The first exchange finds 5; before the second, the other thread writes 100.
    let mut bus = Racing { ram, writes: vec![None, Some(100)] };
    assert_eq!(run(&mut cpu, &mut bus, 10), Event::Ebreak);
    assert_eq!((cpu.x(A0), bus.ram.peek_u64(DATA)), (100, 101));
}

#[test]
fn sc_fails_when_another_thread_changed_the_word() {
    let program = [amo(LR, true, A0, A1, 0), amo(SC, true, T0, A1, A2), EBREAK];
    let (mut cpu, mut ram) = machine(&words(&program));
    ram.poke(DATA, &5_u64.to_le_bytes());
    cpu.set_x(A1, DATA);
    cpu.set_x(A2, 7);
    let mut bus = Racing { ram, writes: vec![Some(6)] };
    assert_eq!(run(&mut cpu, &mut bus, 10), Event::Ebreak);
    assert_eq!((cpu.x(T0), bus.ram.peek_u64(DATA)), (1, 6));
}

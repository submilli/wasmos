//! F and D in the interpreter (`arch-plan.md` M4-03): NaN boxing, canonical NaNs, `fmin` and
//! `fmax`, sign injection, conversions in each static rounding mode, `fclass`, comparisons,
//! loads and stores. The expected values are written out from the RISC-V specification; the
//! comparison with translated code is `crates/vm/tests/rv64_fp_differential.rs`.

// A failed step in a test should stop it with a message; addresses are computed freely.
#![allow(clippy::panic, clippy::arithmetic_side_effects)]

mod common;

use common::*;
use wasmos_rv64::{run, Event, Fault};

const S: u32 = 0;
const D: u32 = 1;
const BOX: u64 = 0xffff_ffff_0000_0000;
const NAN_S: u64 = BOX | 0x7fc0_0000;
const NAN_D: u64 = 0x7ff8_0000_0000_0000;
const DATA: u64 = BASE + 0x1000;

const FADD: u32 = 0x00;
const FSUB: u32 = 0x01;
const FMUL: u32 = 0x02;
const FDIV: u32 = 0x03;
const FSGNJ: u32 = 0x04;
const FMINMAX: u32 = 0x05;
const FCVT_FF: u32 = 0x08;
const FSQRT: u32 = 0x0b;
const FCMP: u32 = 0x14;
const FCVT_TO_INT: u32 = 0x18;
const FCVT_FROM_INT: u32 = 0x1a;
const FMV_X_CLASS: u32 = 0x1c;
const FMV_F_X: u32 = 0x1e;

fn s(value: f32) -> u64 {
    BOX | u64::from(value.to_bits())
}

fn d(value: f64) -> u64 {
    value.to_bits()
}

/// Runs the one instruction `word` with `fa1`, `fa2`, `fa3` and `a1` set, and returns `fa0`
/// and `a0`.
fn exec(word: u32, f: [u64; 3], a1: u64) -> (u64, u64) {
    let (mut cpu, mut ram) = machine(&word.to_le_bytes());
    for (reg, bits) in [FA1, FA2, FA3].into_iter().zip(f) {
        cpu.set_f(reg, bits);
    }
    cpu.set_x(A1, a1);
    assert_eq!(run(&mut cpu, &mut ram, 1), Event::Budget, "instruction {word:#010x}");
    assert_eq!(cpu.instret(), 1, "instruction {word:#010x}");
    (cpu.f(FA0), cpu.x(A0))
}

fn fop(funct5: u32, fmt: u32, rm: u32, a: u64, b: u64) -> u64 {
    exec(op_fp(funct5, fmt, rm, FA0, FA1, FA2), [a, b, 0], 0).0
}

/// An instruction with one float source, whose `rs2` field is part of the encoding.
fn unary(funct5: u32, fmt: u32, rs2: u8, a: u64) -> u64 {
    exec(op_fp(funct5, fmt, 0, FA0, FA1, rs2), [a, 0, 0], 0).0
}

fn xop(funct5: u32, fmt: u32, rm: u32, rs2: u8, a: u64, b: u64) -> u64 {
    exec(op_fp(funct5, fmt, rm, A0, FA1, rs2), [a, b, 0], 0).1
}

#[test]
fn arithmetic_rounds_to_nearest_even_and_boxes_singles() {
    assert_eq!(fop(FADD, D, 0, d(1.0), d(2.5)), d(3.5));
    assert_eq!(fop(FSUB, D, 0, d(1.0), d(2.5)), d(-1.5));
    assert_eq!(fop(FMUL, D, 0, d(1.5), d(-4.0)), d(-6.0));
    assert_eq!(fop(FDIV, D, 0, d(1.0), d(3.0)), d(1.0 / 3.0));
    assert_eq!(unary(FSQRT, D, 0, d(2.0)), d(std::f64::consts::SQRT_2));
    assert_eq!(fop(FADD, S, 0, s(1.0), s(2.5)), s(3.5));
    assert_eq!(fop(FDIV, S, 0, s(1.0), s(3.0)), s(1.0 / 3.0));
    assert_eq!(unary(FSQRT, S, 0, s(4.0)), s(2.0));
    // 1 + 2^-53 is a tie between 1 and the next double; rounding toward +inf (`rm` 3) is
    // ignored, as the dynamic mode is.
    let tiny = d(f64::EPSILON / 2.0);
    for rm in [0, 1, 2, 3, 4, 7] {
        assert_eq!(fop(FADD, D, rm, d(1.0), tiny), d(1.0), "rm {rm}");
    }
    // Subnormals are kept, not flushed.
    assert_eq!(fop(FMUL, D, 0, d(f64::MIN_POSITIVE), d(0.5)), d(f64::MIN_POSITIVE / 2.0));
    assert_eq!(fop(FMUL, S, 0, s(f32::MIN_POSITIVE), s(0.5)), s(f32::MIN_POSITIVE / 2.0));
}

#[test]
fn fused_multiply_add_rounds_once() {
    // (1 + 2^-30)^2 - 1 is 2^-29 + 2^-60 exactly, which a separate multiply would round away.
    let x = 1.0 + 2f64.powi(-30);
    let exact = 2f64.powi(-29) + 2f64.powi(-60);
    let f = [d(x), d(x), d(1.0)];
    assert_eq!(exec(fma(0x43, D, FA0, FA1, FA2, FA3), f, 0).0, d(exact + 2.0));
    assert_eq!(exec(fma(0x47, D, FA0, FA1, FA2, FA3), f, 0).0, d(exact));
    assert_eq!(exec(fma(0x4b, D, FA0, FA1, FA2, FA3), f, 0).0, d(-exact));
    assert_eq!(exec(fma(0x4f, D, FA0, FA1, FA2, FA3), f, 0).0, d(-(exact + 2.0)));
    let f = [s(3.0), s(4.0), s(5.0)];
    assert_eq!(exec(fma(0x43, S, FA0, FA1, FA2, FA3), f, 0).0, s(17.0));
    assert_eq!(exec(fma(0x4f, S, FA0, FA1, FA2, FA3), f, 0).0, s(-17.0));
}

#[test]
fn a_nan_from_arithmetic_is_the_canonical_one() {
    let negative_payload = 0xfff0_0000_0000_1234_u64;
    assert_eq!(fop(FDIV, D, 0, d(0.0), d(0.0)), NAN_D);
    assert_eq!(unary(FSQRT, D, 0, d(-1.0)), NAN_D);
    assert_eq!(fop(FADD, D, 0, negative_payload, d(1.0)), NAN_D);
    assert_eq!(fop(FMUL, D, 0, d(f64::INFINITY), d(0.0)), NAN_D);
    assert_eq!(fop(FDIV, S, 0, s(0.0), s(0.0)), NAN_S);
    assert_eq!(fop(FSUB, S, 0, BOX | 0xff80_0001, s(1.0)), NAN_S);
    // A single that is not boxed reads as the canonical NaN.
    assert_eq!(fop(FADD, S, 0, d(1.0), s(1.0)), NAN_S);
    assert_eq!(exec(fma(0x43, D, FA0, FA1, FA2, FA3), [d(1.0), d(1.0), negative_payload], 0).0, NAN_D);
    // Conversions between the two formats are arithmetic too.
    assert_eq!(unary(FCVT_FF, S, 1, negative_payload), NAN_S);
    assert_eq!(unary(FCVT_FF, D, 0, BOX | 0xffc0_0001), NAN_D);
    assert_eq!(unary(FCVT_FF, D, 0, s(1.5)), d(1.5));
    assert_eq!(unary(FCVT_FF, S, 1, d(1.0 / 3.0)), s(1.0 / 3.0));
}

#[test]
fn fmin_and_fmax_prefer_the_number_and_order_zeros() {
    let snan = 0x7ff0_0000_0000_0001_u64;
    let cases = [
        // a, b, min, max
        (d(1.0), d(2.0), d(1.0), d(2.0)),
        (d(-0.0), d(0.0), d(-0.0), d(0.0)),
        (d(0.0), d(-0.0), d(-0.0), d(0.0)),
        (NAN_D, d(3.0), d(3.0), d(3.0)),
        (d(-3.0), snan, d(-3.0), d(-3.0)),
        (snan, 0xfff8_0000_0000_0005, NAN_D, NAN_D),
    ];
    for (a, b, min, max) in cases {
        assert_eq!(fop(FMINMAX, D, 0, a, b), min, "fmin.d {a:#x} {b:#x}");
        assert_eq!(fop(FMINMAX, D, 1, a, b), max, "fmax.d {a:#x} {b:#x}");
    }
    assert_eq!(fop(FMINMAX, S, 0, s(-0.0), s(0.0)), s(-0.0));
    assert_eq!(fop(FMINMAX, S, 1, d(1.0), s(-7.0)), s(-7.0));
    assert_eq!(fop(FMINMAX, S, 1, d(1.0), d(2.0)), NAN_S);
}

#[test]
fn sign_injection_keeps_the_bits_of_a_nan() {
    let payload = 0x7ff0_0000_0000_1234_u64;
    assert_eq!(fop(FSGNJ, D, 0, payload, d(-1.0)), payload | 1 << 63);
    assert_eq!(fop(FSGNJ, D, 1, payload, d(-1.0)), payload);
    assert_eq!(fop(FSGNJ, D, 2, payload | 1 << 63, d(-1.0)), payload);
    assert_eq!(fop(FSGNJ, D, 2, d(-2.0), d(3.0)), d(-2.0));
    assert_eq!(fop(FSGNJ, S, 0, BOX | 0x7f80_0001, s(-1.0)), BOX | 0xff80_0001);
    assert_eq!(fop(FSGNJ, S, 1, s(5.0), s(1.0)), s(-5.0));
    // The same register twice: `fmv`, `fneg`, `fabs`; an unboxed single is the canonical NaN.
    let same = |rm, bits| exec(op_fp(FSGNJ, S, rm, FA0, FA1, FA1), [bits, 0, 0], 0).0;
    assert_eq!(same(0, d(1.0)), NAN_S);
    assert_eq!(same(1, d(1.0)), NAN_S | 0x8000_0000);
    assert_eq!(same(2, s(-4.0)), s(4.0));
}

#[test]
fn conversions_to_integers_saturate_and_obey_a_static_rounding_mode() {
    // (value, rm, w, wu, l, lu): rm 0 nearest-even, 1 toward zero, 2 down, 3 up, 4 nearest
    // away from zero, 7 dynamic (taken as nearest-even).
    let cases: [(f64, u32, i64, u64, i64, u64); 14] = [
        (2.5, 0, 2, 2, 2, 2),
        (2.5, 4, 3, 3, 3, 3),
        (-2.5, 4, -3, 0, -3, 0),
        (-2.5, 0, -2, 0, -2, 0),
        (2.5, 7, 2, 2, 2, 2),
        (-1.1, 1, -1, 0, -1, 0),
        (-1.1, 2, -2, 0, -2, 0),
        (-1.1, 3, -1, 0, -1, 0),
        (1.1, 3, 2, 2, 2, 2),
        (-0.5, 3, 0, 0, 0, 0),
        (4294967295.5, 1, i32::MAX as i64, u64::MAX, 4294967295, 4294967295),
        (3e10, 0, i32::MAX as i64, u64::MAX, 30_000_000_000, 30_000_000_000),
        (-3e19, 0, i32::MIN as i64, 0, i64::MIN, 0),
        (f64::INFINITY, 0, i32::MAX as i64, u64::MAX, i64::MAX, u64::MAX),
    ];
    for (value, rm, w, wu, l, lu) in cases {
        let got: Vec<u64> = (0..4).map(|kind| xop(FCVT_TO_INT, D, rm, kind, d(value), 0)).collect();
        assert_eq!(got, [w as u64, wu, l as u64, lu], "fcvt.*.d {value} rm {rm}");
        let got: Vec<u64> = (0..4).map(|kind| xop(FCVT_TO_INT, S, rm, kind, s(value as f32), 0)).collect();
        let single = value as f32 as f64;
        if single == value {
            assert_eq!(got, [w as u64, wu, l as u64, lu], "fcvt.*.s {value} rm {rm}");
        }
    }
    // A NaN converts to the largest value, whatever its sign; a 32-bit unsigned result is
    // sign-extended.
    for nan in [NAN_D, 0xfff8_0000_0000_0000, 0x7ff0_0000_0000_0001] {
        let got: Vec<u64> = (0..4).map(|kind| xop(FCVT_TO_INT, D, 1, kind, nan, 0)).collect();
        assert_eq!(got, [i32::MAX as u64, u64::MAX, i64::MAX as u64, u64::MAX], "{nan:#x}");
    }
    assert_eq!(xop(FCVT_TO_INT, S, 1, 1, s(3e9), 0), 3_000_000_000_u32 as i32 as u64);
}

#[test]
fn conversions_from_integers_round_to_nearest_even() {
    let from = |fmt, kind, x| exec(op_fp(FCVT_FROM_INT, fmt, 7, FA0, A1, kind), [0; 3], x).0;
    assert_eq!(from(D, 0, 0xdead_beef_ffff_fffe), d(-2.0));
    assert_eq!(from(D, 1, 0xdead_beef_ffff_fffe), d(4294967294.0));
    assert_eq!(from(D, 2, u64::MAX), d(-1.0));
    assert_eq!(from(D, 3, u64::MAX), d(18446744073709551616.0));
    // 2^53 + 1 is a tie: to even.
    assert_eq!(from(D, 2, (1 << 53) + 1), d(9007199254740992.0));
    assert_eq!(from(S, 0, (1 << 24) + 3), s(16777220.0));
    assert_eq!(from(S, 3, u64::MAX), s(18446744073709551616.0));
}

#[test]
fn moves_and_comparisons() {
    // `fmv.x.w` sign-extends the low half, boxed or not; `fmv.w.x` boxes.
    assert_eq!(xop(FMV_X_CLASS, S, 0, 0, 0x1234_5678_8000_0001, 0), 0xffff_ffff_8000_0001);
    assert_eq!(xop(FMV_X_CLASS, D, 0, 0, 0x7ff0_0000_0000_0001, 0), 0x7ff0_0000_0000_0001);
    assert_eq!(exec(op_fp(FMV_F_X, S, 0, FA0, A1, 0), [0; 3], 0x1234_5678_7f80_0001).0, BOX | 0x7f80_0001);
    assert_eq!(exec(op_fp(FMV_F_X, D, 0, FA0, A1, 0), [0; 3], 0xfff0_0000_0000_0001).0, 0xfff0_0000_0000_0001);

    // feq (rm 2), flt (1), fle (0): false on any NaN.
    let cmp = |fmt, rm, a, b| xop(FCMP, fmt, rm, FA2, a, b);
    assert_eq!([cmp(D, 2, d(1.0), d(1.0)), cmp(D, 1, d(1.0), d(1.0)), cmp(D, 0, d(1.0), d(1.0))], [1, 0, 1]);
    assert_eq!([cmp(D, 2, d(-0.0), d(0.0)), cmp(D, 1, d(-0.0), d(0.0))], [1, 0]);
    assert_eq!([cmp(D, 2, NAN_D, NAN_D), cmp(D, 1, NAN_D, d(1.0)), cmp(D, 0, d(1.0), NAN_D)], [0, 0, 0]);
    assert_eq!([cmp(S, 1, s(-1.0), s(1.0)), cmp(S, 0, d(1.0), s(1.0))], [1, 0]);
}

#[test]
fn fclass_names_each_kind_of_value() {
    let class = |fmt, bits| xop(FMV_X_CLASS, fmt, 1, 0, bits, 0);
    let doubles = [
        (d(f64::NEG_INFINITY), 0),
        (d(-1.0), 1),
        (0x8000_0000_0000_0001, 2),
        (d(-0.0), 3),
        (d(0.0), 4),
        (1, 5),
        (d(1.0), 6),
        (d(f64::INFINITY), 7),
        (0x7ff0_0000_0000_0001, 8),
        (0xfff8_0000_0000_0000, 9),
    ];
    for (bits, index) in doubles {
        assert_eq!(class(D, bits), 1 << index, "{bits:#x}");
    }
    let singles = [
        (s(f32::NEG_INFINITY), 0),
        (s(-1.0), 1),
        (BOX | 0x8000_0001, 2),
        (s(-0.0), 3),
        (s(0.0), 4),
        (BOX | 1, 5),
        (s(1.0), 6),
        (s(f32::INFINITY), 7),
        (BOX | 0xff80_0001, 8),
        (NAN_S, 9),
        // Not boxed: the canonical NaN.
        (d(1.0), 9),
    ];
    for (bits, index) in singles {
        assert_eq!(class(S, bits), 1 << index, "{bits:#x}");
    }
}

#[test]
fn loads_and_stores_move_bits_and_fault_precisely() {
    let program = words(&[
        fload(S, FA0, A1, 0),
        fload(D, FA1, A1, 8),
        fstore(S, FA1, A1, 16),
        fstore(D, FA0, A1, 24),
    ]);
    let (mut cpu, mut ram) = machine(&program);
    ram.poke(DATA, &0x7f80_0001_u32.to_le_bytes());
    ram.poke(DATA + 8, &0xfff0_0000_0000_0001_u64.to_le_bytes());
    ram.poke(DATA + 16, &u64::MAX.to_le_bytes());
    cpu.set_x(A1, DATA);
    assert_eq!(run(&mut cpu, &mut ram, 4), Event::Budget);
    assert_eq!(cpu.f(FA0), BOX | 0x7f80_0001);
    assert_eq!(cpu.f(FA1), 0xfff0_0000_0000_0001);
    // `fsw` stores the low half of a register that does not hold a boxed single.
    assert_eq!(ram.peek_u64(DATA + 16), 0xffff_ffff_0000_0001);
    assert_eq!(ram.peek_u64(DATA + 24), BOX | 0x7f80_0001);

    for (word, fault) in [
        (fload(D, FA0, A1, 0), Fault::Load { addr: DATA }),
        (fstore(S, FA0, A1, 0), Fault::Store { addr: DATA }),
    ] {
        let (mut cpu, mut ram) = machine(&word.to_le_bytes());
        ram.read = BASE..DATA;
        ram.write = BASE..DATA;
        cpu.set_x(A1, DATA);
        let before = cpu.clone();
        assert_eq!(run(&mut cpu, &mut ram, 1), Event::Fault(fault));
        assert_eq!(cpu, before);
    }
}

#[test]
fn compressed_loads_and_stores_of_doubles_run() {
    // c.fld fa0, 8(a1); c.fsd fa0, 16(a1); c.fldsp fa2, 8(sp); c.fsdsp fa2, 24(sp)
    let program: Vec<u8> = [0x2588_u16, 0xa988, 0x2622, 0xac32].iter().flat_map(|h| h.to_le_bytes()).collect();
    let (mut cpu, mut ram) = machine(&program);
    cpu.set_x(A1, DATA);
    cpu.set_x(SP, DATA + 0x100);
    ram.poke(DATA + 8, &d(1.25).to_le_bytes());
    ram.poke(DATA + 0x108, &d(-7.5).to_le_bytes());
    assert_eq!(run(&mut cpu, &mut ram, 4), Event::Budget);
    assert_eq!(cpu.pc(), BASE + 8);
    assert_eq!(cpu.f(FA0), d(1.25));
    assert_eq!(cpu.f(FA2), d(-7.5));
    assert_eq!(ram.peek_u64(DATA + 16), d(1.25));
    assert_eq!(ram.peek_u64(DATA + 0x118), d(-7.5));
}

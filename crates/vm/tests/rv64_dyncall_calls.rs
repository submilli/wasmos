//! M4-07: a guest writes RV64 code into an executable mapping and calls it (`docs/abi.md`
//! §12.1–§12.3, `docs/arch.md` §8.3, §8.4).
//!
//! The guests are hand-built modules that call `submilli.dyncall_<sig>` the way a gate does:
//! the callee's arguments, then its address. What ends a process is in
//! `rv64_dyncall_faults.rs`.

// A failed step in a test should stop it with a message; offsets are computed freely.
#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing)]

mod rv64_dyncall;
mod support;

use rv64_dyncall::asm::{addi, csr, fload, li};
use rv64_dyncall::{
    A0, A1, A7, Code, FA0, FA1, FA7, FT0, FT1, Guest, RA, RET, RX, SP, T0, T1, V, add, bne,
    farith, fcvt_d_int, fcvt_d_s, fmv_d_x, fmv_x_d, ld, or, sd, slli,
};
use support::{decode_i64s, linux};

// Every guest runs twice: interpreted, and translated (`docs/arch.md` §8.13).
use rv64_dyncall::run_wasm;

/// Runs the guest and returns what its calls returned, in order.
fn results(guest: Guest) -> Vec<i64> {
    let out = run_wasm(&guest.finish(), &["/bin/test"], &[], b"");
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
    decode_i64s(&out.stdout)
}

fn bits(value: f64) -> i64 {
    value.to_bits().cast_signed()
}

#[test]
fn integer_arguments_are_in_a0_to_a7_and_the_result_in_a0() {
    let mut code = Code::default();
    let sum = code.func(&[add(A0, A0, A1), RET]);
    let identity = code.func(&[RET]);
    // (a7 << 8) | a0: the first and the last of the registers.
    let ends = code.func(&[slli(T0, A7, 8), or(A0, A0, T0), RET]);

    let mut guest = Guest::new(&code);
    guest.call("j_jj", &[V::I64(40), V::I64(2)], sum);
    guest.call("j_jj", &[V::I64(i64::MAX), V::I64(1)], sum);
    // A 32-bit argument is sign-extended; a 32-bit result is the low half of a0.
    guest.call("j_i", &[V::I32(-5)], identity);
    guest.call("i_j", &[V::I64(0x1_8000_0007)], identity);
    guest.call("j_jjjjjjjj", &[1, 2, 3, 4, 5, 6, 7, 8].map(V::I64), ends);
    // The low bit of the target is dropped, as `jalr` does.
    guest.call("j_jj", &[V::I64(1), V::I64(1)], sum + 1);

    assert_eq!(
        results(guest),
        [42, i64::MIN, -5, i64::from(0x8000_0007_u32.cast_signed()), 0x801, 2]
    );
}

#[test]
fn floating_point_arguments_are_in_fa0_to_fa7_and_the_result_in_fa0() {
    let mut code = Code::default();
    // double f(int a, double b, float c, long d) { return a + b + c + d; }
    let mixed = code.func(&[
        fcvt_d_int(FT0, A0, false),
        farith(0, 1, FA0, FA0, FT0),
        fcvt_d_s(FT1, FA1),
        farith(0, 1, FA0, FA0, FT1),
        fcvt_d_int(FT0, A1, true),
        farith(0, 1, FA0, FA0, FT0),
        RET,
    ]);
    let product = code.func(&[farith(2, 0, FA0, FA0, FA1), RET]);
    // The bits of fa0 as they arrive, and a single returned from a register that holds a
    // double.
    let raw = code.func(&[fmv_x_d(A0, FA0), RET]);
    let unboxed = code.func(&[fmv_d_x(FA0, A0), RET]);
    // fa7 - fa0: the last and the first of the registers.
    let ends = code.func(&[farith(1, 1, FA0, FA7, FA0), RET]);

    let mut guest = Guest::new(&code);
    guest.call("d_idfj", &[V::I32(-3), V::F64(1.5), V::F32(0.25), V::I64(1 << 40)], mixed);
    guest.call("f_ff", &[V::F32(1.5), V::F32(2.5)], product);
    // A single is NaN-boxed in its register, whatever its bits.
    guest.call("j_f", &[V::F32(1.0)], raw);
    guest.call("j_f", &[V::F32Bits(0x7fa0_0001)], raw);
    guest.call("f_j", &[V::I64(0x3ff0_0000_0000_0000)], unboxed);
    guest.call("d_dddddddd", &[1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 10.5].map(V::F64), ends);

    assert_eq!(
        results(guest),
        [
            bits(-3.0 + 1.5 + 0.25 + 1_099_511_627_776.0),
            i64::from(3.75_f32.to_bits()),
            0xffff_ffff_3f80_0000_u64.cast_signed(),
            0xffff_ffff_7fa0_0001_u64.cast_signed(),
            0x7fc0_0000,
            bits(9.5),
        ]
    );
}

#[test]
fn parameters_beyond_the_registers_are_on_the_stack_as_lp64d_has_them() {
    let mut code = Code::default();
    // (0(sp) << 16) | (8(sp) << 8) | a7
    let ints = code.func(&[
        ld(T0, SP, 0),
        ld(T1, SP, 8),
        slli(T0, T0, 16),
        slli(T1, T1, 8),
        or(A0, T0, T1),
        or(A0, A0, A7),
        RET,
    ]);
    // With fa0..fa7 used, the next floats are in a0 and a1: a0 - a1 + fa7.
    let floats = code.func(&[
        fmv_d_x(FT0, A0),
        fmv_d_x(FT1, A1),
        farith(1, 1, FA0, FT0, FT1),
        farith(0, 1, FA0, FA0, FA7),
        RET,
    ]);
    // With every register used, the first slot of the stack: as a double, and as its bits.
    let slot_double = code.func(&[fload(1, FA0, SP, 0), RET]);
    let slot_bits = code.func(&[ld(A0, SP, 0), RET]);

    let ten = [1_i32, 2, 3, 4, 5, 6, 7, 8, 9, 10];
    let sixteen: Vec<V> = (0..8).map(V::I64).chain((0..8).map(|i| V::F64(f64::from(i)))).collect();
    let and = |last: V| [sixteen.as_slice(), &[last]].concat();

    let mut guest = Guest::new(&code);
    guest.call("j_jjjjjjjjjj", &ten.map(|i| V::I64(i64::from(i))), ints);
    guest.call("d_dddddddddd", &ten.map(|i| V::F64(f64::from(i))), floats);
    guest.call("d_jjjjjjjjddddddddd", &and(V::F64(-0.5)), slot_double);
    guest.call("j_jjjjjjjjddddddddf", &and(V::F32(2.0)), slot_bits);
    guest.call("j_jjjjjjjjddddddddi", &and(V::I32(-7)), slot_bits);

    assert_eq!(
        results(guest),
        [
            (9 << 16) | (10 << 8) | 8,
            bits(9.0 - 10.0 + 8.0),
            bits(-0.5),
            0xffff_ffff_4000_0000_u64.cast_signed(),
            -7,
        ]
    );
}

#[test]
fn the_code_starts_with_the_sentinel_in_ra_an_aligned_stack_and_nothing_else() {
    let mut code = Code::default();
    // Everything but a0, ra and sp, or-ed together: the other integer registers, `ra - 1`,
    // `fcsr` and every float register.
    let mut others: Vec<u32> = (3..32).filter(|&reg| reg != A0).map(|reg| or(A0, A0, reg)).collect();
    others.extend([addi(T0, RA, -1), or(A0, A0, T0), csr(2, 3, 0, T0), or(A0, A0, T0)]);
    others.extend((0..32).flat_map(|reg| [fmv_x_d(T0, reg), or(A0, A0, T0)]));
    others.push(RET);
    let others = code.func(&others);
    let stack_pointer = code.func(&[add(A0, SP, 0), RET]);
    // A frame: push ra and a value, read the value back, pop.
    let frame = code.func(&[
        addi(SP, SP, -32),
        sd(RA, SP, 24),
        sd(A0, SP, 8),
        addi(A0, 0, 0),
        ld(A0, SP, 8),
        ld(RA, SP, 24),
        addi(SP, SP, 32),
        RET,
    ]);
    // Nine parameters: one slot on the stack, and sp still a multiple of 16.
    let nine = [0, 0, 0, 0, 0, 0, 0, 0, 77].map(V::I64);

    let mut guest = Guest::new(&code);
    guest.call("j_v", &[], others);
    guest.call("j_v", &[], stack_pointer);
    guest.call("j_jjjjjjjjj", &nine, stack_pointer);
    guest.call("j_j", &[V::I64(0x1234_5678_9abc)], frame);
    // The stack pointer of the Wasm caller is where it was: the same call gives the same.
    guest.call("j_v", &[], stack_pointer);

    let got = results(guest);
    let [others, sp, sp_nine, framed, sp_again] = got[..] else { panic!("{got:?}") };
    assert_eq!(others, 0, "a register the convention does not name was not zero");
    // `WasmProg` starts its stack at 0x6_0000; the kernel put the arguments of the process
    // below that.
    assert!((0x5_0000..=0x6_0000).contains(&sp), "sp {sp:#x} is not the caller's __stack_pointer");
    assert_eq!(sp % 16, 0);
    assert_eq!(sp_nine % 16, 0);
    assert!(sp - sp_nine >= 8 && sp - sp_nine <= 16, "{sp:#x} {sp_nine:#x}");
    assert_eq!(framed, 0x1234_5678_9abc);
    assert_eq!(sp_again, sp);
}

#[test]
fn the_code_reads_and_writes_the_memory_of_its_process() {
    let mut code = Code::default();
    // *(long *)a0 = a1
    let poke = code.func(&[sd(A1, A0, 0), RET]);
    // amoadd.d: *(long *)a0 += a1, returning the old value.
    let amoadd = code.func(&[0x00b5_32af, add(A0, T0, 0), RET]);
    // A compressed function: `c.li a0, 7; c.jr ra`.
    let compressed = code.func(&[0x8082_451d]);
    // The `time` CSR.
    let rdtime = code.func(&[csr(2, 0xc01, 0, A0), RET]);

    // The mapping stays writable here: a JIT's code may also be its data.
    let mut guest = Guest::with_prot(&code, RX | linux::PROT_WRITE);
    let cell = guest.p.scratch(8);
    guest.call("v_jj", &[V::I64(cell), V::I64(0x5a5a)], poke);
    guest.call("j_jj", &[V::I64(cell), V::I64(6)], amoadd);
    let loc = guest.p.local_i64();
    guest.p.load_i64_at(cell);
    guest.p.local_set(loc);
    guest.p.record_local_i64(loc);
    guest.call("j_v", &[], compressed);
    guest.call("j_v", &[], rdtime);
    guest.call("j_v", &[], rdtime);

    let out = rv64_dyncall::run_wasm_reading_clocks(&guest.finish());
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
    let got = decode_i64s(&out.stdout);
    let [old, new, seven, t0, t1] = got[..] else { panic!("{got:?}") };
    assert_eq!((old, new, seven), (0x5a5a, 0x5a60, 7));
    assert!(t0 > 0 && t1 >= t0, "the time CSR went from {t0} to {t1}");
}

/// The interpreter gives up the CPU when its budget and its time slice are used up, and goes
/// on where it was: a loop of three million instructions is many budgets long.
#[test]
fn a_long_loop_runs_to_its_end_across_time_slices() {
    let mut code = Code::default();
    // for (a1 = 0; a0 != 0; a0--) a1++; return a1;
    let count = code.func(&[
        addi(A1, 0, 0),
        addi(A1, A1, 1),
        addi(A0, A0, -1),
        bne(A0, 0, -8),
        add(A0, A1, 0),
        RET,
    ]);
    // A constant too large for `addi`, to check `li` as the faults file uses it.
    let big = code.func(&[li(A0, 0x12_3456)[0], li(A0, 0x12_3456)[1], RET]);

    let mut guest = Guest::new(&code);
    guest.call("j_j", &[V::I64(1_000_000)], count);
    guest.call("j_v", &[], big);
    assert_eq!(results(guest), [1_000_000, 0x12_3456]);
}

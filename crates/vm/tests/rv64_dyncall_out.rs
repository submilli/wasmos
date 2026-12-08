//! M4-08: RV64 code calls WebAssembly functions through the function table (`docs/abi.md`
//! §12.3, `docs/arch.md` §8.5).
//!
//! The guests give their table a few functions, and their RV64 code jumps to the indices.
//! Code that only forwards a call (`tail_call`) leaves every register and the stack as the
//! call into it put them, so a value that arrives intact was carried the same way in both
//! directions; where each one is on the way in is checked in `rv64_dyncall_calls.rs`.

// A failed step in a test should stop it with a message; offsets are computed freely.
#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing)]

mod rv64_dyncall;
mod support;

use rv64_dyncall::asm::{addi, li};
use rv64_dyncall::{
    A0, A1, A2, CODE, Code, FA0, Guest, RA, RET, S0, S11, SP, T0, T1, V, add, calling, fmv_d_x,
    fmv_x_d, jalr, sd, slli, sub, tail_call,
};
use support::{PAGE_SIZE, WasmProg, decode_i64s, push_uleb};

// Every guest runs twice: interpreted, and translated (`docs/arch.md` §8.13).
use rv64_dyncall::run_wasm;
use wasmos_kernel::signal::{SIGILL, SIGSEGV};

const I32: u8 = 0x7f;
const I64: u8 = 0x7e;
const F32: u8 = 0x7d;
const F64: u8 = 0x7c;

/// `local.get`.
fn get(local: u8) -> [u8; 2] {
    [0x20, local]
}

/// `call` of the imported function `import`.
fn call_import(import: u32) -> Vec<u8> {
    let mut bytes = vec![0x10];
    push_uleb(&mut bytes, u64::from(import));
    bytes
}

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
fn a_table_entry_is_called_with_integers_from_the_registers() {
    let mut p = WasmProg::new();
    // long mix(long a, long b, int c) { return a - b + c; }
    let mix = p.add_table_func(&[I64, I64, I32], &[I64], &[], [&get(0)[..], &get(1), &[0x7d], &get(2), &[0xac, 0x7c]].concat());
    // int neg(int x) { return -x; }. Its index is odd: the low bit of a table index is kept.
    let neg = p.add_table_func(&[I32], &[I32], &[], [&[0x41, 0x00][..], &get(0), &[0x6b]].concat());
    assert_eq!(neg % 2, 1);
    // void poke(long *at, long value) { *at = value; }
    let poke = p.add_table_func(&[I64, I64], &[], &[], [&get(0)[..], &get(1), &[0x37, 0x03, 0x00]].concat());
    let cell = p.scratch(8);

    let mut code = Code::default();
    let forward_mix = code.func(&tail_call(mix));
    // mix(x + 1, 2, -3) + 7, with arguments the code makes itself.
    let own_arguments = code.func(&calling(
        mix,
        16,
        &[addi(A0, A0, 1), addi(A1, 0, 2), addi(A2, 0, -3)],
        &[addi(A0, A0, 7)],
    ));
    let forward_neg = code.func(&tail_call(neg));
    // A call that returns here, and a0 as the callee left it.
    let call_neg = code.func(&calling(neg, 16, &[], &[]));
    let forward_poke = code.func(&tail_call(poke));

    let mut guest = Guest::from_prog(p, &code);
    guest.call("j_jji", &[V::I64(100), V::I64(58), V::I32(-1)], forward_mix);
    guest.call("j_j", &[V::I64(10)], own_arguments);
    guest.call("i_i", &[V::I32(5)], forward_neg);
    // A 32-bit result is sign-extended in a0, as a RISC-V callee returns it.
    guest.call("j_i", &[V::I32(5)], call_neg);
    // Only the low half of a register is a 32-bit argument, whatever is above it.
    guest.call("j_j", &[V::I64(0x7_0000_0005)], call_neg);
    guest.call("v_jj", &[V::I64(cell), V::I64(0x1dea)], forward_poke);
    let loc = guest.p.local_i64();
    guest.p.load_i64_at(cell);
    guest.p.local_set(loc);
    guest.p.record_local_i64(loc);

    assert_eq!(results(guest), [41, 13, -5, -5, -5, 0x1dea]);
}

#[test]
fn a_table_entry_is_called_with_floats_from_the_float_registers() {
    let mut p = WasmProg::new();
    // double fmix(double a, float b, int c) { return a + b * c; }
    let fmix = p.add_table_func(&[F64, F32, I32], &[F64], &[], [&get(0)[..], &get(1), &[0xbb], &get(2), &[0xb7, 0xa2, 0xa0]].concat());
    // float half(float x) { return x * 0.5f; }
    let half = p.add_table_func(&[F32], &[F32], &[], [&get(0)[..], &[0x43], &0.5_f32.to_le_bytes(), &[0x94]].concat());
    // The bits of a single: `i64.extend_i32_u (i32.reinterpret_f32 x)`.
    let bits32 = p.add_table_func(&[F32], &[I64], &[], [&get(0)[..], &[0xbc, 0xad]].concat());

    let mut code = Code::default();
    let forward_fmix = code.func(&tail_call(fmix));
    let forward_half = code.func(&tail_call(half));
    // The bits of fa0 after a call that returns a single: it is NaN-boxed.
    let raw_result = code.func(&calling(half, 16, &[], &[fmv_x_d(A0, FA0)]));
    // A single argument that is not NaN-boxed in its register is the canonical NaN.
    let unboxed = code.func(&[fmv_d_x(FA0, A0), tail_call(bits32)[0], tail_call(bits32)[1]]);

    let mut guest = Guest::from_prog(p, &code);
    guest.call("d_dfi", &[V::F64(1.5), V::F32(0.25), V::I32(-6)], forward_fmix);
    guest.call("f_f", &[V::F32(5.0)], forward_half);
    guest.call("j_f", &[V::F32(3.0)], raw_result);
    guest.call("j_j", &[V::I64(0x3f80_0000)], unboxed);
    guest.call("j_j", &[V::I64(0xffff_ffff_3f80_0000_u64.cast_signed())], unboxed);

    assert_eq!(
        results(guest),
        [
            bits(0.0),
            i64::from(2.5_f32.to_bits()),
            0xffff_ffff_0000_0000_u64.cast_signed() | i64::from(1.5_f32.to_bits()),
            0x7fc0_0000,
            0x3f80_0000,
        ]
    );
}

#[test]
fn parameters_beyond_the_registers_are_read_from_the_stack() {
    let mut p = WasmProg::new();
    // (p7 << 16) + (p8 << 8) + p9: the last register and the two slots.
    let ints = p.add_table_func(
        &[I64; 10],
        &[I64],
        &[],
        [&get(7)[..], &[0x42, 16, 0x86], &get(8), &[0x42, 8, 0x86, 0x7c], &get(9), &[0x7c]].concat(),
    );
    // p8 - p9 + p7: with fa0..fa7 used, the ninth and tenth doubles are in a0 and a1.
    let floats = p.add_table_func(&[F64; 10], &[F64], &[], [&get(8)[..], &get(9), &[0xa1], &get(7), &[0xa0]].concat());
    // With every register used, the seventeenth parameter is in the first slot.
    let sixteen = [[I64; 8], [F64; 8]].concat();
    let slot_double = p.add_table_func(&[&sixteen[..], &[F64]].concat(), &[F64], &[], get(16).to_vec());
    let slot_single = p.add_table_func(&[&sixteen[..], &[F32]].concat(), &[I64], &[], [&get(16)[..], &[0xbc, 0xad]].concat());
    let slot_int = p.add_table_func(&[&sixteen[..], &[I32]].concat(), &[I64], &[], [&get(16)[..], &[0xac]].concat());

    let mut code = Code::default();
    let forward: Vec<u64> = [ints, floats, slot_double, slot_single, slot_int]
        .iter()
        .map(|&index| code.func(&tail_call(index)))
        .collect();
    // ints(1, .., 8, 9, 10) from code that builds the two slots in its own frame.
    let mut build: Vec<u32> = (0..8).map(|i| addi(A0 + i, 0, i32::from(i) + 1)).collect();
    build.extend([addi(T1, 0, 9), sd(T1, SP, 0), addi(T1, 0, 10), sd(T1, SP, 8)]);
    let own_slots = code.func(&calling(ints, 32, &build, &[]));

    let ten = [1_i32, 2, 3, 4, 5, 6, 7, 8, 9, 10];
    let args: Vec<V> = (0..8).map(V::I64).chain((0..8).map(|i| V::F64(f64::from(i)))).collect();
    let and = |last: V| [args.as_slice(), &[last]].concat();

    let mut guest = Guest::from_prog(p, &code);
    guest.call("j_jjjjjjjjjj", &ten.map(|i| V::I64(i64::from(i))), forward[0]);
    guest.call("d_dddddddddd", &ten.map(|i| V::F64(f64::from(i))), forward[1]);
    guest.call("d_jjjjjjjjddddddddd", &and(V::F64(-0.5)), forward[2]);
    guest.call("j_jjjjjjjjddddddddf", &and(V::F32(2.0)), forward[3]);
    guest.call("j_jjjjjjjjddddddddi", &and(V::I32(-7)), forward[4]);
    guest.call("j_v", &[], own_slots);

    let packed = (8 << 16) + (9 << 8) + 10;
    assert_eq!(results(guest), [packed, bits(9.0 - 10.0 + 8.0), bits(-0.5), 0x4000_0000, -7, packed]);
}

/// RV64 code and WebAssembly code share one C stack: a callee's frames go below the code's
/// `sp`, and the code's own caller finds its `__stack_pointer` where it was.
#[test]
fn the_callee_runs_below_the_codes_stack_and_what_the_code_keeps_is_kept() {
    let mut p = WasmProg::new();
    // `__stack_pointer` is the first global of a module without a kernel block.
    let wasm_sp = p.add_table_func(&[], &[I64], &[], vec![0x23, 0x00]);

    let mut code = Code::default();
    let stack_pointer = code.func(&[add(A0, SP, 0), RET]);
    // sp - __stack_pointer of the callee, for a frame that is a multiple of 16 and one that
    // is not: the callee's stack pointer is rounded down to keep the stack aligned.
    let aligned = code.func(&calling(wasm_sp, 32, &[], &[sub(A0, SP, A0)]));
    let misaligned = code.func(&calling(wasm_sp, 40, &[], &[sub(A0, SP, A0)]));
    // Callee-saved registers across a call: (s0 << 8) + s11, both set before it.
    let saved = code.func(&calling(
        wasm_sp,
        16,
        &[addi(S0, 0, 3), addi(S11, 0, 5)],
        &[slli(A0, S0, 8), add(A0, A0, S11)],
    ));

    let mut guest = Guest::from_prog(p, &code);
    guest.call("j_v", &[], stack_pointer);
    guest.call("j_v", &[], aligned);
    guest.call("j_v", &[], misaligned);
    guest.call("j_v", &[], saved);
    guest.call("j_v", &[], stack_pointer);

    let got = results(guest);
    let [before, aligned, misaligned, saved, after] = got[..] else { panic!("{got:?}") };
    assert_eq!((aligned, misaligned, saved), (0, 8, 0x305));
    assert_eq!(after, before, "the caller's __stack_pointer moved");
}

/// A function that calls RV64 code through a gate import, for code that calls back out:
/// `long apply(long target, long x) { return target(x) + 1000; }`.
fn apply(p: &mut WasmProg) -> u64 {
    let gate = p.import_func("submilli", "dyncall_j_j", &[I64, I64], &[I64]);
    let body = [&get(1)[..], &get(0), &call_import(gate), &[0x42, 0xe8, 0x07, 0x7c]].concat();
    p.add_table_func(&[I64, I64], &[I64], &[], body)
}

/// `long down(long n, long code) { return n == 0 ? 0 : code(n - 1, code) + 1; }`, where
/// `code` is RV64 code that calls `down` again: the two call each other `n` times.
fn down(p: &mut WasmProg) -> u64 {
    let gate = p.import_func("submilli", "dyncall_j_jj", &[I64, I64, I64], &[I64]);
    let body = [
        &get(0)[..],
        &[0x50, 0x04, I64, 0x42, 0x00, 0x05],
        &get(0),
        &[0x42, 0x01, 0x7d],
        &get(1),
        &get(1),
        &call_import(gate),
        &[0x42, 0x01, 0x7c, 0x0b],
    ]
    .concat();
    p.add_table_func(&[I64, I64], &[I64], &[], body)
}

#[test]
fn calls_nest_in_both_directions() {
    let mut p = WasmProg::new();
    let apply = apply(&mut p);
    let down = down(&mut p);

    let mut code = Code::default();
    let double = code.func(&[add(A0, A0, A0), RET]);
    // apply(double, x) + 1: RV64 code, a WebAssembly function, and RV64 code again.
    let outer = code.func(&calling(apply, 16, &[add(A1, A0, 0), li(A0, double.cast_signed())[0], li(A0, double.cast_signed())[1]], &[addi(A0, A0, 1)]));
    let recurse = code.func(&tail_call(down));

    let mut guest = Guest::from_prog(p, &code);
    guest.call("j_j", &[V::I64(21)], outer);
    // A hundred frames of each kind, and every one returns.
    guest.call("j_jj", &[V::I64(100), V::I64(recurse.cast_signed())], recurse);
    guest.call("j_j", &[V::I64(4)], double);
    assert_eq!(results(guest), [21 * 2 + 1000 + 1, 100, 8]);
}

/// Nesting is bounded (`docs/arch.md` §3.6): code that calls out and is called back without
/// end runs into the cap and its process ends, with the kernel's own stack intact.
#[test]
fn nesting_without_end_is_sigsegv() {
    let mut p = WasmProg::new();
    let down = down(&mut p);
    let mut code = Code::default();
    let recurse = code.func(&tail_call(down));
    let mut guest = Guest::from_prog(p, &code);
    guest.call("j_jj", &[V::I64(1 << 40), V::I64(recurse.cast_signed())], recurse);
    let out = run_wasm(&guest.finish(), &["/bin/test"], &[], b"");
    assert_eq!(out.exit_code, 128 + i32::from(SIGSEGV), "crashes: {:#?}", out.crashes);
    assert!(out.stdout.is_empty());
}

/// Runs a guest whose table has `funcs` and whose one RV64 function is `body`, called with
/// the address of the code. It must die of `sig`; the crash report is returned.
fn dies(funcs: &[(&[u8], &[u8], Vec<u8>)], body: &[u32], sig: u8) -> (Option<u64>, String) {
    let mut p = WasmProg::new();
    for (params, results, wasm) in funcs {
        let _ = p.add_table_func(params, results, &[], wasm.clone());
    }
    let mut code = Code::default();
    let target = code.func(body);
    let mut guest = Guest::from_prog(p, &code);
    guest.call("j_j", &[V::I64(target.cast_signed())], target);
    let out = run_wasm(&guest.finish(), &["/bin/test"], &[], b"");
    assert!(out.stdout.is_empty(), "the call returned");
    assert_eq!(out.exit_code, 128 + i32::from(sig), "crashes: {:#?}", out.crashes);
    let crash = out.main_crash().unwrap_or_else(|| panic!("no crash report"));
    assert_eq!(crash.signal, sig);
    (crash.fault_address, crash.reason.description().to_string())
}

#[test]
fn a_jump_to_what_is_not_a_function_ends_the_process() {
    let nothing: (&[u8], &[u8], Vec<u8>) = (&[], &[], Vec::new());
    // One function: slots 0 and 1 are never functions, 2 is it, 3 and 4 are empty, and the
    // table ends there.
    for index in [3, 5, 6, 4096, (1 << 24) - 1] {
        let (addr, what) = dies(std::slice::from_ref(&nothing), &[li(T0, index)[0], li(T0, index)[1], jalr(RA, T0)], SIGSEGV);
        assert_eq!(addr, Some(index.cast_unsigned()), "{what}");
        assert!(what.starts_with("RV64 code: call of table entry"), "{what}");
    }
    // A module without a table has no entry to call.
    let (addr, _) = dies(&[], &tail_call(2), SIGSEGV);
    assert_eq!(addr, Some(2));

    // A function whose signature the bridge cannot carry: two results.
    let pair: (&[u8], &[u8], Vec<u8>) = (&[], &[I64, I64], vec![0x42, 0x01, 0x42, 0x02]);
    let (addr, what) = dies(&[pair], &tail_call(2), SIGILL);
    assert_eq!(addr, None);
    assert!(what.contains("no bridge"), "{what}");

    // Parameters on a stack that is not there: a0 is the code, and sixteen pages above it
    // nothing is mapped.
    let ten: (&[u8], &[u8], Vec<u8>) = (&[I64; 10], &[], Vec::new());
    let unmapped = CODE + 16 * PAGE_SIZE;
    let offset = li(T1, 16 * PAGE_SIZE.cast_signed());
    let no_stack = [offset[0], offset[1], add(SP, A0, T1), tail_call(2)[0], tail_call(2)[1]];
    let (addr, what) = dies(&[ten], &no_stack, SIGSEGV);
    assert_eq!(addr, Some(unmapped), "{what}");
}

/// A trap in the callee ends the process as it does without RV64 code in between.
#[test]
fn a_trap_in_the_callee_ends_the_process() {
    let traps: (&[u8], &[u8], Vec<u8>) = (&[], &[], vec![0x00]);
    let mut p = WasmProg::new();
    let _ = p.add_table_func(traps.0, traps.1, &[], traps.2);
    let mut code = Code::default();
    let target = code.func(&calling(2, 16, &[], &[]));
    let mut guest = Guest::from_prog(p, &code);
    guest.call("v_v", &[], target);
    let out = run_wasm(&guest.finish(), &["/bin/test"], &[], b"");
    assert_eq!(out.exit_code, 128 + i32::from(SIGILL), "crashes: {:#?}", out.crashes);
}

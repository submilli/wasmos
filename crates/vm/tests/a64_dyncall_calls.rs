//! Calls between WebAssembly and generated AArch64 code (`docs/abi.md` §12.9): a process says
//! its code is AArch64, and a gate then runs a target at or above `DYN_BASE` as AArch64 code
//! with the arguments where the procedure call standard has them. The code calls
//! function-table entries by branching to their indices, and makes system calls with `svc`.

// A failed step in a test should stop it with a message; offsets are computed freely.
#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing)]

mod a64_dyncall;
mod support;

use a64_dyncall::asm::{
    Arith, LR, RET, SP, SVC, X16, X17, X19, add, addi, calling, farith, fcvt_d_s, fmov_d_x, fmov_x_d, ldr, mov,
    movz, mul, scvtf_d, str, sub, tail_call,
};
use a64_dyncall::{Code, Guest, V, generates_aarch64};
use support::{Arg, Errno, WasmProg, decode_i64s, linux, nr, run_wasm_with_limits};

// Every guest runs twice: interpreted, and translated (`docs/arch.md` §8.13).
use a64_dyncall::run_wasm;
use wasmos_abi::linux::{EM_AARCH64, EM_RISCV, PR_GET_DYNCODE_ARCH, PR_SET_DYNCODE_ARCH};
use wasmos_kernel::signal::SIGSEGV;

const I32: u8 = 0x7f;
const I64: u8 = 0x7e;
const F64: u8 = 0x7c;

/// `local.get`.
fn get(local: u8) -> [u8; 2] {
    [0x20, local]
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
fn integers_and_floats_arrive_in_the_registers_of_their_kind() {
    let mut code = Code::default();
    // long f(long a, long b, long c) { return (a - b) * c; }
    let ints = code.func(&[sub(0, 0, 1), mul(0, 0, 2), RET]);
    // double f(int a, double b, float c, long d) { return a + b + c + d; }
    let mixed = code.func(&[
        scvtf_d(16, 0, false),
        fcvt_d_s(1, 1),
        scvtf_d(17, 1, true),
        farith(Arith::Add, false, 0, 0, 16),
        farith(Arith::Add, false, 0, 0, 1),
        farith(Arith::Add, false, 0, 0, 17),
        RET,
    ]);
    // float f(float a, float b) { return a * b; }
    let product = code.func(&[farith(Arith::Mul, true, 0, 0, 1), RET]);
    // The bits of v0 as they arrived, and the upper half of w0's register.
    let raw_float = code.func(&[fmov_x_d(0, 0), RET]);
    let raw_int = code.func(&[RET]);
    // The last of eight doubles less the first.
    let ends = code.func(&[farith(Arith::Sub, false, 0, 7, 0), RET]);

    let mut guest = Guest::new(&code);
    guest.call("j_jjj", &[V::I64(10), V::I64(3), V::I64(-6)], ints);
    guest.call("d_idfj", &[V::I32(-3), V::F64(1.5), V::F32(0.25), V::I64(1 << 40)], mixed);
    guest.call("f_ff", &[V::F32(1.5), V::F32(2.5)], product);
    guest.call("j_f", &[V::F32(1.0)], raw_float);
    guest.call("j_i", &[V::I32(-1)], raw_int);
    guest.call("i_j", &[V::I64(0x1_ffff_fffe)], raw_int);
    guest.call("d_dddddddd", &[1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 10.5].map(V::F64), ends);

    assert_eq!(
        results(guest),
        [
            -42,
            bits(-3.0 + 1.5 + 0.25 + 1_099_511_627_776.0),
            i64::from(3.75_f32.to_bits()),
            0x3f80_0000,
            0xffff_ffff,
            -2,
            bits(9.5),
        ],
        "a 32-bit value has zeros above it in its register, and only its low half is a result"
    );
}

#[test]
fn parameters_beyond_the_registers_are_on_the_stack_and_floats_never_in_general_registers() {
    let mut code = Code::default();
    // (0(sp) << 16) | (8(sp) << 8) | x7
    let ints = code.func(&[
        ldr(16, SP, 0),
        ldr(17, SP, 8),
        movz(9, 256, 0),
        mul(17, 17, 9),
        mul(16, 16, 9),
        mul(16, 16, 9),
        add(0, 16, 17),
        add(0, 0, 7),
        RET,
    ]);
    // With v0..v7 used the next doubles are on the stack, not in x0 and x1: 0(sp) - 8(sp) + v7.
    let floats = code.func(&[
        ldr(16, SP, 0),
        ldr(17, SP, 8),
        fmov_d_x(16, 16),
        fmov_d_x(17, 17),
        farith(Arith::Sub, false, 0, 16, 17),
        farith(Arith::Add, false, 0, 0, 7),
        RET,
    ]);
    let slot_bits = code.func(&[ldr(0, SP, 0), RET]);
    let stack_pointer = code.func(&[mov_sp(0), RET]);

    let ten = [1_i32, 2, 3, 4, 5, 6, 7, 8, 9, 10];
    let sixteen: Vec<V> = (0..8).map(V::I64).chain((0..8).map(|i| V::F64(f64::from(i)))).collect();
    let and = |last: V| [sixteen.as_slice(), &[last]].concat();

    let mut guest = Guest::new(&code);
    guest.call("j_jjjjjjjjjj", &ten.map(|i| V::I64(i64::from(i))), ints);
    guest.call("d_dddddddddd", &ten.map(|i| V::F64(f64::from(i))), floats);
    guest.call("j_jjjjjjjjddddddddf", &and(V::F32(2.0)), slot_bits);
    guest.call("j_jjjjjjjjddddddddi", &and(V::I32(-7)), slot_bits);
    guest.call("j_v", &[], stack_pointer);
    guest.call("j_jjjjjjjjj", &[0, 0, 0, 0, 0, 0, 0, 0, 77].map(V::I64), stack_pointer);
    guest.call("j_v", &[], stack_pointer);

    let got = results(guest);
    let [ints, floats, single, int, sp, sp_nine, sp_again] = got[..] else { panic!("{got:?}") };
    assert_eq!(ints, (9 << 16) | (10 << 8) | 8);
    assert_eq!(floats, bits(9.0 - 10.0 + 8.0));
    assert_eq!((single, int), (0x4000_0000, 0xffff_fff9), "a slot holds the value's bits and zeros");
    // `WasmProg` starts its stack at 0x6_0000; the kernel put the arguments of the process
    // below that.
    assert!((0x5_0000..=0x6_0000).contains(&sp), "sp {sp:#x} is not the caller's __stack_pointer");
    assert_eq!((sp % 16, sp_nine % 16), (0, 0));
    assert!(sp - sp_nine >= 8 && sp - sp_nine <= 16, "{sp:#x} {sp_nine:#x}");
    assert_eq!(sp_again, sp, "the stack pointer of the caller is where it was");
}

/// `mov xd, sp`.
fn mov_sp(rd: u8) -> u32 {
    addi(rd, SP, 0)
}

#[test]
fn the_code_starts_with_the_sentinel_in_the_link_register_and_nothing_else() {
    let mut code = Code::default();
    // Every general register but x0, the link register and sp, added together, with
    // `x30 - 1` and the low half of every SIMD register.
    let mut others: Vec<u32> = (1..30).map(|reg| add(0, 0, reg)).collect();
    others.extend([addi(X16, LR, -1), add(0, 0, X16)]);
    others.extend((0..32).flat_map(|reg| [fmov_x_d(X16, reg), add(0, 0, X16)]));
    others.push(RET);
    let others = code.func(&others);
    // A frame: push the link register and a value, read the value back, pop.
    let frame = code.func(&[
        addi(SP, SP, -32),
        str(LR, SP, 24),
        str(0, SP, 8),
        movz(0, 0, 0),
        ldr(0, SP, 8),
        ldr(LR, SP, 24),
        addi(SP, SP, 32),
        RET,
    ]);
    let mut guest = Guest::new(&code);
    guest.call("j_j", &[V::I64(0)], others);
    guest.call("j_j", &[V::I64(0x1234_5678_9abc)], frame);
    assert_eq!(results(guest), [0, 0x1234_5678_9abc]);
}

#[test]
fn a_table_entry_is_called_with_arguments_from_the_registers_and_the_stack() {
    let mut p = WasmProg::new();
    // long mix(long a, long b, int c) { return a - b + c; }
    let mix =
        p.add_table_func(&[I64, I64, I32], &[I64], &[], [&get(0)[..], &get(1), &[0x7d], &get(2), &[0xac, 0x7c]].concat());
    // double half(double x, long n) { return x / 2 + n; }
    let half = p.add_table_func(
        &[F64, I64],
        &[F64],
        &[],
        [&get(0)[..], &[0x44], &2.0_f64.to_le_bytes(), &[0xa3], &get(1), &[0xb9, 0xa0]].concat(),
    );
    // long ninth(long × 8, long i) { return i; }
    let ninth = p.add_table_func(&[I64; 9], &[I64], &[], get(8).to_vec());
    // void poke(long *at, long value) { *at = value; }
    let poke = p.add_table_func(&[I64, I64], &[], &[], [&get(0)[..], &get(1), &[0x37, 0x03, 0x00]].concat());
    let cell = p.scratch(8);

    let mut code = Code::default();
    let forward_mix = code.func(&tail_call(mix));
    // mix(x + 1, 2, -3) + 7, with arguments the code makes itself, and a callee-saved
    // register it relies on across the call.
    let own_arguments = code.func(&calling(
        mix,
        32,
        &[str(X19, SP, 8), movz(X19, 7, 0), addi(0, 0, 1), movz(1, 2, 0), movz(2, 3, 0), sub(2, 31, 2)],
        &[add(0, 0, X19), ldr(X19, SP, 8)],
    ));
    let forward_half = code.func(&tail_call(half));
    // ninth(.., 0(sp)): the ninth argument is in the first slot at the callee's sp.
    let stack_argument = code.func(&calling(ninth, 32, &[movz(X17, 99, 0), str(X17, SP, 0)], &[]));
    let forward_poke = code.func(&tail_call(poke));

    let mut guest = Guest::from_prog(p, &code);
    guest.call("j_jji", &[V::I64(100), V::I64(30), V::I32(-5)], forward_mix);
    guest.call("j_j", &[V::I64(41)], own_arguments);
    guest.call("d_dj", &[V::F64(5.0), V::I64(4)], forward_half);
    guest.call("j_v", &[], stack_argument);
    guest.call("v_jj", &[V::I64(cell), V::I64(0x55aa)], forward_poke);
    guest.p.load_i64_at(cell);
    let loc = guest.p.local_i64();
    guest.p.local_set(loc);
    guest.p.record_local_i64(loc);

    assert_eq!(results(guest), [65, 42 - 2 - 3 + 7, bits(6.5), 99, 0x55aa]);
}

#[test]
fn an_svc_is_a_system_call_with_the_number_in_x8() {
    let mut code = Code::default();
    // write(1, x0, x1), then getpid() + what write returned.
    let mut words = vec![
        mov(2, 1),
        mov(1, 0),
        movz(0, 1, 0),
        movz(8, nr::WRITE as u16, 0),
        SVC,
        mov(X19, 0),
        movz(8, nr::GETPID as u16, 0),
        SVC,
        add(0, 0, X19),
        RET,
    ];
    // x19 is callee-saved: keep the caller's.
    words.splice(0..0, [addi(SP, SP, -16), str(X19, SP, 0)]);
    let at = words.len() - 1;
    words.splice(at..at, [ldr(X19, SP, 0), addi(SP, SP, 16)]);
    let writes = code.func(&words);
    // A number no system call has: -ENOSYS.
    let unknown = code.func(&[movz(8, 4000, 0), SVC, RET]);

    let mut guest = Guest::new(&code);
    let text = guest.p.data(b"from svc\n");
    guest.call("j_jj", &[V::I64(text), V::I64(9)], writes);
    guest.call("j_v", &[], unknown);

    let out = run_wasm(&guest.finish(), &["/bin/test"], &[], b"");
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
    let (text, values) = out.stdout.split_at(9);
    assert_eq!(text, b"from svc\n");
    assert_eq!(decode_i64s(values), [9 + 1, Errno::Enosys.to_syscall_ret()]);
}

/// The instruction set is the process's: RV64 until it says otherwise, kept by a child, and
/// what it says is what a gate runs.
#[test]
fn the_instruction_set_is_rv64_until_the_process_says_aarch64() {
    let mut p = WasmProg::new();
    let get = [Arg::I32(PR_GET_DYNCODE_ARCH), Arg::I64(0), Arg::I64(0), Arg::I64(0), Arg::I64(0)];
    let _ = p.record_sys("SYS_prctl", &get);
    let _ = p.record_sys("SYS_prctl", &[Arg::I32(PR_SET_DYNCODE_ARCH), Arg::I64(62), Arg::I64(0), Arg::I64(0), Arg::I64(0)]);
    generates_aarch64(&mut p);
    let _ = p.record_sys("SYS_prctl", &get);
    let out = run_wasm_with_limits(&p.finish(), a64_dyncall::INTERPRETED);
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
    let (rv64, aarch64) = (EM_RISCV.cast_signed(), EM_AARCH64.cast_signed());
    assert_eq!(decode_i64s(&out.stdout), [rv64, Errno::Einval.to_syscall_ret(), aarch64]);

    // The same words are a different function in each instruction set. As RV64 code they are
    // `addi a0, a0, 1; ret`; as AArch64 code the first is not an instruction.
    let words = [0x0015_0513, 0x0000_8067];
    let mut code = Code::default();
    let f = code.func(&words);
    let mut rv64 = WasmProg::new();
    a64_dyncall::map(&mut rv64, &code, a64_dyncall::RX | linux::PROT_WRITE);
    a64_dyncall::call(&mut rv64, "j_j", &[V::I64(41)], f);
    let out = run_wasm(&rv64.finish(), &["/bin/test"], &[], b"");
    assert_eq!((out.exit_code, decode_i64s(&out.stdout)), (0, vec![42]));

    let mut guest = Guest::new(&code);
    guest.call("j_j", &[V::I64(41)], f);
    let out = run_wasm(&guest.finish(), &["/bin/test"], &[], b"");
    assert_ne!(out.exit_code, 0, "RV64 words ran as AArch64 code");
    assert!(out.stdout.is_empty());
}

#[test]
fn a_branch_to_an_empty_table_entry_is_sigsegv() {
    let mut code = Code::default();
    let f = code.func(&tail_call(40));
    let mut guest = Guest::new(&code);
    guest.call("v_v", &[], f);
    let out = run_wasm(&guest.finish(), &["/bin/test"], &[], b"");
    assert_eq!(out.exit_code, 128 + i32::from(SIGSEGV), "crashes: {:#?}", out.crashes);
    assert_eq!(out.main_crash().and_then(|c| c.fault_address), Some(40));
}

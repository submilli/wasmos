//! M4-12: code that changes after the interpreter has decoded it runs as it is now
//! (`docs/arch.md` §8.8). The interpreter keeps the process's RV64 code decoded between calls
//! and checks it against memory each time it enters a block, so neither the program that
//! rewrites code nor the code itself has to flush anything; `fence.i` and
//! `riscv_flush_icache` still work as on Linux.
//!
//! That is the interpreter, and these run on it alone. Code that was translated is looked at
//! again only when the program says it changed, as on a RISC-V processor (§8.13;
//! `rv64_tier.rs`).

// A failed step in a test should stop it with a message; offsets are computed freely.
#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing)]

mod rv64_dyncall;
mod support;

use rv64_dyncall::asm::{addi, i_type, s_type};
use rv64_dyncall::{A0, A1, A2, A7, CODE, Code, Guest, INTERPRETED, RET, T0, T1, V, jalr};
use support::{Arg, PAGE_SIZE, WasmProg, decode_i64s, linux, run_wasm_with_limits};

const RWX: i32 = linux::PROT_READ | linux::PROT_WRITE | linux::PROT_EXEC;
const ECALL: u32 = 0x0000_0073;
const FENCE_I: u32 = 0x0000_100f;

fn auipc(rd: u8) -> u32 {
    u32::from(rd) << 7 | 0x17
}

fn sw(rs2: u8, rs1: u8, offset: i32) -> u32 {
    s_type(0x23, 2, rs1, rs2, offset)
}

/// Runs the guest and returns what its calls returned, in order.
fn results(guest: Guest) -> Vec<i64> {
    let out = run_wasm_with_limits(&guest.finish(), INTERPRETED);
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
    decode_i64s(&out.stdout)
}

/// `i32.store` of `word` at `addr`, by the WebAssembly program.
fn poke(p: &mut WasmProg, addr: u64, word: u32) {
    p.u64_const(addr);
    p.i32_const(word.cast_signed());
    p.raw(&[0x36, 0x02, 0x00]);
}

fn sys(p: &mut WasmProg, name: &'static str, args: &[Arg]) {
    p.sys(name, args);
    p.drop_top();
}

#[test]
fn code_the_program_rewrites_runs_at_the_next_call() {
    let mut code = Code::default();
    let f = code.func(&[addi(A0, 0, 1), RET]);
    let mut guest = Guest::with_prot(&code, RWX);
    guest.call("j_v", &[], f);

    // Stored over the first instruction, with no flush, in a page that stays executable.
    poke(&mut guest.p, f, addi(A0, 0, 2));
    guest.call("j_v", &[], f);

    // Made writable, rewritten and made executable again, as a code generator does under W^X.
    sys(&mut guest.p, "SYS_mprotect", &[Arg::U64(CODE), Arg::U64(PAGE_SIZE), Arg::I32(linux::PROT_READ | linux::PROT_WRITE)]);
    poke(&mut guest.p, f, addi(A0, 0, 3));
    sys(&mut guest.p, "SYS_mprotect", &[Arg::U64(CODE), Arg::U64(PAGE_SIZE), Arg::I32(linux::PROT_READ | linux::PROT_EXEC)]);
    guest.call("j_v", &[], f);

    // Unmapped, and other code mapped at the same address.
    sys(&mut guest.p, "SYS_munmap", &[Arg::U64(CODE), Arg::U64(PAGE_SIZE)]);
    let flags = linux::MAP_PRIVATE | linux::MAP_ANONYMOUS | linux::MAP_FIXED;
    let args = [Arg::U64(CODE), Arg::U64(PAGE_SIZE), Arg::I32(RWX), Arg::I32(flags), Arg::I32(-1), Arg::I64(0)];
    sys(&mut guest.p, "SYS_mmap", &args);
    poke(&mut guest.p, f, addi(A0, 0, 4));
    poke(&mut guest.p, f + 4, RET);
    guest.call("j_v", &[], f);

    assert_eq!(results(guest), [1, 2, 3, 4]);
}

/// The "done when" of M4-12: code that stores over the instruction after next, and then runs
/// it, runs what it stored. Once in the block it was decoded with, and once more after the
/// first call left the block decoded.
#[test]
fn code_that_rewrites_its_own_next_instructions_runs_what_it_wrote() {
    let mut code = Code::default();
    // a0 is an instruction word: store it at f + 12, then a0 = 1, then run it.
    let f = code.func(&[auipc(T0), sw(A0, T0, 12), addi(A0, 0, 1), addi(A0, 0, 5), RET]);
    let mut guest = Guest::with_prot(&code, RWX);
    guest.call("j_i", &[V::I32(addi(A0, A0, 10).cast_signed())], f);
    guest.call("j_i", &[V::I32(addi(A0, A0, 20).cast_signed())], f);
    assert_eq!(results(guest), [11, 21]);
}

#[test]
fn code_that_patches_a_function_it_ran_and_calls_it_runs_the_patch() {
    let mut code = Code::default();
    let g = code.func(&[addi(A0, 0, 1), RET]);
    // Each stores the word in a0 at a1 and tail-calls a1: with nothing in between, with
    // `fence.i`, and with `riscv_flush_icache` by `ecall`.
    let tail = jalr(0, A1);
    let plain = code.func(&[sw(A0, A1, 0), tail]);
    let fenced = code.func(&[sw(A0, A1, 0), FENCE_I, tail]);
    let flushed = code.func(&[
        sw(A0, A1, 0),
        addi(T1, A1, 0),
        addi(A7, 0, 259),
        addi(A0, 0, 0),
        addi(A1, 0, 0),
        addi(A2, 0, 0),
        ECALL,
        i_type(0x67, 0, 0, T1, 0),
    ]);
    let mut guest = Guest::with_prot(&code, RWX);
    guest.call("j_v", &[], g);
    for (patcher, value) in [(plain, 7), (fenced, 8), (flushed, 9)] {
        let word = addi(A0, 0, value).cast_signed();
        guest.call("j_ij", &[V::I32(word), V::I64(g.cast_signed())], patcher);
    }
    guest.call("j_v", &[], g);
    assert_eq!(results(guest), [1, 7, 8, 9, 9]);
}

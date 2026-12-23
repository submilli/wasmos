//! The translating tier for generated AArch64 code (`docs/arch.md` §8.13, §8.16). A block
//! that ran long enough on the interpreter is translated, with the code around it, into a
//! region of native code; regions run one into the next; and a region whose code the program
//! says it changed, with `ic ivau` as on an AArch64 processor, is looked at again before it
//! runs.
//!
//! That translated code does what interpreted code does is what the `a64_dyncall_*` tests
//! check: each of their guests runs on both. These are about the tier itself.

// A failed step in a test should stop it with a message; offsets are computed freely.
#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing)]

mod a64_dyncall;
mod support;

use std::collections::HashMap;

use a64_dyncall::asm::{
    LR, RET, SP, X16, X17, add, addi, b, bl, blr, br, cbnz, cbz, ic_ivau, ldr, ldxr, mov, movz, str, strw, stxr,
    subsi,
};
use a64_dyncall::{CODE, Code, Guest, INTERPRETED, TRANSLATED, V, dump_counts, run_wasm};
use support::{Arg, PAGE_SIZE, WasmProg, decode_i64s, linux, run_wasm_with_limits};
use wasmos_vm::{DEFAULT_PROCESS_STORE_LIMITS, StoreResourceLimits};

const RWX: i32 = linux::PROT_READ | linux::PROT_WRITE | linux::PROT_EXEC;

/// `long f(long n)`: counts `n` down to zero, in `2n + 1` instructions.
fn count_down() -> [u32; 3] {
    [addi(0, 0, -1), cbnz(0, -4), RET]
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

/// Runs `guest` under `limits`. Returns what its `results` calls returned and the counts of
/// `/proc/self/dyncall` when it had made them.
fn counted(mut guest: Guest, results: usize, limits: StoreResourceLimits) -> (Vec<i64>, HashMap<String, u64>) {
    let path = guest.p.cstr("/proc/self/dyncall");
    let buf = guest.p.scratch(256);
    dump_counts(&mut guest.p, path, buf);
    let out = run_wasm_with_limits(&guest.finish(), limits);
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
    let (values, text) = out.stdout.split_at(8 * results);
    let counts = String::from_utf8_lossy(text)
        .lines()
        .filter_map(|line| line.split_once(' '))
        .map(|(name, value)| (name.to_string(), value.parse().unwrap_or_else(|e| panic!("{name} {value}: {e}"))))
        .collect();
    (decode_i64s(values), counts)
}

#[test]
fn a_block_is_translated_when_it_has_run_as_many_instructions_as_the_limit_says() {
    let guest = |n: i64| {
        let mut code = Code::default();
        let f = code.func(&count_down());
        let mut guest = Guest::new(&code);
        guest.call("j_j", &[V::I64(n)], f);
        guest
    };

    let warm = StoreResourceLimits { region_heat: 1_000, ..DEFAULT_PROCESS_STORE_LIMITS };
    let (results, counts) = counted(guest(100_000), 1, warm);
    assert_eq!(results, [0]);
    assert_eq!(counts["instructions"], 200_001, "translated instructions are counted as interpreted ones are");
    assert_eq!(counts["regions"], 1);
    // The interpreter counts a block as long as it decoded it, which is at least what ran.
    let interpreted = counts["instructions"] - counts["translated"];
    assert!((300..=1_000).contains(&interpreted), "{interpreted} instructions before the limit of 1,000");
    assert!(counts["region_calls"] >= 1, "{counts:?}");

    // Called for 400 instructions it never gets there.
    let (results, counts) = counted(guest(200), 1, warm);
    assert_eq!(results, [0]);
    assert_eq!((counts["instructions"], counts["regions"], counts["translated"]), (401, 0, 0));

    let (results, counts) = counted(guest(100_000), 1, INTERPRETED);
    assert_eq!(results, [0]);
    assert_eq!((counts["instructions"], counts["regions"], counts["translated"]), (200_001, 0, 0));
}

/// A call and its return are each the end of a region. Both go on in the region that starts
/// there, through the process's table of regions, without coming back to the host.
#[test]
fn a_region_goes_on_in_the_next_one_without_the_host() {
    let mut code = Code::default();
    let g = code.func(&[addi(0, 0, 1), RET]);
    // long f(long n, void *g): calls g n times, through a register, on a count that starts
    // at zero.
    let f = code.func(&[
        mov(X17, LR),
        mov(9, 0),
        mov(10, 1),
        movz(0, 0, 0),
        blr(10),
        subsi(9, 9, 1),
        cbnz(9, -8),
        br(X17),
    ]);
    let mut guest = Guest::new(&code);
    guest.call("j_jj", &[V::I64(1_000), V::I64(g.cast_signed())], f);

    let (results, counts) = counted(guest, 1, TRANSLATED);
    assert_eq!(results, [1_000]);
    assert_eq!(counts["instructions"], 4 + 1_000 * 5 + 1);
    assert_eq!(counts["translated"], counts["instructions"], "{counts:?}");
    assert_eq!(counts["regions"], 2, "f with the address g returns to, and g: {counts:?}");
    // f from the host, g the first time f called it; 2,000 without the table.
    assert!(counts["region_calls"] < 10, "{counts:?}");
}

/// A direct call stays in the region, and so does the return to it.
#[test]
fn a_direct_call_and_its_return_stay_inside_one_region() {
    let mut code = Code::default();
    // long f(long n): the sum of g(i) = i + 1 for i below n, with g behind the loop.
    let f = code.func(&[
        mov(X17, LR),
        mov(9, 0),
        movz(10, 0, 0),
        // loop:
        addi(9, 9, -1),
        mov(0, 9),
        bl(20),
        add(10, 10, 0),
        cbnz(9, -16),
        mov(0, 10),
        br(X17),
        // g:
        addi(0, 0, 1),
        RET,
    ]);
    let mut guest = Guest::new(&code);
    guest.call("j_j", &[V::I64(2_000)], f);
    let (results, counts) = counted(guest, 1, TRANSLATED);
    assert_eq!(results, [2_000 * 2_001 / 2]);
    assert_eq!(counts["translated"], counts["instructions"], "{counts:?}");
    assert!(counts["region_calls"] < 10, "{counts:?}");
}

/// An exclusive load and its store are run by the interpreter, and so is what lies between
/// them, also where a branch there starts a block that is translated: leaving the
/// interpreter drops the reservation, and the store would fail every time round.
#[test]
fn a_branch_between_an_exclusive_load_and_its_store_does_not_cost_the_reservation() {
    let mut code = Code::default();
    // long f(long *cell): adds one to the cell with ldxr/stxr and returns the new value.
    let f = code.func(&[
        ldxr(9, 0),
        b(8),
        addi(9, 9, 100),
        addi(9, 9, 1),
        stxr(10, 9, 0),
        cbnz(10, -20),
        mov(0, 9),
        RET,
    ]);
    let mut guest = Guest::new(&code);
    let cell = guest.p.scratch(8);
    guest.call("j_j", &[V::I64(cell)], f);
    guest.call("j_j", &[V::I64(cell)], f);

    let out = run_wasm(&guest.finish(), &["/bin/test"], &[], b"");
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
    assert_eq!(decode_i64s(&out.stdout), [1, 2]);
}

/// A region is a module instance that stays in its Store, so a process may only ever have
/// so many (`StoreResourceLimits::regions`). Past that its code stays on the interpreter.
#[test]
fn code_past_the_limit_on_regions_stays_on_the_interpreter() {
    let mut code = Code::default();
    let first = code.func(&count_down());
    let second = code.func(&count_down());
    let mut guest = Guest::new(&code);
    guest.call("j_j", &[V::I64(1_000)], first);
    guest.call("j_j", &[V::I64(1_000)], second);

    let one = StoreResourceLimits { regions: 1, ..TRANSLATED };
    let (results, counts) = counted(guest, 2, one);
    assert_eq!(results, [0, 0]);
    assert_eq!((counts["instructions"], counts["regions"], counts["translated"]), (4_002, 1, 2_001));
}

/// Translated code is looked at again when the program says it changed: by `ic ivau` for the
/// line it rewrote, by the system call other architectures have for it, and without being
/// asked when its pages lose their protection or are unmapped.
#[test]
fn translated_code_the_program_rewrites_and_invalidates_runs_as_it_is_now() {
    let mut code = Code::default();
    let f = code.func(&[movz(0, 1, 0), RET]);
    // void flush(void *at) { ic ivau, at }
    let flush = code.func(&[ic_ivau(0), RET]);
    let mut guest = Guest::with_prot(&code, RWX);
    guest.call("j_v", &[], f);

    poke(&mut guest.p, f, movz(0, 2, 0));
    guest.call("v_j", &[V::I64(f.cast_signed())], flush);
    guest.call("j_v", &[], f);

    // Made writable, rewritten and made executable again, as a code generator does under W^X.
    sys(&mut guest.p, "SYS_mprotect", &[Arg::U64(CODE), Arg::U64(PAGE_SIZE), Arg::I32(linux::PROT_READ | linux::PROT_WRITE)]);
    poke(&mut guest.p, f, movz(0, 3, 0));
    sys(&mut guest.p, "SYS_mprotect", &[Arg::U64(CODE), Arg::U64(PAGE_SIZE), Arg::I32(linux::PROT_READ | linux::PROT_EXEC)]);
    guest.call("j_v", &[], f);

    // Unmapped, and other code mapped at the same address.
    sys(&mut guest.p, "SYS_munmap", &[Arg::U64(CODE), Arg::U64(PAGE_SIZE)]);
    let flags = linux::MAP_PRIVATE | linux::MAP_ANONYMOUS | linux::MAP_FIXED;
    let args = [Arg::U64(CODE), Arg::U64(PAGE_SIZE), Arg::I32(RWX), Arg::I32(flags), Arg::I32(-1), Arg::I64(0)];
    sys(&mut guest.p, "SYS_mmap", &args);
    poke(&mut guest.p, f, movz(0, 4, 0));
    poke(&mut guest.p, f + 4, RET);
    guest.call("j_v", &[], f);

    let out = run_wasm(&guest.finish(), &["/bin/test"], &[], b"");
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
    assert_eq!(decode_i64s(&out.stdout), [1, 2, 3, 4]);
}

/// The same from inside, as a code generator patches a call site: translated code stores
/// over a function it ran, says so with `ic ivau`, and calls it. The store and the call are
/// in one region, which leaves for the `ic ivau`.
#[test]
fn translated_code_that_patches_a_function_and_says_so_runs_the_patch() {
    let mut code = Code::default();
    let g = code.func(&[movz(0, 1, 0), RET]);
    // long patch(int word, void *g): *g = word; ic ivau, g; return g();
    let patch = code.func(&[strw(0, 1, 0), ic_ivau(1), br(1)]);
    let mut guest = Guest::with_prot(&code, RWX);
    guest.call("j_v", &[], g);
    for value in [7, 8] {
        guest.call("j_ij", &[V::I32(movz(0, value, 0).cast_signed()), V::I64(g.cast_signed())], patch);
    }
    guest.call("j_v", &[], g);

    let (results, counts) = counted(guest, 4, TRANSLATED);
    assert_eq!(results, [1, 7, 8, 8]);
    assert!(counts["regions"] >= 3, "g was translated again each time it changed: {counts:?}");
}

/// Recursion through a register stays inside one region: the call goes to the region's own
/// head and each return to an address the region has as an entry.
#[test]
fn indirect_self_recursion_stays_inside_one_region() {
    let mut code = Code::default();
    // long sum_down(long n, void *self): if (n == 0) return 0; return n + sum_down(n - 1, self);
    let f = code.func(&[
        cbz(0, 40),
        addi(SP, SP, -16),
        str(LR, SP, 8),
        str(0, SP, 0),
        addi(0, 0, -1),
        blr(1),
        ldr(X16, SP, 0),
        ldr(LR, SP, 8),
        addi(SP, SP, 16),
        add(0, 0, X16),
        RET,
    ]);
    let mut guest = Guest::new(&code);
    guest.call("j_jj", &[V::I64(5_000), V::I64(f.cast_signed())], f);
    let (res, counts) = counted(guest, 1, TRANSLATED);
    assert_eq!(res, [5_000 * 5_001 / 2]);
    assert_eq!(counts["regions"], 1);
    assert_eq!(counts["translated"], counts["instructions"], "{counts:?}");
    assert!(counts["region_calls"] < 5, "{counts:?}");
}

/// Advanced SIMD (`fadd v0.4s`) and CRC32 (`crc32x`) that Cranelift regions leave to the
/// interpreter run directly inside own-code regions on arm64 hosts (`docs/arch.md` §8.16, §8.17).
#[test]
fn advanced_simd_and_crc32_run_in_own_code_regions_on_arm64() {
    let mut code = Code::default();
    // long f(long n): runs a loop with `fadd v0.4s, v0.4s, v1.4s` and `crc32x w9, w9, x0`,
    // then combines the vector lane 0 bits with the crc32 result.
    let f = code.func(&[
        movz(9, 0x1234, 0),
        0x4f00_f401, // fmov v1.4s, #2.0 (imm8=0x00 -> 2.0f)
        0x4f00_0400, // movi v0.4s, #0
        // loop:
        0x4e21_d400, // fadd v0.4s, v0.4s, v1.4s (lower::on_executor == true)
        0x9ac0_4d29, // crc32x w9, w9, x0 (lower::on_executor == true)
        subsi(0, 0, 1),
        cbnz(0, -12),
        0x0e04_3c00, // umov w0, v0.s[0]
        0xca09_0000, // eor x0, x0, x9
        RET,
    ]);
    let make = || {
        let mut guest = Guest::new(&code);
        guest.call("j_j", &[V::I64(2_000)], f);
        guest
    };
    let (interp_res, _) = counted(make(), 1, INTERPRETED);
    let (tier_res, counts) = counted(make(), 1, TRANSLATED);
    assert_eq!(tier_res, interp_res, "own-code SIMD+CRC32 must match interpreter bit-for-bit");
    if wasmos_vm::a64_native() {
        assert_eq!(counts["regions"], 1, "{counts:?}");
        assert_eq!(counts["translated"], counts["instructions"], "{counts:?}");
    }
}

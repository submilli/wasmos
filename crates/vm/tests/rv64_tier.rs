//! M4-16: the translating tier for generated RV64 code (`docs/arch.md` §8.13). A block that
//! ran long enough on the interpreter is translated, with the code around it, into a region
//! of native code; regions run one into the next; and a region whose code the program says
//! it changed is looked at again before it runs.
//!
//! That translated code does what interpreted code does is what the `rv64_dyncall_*` tests
//! check: each of their guests runs on both. These are about the tier itself.

// A failed step in a test should stop it with a message; offsets are computed freely.
#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing)]

mod rv64_dyncall;
mod support;

use std::collections::HashMap;

use rv64_dyncall::asm::{ECALL, addi, b_type, j_type, r_type, s_type};
use rv64_dyncall::{
    A0, A1, A2, A7, CODE, Code, Guest, INTERPRETED, RA, RET, T0, T1, TRANSLATED, V, bne, dump_counts, jalr,
    run_wasm,
};
use support::{Arg, PAGE_SIZE, WasmProg, decode_i64s, linux, run_wasm_with_limits};
use wasmos_vm::{DEFAULT_PROCESS_STORE_LIMITS, StoreResourceLimits};

const RWX: i32 = linux::PROT_READ | linux::PROT_WRITE | linux::PROT_EXEC;
const FENCE_I: u32 = 0x0000_100f;
const T2: u8 = 7;

/// `long f(long n)`: counts `n` down to zero, in `2n + 1` instructions.
fn count_down() -> [u32; 3] {
    [addi(A0, A0, -1), bne(A0, 0, -4), RET]
}

fn sw(rs2: u8, rs1: u8, offset: i32) -> u32 {
    s_type(0x23, 2, rs1, rs2, offset)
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

/// The "load the right modules" of M4-16: what is translated is what the interpreter spent
/// long on, counted in instructions, and nothing is when the tier is off.
#[test]
fn a_block_is_translated_when_it_has_run_as_many_instructions_as_the_limit_says() {
    let guest = || {
        let mut code = Code::default();
        let f = code.func(&count_down());
        let mut guest = Guest::new(&code);
        guest.call("j_j", &[V::I64(100_000)], f);
        guest
    };

    let warm = StoreResourceLimits { region_heat: 1_000, ..DEFAULT_PROCESS_STORE_LIMITS };
    let (results, counts) = counted(guest(), 1, warm);
    assert_eq!(results, [0]);
    assert_eq!(counts["instructions"], 200_001, "translated instructions are counted as interpreted ones are");
    assert_eq!(counts["regions"], 1);
    // The interpreter counts a block as long as it decoded it, which is at least what ran.
    let interpreted = counts["instructions"] - counts["translated"];
    assert!((500..=1_000).contains(&interpreted), "{interpreted} instructions before the limit of 1,000");
    assert!(counts["region_calls"] >= 1, "{counts:?}");

    // Called for 400 instructions it never gets there.
    let mut code = Code::default();
    let f = code.func(&count_down());
    let mut cold = Guest::new(&code);
    cold.call("j_j", &[V::I64(200)], f);
    let (results, counts) = counted(cold, 1, warm);
    assert_eq!(results, [0]);
    assert_eq!((counts["instructions"], counts["regions"], counts["translated"]), (401, 0, 0));

    let (results, counts) = counted(guest(), 1, INTERPRETED);
    assert_eq!(results, [0]);
    assert_eq!((counts["instructions"], counts["regions"], counts["translated"]), (200_001, 0, 0));
}

/// A call and its return are each the end of a region. Both go on in the region that starts
/// there, through the process's table of regions, without coming back to the host.
#[test]
fn a_region_goes_on_in_the_next_one_without_the_host() {
    let mut code = Code::default();
    let g = code.func(&[addi(A0, A0, 1), RET]);
    // long f(long n): calls g n times on a count that starts at zero.
    let f = g + 8;
    let call_g = j_type(RA, (g as i64 - (f as i64 + 12)) as i32);
    let words =
        [addi(T2, RA, 0), addi(T1, A0, 0), addi(A0, 0, 0), call_g, addi(T1, T1, -1), bne(T1, 0, -8), jalr(0, T2)];
    assert_eq!(code.func(&words), f);
    let mut guest = Guest::new(&code);
    guest.call("j_j", &[V::I64(1_000)], f);

    let (results, counts) = counted(guest, 1, TRANSLATED);
    assert_eq!(results, [1_000]);
    assert_eq!(counts["instructions"], 3 + 1_000 * 5 + 1);
    assert_eq!(counts["translated"], counts["instructions"], "{counts:?}");
    assert_eq!(counts["regions"], 2, "f with the address g returns to, and g");
    // f from the host, g the first time f called it; 2,000 without the table.
    assert!(counts["region_calls"] < 10, "{counts:?}");
}

/// An `lr` and its `sc` are run by the interpreter, and so is what lies between them, also
/// where a branch there starts a block that is translated: leaving the interpreter drops the
/// reservation, and the `sc` would fail every time round.
#[test]
fn a_branch_between_an_lr_and_its_sc_does_not_cost_the_reservation() {
    let lr_d = |rd: u8, rs1: u8| r_type(0x2f, 3, 0x08, rd, rs1, 0);
    let sc_d = |rd: u8, rs2: u8, rs1: u8| r_type(0x2f, 3, 0x0c, rd, rs1, rs2);
    let mut code = Code::default();
    // long f(long *cell): adds one to the cell with lr/sc and returns the new value.
    let f = code.func(&[
        lr_d(T0, A0),
        b_type(0, 0, 0, 8),
        addi(T0, T0, 100),
        addi(T0, T0, 1),
        sc_d(T1, T0, A0),
        bne(T1, 0, -20),
        addi(A0, T0, 0),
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

/// Translated code is looked at again when the program says it changed, as an instruction
/// cache is on a RISC-V processor: for a range, for everything, by `fence.i`, and without
/// being asked when its pages lose their protection or are unmapped.
#[test]
fn translated_code_the_program_rewrites_and_flushes_runs_as_it_is_now() {
    let mut code = Code::default();
    let f = code.func(&[addi(A0, 0, 1), RET]);
    let fence = code.func(&[FENCE_I, RET]);
    let flush = |p: &mut WasmProg, start: u64, end: u64| {
        sys(p, "SYS_riscv_flush_icache", &[Arg::U64(start), Arg::U64(end), Arg::I64(0)]);
    };
    let mut guest = Guest::with_prot(&code, RWX);
    guest.call("j_v", &[], f);

    poke(&mut guest.p, f, addi(A0, 0, 2));
    flush(&mut guest.p, f, f + 4);
    guest.call("j_v", &[], f);

    // No range is every address.
    poke(&mut guest.p, f, addi(A0, 0, 3));
    flush(&mut guest.p, 0, 0);
    guest.call("j_v", &[], f);

    poke(&mut guest.p, f, addi(A0, 0, 4));
    guest.call("v_v", &[], fence);
    guest.call("j_v", &[], f);

    // Made writable, rewritten and made executable again, as a code generator does under W^X.
    sys(&mut guest.p, "SYS_mprotect", &[Arg::U64(CODE), Arg::U64(PAGE_SIZE), Arg::I32(linux::PROT_READ | linux::PROT_WRITE)]);
    poke(&mut guest.p, f, addi(A0, 0, 5));
    sys(&mut guest.p, "SYS_mprotect", &[Arg::U64(CODE), Arg::U64(PAGE_SIZE), Arg::I32(linux::PROT_READ | linux::PROT_EXEC)]);
    guest.call("j_v", &[], f);

    // Unmapped, and other code mapped at the same address.
    sys(&mut guest.p, "SYS_munmap", &[Arg::U64(CODE), Arg::U64(PAGE_SIZE)]);
    let flags = linux::MAP_PRIVATE | linux::MAP_ANONYMOUS | linux::MAP_FIXED;
    let args = [Arg::U64(CODE), Arg::U64(PAGE_SIZE), Arg::I32(RWX), Arg::I32(flags), Arg::I32(-1), Arg::I64(0)];
    sys(&mut guest.p, "SYS_mmap", &args);
    poke(&mut guest.p, f, addi(A0, 0, 6));
    poke(&mut guest.p, f + 4, RET);
    guest.call("j_v", &[], f);

    let out = run_wasm(&guest.finish(), &["/bin/test"], &[], b"");
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
    assert_eq!(decode_i64s(&out.stdout), [1, 2, 3, 4, 5, 6]);
}

/// The same from inside: code that patches a function it ran, says so, and calls it.
#[test]
fn translated_code_that_patches_a_function_and_flushes_runs_the_patch() {
    let mut code = Code::default();
    let g = code.func(&[addi(A0, 0, 1), RET]);
    // Each stores the word in a0 at a1 and tail-calls a1: after `fence.i`, and after
    // `riscv_flush_icache(a1, a1 + 4, 0)` by `ecall`.
    let fenced = code.func(&[sw(A0, A1, 0), FENCE_I, jalr(0, A1)]);
    let flushed = code.func(&[
        sw(A0, A1, 0),
        addi(T1, A1, 0),
        addi(A7, 0, 259),
        addi(A0, A1, 0),
        addi(A1, A1, 4),
        addi(A2, 0, 0),
        ECALL,
        jalr(0, T1),
    ]);
    let mut guest = Guest::with_prot(&code, RWX);
    guest.call("j_v", &[], g);
    for (patcher, value) in [(fenced, 8), (flushed, 9)] {
        let word = addi(A0, 0, value).cast_signed();
        guest.call("j_ij", &[V::I32(word), V::I64(g.cast_signed())], patcher);
    }
    guest.call("j_v", &[], g);

    let out = run_wasm(&guest.finish(), &["/bin/test"], &[], b"");
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
    assert_eq!(decode_i64s(&out.stdout), [1, 8, 9, 9]);
}

/// Bit-manipulation (`Zba`, `Zbb`, `Zbs`) and `amo*` instructions stay inside translated
/// regions (zero interpreter fallback) and agree bit-for-bit with the interpreter.
#[test]
fn zba_zbb_zbs_and_amo_run_inside_translated_regions() {
    let i_type = |op: u32, f3: u32, rd: u8, rs1: u8, imm: i32| {
        ((imm as u32 & 0xfff) << 20) | (u32::from(rs1) << 15) | (f3 << 12) | (u32::from(rd) << 7) | op
    };
    // Exercises sh3add.uw, orc.b, rev8, clz, ctz, cpop, rori, bseti, binvi, bexti, and amoadd.d
    // inside one translated region (`translated == instructions`).
    let mut code = Code::default();
    let f = code.func(&[
        r_type(0x3b, 6, 0x10, T0, A1, A2),          // sh3add.uw t0, a1, a2
        i_type(0x13, 5, T1, T0, 0x287),             // orc.b t1, t0
        i_type(0x13, 5, T1, T1, 0x6b8),             // rev8 t1, t1
        r_type(0x33, 7, 0x20, T0, T1, A2),          // andn t0, t1, a2
        i_type(0x13, 1, T1, T0, 0x602),             // cpop t1, t0
        i_type(0x13, 1, T1, T1, 0x280 | 19),        // bseti t1, t1, 19
        i_type(0x13, 1, T1, T1, 0x680 | 3),         // binvi t1, t1, 3
        i_type(0x13, 5, T1, T1, 0x600 | 5),         // rori t1, t1, 5
        r_type(0x2f, 3, 0x00, T2, A0, T1),          // amoadd.d t2, t1, (a0)
        r_type(0x33, 6, 0x05, A0, T1, T2),          // max a0, t1, t2
        RET,
    ]);
    let build = || {
        let mut guest = Guest::new(&code);
        let cell = (guest.p.scratch(16) + 7) & !7;
        guest.call("j_jjj", &[V::I64(cell), V::I64(0x1_0000_0042), V::I64(0x1200_3400_5600_7800)], f);
        guest.call("j_jjj", &[V::I64(cell), V::I64(0x2_8000_0007), V::I64(0x00ff_0011_2200_0033)], f);
        guest
    };

    let (interp_res, _) = counted(build(), 2, INTERPRETED);
    let (trans_res, counts) = counted(build(), 2, TRANSLATED);
    assert_eq!(trans_res, interp_res);
    assert_eq!(counts["regions"], 1);
    assert_eq!(counts["translated"], counts["instructions"], "{counts:?}");
}

/// Indirect self-recursion (`jalr ra, 0(a1)` calling `head`, and `ret` returning to `entries[1..]`
/// on the guest stack, as HotSpot's `auipc + ld + jalr` `NativeCall` emits) executes inside one
/// translated region in SSA without exiting to the host or re-entering through the region table.
#[test]
fn indirect_self_recursion_stays_inside_one_region() {
    use rv64_dyncall::{SP, ld, sd};
    let mut code = Code::default();
    // long sum_down(long n, void *self): if (n == 0) return 0; return n + sum_down(n - 1, self);
    let f = code.func(&[
        b_type(0, A0, 0, 40),               // +0:  beqz a0, +40 (RET)
        addi(SP, SP, -16),                  // +4:  addi sp, sp, -16
        sd(RA, SP, 8),                      // +8:  sd ra, 8(sp)
        sd(A0, SP, 0),                      // +12: sd a0, 0(sp)
        addi(A0, A0, -1),                   // +16: addi a0, a0, -1
        jalr(RA, A1),                       // +20: jalr ra, 0(a1)
        ld(T0, SP, 0),                      // +24: ld t0, 0(sp)
        ld(RA, SP, 8),                      // +28: ld ra, 8(sp)
        addi(SP, SP, 16),                   // +32: addi sp, sp, 16
        r_type(0x33, 0, 0, A0, A0, T0),     // +36: add a0, a0, t0
        RET,                                // +40: ret
    ]);
    let mut guest = Guest::new(&code);
    guest.call("j_jj", &[V::I64(5_000), V::I64(f.cast_signed())], f);
    let (res, counts) = counted(guest, 1, TRANSLATED);
    assert_eq!(res, [5_000 * 5_001 / 2]);
    assert_eq!(counts["regions"], 1);
    assert_eq!(counts["translated"], counts["instructions"], "{counts:?}");
    assert!(counts["region_calls"] < 5, "{counts:?}");
}

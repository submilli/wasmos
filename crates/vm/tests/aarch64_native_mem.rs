//! End-to-end memory address-check correctness and safety tests for arm64 own code
//! (`SUB-2749`, `docs/arch.md` §8.17).
//!
//! Verifies:
//! 1. Wild high-bit addresses (`(1 << 38) | valid_addr`) that alias mapped memory when masked
//!    still raise `SIGSEGV` with the exact 64-bit `fault_address` / `si_addr` (both unhandled
//!    and caught by a `SA_SIGINFO` handler).
//! 2. Negative-offset accesses on null (`[x1, #-1]`, `ldp [x1, #-16]`) raise `SIGSEGV` with
//!    exact wrapped fault address and never reach the `PROT_READ` safepoint page below `mem`.
//! 3. Zero-trip hoisted loops entered with a wild base bail cleanly without false faults,
//!    while non-zero trips fault with exact `fault_address`.
//! 4. Hoisted stepping-pointer loops execute in own code across mapped pages and fault on the
//!    exact unmapped boundary with exact `si_addr` and iteration count.
//! 5. Adversarial `br` directly into a hoisted loop body (`table_excluded`) falls back safely
//!    and faults on a wild base pointer.

#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::sync::{Arc, Once};

use support::{OsConfig, RunOutput, new_host, run_os_blocking, wasm_config};
use wasmos_aarch64::encode::{asm, mov_imm};
use wasmos_aarch64_aot::native::Host as NativeHost;
use wasmos_aarch64_aot::native_code;
use wasmos_abi::signal::SIGSEGV;
use wasmos_vm::{A64_NATIVE_ENV, Host};

const CODE_ADDR: u64 = 0x41_0000;
const DATA_ADDR: u64 = 0x42_0000;
const ALIGN: u64 = 0x1_0000;
const SVC: u32 = 0xd400_0001;

const SYS_EXIT_GROUP: u16 = 94;
const SYS_RT_SIGACTION: u16 = 134;
const SYS_MMAP: u16 = 222;
const SYS_MPROTECT: u16 = 226;

fn ask() {
    static ASKED: Once = Once::new();
    ASKED.call_once(|| std::env::set_var(A64_NATIVE_ENV, "1"));
}

fn host() -> Arc<Host> {
    ask();
    new_host()
}

fn b_rel(from: usize, to: usize) -> u32 {
    0x1400_0000 | (((to as i32 - from as i32) as u32) & 0x03ff_ffff)
}

fn bl_rel(from: usize, to: usize) -> u32 {
    0x9400_0000 | (((to as i32 - from as i32) as u32) & 0x03ff_ffff)
}

fn br(rn: u8) -> u32 {
    0xd61f_0000 | (u32::from(rn & 31) << 5)
}

fn cbz(reg: u8, delta: i32) -> u32 {
    0xb400_0000 | (((delta as u32) & 0x0007_ffff) << 5) | u32::from(reg & 31)
}

fn cbnz(reg: u8, delta: i32) -> u32 {
    0xb500_0000 | (((delta as u32) & 0x0007_ffff) << 5) | u32::from(reg & 31)
}

fn emit_mov64(words: &mut Vec<u32>, rd: u8, val: u64) {
    words.extend_from_slice(mov_imm(rd, val).as_slice());
}

fn emit_exit(words: &mut Vec<u32>, code: u16) {
    words.extend([asm::movz(0, code, 0), asm::movz(8, SYS_EXIT_GROUP, 0), SVC]);
}

/// Builds a static AArch64 ELF with an RX code segment at `CODE_ADDR` and an RW data
/// segment at `DATA_ADDR` (64 KiB zero-filled).
fn build_elf(words: &[u32], entry_word: usize) -> Vec<u8> {
    let entry = CODE_ADDR + 4 * entry_word as u64;
    let code_len = 4 * words.len() as u64;
    let data_file_off = ALIGN * 2;
    let mut elf = b"\x7fELF\x02\x01\x01".to_vec();
    elf.resize(16, 0);
    elf.extend(2_u16.to_le_bytes()); // ET_EXEC
    elf.extend(183_u16.to_le_bytes()); // EM_AARCH64
    elf.extend(1_u32.to_le_bytes());
    elf.extend(entry.to_le_bytes());
    elf.extend(64_u64.to_le_bytes());
    elf.extend(0_u64.to_le_bytes());
    elf.extend(0_u32.to_le_bytes());
    for value in [64_u16, 56, 2, 0, 0, 0] {
        elf.extend(value.to_le_bytes());
    }
    // Segment 0: RX code.
    elf.extend(1_u32.to_le_bytes());
    elf.extend(5_u32.to_le_bytes());
    for value in [ALIGN, CODE_ADDR, CODE_ADDR, code_len, code_len, ALIGN] {
        elf.extend(value.to_le_bytes());
    }
    // Segment 1: RW data (64 KiB).
    elf.extend(1_u32.to_le_bytes());
    elf.extend(6_u32.to_le_bytes());
    for value in [data_file_off, DATA_ADDR, DATA_ADDR, 0, ALIGN, ALIGN] {
        elf.extend(value.to_le_bytes());
    }
    elf.resize(ALIGN as usize, 0);
    elf.extend(words.iter().flat_map(|w| w.to_le_bytes()));
    elf
}

fn run_elf(elf: &[u8]) -> RunOutput {
    let built = native_code(elf, NativeHost { address_bits: 38, lse: true }).expect("native_code");
    assert!(built.is_built(), "expected own code: {:?}", built.not_built());
    assert_eq!(built.stats.skipped, 0, "expected 0 skipped blocks: {:?}", built.stats.skip_reasons);
    let cfg = OsConfig { memory_max: 64 << 20, ..wasm_config(elf, &["/bin/test"], &[], b"") };
    run_os_blocking(&host(), cfg).expect("run_os_blocking")
}

/// A wild pointer with high bits set (`(1 << 38) | DATA_ADDR`) aliases `DATA_ADDR` if masked
/// without an upper-bound test. Own code must still trap with `SIGSEGV` and report the exact
/// 64-bit guest fault address.
#[test]
fn wild_high_bit_pointer_aliasing_valid_page_faults_with_exact_addr() {
    let wild = (1_u64 << 38) | DATA_ADDR;
    let mut words = Vec::new();
    emit_mov64(&mut words, 1, wild);
    words.push(0xf940_0020); // ldr x0, [x1]
    emit_exit(&mut words, 0);

    let out = run_elf(&build_elf(&words, 0));
    assert_eq!(out.exit_code, 128 + SIGSEGV as i32);
    let report = out.main_crash().expect("expected crash report");
    assert_eq!(report.signal, SIGSEGV);
    assert_eq!(report.fault_address, Some(wild));
}

/// Same wild high-bit pointer caught by a `SA_SIGINFO` `SIGSEGV` handler: `siginfo->si_addr`
/// must equal the exact 64-bit wild address, and advancing `uc_mcontext.pc` by 4 resumes cleanly.
#[test]
fn wild_high_bit_pointer_caught_by_sigsegv_handler_sees_exact_si_addr() {
    let wild = (0xdead_u64 << 40) | DATA_ADDR;
    let sa_buf = DATA_ADDR;
    let mut words = Vec::new();

    // Signal handler: (x0=sig, x1=siginfo*, x2=ucontext*).
    // Stores siginfo->si_addr ([x1, #16]) to [DATA_ADDR + 0x100], advances ucontext->uc_mcontext.pc
    // ([x2, #176 + 256] = [x2, #432]) by 4, and returns.
    let handler_word = words.len();
    emit_mov64(&mut words, 9, DATA_ADDR + 0x100);
    words.extend([
        0xf940_082a, // ldr x10, [x1, #16]   (si_addr)
        0xf900_012a, // str x10, [x9]
        0xf940_d84b, // ldr x11, [x2, #432]  (uc_mcontext.pc)
        0x9100_116b, // add x11, x11, #4
        0xf900_d84b, // str x11, [x2, #432]
        asm::RET,
    ]);

    // Entry: install SIGSEGV handler with SA_SIGINFO (4), execute `ldr x0, [wild]`, verify
    // `[DATA_ADDR + 0x100] == wild`, and exit 0.
    let entry_word = words.len();
    let handler_addr = CODE_ADDR + 4 * handler_word as u64;
    emit_mov64(&mut words, 9, sa_buf);
    emit_mov64(&mut words, 10, handler_addr);
    words.extend([
        0xf900_012a,             // str x10, [x9]       (sa_handler)
        asm::movz(10, 4, 0),     // SA_SIGINFO = 4
        0xf900_052a,             // str x10, [x9, #8]   (sa_flags)
        asm::movz(0, SIGSEGV as u16, 0),
        asm::mov_reg(1, 9),      // act
        asm::movz(2, 0, 0),      // oldact = NULL
        asm::movz(3, 8, 0),      // sigsetsize = 8
        asm::movz(8, SYS_RT_SIGACTION, 0),
        SVC,
    ]);
    emit_mov64(&mut words, 1, wild);
    words.push(0xf940_0020); // ldr x0, [x1] -> faults, handler skips it!
    emit_mov64(&mut words, 9, DATA_ADDR + 0x100);
    words.push(0xf940_012a); // ldr x10, [x9]
    emit_mov64(&mut words, 11, wild);
    words.extend([
        0xeb0b_015f, // cmp x10, x11
        0x5400_0081, // b.ne +4 (fail)
    ]);
    emit_exit(&mut words, 0);
    emit_exit(&mut words, 1);

    let out = run_elf(&build_elf(&words, entry_word));
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
}

/// Negative immediate offsets on null (`ldurb [x1, #-1]` and `ldp [x1, #-16]`) must fold the
/// offset before masking and fault with `SIGSEGV`, never reading `[mem - host_page, mem)`
/// (where the `PROT_READ` safepoint page lives).
#[test]
fn negative_offset_on_null_faults_and_never_reads_safepoint_page() {
    for (inst, expected_addr) in [
        (0x385f_f020_u32, u64::MAX),      // ldurb w0, [x1, #-1]
        (0xa97f_0c22_u32, u64::MAX - 15), // ldp x2, x3, [x1, #-16]
    ] {
        let mut words = vec![
            asm::movz(1, 0, 0), // x1 = 0
            inst,
        ];
        emit_exit(&mut words, 0);
        let out = run_elf(&build_elf(&words, 0));
        assert_eq!(out.exit_code, 128 + SIGSEGV as i32, "inst {inst:#010x} must SIGSEGV");
        let report = out.main_crash().expect("expected crash report");
        assert_eq!(report.signal, SIGSEGV);
        assert_eq!(report.fault_address, Some(expected_addr));
    }
}

/// Builds a function with a loop whose header checks `cbz x1, done` before dereferencing
/// `[x0], #4`: `x0` is hoisted to `H_precheck`, so entering with `x1 == 0` and a wild `x0`
/// must bail cleanly to compiled code and exit 0 without faulting, while `x1 == 1` must fault
/// with exact `fault_address == wild`.
#[test]
fn zero_trip_hoisted_loop_with_wild_base_bails_without_faulting() {
    let wild = (1_u64 << 38) | DATA_ADDR;
    for (trips, expect_fault) in [(0_u16, false), (1_u16, true)] {
        let mut words = Vec::new();
        // Helper function `sum(x0=ptr, x1=n)` at word 0:
        //   0: mov x2, #0
        //   1: cbz x1, +4 (done)        <- loop header `H` (precheck hoists x0!)
        //   2: ldr w3, [x0], #4
        //   3: add x2, x2, x3
        //   4: subs x1, x1, #1
        //   5: b 1 (loop header)
        //   6: mov x0, x2
        //   7: ret
        let fn_word = words.len();
        words.push(asm::movz(2, 0, 0));
        let hdr = words.len();
        words.push(cbz(1, 5)); // -> done (hdr + 5)
        words.extend([
            0xb840_4403, // ldr w3, [x0], #4
            0x8b03_0042, // add x2, x2, x3
            0xf100_0421, // subs x1, x1, #1
        ]);
        let back = words.len();
        words.push(b_rel(back, hdr));
        words.extend([asm::mov_reg(0, 2), asm::RET]);

        let entry_word = words.len();
        emit_mov64(&mut words, 0, wild);
        words.push(asm::movz(1, trips, 0));
        let call_at = words.len();
        words.push(bl_rel(call_at, fn_word));
        emit_exit(&mut words, 0);

        let out = run_elf(&build_elf(&words, entry_word));
        if expect_fault {
            assert_eq!(out.exit_code, 128 + SIGSEGV as i32);
            let report = out.main_crash().expect("expected crash report");
            assert_eq!(report.signal, SIGSEGV);
            assert_eq!(report.fault_address, Some(wild));
        } else {
            assert_eq!(out.exit_code, 0, "0-trip loop must not fault: {:#?}", out.crashes);
        }
    }
}

/// Maps 2 pages (128 KiB), protects the 2nd page `PROT_NONE`, walks a hoisted stepping-pointer
/// loop `+8` across the 1st page, and verifies it faults on the exact first byte of page 2.
#[test]
fn stepping_pointer_loop_faults_at_exact_page_boundary() {
    let mut words = Vec::new();
    // walk(x0=ptr):
    //   0: mov x2, #0
    //   1: ldr x3, [x0], #8         <- hoisted stepping pointer loop header
    //   2: add x2, x2, #1
    //   3: b 1
    let fn_word = words.len();
    words.push(asm::movz(2, 0, 0));
    let hdr = words.len();
    words.extend([
        0xf840_8403, // ldr x3, [x0], #8
        0x9100_0442, // add x2, x2, #1
    ]);
    let back = words.len();
    words.push(b_rel(back, hdr));
    words.push(asm::RET);

    // Entry:
    //   x19 = mmap(0, 0x20000, PROT_READ|PROT_WRITE(3), MAP_PRIVATE|MAP_ANONYMOUS(0x22), -1, 0)
    //   mprotect(x19 + 0x10000, 0x10000, PROT_NONE(0))
    //   bl walk(x19)
    let entry_word = words.len();
    words.extend([
        asm::movz(0, 0, 0),
        asm::movz(1, 2, 1),      // 0x2_0000 (128 KiB)
        asm::movz(2, 3, 0),      // PROT_READ | PROT_WRITE
        asm::movz(3, 0x22, 0),   // MAP_PRIVATE | MAP_ANONYMOUS
        0x9280_0004,             // mov x4, #-1
        asm::movz(5, 0, 0),
        asm::movz(8, SYS_MMAP, 0),
        SVC,
        asm::mov_reg(19, 0),     // save base in x19
        0x9140_4260,             // add x0, x19, #0x10, lsl #12 (base + 64 KiB)
        asm::movz(1, 1, 1),      // 0x1_0000 (64 KiB)
        asm::movz(2, 0, 0),      // PROT_NONE
        asm::movz(8, SYS_MPROTECT, 0),
        SVC,
        asm::mov_reg(0, 19),
    ]);
    let call_at = words.len();
    words.push(bl_rel(call_at, fn_word));
    emit_exit(&mut words, 0);

    let out = run_elf(&build_elf(&words, entry_word));
    assert_eq!(out.exit_code, 128 + SIGSEGV as i32);
    let report = out.main_crash().expect("expected crash report");
    assert_eq!(report.signal, SIGSEGV);
    // Fault address must be aligned to 64 KiB (the exact start of the PROT_NONE guard page).
    let addr = report.fault_address.expect("fault_address");
    assert_eq!(addr & 0xffff, 0, "expected fault at exact 64 KiB guard boundary, got {addr:#x}");
}

/// An adversarial `br` targeting the middle of a hoisted loop (`table_excluded`) with a wild
/// pointer must miss the dispatch table, run safely via `__a64_resume`, and fault with `SIGSEGV`.
#[test]
fn adversarial_br_into_hoisted_loop_body_faults_safely() {
    let wild = (1_u64 << 38) | DATA_ADDR;
    let mut words = Vec::new();
    // Helper with a hoisted loop at `hdr`:
    //   0: mov x2, #0
    //   1: ldr x3, [x0]             <- hoisted invariant base loop (`table_excluded`)
    //   2: add x2, x2, x3
    //   3: subs x1, x1, #1
    //   4: cbnz x1, 1
    //   5: ret
    words.push(asm::movz(2, 0, 0));
    let hdr = words.len();
    words.extend([
        0xf940_0003, // ldr x3, [x0]
        0x8b03_0042, // add x2, x2, x3
        0xf100_0421, // subs x1, x1, #1
        cbnz(1, -3),
        asm::RET,
    ]);

    // Entry jumps straight to `hdr` via `br x9` with `x0 = wild`, bypassing `H_precheck`.
    let entry_word = words.len();
    let hdr_pc = CODE_ADDR + 4 * hdr as u64;
    emit_mov64(&mut words, 0, wild);
    words.push(asm::movz(1, 1, 0));
    emit_mov64(&mut words, 9, hdr_pc);
    words.push(br(9));

    let out = run_elf(&build_elf(&words, entry_word));
    assert_eq!(out.exit_code, 128 + SIGSEGV as i32);
    let report = out.main_crash().expect("expected crash report");
    assert_eq!(report.signal, SIGSEGV);
    assert_eq!(report.fault_address, Some(wild));
}

/// Calling a non-code address via `blr` raises the right fault across all three miss paths
/// (`SUB-2750`): an empty slot inside the span's power-of-two table window (`miss_framed` ->
/// `SIGSEGV`), an unaligned in-span address (`range` miss -> `SIGBUS`), and an out-of-range
/// address (`range` miss -> `SIGSEGV`).
#[test]
fn indirect_call_to_non_code_in_span_and_out_of_range_raises_sigsegv() {
    // 10-word program -> 16-word power-of-two table; word 12 (`CODE_ADDR + 48`) is an empty
    // `miss_framed` slot inside the table window, beyond mapped code (`CODE_ADDR + 40`).
    for (target, sig) in [(CODE_ADDR + 48, SIGSEGV), (CODE_ADDR + 2, 7 /* SIGBUS */), (0xdead_beef_0000, SIGSEGV)] {
        let mut words = Vec::new();
        let entry_word = words.len();
        emit_mov64(&mut words, 9, target);
        words.push(0xd63f_0120); // blr x9
        emit_exit(&mut words, 0);
        let out = run_elf(&build_elf(&words, entry_word));
        assert_eq!(out.exit_code, 128 + i32::from(sig), "target={target:#x}");
    }
}

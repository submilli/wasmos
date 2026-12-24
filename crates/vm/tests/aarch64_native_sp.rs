//! End-to-end tests for out-of-range guest stack pointers in arm64 own code (SUB-2743,
//! `docs/arch.md` §8.17, `docs/abi.md` §18.13).
//!
//! Own code keeps the guest `sp` as a host address on the fast path, and leaves own code
//! cleanly whenever `sp` moves outside `[PAGE_SIZE, PAGE_SIZE + 2^address_bits)`. A program
//! that sets or holds a non-address in `sp` without dereferencing it must not fault, and a
//! program that later accesses `[sp]` must fault at the access instruction with the exact
//! `si_addr`, `pc`, and registers — matching Linux and compiled code.

#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::sync::{Arc, Once};

use support::{OsConfig, RunOutput, new_host, run_os_blocking, wasm_config};
use wasmos_aarch64::encode::{asm, mov_imm};
use wasmos_aarch64_aot::native::Host as NativeHost;
use wasmos_aarch64_aot::native_code;
use wasmos_abi::signal::{SIGSEGV, SIGTRAP};
use wasmos_vm::{A64_NATIVE_ENV, CrashReason, Host};

const CODE_ADDR: u64 = 0x41_0000;
const DATA_ADDR: u64 = 0x42_0000;
const ALIGN: u64 = 0x1_0000;
const SVC: u32 = 0xd400_0001;
const BRK: u32 = 0xd420_0000;

const SYS_WRITE: u16 = 64;
const SYS_EXIT_GROUP: u16 = 94;
const SYS_SIGALTSTACK: u16 = 132;
const SYS_RT_SIGACTION: u16 = 134;
const SYS_GETPID: u16 = 172;

// Linux arm64 `ucontext_t` offsets (from `x2` passed to `SA_SIGINFO` handler).
const UC_REG19: u16 = 184 + 19 * 8;
const UC_SP: u16 = 432;
const UC_PC: u16 = 440;
const SI_ADDR: u16 = 16;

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
/// segment at `DATA_ADDR` (64 KiB zero-filled + initial `data` bytes), starting at
/// `CODE_ADDR + 4 * entry_word`.
fn build_elf(words: &[u32], entry_word: usize, data: &[u8]) -> Vec<u8> {
    let entry = CODE_ADDR + 4 * entry_word as u64;
    let code_len = 4 * words.len() as u64;
    let data_file_off = ALIGN * 2;
    let data_mem_len = ALIGN;
    let mut elf = b"\x7fELF\x02\x01\x01".to_vec();
    elf.resize(16, 0);
    elf.extend(2_u16.to_le_bytes()); // ET_EXEC
    elf.extend(183_u16.to_le_bytes()); // EM_AARCH64
    elf.extend(1_u32.to_le_bytes());
    elf.extend(entry.to_le_bytes());
    elf.extend(64_u64.to_le_bytes()); // e_phoff
    elf.extend(0_u64.to_le_bytes());
    elf.extend(0_u32.to_le_bytes());
    for value in [64_u16, 56, 2, 0, 0, 0] {
        elf.extend(value.to_le_bytes());
    }
    // Segment 0: RX code.
    elf.extend(1_u32.to_le_bytes()); // PT_LOAD
    elf.extend(5_u32.to_le_bytes()); // PF_R | PF_X
    for value in [ALIGN, CODE_ADDR, CODE_ADDR, code_len, code_len, ALIGN] {
        elf.extend(value.to_le_bytes());
    }
    // Segment 1: RW data.
    elf.extend(1_u32.to_le_bytes()); // PT_LOAD
    elf.extend(6_u32.to_le_bytes()); // PF_R | PF_W
    for value in [data_file_off, DATA_ADDR, DATA_ADDR, data.len() as u64, data_mem_len, ALIGN] {
        elf.extend(value.to_le_bytes());
    }
    elf.resize(ALIGN as usize, 0);
    elf.extend(words.iter().flat_map(|w| w.to_le_bytes()));
    elf.resize(data_file_off as usize, 0);
    elf.extend_from_slice(data);
    elf
}

fn assert_all_own_code(elf: &[u8]) {
    let built = native_code(elf, NativeHost { address_bits: 38, lse: true }).unwrap_or_else(|e| panic!("native_code: {e}"));
    assert!(built.is_built(), "expected own code to be built: {:?}", built.not_built());
    assert_eq!(built.stats.skipped, 0, "expected 0 skipped blocks: {:?}", built.stats);
}

fn run_elf(elf: &[u8]) -> RunOutput {
    let h = host();
    #[cfg(target_arch = "aarch64")]
    assert!(wasmos_vm::a64_native(), "expected arm64 own code to be active");
    let cfg = OsConfig { memory_max: 64 << 20, ..wasm_config(elf, &["/bin/sp_test"], &[], b"") };
    run_os_blocking(&h, cfg).unwrap_or_else(|e| panic!("run: {e:?}"))
}

/// Emits code that registers an `SA_SIGINFO | SA_ONSTACK` handler at `handler_addr` for
/// `signo`, using an alternate stack at `DATA_ADDR + 0x4000..0xc000`.
fn emit_install_handler(words: &mut Vec<u32>, signo: u16, handler_addr: u64, fail_idx: usize) {
    // stack_t at DATA_ADDR + 0x100: { ss_sp = DATA_ADDR + 0x4000, ss_flags = 0, ss_size = 0x8000 }
    emit_mov64(words, 10, DATA_ADDR + 0x100);
    emit_mov64(words, 11, DATA_ADDR + 0x4000);
    words.push(asm::str(11, 10, 0));
    words.push(asm::str(asm::ZR, 10, 8));
    emit_mov64(words, 11, 0x8000);
    words.push(asm::str(11, 10, 16));
    words.extend([asm::mov_reg(0, 10), asm::movz(1, 0, 0), asm::movz(8, SYS_SIGALTSTACK, 0), SVC]);
    let at = words.len();
    words.push(cbnz(0, fail_idx as i32 - at as i32));

    // sigaction at DATA_ADDR + 0x120: { handler, flags = SA_SIGINFO | SA_ONSTACK, restorer = 0, mask = 0 }
    emit_mov64(words, 10, DATA_ADDR + 0x120);
    emit_mov64(words, 11, handler_addr);
    words.push(asm::str(11, 10, 0));
    emit_mov64(words, 11, 4 | 0x0800_0000);
    words.push(asm::str(11, 10, 8));
    words.push(asm::str(asm::ZR, 10, 16));
    words.push(asm::str(asm::ZR, 10, 24));
    words.extend([
        asm::movz(0, signo, 0),
        asm::mov_reg(1, 10),
        asm::movz(2, 0, 0),
        asm::movz(3, 8, 0),
        asm::movz(8, SYS_RT_SIGACTION, 0),
        SVC,
    ]);
    let at = words.len();
    words.push(cbnz(0, fail_idx as i32 - at as i32));
}

/// Setting `sp` to non-address values (below the null page and above the address space) in
/// both unframed leaf functions and framed functions with live host-stack records, doing
/// arithmetic and a `getpid` syscall, and restoring `sp` must not fault.
#[test]
fn non_address_sp_held_without_use_does_not_fault() {
    let mut words = Vec::new();
    let fail = 0_usize;
    emit_exit(&mut words, 99);

    // Unframed leaf that never touches `sp`: entered with an out-of-range `sp`!
    let no_stack = words.len();
    words.extend([asm::add_imm(0, 0, 7, false), asm::RET]);

    // Unframed leaf: `leaf(bad_sp) -> bad_sp`: parks `bad_sp` in `sp`, reads it back, restores `sp`.
    let leaf = words.len();
    words.extend([
        asm::add_imm(9, asm::SP, 0, false), // save sp
        asm::add_imm(asm::SP, 0, 0, false), // sp = bad_sp (triggers bailout)
        asm::add_imm(1, asm::SP, 0, false), // x1 = sp
        asm::add_imm(asm::SP, 9, 0, false), // restore valid sp
        asm::mov_reg(0, 1),
        asm::RET,
    ]);

    // Framed caller: calls `leaf`, then parks `bad_sp` in `sp` itself and makes a `getpid` svc.
    let framed = words.len();
    words.extend([
        asm::stp(asm::Index::Pre, 29, 30, asm::SP, -32),
        asm::str(19, asm::SP, 16),
        asm::mov_reg(19, 0),
    ]);
    let call_at = words.len();
    words.push(bl_rel(call_at, leaf));
    words.extend([
        asm::eor_reg(1, 0, 19),
    ]);
    let check1 = words.len();
    words.push(cbnz(1, fail as i32 - check1 as i32));
    words.extend([
        asm::add_imm(20, asm::SP, 0, false),  // save sp in x20
        asm::add_imm(asm::SP, 19, 0, false),  // sp = bad_sp (framed bailout!)
        asm::movz(0, 35, 0),
    ]);
    let call_no_stack = words.len();
    words.push(bl_rel(call_no_stack, no_stack)); // enter a function while sp is out of range!
    words.extend([
        asm::sub_imm(0, 0, 42, false),
    ]);
    let check_ns = words.len();
    words.push(cbnz(0, fail as i32 - check_ns as i32));
    words.extend([
        asm::movz(8, SYS_GETPID, 0),
        SVC,                                  // syscall while sp is out of range!
        asm::add_imm(1, asm::SP, 0, false),   // x1 = sp (must still be bad_sp!)
        asm::add_imm(asm::SP, 20, 0, false),  // restore valid sp
        asm::eor_reg(1, 1, 19),
    ]);
    let check2 = words.len();
    words.push(cbnz(1, fail as i32 - check2 as i32));
    words.extend([
        asm::ldr(19, asm::SP, 16),
        asm::ldp(asm::Index::Post, 29, 30, asm::SP, 32),
        asm::RET,
    ]);

    let entry = words.len();
    for bad in [0_u64, 0x1234, 0xffff, (1_u64 << 38) + 0x2_0000, u64::MAX] {
        emit_mov64(&mut words, 0, bad);
        let at = words.len();
        words.push(bl_rel(at, framed));
    }
    emit_exit(&mut words, 0);

    let elf = build_elf(&words, entry, &[]);
    assert_all_own_code(&elf);
    let out = run_elf(&elf);
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
}

/// Moving `sp` out of `[PAGE_SIZE, PAGE_SIZE + 2^bits)` by small constants (`sub sp, sp, #n`),
/// across a block boundary and across the `DRIFT` limit, without dereferencing `sp`, must not
/// fault.
#[test]
fn moving_sp_out_by_constants_without_use_does_not_fault() {
    let mut words = Vec::new();
    let fail = 0_usize;
    emit_exit(&mut words, 98);

    let entry = words.len();
    words.push(asm::add_imm(19, asm::SP, 0, false)); // save valid sp
    // Start right at NULL_PAGE (0x10000).
    emit_mov64(&mut words, 9, 0x1_0000);
    words.push(asm::add_imm(asm::SP, 9, 0, false));
    // Two `sub sp` instructions whose sum exceeds DRIFT (4095): settles before second sub!
    words.push(asm::sub_imm(asm::SP, asm::SP, 3000, false));
    words.push(asm::sub_imm(asm::SP, asm::SP, 3000, false));
    // Jump across a block boundary while sp = 0x10000 - 6000 = 0xe890 (out of range).
    let jmp = words.len();
    words.push(b_rel(jmp, jmp + 1));
    // Read sp and verify it equals 0x10000 - 6000.
    words.push(asm::add_imm(10, asm::SP, 0, false));
    emit_mov64(&mut words, 11, 0x1_0000 - 6000);
    words.push(asm::eor_reg(10, 10, 11));
    let chk = words.len();
    words.push(cbnz(10, fail as i32 - chk as i32));
    // Move back into range with constants and restore original sp.
    words.push(asm::add_imm(asm::SP, asm::SP, 3000, false));
    words.push(asm::add_imm(asm::SP, asm::SP, 3000, false));
    words.push(asm::add_imm(asm::SP, 19, 0, false));
    emit_exit(&mut words, 0);

    let elf = build_elf(&words, entry, &[]);
    assert_all_own_code(&elf);
    let out = run_elf(&elf);
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
}

/// Setting `sp` to a non-address must NOT fault at the write; the `SIGSEGV` handler must
/// fire at the first access through `sp` with exact `si_addr`, `pc`, `sp`, and updated
/// registers, and fixing `uc_mcontext.sp` must let the retried access succeed.
#[test]
fn bad_sp_faults_at_first_access_not_where_set() {
    let mut words = Vec::new();
    let fail = 0;
    emit_exit(&mut words, 97);

    // Reserve a valid memory cell at DATA_ADDR + 0x200 with 0x55aa at offset +16.
    // Handler writes (si_addr, pc, sp, x19) to DATA_ADDR + 0x300..0x320 and fixes sp to DATA_ADDR + 0x200.
    let handler = words.len();
    emit_mov64(&mut words, 9, DATA_ADDR + 0x300);
    words.extend([
        asm::ldr(10, 1, SI_ADDR),
        asm::str(10, 9, 0),
        asm::ldr(10, 2, UC_PC),
        asm::str(10, 9, 8),
        asm::ldr(10, 2, UC_SP),
        asm::str(10, 9, 16),
        asm::ldr(10, 2, UC_REG19),
        asm::str(10, 9, 24),
    ]);
    emit_mov64(&mut words, 10, DATA_ADDR + 0x200);
    words.push(asm::str(10, 2, UC_SP));
    words.push(asm::RET);

    let entry = words.len();
    emit_install_handler(&mut words, u16::from(SIGSEGV), CODE_ADDR + 4 * handler as u64, fail);
    // Write 0x55aa to [DATA_ADDR + 0x200 + 16].
    emit_mov64(&mut words, 9, DATA_ADDR + 0x200);
    emit_mov64(&mut words, 10, 0x55aa);
    words.push(asm::str(10, 9, 16));

    words.push(asm::add_imm(21, asm::SP, 0, false)); // save original sp
    words.push(asm::movz(19, 100, 0));
    emit_mov64(&mut words, 10, 0x1234);
    words.push(asm::add_imm(asm::SP, 10, 0, false)); // set sp = 0x1234 (must NOT fault here!)
    words.push(asm::add_imm(19, 19, 42, false));     // must execute BEFORE the fault!
    let load_word = words.len();
    words.push(asm::ldr(20, asm::SP, 16));           // FIRST USE: faults at 0x1244!
    words.push(asm::add_imm(asm::SP, 21, 0, false)); // restore original sp

    // Check retried load returned 0x55aa.
    emit_mov64(&mut words, 10, 0x55aa);
    words.push(asm::eor_reg(10, 20, 10));
    let c0 = words.len();
    words.push(cbnz(10, fail as i32 - c0 as i32));

    // Check handler recorded (si_addr=0x1244, pc=load_addr, sp=0x1234, x19=142).
    emit_mov64(&mut words, 9, DATA_ADDR + 0x300);
    let expected = [0x1244_u64, CODE_ADDR + 4 * load_word as u64, 0x1234, 142];
    for (i, want) in expected.into_iter().enumerate() {
        words.push(asm::ldr(10, 9, (i * 8) as u16));
        emit_mov64(&mut words, 11, want);
        words.push(asm::eor_reg(10, 10, 11));
        let c = words.len();
        words.push(cbnz(10, fail as i32 - c as i32));
    }
    emit_exit(&mut words, 0);

    let elf = build_elf(&words, entry, &[]);
    assert_all_own_code(&elf);
    let out = run_elf(&elf);
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
}

/// Returning from a signal handler (`rt_sigreturn` via `thunk::helper`) with an out-of-range
/// `uc_mcontext.sp` must not kill the process with `SIGILL`; execution continues with that
/// exact `sp` until restored.
#[test]
fn sigreturn_leaving_bad_sp_does_not_kill_process() {
    let mut words = Vec::new();
    let fail = 0;
    emit_exit(&mut words, 96);

    let bad_sp = 0xdead_beef_cafe_babe_u64;
    let handler = words.len();
    emit_mov64(&mut words, 10, bad_sp);
    words.push(asm::str(10, 2, UC_SP));
    words.push(asm::ldr(10, 2, UC_PC));
    words.push(asm::add_imm(10, 10, 4, false)); // skip `brk`
    words.push(asm::str(10, 2, UC_PC));
    words.push(asm::RET);

    let entry = words.len();
    emit_install_handler(&mut words, u16::from(SIGTRAP), CODE_ADDR + 4 * handler as u64, fail);
    words.push(asm::add_imm(21, asm::SP, 0, false)); // save valid sp
    words.push(BRK);                                 // enters Helper::Trap -> handler sets sp = bad_sp
    words.push(asm::add_imm(20, asm::SP, 0, false)); // observe sp after rt_sigreturn
    words.push(asm::add_imm(asm::SP, 21, 0, false)); // restore valid sp
    emit_mov64(&mut words, 10, bad_sp);
    words.push(asm::eor_reg(10, 20, 10));
    let c = words.len();
    words.push(cbnz(10, fail as i32 - c as i32));
    emit_exit(&mut words, 0);

    let elf = build_elf(&words, entry, &[]);
    assert_all_own_code(&elf);
    let out = run_elf(&elf);
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
}

/// Without a signal handler, setting `sp` to a non-address allows subsequent code (including
/// a `write` syscall) to run and only crashes with `SIGSEGV` at the first access through `sp`.
#[test]
fn unhandled_bad_sp_crashes_at_access_with_si_addr() {
    let msg = b"after set\n";
    let mut words = Vec::new();
    let entry = 0;
    emit_mov64(&mut words, 10, 0x2340);
    words.push(asm::add_imm(asm::SP, 10, 0, false)); // set sp = 0x2340 (no fault here!)
    words.push(asm::movz(0, 1, 0));                  // fd = stdout
    emit_mov64(&mut words, 1, DATA_ADDR);
    words.push(asm::movz(2, msg.len() as u16, 0));
    words.push(asm::movz(8, SYS_WRITE, 0));
    words.push(SVC);                                 // prints "after set\n" with bad sp!
    words.push(asm::ldr(0, asm::SP, 8));             // faults at 0x2348!
    emit_exit(&mut words, 0);

    let elf = build_elf(&words, entry, msg);
    assert_all_own_code(&elf);
    let out = run_elf(&elf);
    assert_eq!(String::from_utf8_lossy(&out.stdout), "after set\n");
    assert_eq!(out.exit_code, 128 + i32::from(SIGSEGV));
    let crash = out.main_crash().unwrap_or_else(|| panic!("expected crash report"));
    assert_eq!(crash.signal, SIGSEGV);
    assert!(
        matches!(crash.reason, CrashReason::MemoryOutOfBounds | CrashReason::HostStubFault(_)),
        "unexpected reason: {:?}",
        crash.reason
    );
    assert_eq!(crash.fault_address, Some(0x2348));
}

/// Setting `sp` to an out-of-range value inside a borrowing loop (`native::lend`) must give
/// back borrowed registers before leaving own code, preserving both borrowed and parked
/// registers.
#[test]
fn bad_sp_in_borrowing_loop_bails_cleanly() {
    let mut words = Vec::new();

    // Cold helper that heavily references x0..x23 so x24..x28 live in the frame (`Home::Frame`).
    let weight_fn = words.len();
    for _ in 0..100 {
        for r in 0..24_u8 {
            words.push(asm::add_imm(r, r, 1, false));
        }
    }
    words.push(asm::RET);

    // Main: initializes x10..x13 (host regs) and x24..x27 (frame regs), then enters a loop
    // that borrows host regs for x24..x27 and sets `sp` out of range on every iteration.
    let entry = words.len();
    words.push(asm::movz(0, 0, 0));
    words.push(cbnz(0, 2));
    let over = words.len();
    words.push(b_rel(over, over + 2));
    let call_w = words.len();
    words.push(bl_rel(call_w, weight_fn));

    words.push(asm::add_imm(21, asm::SP, 0, false)); // save valid sp
    for r in 10..=13_u8 {
        words.push(asm::movz(r, 0x100 + u16::from(r), 0));
    }
    for r in 24..=27_u8 {
        words.push(asm::movz(r, 0x200 + u16::from(r), 0));
    }
    words.push(asm::movz(19, 3, 0)); // loop counter
    emit_mov64(&mut words, 20, 0x1234);

    let loop_head = words.len();
    // Heavy use of frame-resident x24..x27 without touching x10..x13 -> triggers borrowing!
    for _ in 0..8 {
        for r in 24..=27_u8 {
            words.push(asm::add_imm(r, r, 1, false));
        }
    }
    // Bail out with bad sp inside the borrowing loop, observe sp, then restore valid sp.
    words.push(asm::add_imm(asm::SP, 20, 0, false));
    words.push(asm::add_imm(22, asm::SP, 0, false));
    words.push(asm::add_imm(asm::SP, 21, 0, false));
    words.push(asm::sub_imm(19, 19, 1, false));
    let back = words.len();
    words.push(cbnz(19, loop_head as i32 - back as i32));

    // Verify parked regs x10..x13, borrowed regs x24..x27 (+24 each), and observed sp (0x1234).
    let mut fail_patches = Vec::new();
    for r in 10..=13_u8 {
        words.push(asm::sub_imm(9, r, 0x100 + u16::from(r), false));
        fail_patches.push(words.len());
        words.push(0);
    }
    for r in 24..=27_u8 {
        words.push(asm::sub_imm(9, r, 0x200 + u16::from(r) + 24, false));
        fail_patches.push(words.len());
        words.push(0);
    }
    words.push(asm::eor_reg(9, 22, 20));
    fail_patches.push(words.len());
    words.push(0);
    emit_exit(&mut words, 0);
    let fail = words.len();
    emit_exit(&mut words, 95);
    for at in fail_patches {
        words[at] = cbnz(9, fail as i32 - at as i32);
    }

    let elf = build_elf(&words, entry, &[]);
    let built = native_code(&elf, NativeHost { address_bits: 38, lse: true }).unwrap_or_else(|e| panic!("native_code: {e}"));
    assert!(built.is_built(), "expected own code: {:?}", built.not_built());
    assert_eq!(built.stats.skipped, 0, "{:?}", built.stats);
    assert!(built.stats.borrowing > 0, "expected a borrowing loop: {:?}", built.stats);
    let out = run_elf(&elf);
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
}

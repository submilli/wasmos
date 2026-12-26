//! End-to-end preemption and signal-delivery tests for arm64 own code's hardware safepoint
//! page, minimal FVS poll placement, and bounded-loop `table_excluded` dispatch (SUB-2748,
//! `docs/arch.md` §8.17).

#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::sync::{Arc, Once};

use support::{OsConfig, RunOutput, new_host, run_os_blocking, wasm_config};
use wasmos_aarch64::encode::{asm, mov_imm};
use wasmos_aarch64_aot::native::Host as NativeHost;
use wasmos_aarch64_aot::native_code;
use wasmos_abi::signal::{SIGALRM, SIGCHLD, SIGKILL};
use wasmos_vm::{A64_NATIVE_ENV, Host, HostConfig};

const CODE_ADDR: u64 = 0x41_0000;
const DATA_ADDR: u64 = 0x42_0000;
const ALIGN: u64 = 0x1_0000;
const SVC: u32 = 0xd400_0001;

const SYS_EXIT_GROUP: u16 = 94;
const SYS_SETITIMER: u16 = 103;
const SYS_KILL: u16 = 129;
const SYS_SIGALTSTACK: u16 = 132;
const SYS_RT_SIGACTION: u16 = 134;
const SYS_CLONE: u16 = 220;
const SYS_WAIT4: u16 = 260;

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

/// `cmp rn, #imm` (`subs xzr, rn, #imm`).
fn cmp_imm(rn: u8, imm: u16) -> u32 {
    0xf100_0000 | (u32::from(imm & 0xfff) << 10) | (u32::from(rn & 31) << 5) | 31
}

/// `b.ne delta` (cond = 1).
fn b_ne(delta: i32) -> u32 {
    0x5400_0001 | (((delta as u32) & 0x0007_ffff) << 5)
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
    // Segment 1: RW data.
    elf.extend(1_u32.to_le_bytes());
    elf.extend(6_u32.to_le_bytes());
    for value in [data_file_off, DATA_ADDR, DATA_ADDR, 0, ALIGN, ALIGN] {
        elf.extend(value.to_le_bytes());
    }
    elf.resize(ALIGN as usize, 0);
    elf.extend(words.iter().flat_map(|w| w.to_le_bytes()));
    elf.resize(data_file_off as usize, 0);
    elf
}

fn assert_all_own_code(elf: &[u8]) {
    let built = native_code(elf, NativeHost { address_bits: 38, lse: true })
        .unwrap_or_else(|e| panic!("native_code: {e}"));
    assert!(built.is_built(), "expected own code to be built: {:?}", built.not_built());
    assert_eq!(built.stats.skipped, 0, "expected 0 skipped blocks: {:?}", built.stats);
}

fn run_elf_with(h: &Arc<Host>, elf: &[u8], vcpus: usize) -> RunOutput {
    #[cfg(target_arch = "aarch64")]
    assert!(wasmos_vm::a64_native(), "expected arm64 own code to be active");
    let cfg = OsConfig {
        memory_max: 64 << 20,
        vcpus,
        ..wasm_config(elf, &["/bin/preempt_test"], &[], b"")
    };
    run_os_blocking(h, cfg).unwrap_or_else(|e| panic!("run: {e:?}"))
}

/// Emits `setitimer(ITIMER_REAL, { interval: 0, value: usec }, NULL)`.
fn emit_setitimer_us(words: &mut Vec<u32>, usec: u64, fail_idx: usize) {
    emit_mov64(words, 10, DATA_ADDR + 0x180);
    words.push(asm::str(asm::ZR, 10, 0));
    words.push(asm::str(asm::ZR, 10, 8));
    words.push(asm::str(asm::ZR, 10, 16));
    emit_mov64(words, 11, usec);
    words.push(asm::str(11, 10, 24));
    words.extend([
        asm::movz(0, 0, 0), // ITIMER_REAL
        asm::mov_reg(1, 10),
        asm::movz(2, 0, 0),
        asm::movz(8, SYS_SETITIMER, 0),
        SVC,
    ]);
    let at = words.len();
    words.push(cbnz(0, fail_idx as i32 - at as i32));
}

/// Registers an `SA_SIGINFO | SA_ONSTACK` handler for `signo` at `handler_addr`.
fn emit_install_handler(words: &mut Vec<u32>, signo: u16, handler_addr: u64, fail_idx: usize) {
    emit_mov64(words, 10, DATA_ADDR + 0x100);
    emit_mov64(words, 11, DATA_ADDR + 0x4000);
    words.push(asm::str(11, 10, 0));
    words.push(asm::str(asm::ZR, 10, 8));
    emit_mov64(words, 11, 0x8000);
    words.push(asm::str(11, 10, 16));
    words.extend([asm::mov_reg(0, 10), asm::movz(1, 0, 0), asm::movz(8, SYS_SIGALTSTACK, 0), SVC]);
    let at = words.len();
    words.push(cbnz(0, fail_idx as i32 - at as i32));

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

/// A 2-instruction infinite compute loop in own code must be interrupted and terminated by a
/// pending `SIGALRM` within a time slice via the armed safepoint page.
#[test]
fn tight_infinite_loop_killed_by_sigalrm_within_slice() {
    let mut words = Vec::new();
    let fail = 0_usize;
    emit_exit(&mut words, 99);

    let entry = words.len();
    emit_setitimer_us(&mut words, 15_000, fail);
    let spin = words.len();
    words.push(asm::add_imm(0, 0, 1, false));
    words.push(b_rel(spin + 1, spin));

    let elf = build_elf(&words, entry);
    assert_all_own_code(&elf);
    let out = run_elf_with(&host(), &elf, 1);
    assert_eq!(out.exit_code, 128 + i32::from(SIGALRM), "crashes: {:#?}", out.crashes);
}

/// A tight own-code compute loop must receive a handled `SIGALRM` and resume cleanly after
/// `rt_sigreturn` (disarming the safepoint via `notify_epoch_deadline_updated`), on both a
/// cold compile and a warm `.cwasm` disk-cache load.
#[test]
fn tight_loop_delivers_handled_sigalrm_cold_and_warm_cache() {
    let mut words = Vec::new();
    let fail = 0_usize;
    emit_exit(&mut words, 98);

    // Handler writes 1 to [DATA_ADDR + 0x200] and returns.
    let handler = words.len();
    emit_mov64(&mut words, 9, DATA_ADDR + 0x200);
    words.push(asm::movz(10, 1, 0));
    words.push(asm::str(10, 9, 0));
    words.push(asm::RET);

    let entry = words.len();
    emit_install_handler(&mut words, u16::from(SIGALRM), CODE_ADDR + 4 * handler as u64, fail);
    emit_setitimer_us(&mut words, 15_000, fail);
    emit_mov64(&mut words, 20, DATA_ADDR + 0x200);
    words.push(asm::movz(19, 0, 0));
    let spin = words.len();
    words.push(asm::add_imm(19, 19, 1, false));
    words.push(asm::ldr(10, 20, 0));
    let br_at = words.len();
    words.push(cbz(10, spin as i32 - br_at as i32));
    // Verify the loop actually ran before the handler broke it out.
    let chk = words.len();
    words.push(cbz(19, fail as i32 - chk as i32));
    emit_exit(&mut words, 0);

    let elf = build_elf(&words, entry);
    assert_all_own_code(&elf);

    ask();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let cache_dir = std::env::temp_dir()
        .join(format!("wasmos-a64-preempt-cache-{}-{nanos}", std::process::id()));
    let _ = std::fs::remove_dir_all(&cache_dir);

    for pass in ["cold", "warm"] {
        let h = Arc::new(
            Host::new(HostConfig { cache_dir: Some(&cache_dir), ..HostConfig::default() })
                .unwrap_or_else(|e| panic!("host ({pass}): {e}")),
        );
        let out = run_elf_with(&h, &elf, 1);
        assert_eq!(out.exit_code, 0, "{pass} cache run failed; crashes: {:#?}", out.crashes);
    }
    let _ = std::fs::remove_dir_all(&cache_dir);
}

/// A safepoint poll triggered inside a register-borrowing loop (`native::lend`) must give back
/// borrowed registers before delivering a handled signal and preserve both parked host
/// registers (`x10..x13`) and borrowed frame registers (`x24..x27`) across `rt_sigreturn`.
#[test]
fn borrowing_loop_preserves_registers_across_safepoint_signal() {
    let mut words = Vec::new();

    // Cold weighting helper so x0..x23 live in host regs and x24..x27 live in the frame.
    let weight_fn = words.len();
    for _ in 0..100 {
        for r in 0..24_u8 {
            words.push(asm::add_imm(r, r, 1, false));
        }
    }
    words.push(asm::RET);

    // Signal handler: clobber scratch regs and set [DATA_ADDR + 0x200] = 1.
    let handler = words.len();
    emit_mov64(&mut words, 9, DATA_ADDR + 0x200);
    words.push(asm::movz(10, 1, 0));
    words.push(asm::str(10, 9, 0));
    words.push(asm::movz(11, 0xdead, 0));
    words.push(asm::movz(12, 0xbeef, 0));
    words.push(asm::RET);

    let entry = words.len();
    let mut fail_patches: Vec<(usize, bool, u8)> = Vec::new();
    // Unreachable call to weight_fn so its weights apply to the module register plan.
    words.push(asm::movz(0, 0, 0));
    words.push(cbnz(0, 2));
    let over = words.len();
    words.push(b_rel(over, over + 2));
    let call_w = words.len();
    words.push(bl_rel(call_w, weight_fn));

    // Place `fail` after the function body so no backward branch encloses the borrowing loop.
    emit_install_handler(&mut words, u16::from(SIGALRM), CODE_ADDR + 4 * handler as u64, 0);
    emit_setitimer_us(&mut words, 15_000, 0);
    for (i, &w) in words.iter().enumerate().skip(call_w + 1) {
        if (w & 0xff00_001f) == 0xb500_0000 {
            fail_patches.push((i, true, 0));
        }
    }
    emit_mov64(&mut words, 20, DATA_ADDR + 0x200);

    // Parked host registers x10..x13 and borrowed frame registers x24..x27.
    for r in 10..=13_u8 {
        words.push(asm::movz(r, 0x100 + u16::from(r), 0));
    }
    for r in 24..=27_u8 {
        words.push(asm::movz(r, 0x200 + u16::from(r), 0));
    }

    let loop_head = words.len();
    // Heavy use of frame-resident x24..x27 (without touching x10..x13) triggers borrowing.
    for _ in 0..8 {
        for r in 24..=27_u8 {
            words.push(asm::add_imm(r, r, 1, false));
        }
    }
    words.push(asm::ldr(19, 20, 0));
    let back = words.len();
    words.push(cbz(19, loop_head as i32 - back as i32));

    // Verify parked x10..x13 are untouched.
    for r in 10..=13_u8 {
        words.push(asm::sub_imm(9, r, 0x100 + u16::from(r), false));
        fail_patches.push((words.len(), true, 9));
        words.push(0);
    }
    // Verify borrowed x24..x27 all incremented identically by (x24 - 0x218) > 0.
    words.push(asm::sub_imm(9, 24, 0x200 + 24, false));
    fail_patches.push((words.len(), false, 9));
    words.push(0);
    for r in 25..=27_u8 {
        words.push(asm::sub_imm(14, r, 0x200 + u16::from(r), false));
        words.push(asm::eor_reg(14, 14, 9));
        fail_patches.push((words.len(), true, 14));
        words.push(0);
    }
    emit_exit(&mut words, 0);
    let fail = words.len();
    emit_exit(&mut words, 97);
    for (at, non_zero, reg) in fail_patches {
        let delta = fail as i32 - at as i32;
        words[at] = if non_zero { cbnz(reg, delta) } else { cbz(reg, delta) };
    }

    let elf = build_elf(&words, entry);
    let built = native_code(&elf, NativeHost { address_bits: 38, lse: true })
        .unwrap_or_else(|e| panic!("native_code: {e}"));
    assert!(built.is_built(), "expected own code: {:?}", built.not_built());
    assert_eq!(built.stats.skipped, 0, "{:?}", built.stats);
    assert!(built.stats.borrowing > 0, "expected a borrowing loop: {:?}", built.stats);
    let out = run_elf_with(&host(), &elf, 1);
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
}

/// An adversarial indirect `br` directly into a `PreheaderOnly` (`b.ne`-bounded) inner loop
/// header with an out-of-range counter (`x13 = 100 > 16`) must miss the dispatch table
/// (`table_excluded`), fall back to `__a64_resume`, and still be preempted/killed by `SIGALRM`.
#[test]
fn adversarial_br_into_bne_bounded_loop_is_still_preempted() {
    let mut words = Vec::new();
    let fail = 0_usize;
    emit_exit(&mut words, 96);

    // Function with a `PreheaderOnly` bounded inner loop (`0..16` with `b.ne`).
    let bounded_fn = words.len();
    words.push(asm::movz(13, 0, 0));
    let loop_head = words.len();
    words.push(asm::add_imm(13, 13, 1, false));
    words.push(cmp_imm(13, 16));
    let bne_at = words.len();
    words.push(b_ne(loop_head as i32 - bne_at as i32));
    words.push(asm::RET);

    let entry = words.len();
    // Normal call first: runs the unpolled bounded loop cleanly to completion (x13 == 16).
    let call_at = words.len();
    words.push(bl_rel(call_at, bounded_fn));
    words.push(asm::sub_imm(9, 13, 16, false));
    let chk = words.len();
    words.push(cbnz(9, fail as i32 - chk as i32));

    // Arm SIGALRM, then jump directly into `loop_head` via `br` with `x13 = 100` (past 16).
    emit_setitimer_us(&mut words, 15_000, fail);
    emit_mov64(&mut words, 12, CODE_ADDR + 4 * loop_head as u64);
    words.push(asm::movz(13, 100, 0));
    words.push(br(12));

    let elf = build_elf(&words, entry);
    let built = native_code(&elf, NativeHost { address_bits: 38, lse: true })
        .unwrap_or_else(|e| panic!("native_code: {e}"));
    assert!(built.is_built(), "expected own code: {:?}", built.not_built());
    assert_eq!(built.stats.skipped, 0, "{:?}", built.stats);
    // `loop_head` is `PreheaderOnly`-bounded, so it must have no safepoint at its guest PC
    // and its dispatch-table slot must be 0 (`table_excluded`).
    let loop_pc = CODE_ADDR + 4 * loop_head as u64;
    let loop_polled = built.blob.safepoints.iter().any(|&(off, _)| {
        let idx = built.blob.pcs.partition_point(|&(at, _)| at <= off);
        idx > 0 && built.blob.pcs[idx - 1].1 == Some(loop_pc)
    });
    assert!(!loop_polled, "expected `loop_head` ({loop_pc:#x}) to have no safepoint");
    // `loop_head` is `table_excluded`, so its dispatch-table slot must hold the same
    // base-relative `miss_framed` offset as a non-block mid-instruction slot (`loop_head + 1`).
    let slot_word = |slot: usize| built.blob.words[built.blob.code as usize + slot];
    assert_eq!(
        slot_word(loop_head),
        slot_word(loop_head + 1),
        "expected `loop_head` to point to the shared miss_framed stub"
    );
    assert_eq!(slot_word(loop_head) & 1, 1, "miss_framed entry must have bit 0 set");
    let out = run_elf_with(&host(), &elf, 1);
    assert_eq!(out.exit_code, 128 + i32::from(SIGALRM), "crashes: {:#?}", out.crashes);
}

/// On a 1-vCPU OS, a forked child spinning in an infinite own-code compute loop must yield
/// the vCPU via safepoint preemption so the parent can run, send `SIGKILL`, and reap it.
#[test]
fn single_vcpu_preempts_infinite_child_so_parent_can_sigkill_and_reap() {
    let mut words = Vec::new();
    let fail = 0_usize;
    emit_exit(&mut words, 95);

    let entry = words.len();
    // `clone(SIGCHLD, 0, 0, 0, 0)` (plain fork).
    words.extend([
        asm::movz(0, u16::from(SIGCHLD), 0),
        asm::movz(1, 0, 0),
        asm::movz(2, 0, 0),
        asm::movz(3, 0, 0),
        asm::movz(4, 0, 0),
        asm::movz(8, SYS_CLONE, 0),
        SVC,
    ]);
    let branch_child = words.len();
    words.push(0); // patched to `cbz x0, child_spin`

    // Parent: save child pid in x19, spin briefly to share time slices, then SIGKILL & wait4.
    words.push(asm::mov_reg(19, 0));
    emit_mov64(&mut words, 20, 2_000_000);
    let parent_spin = words.len();
    words.push(asm::sub_imm(20, 20, 1, false));
    let p_back = words.len();
    words.push(cbnz(20, parent_spin as i32 - p_back as i32));

    words.extend([
        asm::mov_reg(0, 19),
        asm::movz(1, u16::from(SIGKILL), 0),
        asm::movz(8, SYS_KILL, 0),
        SVC,
    ]);
    let c_kill = words.len();
    words.push(cbnz(0, fail as i32 - c_kill as i32));

    emit_mov64(&mut words, 21, DATA_ADDR + 0x280);
    words.extend([
        asm::mov_reg(0, 19),
        asm::mov_reg(1, 21),
        asm::movz(2, 0, 0),
        asm::movz(3, 0, 0),
        asm::movz(8, SYS_WAIT4, 0),
        SVC,
    ]);
    words.push(asm::eor_reg(9, 0, 19));
    let c_wait = words.len();
    words.push(cbnz(9, fail as i32 - c_wait as i32));
    // Verify wait status low 7 bits == SIGKILL (9).
    words.push(asm::ldr(10, 21, 0));
    words.push(asm::and_imm(10, 10, 0x7f).unwrap());
    words.push(asm::sub_imm(10, 10, u16::from(SIGKILL), false));
    let c_stat = words.len();
    words.push(cbnz(10, fail as i32 - c_stat as i32));
    emit_exit(&mut words, 0);

    // Child: infinite pure-compute loop with zero syscalls.
    let child_spin = words.len();
    words[branch_child] = cbz(0, child_spin as i32 - branch_child as i32);
    words.push(asm::add_imm(0, 0, 1, false));
    words.push(b_rel(child_spin + 1, child_spin));

    let elf = build_elf(&words, entry);
    assert_all_own_code(&elf);
    let out = run_elf_with(&host(), &elf, 1);
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
}

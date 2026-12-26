//! Verifier tests for signed SP drift proofs (`StackHiTest`, hardware-proven `lo_drift`)
//! and `Home::Base` read-mostly base pointer invariants (`docs/arch.md` §8.17).
#![allow(clippy::panic, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use wasmos_aarch64::encode::asm;

use super::tests::{header, why, FIRST, HOST, MEM, SPACE, STACK, T0, T1};
use super::{verify, Owned, Why};
use crate::native::buffer::{Blob, Trap};

const BASE: u8 = 27;
const OWNED_BASE: Owned = Owned { mem: MEM, stack: STACK, base: Some(BASE), t0: T0, t1: T1 };

fn and(rd: u8, rn: u8, mask: u64) -> u32 {
    asm::and_imm(rd, rn, mask).unwrap_or(asm::UDF)
}

fn why_base(words: &[u32], traps: &[(usize, Trap)]) -> Option<Why> {
    let code: Vec<u32> = header().into_iter().chain(words.iter().copied()).collect();
    let blob = Blob {
        words: code.clone(),
        code: code.len() as u32,
        traps: traps.iter().map(|&(at, trap)| ((FIRST + at as u32) * 4, trap)).collect(),
        safepoints: Vec::new(),
        calls: Vec::new(),
        pcs: Vec::new(),
        meta: Vec::new(),
    };
    verify(&blob, OWNED_BASE, HOST).err().map(|r| r.why)
}

#[test]
fn signed_sp_drift_and_hardware_proofs() {
    // Pre-index prologue: `stur [stack, #-32]` proves `stack - 32 >= mem + NULL_PAGE`, so
    // `sub stack, #32` leaves `lo_drift == 0, hi_drift == -32` (settled without a check).
    let prologue = [asm::stur(1, STACK, -32), asm::sub_imm(STACK, STACK, 32, false), asm::RET];
    assert_eq!(why(&prologue, &[(0, Trap::Memory)]), None);

    // Post-sub access at `[stack, #0]` likewise clears `lo_drift` to 0.
    let post_sub = [asm::sub_imm(STACK, STACK, 32, false), asm::ldr(1, STACK, 0), asm::RET];
    assert_eq!(why(&post_sub, &[(1, Trap::Memory)]), None);

    // Positive offset `[stack, #16]` does NOT prove `stack >= mem + NULL_PAGE`.
    let pos_off = [asm::sub_imm(STACK, STACK, 32, false), asm::ldr(1, STACK, 16), asm::RET];
    assert_eq!(why(&pos_off, &[(1, Trap::Memory)]), Some(Why::Stack));

    // Conditional exclusive store `stxr w2, x1, [stack]` may fail without trapping and must
    // NOT clear `lo_drift`.
    let stxr = 0xc802_7c01_u32 | (u32::from(STACK) << 5);
    let cond_stxr = [asm::sub_imm(STACK, STACK, 32, false), stxr, asm::RET];
    assert_eq!(why(&cond_stxr, &[(1, Trap::Memory)]), Some(Why::Stack));

    // Matched prologue `sub #32` + epilogue `add #32` cancels `hi_drift` (`-32 + 32 == 0`).
    let matched = [
        asm::stur(1, STACK, -32),
        asm::sub_imm(STACK, STACK, 32, false),
        asm::ldr(1, STACK, 0),
        asm::add_imm(STACK, STACK, 32, false),
        asm::RET,
    ];
    assert_eq!(why(&matched, &[(0, Trap::Memory), (2, Trap::Memory)]), None);

    // Unmatched `add stack, #32` leaves `hi_drift = 32 > 0` and is refused on `ret`.
    assert_eq!(why(&[asm::add_imm(STACK, STACK, 32, false), asm::RET], &[]), Some(Why::Stack));

    // 3-instruction `StackHiTest` (`sub t1, stack, mem; lsr t1, t1, #38; cbnz t1, bail`)
    // settles upward-only `hi_drift`.
    let hi_settled = [
        asm::add_imm(STACK, STACK, 32, false),
        asm::sub_reg(T1, STACK, MEM),
        asm::lsr(T1, T1, 38),
        asm::cbz(true, true, T1, 2),
        asm::RET,
        asm::UDF,
    ];
    assert_eq!(why(&hi_settled, &[(5, Trap::Unreachable)]), None);

    // `StackHiTest` does NOT settle downward `lo_drift` (must include `sub #NULL_PAGE`).
    let hi_on_lo = [
        asm::sub_imm(STACK, STACK, 32, false),
        asm::sub_reg(T1, STACK, MEM),
        asm::lsr(T1, T1, 38),
        asm::cbz(true, true, T1, 2),
        asm::RET,
        asm::UDF,
    ];
    assert_eq!(why(&hi_on_lo, &[(5, Trap::Unreachable)]), Some(Why::Stack));
}

#[test]
fn home_base_accesses_reads_and_writes_are_verified() {
    // Non-negative immediate load/store through `BASE` with `Trap::Memory` is accepted.
    assert_eq!(why_base(&[asm::ldr(1, BASE, 16), asm::RET], &[(0, Trap::Memory)]), None);
    assert_eq!(why_base(&[asm::str(1, BASE, 0), asm::RET], &[(0, Trap::Memory)]), None);

    // Missing `Trap::Memory` is refused.
    assert_eq!(why_base(&[asm::ldr(1, BASE, 16), asm::RET], &[]), Some(Why::TrapSite));

    // Negative offset on `BASE` could reach below `mem` (safepoint page) and is refused.
    assert_eq!(why_base(&[asm::ldur(1, BASE, -8), asm::RET], &[(0, Trap::Memory)]), Some(Why::Access));

    // Writeback on `BASE` is refused.
    assert_eq!(why_base(&[asm::ldp(asm::Index::Post, 1, 2, BASE, 16), asm::RET], &[(0, Trap::Memory)]), Some(Why::Access));

    // Reading `BASE` as a guest number into `T0` or `T1` via `sub scratch, base, mem` is accepted;
    // reading into any other register or using `BASE` in guest arithmetic is refused.
    assert_eq!(why_base(&[asm::sub_reg(T0, BASE, MEM), asm::RET], &[]), None);
    assert_eq!(why_base(&[asm::sub_reg(T1, BASE, MEM), asm::RET], &[]), None);
    assert_eq!(why_base(&[asm::sub_reg(1, BASE, MEM), asm::RET], &[]), Some(Why::Register));
    assert_eq!(why_base(&[asm::add_imm(1, BASE, 8, false), asm::RET], &[]), Some(Why::Register));

    // Writing `BASE` requires `and base, rn, #space; add base, mem, base`.
    let write_ok = [and(BASE, 1, SPACE), asm::add_reg(BASE, MEM, BASE), asm::RET];
    assert_eq!(why_base(&write_ok, &[]), None);
    assert_eq!(why_base(&[and(BASE, 1, SPACE), asm::RET], &[]), Some(Why::Register));
    assert_eq!(why_base(&[and(BASE, 1, (1 << 40) - 1), asm::add_reg(BASE, MEM, BASE), asm::RET], &[]), Some(Why::Register));
    assert_eq!(why_base(&[asm::mov_reg(BASE, 1), asm::RET], &[]), Some(Why::Register));
    // Branch into the middle of the 2-instruction `BASE` write is refused.
    let mid = [asm::cbz(true, true, 1, 2), and(BASE, 1, SPACE), asm::add_reg(BASE, MEM, BASE), asm::RET];
    assert_eq!(why_base(&mid, &[]), Some(Why::Register));
}

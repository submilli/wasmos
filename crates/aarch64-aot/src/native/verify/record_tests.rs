//! Record-balance and link-register integrity tests for the code verifier (`verify`).
#![allow(clippy::panic, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use wasmos_aarch64::encode::asm;

use super::tests::{header, read, read_all, why, T0, T1};
use super::Why;
use crate::native::{header, slot};

fn push() -> u32 {
    asm::stp(asm::Index::Pre, 30, 3, asm::SP, -16)
}

fn pop() -> u32 {
    asm::ldp(asm::Index::Post, 30, T1, asm::SP, 16)
}

fn reset() -> [u32; 3] {
    [asm::sub_imm(asm::SP, 29, slot::FRAME, false), asm::ldur(30, 29, slot::offset(slot::RETURN)), asm::RET]
}

fn and(rd: u8, rn: u8, mask: u64) -> u32 {
    asm::and_imm(rd, rn, mask).unwrap_or(asm::UDF)
}

#[test]
fn every_path_keeps_records_balanced() {
    // Balanced push and pop, with a local call in between.
    let ok = [push(), asm::bl(3), pop(), asm::RET, asm::add_imm(1, 1, 1, false), asm::RET];
    assert_eq!(why(&ok, &[]), None);

    // Returning without popping the pushed record is refused.
    assert_eq!(why(&[push(), asm::RET], &[]), Some(Why::Record));

    // Popping without having pushed is refused.
    assert_eq!(why(&[pop(), asm::RET], &[]), Some(Why::Record));

    // Pushing twice in one activation is refused.
    assert_eq!(why(&[push(), push(), pop(), pop(), asm::RET], &[]), Some(Why::Record));

    // Peeking `[sp, #8]` or comparing `sp` without a record is refused.
    assert_eq!(why(&[asm::ldr(T1, asm::SP, 8), asm::RET], &[]), Some(Why::Record));
    assert_eq!(why(&[asm::sub_ext(T1, asm::SP, T1, 3, 0), asm::RET], &[]), Some(Why::Record));

    // Calling without saving `lr` in a record first is refused.
    assert_eq!(why(&[asm::bl(2), asm::RET, asm::RET], &[]), Some(Why::Record));

    // Returning immediately after `bl` without popping is refused.
    assert_eq!(why(&[push(), asm::bl(2), asm::RET, asm::RET], &[]), Some(Why::Record));

    // Branch join where one arm pushed and the other did not is refused.
    let mismatch = [asm::cbz(false, true, 1, 2), push(), pop(), asm::RET];
    assert_eq!(why(&mismatch, &[]), Some(Why::Record));

    // Branch join where one arm popped early and joins a framed path is refused.
    let early_pop = [push(), asm::cbz(false, true, 1, 2), pop(), pop(), asm::RET];
    assert_eq!(why(&early_pop, &[]), Some(Why::Record));
}

#[test]
fn loops_and_reset_keep_record_state_consistent() {
    // A loop inside a framed function preserves its record across the backward branch.
    let framed_loop = [push(), asm::add_imm(1, 1, 1, false), asm::cbz(true, true, 1, -1), pop(), asm::RET];
    assert_eq!(why(&framed_loop, &[]), None);

    // A loop that pops inside the loop body and branches back to a framed header is refused.
    let bad_loop = [push(), asm::add_imm(1, 1, 1, false), pop(), asm::cbz(true, true, 1, -2), asm::RET];
    assert_eq!(why(&bad_loop, &[]), Some(Why::Record));

    // A framed path may end via the reset sequence (dropping all records to `slot::RETURN`).
    let mut with_reset = vec![push(), asm::cbz(true, true, 1, 3), pop(), asm::RET];
    with_reset.extend(reset());
    assert_eq!(why(&with_reset, &[]), None);

    // Calling a framed target (expects a record) via `bl` (enters unframed) is refused.
    let call_framed = [push(), asm::bl(3), pop(), asm::RET, pop(), asm::RET];
    assert_eq!(why(&call_framed, &[]), Some(Why::Record));

    // Jumping from framed code directly into unframed `ret` without popping is refused.
    let jump_unframed = [push(), asm::b(1), asm::RET];
    assert_eq!(why(&jump_unframed, &[]), Some(Why::Record));
}

#[test]
fn header_framed_jump_and_table_bit0_enforce_record_state() {
    // Header word `FRAMED_JUMP` pointing to an unframed `ret` is refused.
    let mut bad_header = header();
    bad_header[(header::FRAMED_JUMP / 4) as usize] = asm::b((header::WORDS + 2 - header::FRAMED_JUMP / 4) as i32);
    bad_header.push(asm::RET);
    assert_eq!(read_all(&bad_header, Vec::new(), &[]).map_err(|(_, w)| w), Err(Why::Record));

    // Base-relative dispatch tables enforce record state via bit 0 of each entry:
    // - an `UnframedOnly` table (all bit 0 == 0) enters `Unframed` directly without `tbnz`;
    // - a `FramedOnly` table (all bit 0 == 1) enters `Framed` after clearing bit 0 without `tbnz`;
    // - a `Mixed` table requires `tbnz` to split bit 0 == 0 (`Unframed`) from bit 0 == 1 (`Framed`).
    let make_mixed = |with_tbnz: bool, bit0: u32, target_framed: bool| {
        // 0: and t0, t0, #(1<<2)
        // 1: adr t1, table
        // 2: ldrsw t0, [t1, t0]
        // [3: tbnz t0, #0, framed_arm (word 7)]  (if with_tbnz)
        // 4/3: add t0, t1, t0
        // 5/4: br t0
        // 6/5: unframed target: ret
        // 7/6: framed arm: sub t0, t0, #1; add t0, t1, t0; push; br t0 (words 7..11)
        // 11/10: framed target: pop; ret (words 11..13)
        let mut words = vec![and(T0, T0, 1 << 2), 0, asm::ldrsw_index(T0, T1, T0)];
        if with_tbnz {
            words.push(asm::tbz(true, T0, 0, 4)); // -> word 7
        }
        words.extend([asm::add_reg(T0, T1, T0), asm::br(T0)]);
        let unframed_at = words.len() as i32;
        words.push(asm::RET);
        if with_tbnz {
            words.extend([asm::add_reg(T0, T1, T0), asm::sub_imm(T0, T0, 1, false), push(), asm::br(T0)]);
        }
        let framed_at = words.len() as i32;
        words.extend([pop(), asm::RET]);
        let table_at = words.len() as i32;
        words[1] = asm::adr(T1, (table_at - 1) * 4);
        let to = if target_framed { framed_at } else { unframed_at };
        let table = vec![(((to - table_at) * 4) as u32) | bit0, (((unframed_at - table_at) * 4) as u32)];
        (words, table)
    };
    // Valid mixed table with `tbnz`: bit 0 == 1 -> framed target, bit 0 == 0 -> unframed target.
    let (ok_m, ok_mt) = make_mixed(true, 1, true);
    assert_eq!(read(&ok_m, &[], &ok_mt), Ok(()));
    // Bit 0 == 1 pointing to unframed `ret` is refused with `Why::Record`.
    let (bad_f, bad_ft) = make_mixed(true, 1, false);
    assert_eq!(read(&bad_f, &[], &bad_ft).map_err(|(_, w)| w), Err(Why::Record));
    // Bit 0 == 0 pointing to framed `pop; ret` is refused with `Why::Record`.
    let (bad_u, bad_ut) = make_mixed(true, 0, true);
    assert_eq!(read(&bad_u, &[], &bad_ut).map_err(|(_, w)| w), Err(Why::Record));
    // Jumping through a `Mixed` table without testing bit 0 (`tbnz`) is refused.
    let (no_tbnz, no_tbnz_t) = make_mixed(false, 1, true);
    assert_eq!(read(&no_tbnz, &[], &no_tbnz_t).map_err(|(_, w)| w), Err(Why::Indirect));

    // A `FramedOnly` table (e.g. a switch jump table inside a framed function) needs no `tbnz`,
    // only clearing bit 0 (`sub t0, t0, #1`) after `add t0, t1, t0` before `br t0`.
    let framed_only = vec![
        push(),
        and(T0, T0, 1 << 2),
        asm::adr(T1, (9 - 2) * 4),
        asm::ldrsw_index(T0, T1, T0),
        asm::add_reg(T0, T1, T0),
        asm::sub_imm(T0, T0, 1, false),
        asm::br(T0),
        pop(),
        asm::RET,
    ];
    let framed_entry = (((7 - 9) * 4) as u32) | 1;
    assert_eq!(read(&framed_only, &[], &[framed_entry, framed_entry]), Ok(()));
    // Entering a `FramedOnly` table without clearing bit 0 is refused.
    let guest_nop = asm::add_imm(1, 1, 0, false);
    let mut missing_sub = framed_only.clone();
    missing_sub[5] = guest_nop;
    assert_eq!(read(&missing_sub, &[], &[framed_entry, framed_entry]).map_err(|(_, w)| w), Err(Why::Indirect));
    // Entering a `FramedOnly` table from unframed code is refused with `Why::Record`.
    let mut unframed_caller = framed_only.clone();
    unframed_caller[0] = guest_nop;
    assert_eq!(read(&unframed_caller, &[], &[framed_entry, framed_entry]).map_err(|(_, w)| w), Err(Why::Record));

    // `blr` (in framed code) enters an `UnframedOnly` table directly without `tbnz`.
    let blr_ok = vec![
        push(),
        and(T0, 1, 1 << 2),
        asm::adr(T1, (9 - 2) * 4),
        asm::ldrsw_index(T0, T1, T0),
        asm::add_reg(T0, T1, T0),
        asm::blr(T0),
        pop(),
        asm::RET,
        asm::RET, // word 8: unframed callee
    ];
    let callee_entry = ((8 - 9) * 4) as u32;
    assert_eq!(read(&blr_ok, &[], &[callee_entry, callee_entry]), Ok(()));
    // `blr` into a table whose target expects a frame (`pop; ret` at word 6) is refused.
    assert_eq!(read(&blr_ok, &[], &[((6 - 9) * 4) as u32, callee_entry]).map_err(|(_, w)| w), Err(Why::Record));
}

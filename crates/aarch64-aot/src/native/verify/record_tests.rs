//! Record-balance and link-register integrity tests for the code verifier (`verify`).
#![allow(clippy::panic, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use wasmos_aarch64::encode::asm;

use super::tests::{header, read, read_all, why, FIRST, T0, T1};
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

    // Table dispatch with both unframed (bit 0 == 0) and framed (bit 0 == 1) entries.
    let make_dispatch = |check_bit0: bool, push_for_framed: bool| {
        let mut words = vec![
            and(T0, T0, 3 << 2),
            asm::adrp(T1, 0),
            asm::add_imm(T1, T1, 0, false),
            asm::add_reg(T1, T1, T0),
            0xb980_0000 | u32::from(T1) << 5 | u32::from(T0),
            asm::cbz(false, true, T0, if check_bit0 { 4 } else { 3 }),
        ];
        if check_bit0 {
            words.push(asm::tbz(true, T0, 0, 5));
        }
        words.push(asm::add_reg(T0, T1, T0));
        words.push(asm::br(T0));
        words.push(asm::RET);
        // Unframed target
        let unframed_at = words.len() as i32;
        words.push(asm::RET);
        // Framed path (reached when bit 0 == 1)
        words.push(asm::add_reg(T0, T1, T0));
        words.push(asm::sub_imm(T0, T0, 1, false));
        if push_for_framed {
            words.push(push());
        }
        words.push(asm::br(T0));
        // Framed target
        let framed_at = words.len() as i32;
        words.push(pop());
        words.push(asm::RET);
        let len = words.len() as i32;
        let table_bytes = (FIRST as u16 + words.len() as u16) * 4;
        words[2] = asm::add_imm(T1, T1, table_bytes, false);
        let entry = |idx: i32, to: i32, flag: u32| (((to - (len + idx)) * 4) as u32) | flag;
        let table = vec![entry(0, unframed_at, 0), entry(1, framed_at, 1), 0, 0];
        (words, table)
    };

    let (ok_words, ok_table) = make_dispatch(true, true);
    assert_eq!(read(&ok_words, &[], &ok_table), Ok(()));

    // Jumping to a framed table entry without pushing a record is refused.
    let (no_push_words, no_push_table) = make_dispatch(true, false);
    assert_eq!(read(&no_push_words, &[], &no_push_table).map_err(|(_, w)| w), Err(Why::Record));

    // Omitting the bit-0 test when the table contains a framed entry is refused.
    let (no_test_words, no_test_table) = make_dispatch(false, true);
    assert_eq!(read(&no_test_words, &[], &no_test_table).map_err(|(_, w)| w), Err(Why::Indirect));

    // Conflicting table entries (same target with bit 0 = 0 and bit 0 = 1) are refused.
    let (words, mut conflict_table) = make_dispatch(true, true);
    let len = words.len() as i32;
    let unframed_at = 10_i32;
    conflict_table[2] = (((unframed_at - (len + 2)) * 4) as u32) | 1;
    assert_eq!(read(&words, &[], &conflict_table).map_err(|(_, w)| w), Err(Why::Record));
}

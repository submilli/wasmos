//! The ways to what is not the code's own: a helper through the frame, and the code of
//! another module through the code directory. Each piece right but for one thing.
#![allow(clippy::panic, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use wasmos_aarch64::encode::asm;

use super::tests::{header, read, read_all, why, FIRST, T0, T1};
use super::Why;
use crate::native::{header, slot, FUNC_REF_CODE};

fn slot_load(rt: u8, slot: u8) -> u32 {
    asm::ldur(rt, 29, slot::offset(slot))
}

/// A call of the helper whose stub is `offset` bytes from the first.
fn helper(offset: u16) -> [u32; 3] {
    [slot_load(T1, slot::HELPERS), asm::add_imm(T1, T1, offset, false), asm::blr(T1)]
}

/// A jump or call to the code of another module at the address in `t0`, entering it at
/// `way`, and the place both tests go when there is none, which falls back cleanly for the
/// current record state.
fn far(way: u32) -> Vec<u32> {
    far_with(way, &[])
}

/// The same with `strip` between the slot's read and the test of what it holds, where
/// a table of the engine this code was once built for had a bit to take off.
fn far_with(way: u32, strip: &[u32]) -> Vec<u32> {
    let extra = strip.len() as i32;
    let framed = way != header::JUMP;
    let is_call = way == header::CALL;
    let mut words = Vec::new();
    if framed {
        words.push(asm::stp(asm::Index::Pre, 30, 3, asm::SP, -16));
    }
    words.extend([
        asm::stur(T0, 29, slot::offset(slot::ARG)),
        slot_load(T1, slot::CODE_DIRECTORY_LAST),
        asm::sub_shift(T1, T1, T0, 1, 16),
        asm::tbz(true, T1, 63, extra + if is_call { 12 } else { 10 }),
        asm::bic_shift(T1, T0, T1, 2, 63),
        asm::lsr(T1, T1, 16),
        slot_load(T0, slot::CODE_DIRECTORY),
        asm::ldr_index(T1, T0, T1),
        slot_load(T0, slot::ARG),
    ]);
    words.extend(strip);
    words.extend([
        asm::cbz(false, true, T1, if is_call { 6 } else { 4 }),
        asm::ldr(T1, T1, u16::from(FUNC_REF_CODE)),
        asm::add_imm(T1, T1, way as u16, false),
        if is_call { asm::blr(T1) } else { asm::br(T1) },
    ]);
    if is_call {
        words.push(asm::ldp(asm::Index::Post, 30, T1, asm::SP, 16));
        words.push(asm::RET);
    }
    if framed {
        words.extend(helper(0));
        words.push(asm::ldp(asm::Index::Post, 30, T1, asm::SP, 16));
        words.push(asm::RET);
    } else {
        words.extend(helper(0).iter().take(2));
        words.push(asm::br(T1));
    }
    words
}

#[test]
fn a_helper_is_called_through_the_stubs_the_frame_names() {
    let mut call = vec![asm::stp(asm::Index::Pre, 30, asm::ZR, asm::SP, -16)];
    call.extend(helper(0));
    call.push(asm::ldp(asm::Index::Post, 30, T1, asm::SP, 16));
    call.push(asm::RET);
    assert_eq!(why(&call, &[]), None);
    // Calling a helper with `blr` without a record on the host stack is refused.
    let mut unframed_call = helper(0).to_vec();
    unframed_call.push(asm::RET);
    assert_eq!(why(&unframed_call, &[]), Some(Why::Record));
    let last = (header::STUBS as u16 - 1) * 4;
    assert_eq!(why(&[helper(last)[0], helper(last)[1], asm::br(T1)], &[]), None);
    // Tail-calling a helper while holding a record leaks it.
    assert_eq!(why(&[asm::stp(asm::Index::Pre, 30, asm::ZR, asm::SP, -16), helper(last)[0], helper(last)[1], asm::br(T1)], &[]), Some(Why::Record));
    // Past the stubs, into the middle of one, or through another register.
    assert_eq!(why(&[helper(last + 4)[0], helper(last + 4)[1], asm::br(T1)], &[]), Some(Why::Frame));
    assert_eq!(why(&[helper(2)[0], helper(2)[1], asm::br(T1)], &[]), Some(Why::Frame));
    assert_eq!(why(&[slot_load(T1, slot::HELPERS), asm::add_imm(T0, T1, 0, false), asm::br(T0)], &[]), Some(Why::Frame));
    // Read as anything else.
    assert_eq!(why(&[slot_load(T0, slot::HELPERS), asm::RET], &[]), Some(Why::Frame));
    assert_eq!(why(&[slot_load(T1, slot::CODE_DIRECTORY), asm::RET], &[]), Some(Why::Frame));
    // Written by the code anywhere but where it is entered.
    let written = [asm::adr(T1, header::HELPERS as i32 - FIRST as i32 * 4), asm::stur(T1, 29, slot::offset(slot::HELPERS)), asm::RET];
    assert_eq!(why(&written, &[]), Some(Why::Frame));
    for slot in [slot::HELPERS, slot::CODE_DIRECTORY, slot::CODE_DIRECTORY_LAST] {
        assert_eq!(why(&[asm::stur(T0, 29, slot::offset(slot)), asm::RET], &[]), Some(Why::Frame));
    }
}

#[test]
fn the_code_is_entered_where_the_frame_is_told_its_helpers() {
    let mut code = header();
    code.push(asm::RET);
    assert_eq!(read_all(&code, Vec::new(), &[]), Ok(()));
    // Other stubs, or another slot.
    let entry = header::WORDS as usize + 2;
    let mut other = code.clone();
    other[entry] = asm::adr(T1, header::HELPERS as i32 - entry as i32 * 4 + 4);
    assert_eq!(read_all(&other, Vec::new(), &[]), Err((0, Why::Header)));
    let mut slot = code.clone();
    slot[entry + 1] = asm::stur(T1, 29, slot::offset(slot::ARG));
    assert_eq!(read_all(&slot, Vec::new(), &[]), Err((0, Why::Header)));
    // Entered somewhere else.
    let mut elsewhere = code.clone();
    elsewhere[0] = asm::b(entry as i32 + 2);
    assert_eq!(read_all(&elsewhere, Vec::new(), &[]), Err((0, Why::Header)));
    // Shorter than a header.
    assert_eq!(read_all(&[asm::RET], Vec::new(), &[]), Err((0, Why::Header)));
}

#[test]
fn another_modules_code_is_reached_through_the_directory_only() {
    for way in [header::JUMP, header::FRAMED_JUMP, header::CALL] {
        assert_eq!(read(&far(way), &[], &[]), Ok(()), "{way}");
    }
    let refused = |at: usize, word: u32| {
        let mut words = far(header::JUMP);
        words[at] = word;
        read(&words, &[], &[])
    };
    // Into the header's first word, or a helper's stub.
    assert_eq!(refused(11, asm::add_imm(T1, T1, 0, false)), Err((1, Why::Indirect)));
    assert_eq!(refused(11, asm::add_imm(T1, T1, header::HELPERS as u16, false)), Err((1, Why::Indirect)));
    // The index not cut to the directory, or cut with the flags.
    assert_eq!(refused(4, asm::add_imm(T1, T0, 0, false)), Err((1, Why::Indirect)));
    assert_eq!(refused(4, asm::bic_shift(T1, T0, T1, 1, 63)), Err((1, Why::Indirect)));
    // Not the last of its slots, another table, a slot of another size.
    assert_eq!(refused(1, slot_load(T1, slot::CODE_DIRECTORY)), Err((1, Why::Frame)));
    assert_eq!(refused(6, slot_load(T0, slot::HELPERS)), Err((1, Why::Indirect)));
    assert_eq!(refused(2, asm::sub_shift(T1, T1, T0, 1, 12)), Err((1, Why::Indirect)));
    // The other fields of a function's record (its context, its type), or a slot that
    // holds none read as if it held one.
    assert_eq!(FUNC_REF_CODE, 0);
    assert_eq!(refused(10, asm::ldr(T1, T1, 8)), Err((1, Why::Indirect)));
    assert_eq!(refused(10, asm::ldr(T1, T1, 16)), Err((1, Why::Indirect)));
    assert_eq!(refused(9, asm::add_imm(T1, T1, 0, false)), Err((1, Why::Indirect)));
    // One of the tests goes elsewhere.
    assert_eq!(refused(9, asm::cbz(false, true, T1, 3)), Err((1, Why::Indirect)));
    // A slot holds the address of a record or nothing, with no bit to take off first: what
    // took one off would make an address the engine never gave.
    for way in [header::JUMP, header::FRAMED_JUMP, header::CALL] {
        let at = if way == header::JUMP { 1 } else { 2 };
        for strip in [asm::and_imm(T1, T1, !1).unwrap_or(asm::UDF), asm::sub_imm(T1, T1, 1, false)] {
            assert_eq!(read(&far_with(way, &[strip]), &[], &[]), Err((at, Why::Indirect)), "{way}");
        }
    }
    // With the stack pointer moved.
    let mut drifted = vec![asm::add_imm(OWNED_STACK, OWNED_STACK, 16, false)];
    drifted.extend(far(header::JUMP));
    assert_eq!(read(&drifted, &[], &[]), Err((2, Why::Indirect)));
}

const OWNED_STACK: u8 = super::tests::STACK;

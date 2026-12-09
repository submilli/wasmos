// A failed step in a test should stop it with a message.
#![allow(clippy::panic, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use super::*;

const BASE: u64 = 0x0100_0000;
const RET: u32 = 0x0000_8067;
const ECALL: u32 = 0x0000_0073;

fn addi(rd: u32, rs1: u32, imm: i32) -> u32 {
    (imm as u32 & 0xfff) << 20 | rs1 << 15 | rd << 7 | 0x13
}

/// `bne rs1, x0, offset`.
fn bnez(rs1: u32, offset: i32) -> u32 {
    let o = offset as u32;
    (o >> 12 & 1) << 31 | (o >> 5 & 0x3f) << 25 | rs1 << 15 | 1 << 12 | (o >> 1 & 0xf) << 8 | (o >> 11 & 1) << 7 | 0x63
}

/// `jal rd, offset`.
fn jal(rd: u32, offset: i32) -> u32 {
    let o = offset as u32;
    (o >> 20 & 1) << 31 | (o >> 1 & 0x3ff) << 21 | (o >> 11 & 1) << 20 | (o >> 12 & 0xff) << 12 | rd << 7 | 0x6f
}

/// The region found from `head` in `words`, which are at [`BASE`] and all the code there is.
fn found(words: &[u32], head: u64, max_insts: usize) -> Option<Region> {
    let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    discover(head, max_insts, &mut |addr, buf| {
        let Some(at) = addr.checked_sub(BASE).and_then(|at| usize::try_from(at).ok()) else { return false };
        match bytes.get(at..at + buf.len()) {
            Some(src) => {
                buf.copy_from_slice(src);
                true
            }
            None => false,
        }
    })
}

#[test]
fn a_loop_is_one_region_with_its_header_marked() {
    let region = found(&[addi(10, 10, -1), bnez(10, -4), RET], BASE, 256).unwrap_or_else(|| panic!("no region"));
    assert_eq!((region.head, region.insts), (BASE, 3));
    assert_eq!(region.entries, [BASE]);
    assert_eq!(region.spans, [(BASE, BASE + 12)]);
    let headers: Vec<u64> = region.blocks.iter().filter(|block| block.loop_header).map(|block| block.start).collect();
    assert_eq!(headers, [BASE]);
}

#[test]
fn a_call_is_not_followed_and_where_it_returns_to_is_an_entry() {
    // g at BASE; f at BASE + 8 calls it and returns.
    let words = [addi(10, 10, 1), RET, jal(1, -8), addi(10, 10, 2), RET];
    let region = found(&words, BASE + 8, 256).unwrap_or_else(|| panic!("no region"));
    assert_eq!(region.entries, [BASE + 8, BASE + 12]);
    assert_eq!(region.spans, [(BASE + 8, BASE + 20)], "g is a region of its own");
    assert_eq!(region.insts, 3);
    // The call is a jump that writes the link register, out of the region.
    assert!(matches!(region.blocks[0].term, Term::Jump { target: BASE, link: 1 }));
}

#[test]
fn a_region_ends_before_an_instruction_it_cannot_contain() {
    let region = found(&[addi(10, 0, 1), ECALL, RET], BASE, 256).unwrap_or_else(|| panic!("no region"));
    assert_eq!((region.insts, region.spans.as_slice()), (1, &[(BASE, BASE + 4)][..]));
    assert!(matches!(region.blocks[0].term, Term::Fall { next } if next == BASE + 4));
    assert!(found(&[ECALL, RET], BASE, 256).is_none(), "nothing to translate at the head");
    assert!(found(&[RET], BASE + 4, 256).is_none(), "no code at the head");
}

#[test]
fn a_region_has_no_more_instructions_than_it_may() {
    let words: Vec<u32> = (0..100).map(|_| addi(10, 10, 1)).chain([RET]).collect();
    let region = found(&words, BASE, 16).unwrap_or_else(|| panic!("no region"));
    assert_eq!((region.insts, region.spans.as_slice()), (16, &[(BASE, BASE + 64)][..]));
}

#[test]
fn both_sides_of_a_branch_are_in_the_region_nearest_first() {
    // if (a0) { a0 += 1 } a0 += 2; return
    let words = [bnez(10, 8), jal(0, 8), addi(10, 10, 1), addi(10, 10, 2), RET];
    let region = found(&words, BASE, 256).unwrap_or_else(|| panic!("no region"));
    assert_eq!(region.insts, 5);
    let starts: Vec<u64> = region.blocks.iter().map(|block| block.start).collect();
    assert_eq!(starts, [BASE, BASE + 4, BASE + 8, BASE + 12]);
}

#[test]
fn the_linkage_module_and_a_region_envelope_are_modules() {
    assert!(linkage(1 << 14).starts_with(b"\0asm"));
    assert_eq!((slot(BASE, 16), slot(BASE + 2, 16), slot(BASE + 32, 16)), (0, 1, 0));
    let region = found(&[RET], BASE, 256).unwrap_or_else(|| panic!("no region"));
    let target = Target { hart: wasmos_rv64::Cpu::LAYOUT, code_base: BASE, shared_memory: false, table_slots: 16 };
    assert!(translate(region, target).envelope.starts_with(b"\0asm"));
}

#[test]
fn an_auipc_jalr_callout_below_dyn_base_is_not_folded_to_an_even_code_jump() {
    // `auipc t0, -0x1000` at BASE (0x0100_0000) -> 0, then `jalr ra, 3(t0)` -> odd Wasm table
    // index 3 (< DYN_BASE). Must remain `Term::Call { target: None }`, not `Term::Jump { target: 2 }`.
    let auipc_t0 = ((-0x1000_i32 as u32) << 12) | (5 << 7) | 0x17;
    let jalr_ra_3_t0 = (3_u32 << 20) | (5 << 15) | (1 << 7) | 0x67;
    let region = found(&[auipc_t0, jalr_ra_3_t0, RET], BASE, 256).unwrap_or_else(|| panic!("no region"));
    assert!(matches!(region.blocks[0].term, Term::Call { target: None, ret } if ret == BASE + 8));
}

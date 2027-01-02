// A failed step in a test should stop it with a message.
#![allow(clippy::panic, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use super::*;

const BASE: u64 = 0x0100_0000;
const RET: u32 = 0xd65f_03c0;
const SVC: u32 = 0xd400_0001;
/// `blr x1`.
const BLR: u32 = 0xd63f_0020;
/// `br x1`.
const BR: u32 = 0xd61f_0020;
/// `ic ivau, x0`.
const IC_IVAU: u32 = 0xd50b_7520;
/// `ldxr x1, [x0]`.
const LDXR: u32 = 0xc85f_7c01;
/// `frecpe v0.4s, v1.4s`: reciprocal estimate, on the executor.
const FRECPE: u32 = 0x4ea1_d820;

/// `add x<rd>, x<rn>, #imm`.
fn addi(rd: u32, rn: u32, imm: u32) -> u32 {
    0x9100_0000 | (imm & 0xfff) << 10 | rn << 5 | rd
}

/// `cbnz x<rt>, offset`.
fn cbnz(rt: u32, offset: i32) -> u32 {
    0xb500_0000 | ((offset / 4) as u32 & 0x7_ffff) << 5 | rt
}

/// `b offset`.
fn b(offset: i32) -> u32 {
    0x1400_0000 | ((offset / 4) as u32 & 0x03ff_ffff)
}

/// `bl offset`.
fn bl(offset: i32) -> u32 {
    0x9400_0000 | ((offset / 4) as u32 & 0x03ff_ffff)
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

fn region(words: &[u32], head: u64) -> Region {
    found(words, head, 256).unwrap_or_else(|| panic!("no region at {head:#x}"))
}

#[test]
fn a_loop_is_one_region_with_its_header_marked() {
    let region = region(&[addi(1, 1, 1), cbnz(0, -4), RET], BASE);
    assert_eq!((region.head, region.insts), (BASE, 3));
    assert_eq!(region.entries, [BASE]);
    assert_eq!(region.spans, [(BASE, BASE + 12)]);
    assert_eq!(region.pcs, [BASE, BASE + 4, BASE + 8]);
    let headers: Vec<u64> = region.blocks.iter().filter(|block| block.loop_header).map(|block| block.start).collect();
    assert_eq!(headers, [BASE]);
    assert_eq!((region.local_call, region.local_returns.as_slice()), (None, &[][..]));
}

#[test]
fn a_call_is_not_followed_and_where_it_returns_to_is_an_entry() {
    // g at BASE; f at BASE + 8 calls it and returns.
    let words = [addi(0, 0, 1), RET, bl(-8), addi(0, 0, 2), RET];
    let region = region(&words, BASE + 8);
    assert_eq!(region.entries, [BASE + 8, BASE + 12]);
    assert_eq!(region.spans, [(BASE + 8, BASE + 20)], "g is a region of its own");
    assert_eq!(region.insts, 3);
    // The call is a jump out of the region, which also writes the link register.
    assert!(matches!(region.blocks[0].term, Term::Jump { target: BASE }));
    // With one call site, a `ret` in the region tests for its return address and a `blr`
    // for the region's own head.
    assert_eq!((region.local_call, region.local_returns.as_slice()), (Some(BASE + 8), &[BASE + 12][..]));
}

#[test]
fn a_call_through_a_register_leaves_with_where_it_returns_to_as_an_entry() {
    let region = region(&[BLR, addi(0, 0, 1), RET], BASE);
    assert!(matches!(region.blocks[0].term, Term::Call { target: None, ret } if ret == BASE + 4));
    assert_eq!(region.entries, [BASE, BASE + 4]);
    let jump = self::region(&[addi(0, 0, 1), BR, RET], BASE);
    assert!(matches!(jump.blocks[0].term, Term::IndirectJump));
    assert_eq!((jump.insts, jump.entries.as_slice()), (2, &[BASE][..]), "what follows a `br` is not reached");
}

#[test]
fn a_region_ends_before_an_instruction_it_cannot_contain() {
    for stop in [SVC, IC_IVAU, LDXR, FRECPE, 0] {
        let region = region(&[addi(0, 31, 1), stop, RET], BASE);
        assert_eq!((region.insts, region.spans.as_slice()), (1, &[(BASE, BASE + 4)][..]), "{stop:#010x}");
        assert!(matches!(region.blocks[0].term, Term::Fall { next } if next == BASE + 4), "{stop:#010x}");
        assert!(found(&[stop, RET], BASE, 256).is_none(), "{stop:#010x}: nothing to translate at the head");
    }
    assert!(found(&[RET], BASE + 4, 256).is_none(), "no code at the head");
    assert!(found(&[RET, RET], BASE + 2, 256).is_none(), "no instruction starts between two");
}

#[test]
fn what_translated_code_runs_on_the_executor_is_not_in_a_region() {
    // `fcvtas x0, d1`, `scvtf d0, x1, #4` and `fcvt h0, d1` have no lowering of their own.
    for word in [0x9e64_0020_u32, 0x9e42_f020, 0x1e63_c020] {
        let inst = decode::decode_word(word);
        assert!(lower::on_executor(&inst), "{word:#010x} is {:?}", inst.op);
        assert!(found(&[word, RET], BASE, 256).is_none(), "{word:#010x} is {:?}", inst.op);
    }
    // `fcvtzs x0, d1` and `scvtf d0, x1` do.
    for word in [0x9e78_0020_u32, 0x9e62_0020] {
        assert_eq!(region(&[word, RET], BASE).insts, 2, "{word:#010x}");
    }
}

#[test]
fn advanced_simd_that_is_compiled_is_in_a_region() {
    // `ld1 {v0.16b}, [x0]`, `ld2 {v0.16b, v1.16b}, [x0]`, `ld3 {v0.4s, v1.4s, v2.4s}, [x0]`,
    // `st2 {v0.4s, v1.4s}, [x0]`, `ld4 {v0.b, v1.b, v2.b, v3.b}[0], [x0]`,
    // `add v0.4s, v1.4s, v2.4s`, `cmeq v0.16b, v1.16b, v2.16b`, `umov x0, v1.d[0]`,
    // `tbl v0.16b, {v1.16b}, v2.16b`, `fadd v0.4s, v1.4s, v2.4s`,
    // `sqadd v0.4s, v1.4s, v2.4s`, `ushl v0.4s, v1.4s, v2.4s`, `mul v0.16b, v1.16b, v2.16b`,
    // `uaddlp v0.8h, v1.16b`, `clz v0.16b, v1.16b`, `rbit v0.16b, v1.16b`,
    // `sqxtn v0.8b, v1.8h`, `crc32x w0, w1, x2`, `crc32cx w0, w1, x2`.
    for word in [
        0x4c40_7000_u32,
        0x4c40_8000,
        0x4c40_4800,
        0x4c00_8800,
        0x0d60_2000,
        0x4ea2_8420,
        0x6e22_8c20,
        0x4e08_3c20,
        0x4e02_0020,
        0x4e22_d420,
        0x4ea2_0c20,
        0x6ea2_4420,
        0x4e22_9c20,
        0x6e20_2820,
        0x6e20_4820,
        0x6e60_5820,
        0x0e21_4820,
        0x9ac2_4c20,
        0x9ac2_5c20,
    ] {
        let inst = decode::decode_word(word);
        assert!(!lower::on_executor(&inst), "{word:#010x} is {:?}", inst.op);
        assert_eq!(region(&[word, RET], BASE).insts, 2, "{word:#010x}");
    }
    // `frecpe v0.4s, v1.4s` is not in Cranelift regions, but is in arm64 own-code regions.
    let frecpe = decode::decode_word(FRECPE);
    assert!(lower::on_executor(&frecpe));
    assert!(!translates(&frecpe));
    assert!(translates_native(&frecpe));
    let bytes: Vec<u8> = [FRECPE, RET].iter().flat_map(|w| w.to_le_bytes()).collect();
    let native_region = discover_with(BASE, 256, true, &mut |addr, buf| {
        let Some(at) = addr.checked_sub(BASE).and_then(|at| usize::try_from(at).ok()) else { return false };
        match bytes.get(at..at + buf.len()) {
            Some(src) => {
                buf.copy_from_slice(src);
                true
            }
            None => false,
        }
    })
    .unwrap_or_else(|| panic!("native region should accept frecpe"));
    assert_eq!(native_region.insts, 2);
    assert!(native_region.native_only);

    // Without Armv8.1 LSE, `discover_native` stops before an LSE atomic while keeping earlier SIMD.
    let ldadd = decode::decode_word(0xf821_0002);
    assert!(translates(&ldadd));
    assert!(translates_native_with(&ldadd, true));
    assert!(!translates_native_with(&ldadd, false));
    let mixed: Vec<u8> = [FRECPE, 0xf821_0002, RET].iter().flat_map(|w| w.to_le_bytes()).collect();
    let no_lse_region = discover_native(BASE, 256, false, &mut |addr, buf| {
        let Some(at) = addr.checked_sub(BASE).and_then(|at| usize::try_from(at).ok()) else { return false };
        match mixed.get(at..at + buf.len()) {
            Some(src) => {
                buf.copy_from_slice(src);
                true
            }
            None => false,
        }
    })
    .unwrap_or_else(|| panic!("native region without LSE should still discover frecpe"));
    assert_eq!(no_lse_region.insts, 1);
    assert!(no_lse_region.native_only);
}

#[test]
fn a_region_has_no_more_instructions_than_it_may() {
    let words: Vec<u32> = (0..100).map(|_| addi(0, 0, 1)).chain([RET]).collect();
    let region = found(&words, BASE, 16).unwrap_or_else(|| panic!("no region"));
    assert_eq!((region.insts, region.spans.as_slice()), (16, &[(BASE, BASE + 64)][..]));
}

#[test]
fn both_sides_of_a_branch_are_in_the_region_nearest_first() {
    // if (x0) { x0 += 1 } x0 += 2; return
    let words = [cbnz(0, 8), b(8), addi(0, 0, 1), addi(0, 0, 2), RET];
    let region = region(&words, BASE);
    assert_eq!(region.insts, 5);
    let starts: Vec<u64> = region.blocks.iter().map(|block| block.start).collect();
    assert_eq!(starts, [BASE, BASE + 4, BASE + 8, BASE + 12]);
    assert!(region.blocks.iter().all(|block| !block.loop_header), "no edge goes back");
}

#[test]
fn code_in_two_places_is_two_spans_of_one_region() {
    // A jump over an instruction that never runs.
    let region = region(&[b(8), SVC, addi(0, 0, 1), RET], BASE);
    assert_eq!(region.spans, [(BASE, BASE + 4), (BASE + 8, BASE + 16)]);
    assert_eq!(region.pcs, [BASE, BASE + 8, BASE + 12]);
}

#[test]
fn the_linkage_module_and_a_region_are_modules() {
    assert!(linkage(1 << 14).validate().is_ok());
    assert_eq!((slot(BASE, 16), slot(BASE + 4, 16), slot(BASE + 64, 16)), (0, 1, 0));
    let target = Target { hart: wasmos_aarch64::Cpu::LAYOUT, table_slots: 16 };
    let desc = translate(region(&[RET], BASE), target).desc;
    assert!(desc.validate().is_ok());
    assert_eq!((desc.imported_memories, desc.imported_tables, desc.defined_funcs()), (1, 1, 1));
}

//! Which register is kept as an address of the host's ([`base_register`]).

use wasmos_aarch64::decode::decode_word;

use super::{base_register, weigh};
use crate::program::{Block, Term};

/// `ldr x1, [x<base>, #8]`.
const fn read_through(base: u32) -> u32 {
    0xf940_0401 | (base << 5)
}

/// `ldr x28, [x0]`, `ldp x28, x27, [x0]`, `mov x28, x0`, `adrp x28, .`, `add x28, x28, #8`,
/// `ldr x28, [x28, #48]`, `ldr x0, [x28], #8`.
const ADDRESSES: [u32; 7] =
    [0xf940_001c, 0xa940_6c1c, 0xaa00_03fc, 0x9000_001c, 0x9100_239c, 0xf940_1b9c, 0xf840_8780];
/// `mov x25, #-1`.
const MINUS_ONE: u32 = 0x9280_0019;

/// The register a program of one function of these instructions has as its base.
fn base_of(words: impl IntoIterator<Item = u32>) -> Option<u8> {
    let insts = words.into_iter().zip((0x1000_u64..).step_by(4)).map(|(word, pc)| (pc, decode_word(word))).collect();
    let block = Block { start: 0x1000, insts, term: Term::Fall { next: 0x1000 }, loop_header: false };
    base_register(&[weigh(&[block])])
}

fn reads(base: u32, count: usize) -> impl Iterator<Item = u32> {
    std::iter::repeat_n(read_through(base), count)
}

#[test]
fn a_register_only_addresses_are_written_to_is_the_base() {
    assert_eq!(base_of(reads(28, 600).chain(ADDRESSES)), Some(28));
    // Not with too few accesses through it, or too many other uses.
    assert_eq!(base_of(reads(28, 400).chain(ADDRESSES)), None);
    assert_eq!(base_of(reads(28, 600).chain(std::iter::repeat_n(0xaa00_03fc, 80))), None);
}

#[test]
fn a_register_a_number_is_written_to_is_never_the_base() {
    // One instruction is enough, however many accesses go through the register.
    assert_eq!(base_of(reads(25, 5000).chain([MINUS_ONE])), None);
    // And the one that holds addresses only is taken instead, with fewer accesses.
    assert_eq!(base_of(reads(25, 5000).chain([MINUS_ONE]).chain(reads(28, 600)).chain(ADDRESSES)), Some(28));
    // Each of these writes a number to `x25`: `eor x25, x25, x1`, `ldr w25, [x0]`,
    // `ldrsw x25, [x0]`, `add x25, x25, x1`, `ldpsw x25, x26, [x0]`, `orr x25, x1, x0`.
    for number in [0xca01_0339_u32, 0xb940_0019, 0xb980_0019, 0x8b01_0339, 0x6940_6819, 0xaa00_0039] {
        assert_eq!(base_of(reads(25, 600).chain([number])), None, "{number:#x}");
    }
}

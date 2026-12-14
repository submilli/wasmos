//! Holds the decoder to what a real processor refuses.
//!
//! `tests/vectors/simd_refused.a64w` is a list of words from the encoding groups of Advanced
//! SIMD and scalar floating point that raised `SIGILL` on an AArch64 processor
//! (`tests/native/legality.py` draws and runs them). None of them is an instruction here
//! either: the SIMD unit says so itself, and so does the decoder that asks it. The other
//! direction, that what the processor executes and the decoder refuses is an extension left
//! out on purpose, needs a disassembler and is checked when the list is made.

#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::PathBuf;

use wasmos_aarch64::decode::{decode_word, Op};
use wasmos_aarch64::simd;

#[test]
fn what_the_processor_refuses_is_illegal() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/simd_refused.a64w");
    let bytes = fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let (words, rest) = bytes.as_chunks::<4>();
    assert!(!words.is_empty() && rest.is_empty(), "not a list of words");
    let accepted: Vec<String> = words
        .iter()
        .map(|word| u32::from_le_bytes(*word))
        .filter(|word| simd::operands(*word).is_some() || decode_word(*word).op != Op::Illegal)
        .map(|word| format!("{word:08x}"))
        .collect();
    assert!(accepted.is_empty(), "{} refused words are accepted: {}", accepted.len(), accepted.join(" "));
}

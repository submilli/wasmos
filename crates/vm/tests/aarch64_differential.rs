//! Translated AArch64 code against an AArch64 processor (`docs/arch.md` §8.15).
//!
//! `crates/aarch64/tests/vectors/` holds instruction words that ran once on a processor from
//! a seeded state, and what each changed there. The executor replays all of them in its own
//! crate. Here the same words are put into an executable, translated by `wasmos-aarch64-aot`
//! and run in an `Os`, and the state each leaves is compared with the processor's. So the
//! executor, the translator and the hardware are held to one answer, on every host. The code
//! is compiled code on every host: `aarch64_native.rs` runs the vectors as the other kind.

#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

mod aarch64_diff;

use aarch64_diff::cases::{cases, difference};
use aarch64_diff::run::{compare, compiled, host_and_runtime, run_translated};

const HOW: &str = "in translated code";

/// One vector in sixteen: every template of every suite is in it several times over.
#[test]
fn translated_code_matches_the_processor() {
    compiled();
    let cases = cases(16, 0);
    assert!(cases.len() > 8000, "{} vectors", cases.len());
    compare(&cases, HOW);
}

/// A changed result is seen: the harness compares what the program wrote.
#[test]
fn a_one_bit_difference_is_reported() {
    compiled();
    let mut cases = cases(4096, 7);
    assert!(cases.len() > 16, "{} vectors", cases.len());
    let (host, runtime) = host_and_runtime();
    let got = run_translated(&host, &runtime, &cases);
    for (case, got) in cases.iter().zip(&got) {
        assert_eq!(difference(got, &case.want), None, "{} #{}", case.file, case.index);
    }
    cases[3].want.v[9] ^= 1 << 77;
    assert!(difference(&got[3], &cases[3].want).is_some_and(|what| what.starts_with("v9 ")));
}

/// Every vector. `A64_DIFF_PART=n/m` runs the `n`th of `m` parts.
#[test]
#[ignore = "about 170,000 vectors; run in release (CI `aarch64-vectors` job)"]
fn every_vector_matches_the_processor_in_translated_code() {
    compiled();
    let all = cases(1, 0);
    let (part, parts) = std::env::var("A64_DIFF_PART")
        .ok()
        .and_then(|value| value.split_once('/').and_then(|(n, m)| Some((n.parse::<usize>().ok()?, m.parse::<usize>().ok()?))))
        .unwrap_or((0, 1));
    assert!(part < parts, "A64_DIFF_PART={part}/{parts}");
    let len = all.len().div_ceil(parts);
    compare(all.chunks(len).nth(part).unwrap_or_default(), HOW);
}

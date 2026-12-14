//! Translated AArch64 code against an AArch64 processor (`docs/arch.md` §8.15).
//!
//! `crates/aarch64/tests/vectors/` holds instruction words that ran once on a processor from
//! a seeded state, and what each changed there. The executor replays all of them in its own
//! crate. Here the same words are put into an executable, translated by `wasmos-aarch64-aot`
//! and run in an `Os`, and the state each leaves is compared with the processor's. So the
//! executor, the translator and the hardware are held to one answer, on every host.

#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

mod aarch64_diff;

use std::sync::Arc;

use aarch64_diff::cases::{Case, Differences, cases, difference};
use aarch64_diff::image::{executable, state_of, BLOCK, PAGE, WINDOW_AT};
use aarch64_diff::stategen::{State, WINDOW};
use wasmos_kernel::vfs::BaseImage;
use wasmos_vm::{Host, HostConfig, OsConfig};

/// Tests in one executable.
const BATCH: usize = 2048;

/// Runs the cases as one translated program and returns the state each left.
fn run_translated(host: &Arc<Host>, runtime: &tokio::runtime::Runtime, cases: &[Case]) -> Vec<State> {
    let tests: Vec<(State, Vec<u32>)> = cases.iter().map(|case| (case.start.clone(), case.words.clone())).collect();
    let mut rootfs = BaseImage::new();
    rootfs.insert_file("/bin/diff", 0o755, Arc::<[u8]>::from(executable(&tests)));
    let config = OsConfig { rootfs, argv: vec!["/bin/diff".to_string()], memory_max: 256 << 20, ..OsConfig::default() };
    let out = runtime
        .block_on(async { host.create_os(config)?.run().await })
        .unwrap_or_else(|e| panic!("translated run failed: {e:?}"));
    assert!(out.stderr.is_empty(), "stderr:\n{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.exit_code, 0, "the batch from {} #{} on", cases[0].file, cases[0].index);
    assert_eq!(out.stdout.len(), cases.len() * BLOCK + PAGE, "bytes written");
    let (blocks, page) = out.stdout.split_at(cases.len() * BLOCK);
    // No test may write test memory outside the window.
    for (at, byte) in page.iter().enumerate() {
        assert!(*byte == 0 || (WINDOW_AT..WINDOW_AT + WINDOW).contains(&at), "the page has {byte:#x} at +{at:#x}");
    }
    blocks.chunks(BLOCK).zip(cases).map(|(block, case)| state_of(block, &case.start)).collect()
}

fn host_and_runtime() -> (Arc<Host>, tokio::runtime::Runtime) {
    let host = Arc::new(Host::new(HostConfig::default()).unwrap_or_else(|e| panic!("create Host: {e:?}")));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap_or_else(|e| panic!("create runtime: {e}"));
    (host, runtime)
}

/// Runs every case and reports the ones that differ, by file and operation.
fn compare(cases: &[Case]) {
    let (host, runtime) = host_and_runtime();
    let mut differences = Differences::default();
    for batch in cases.chunks(BATCH) {
        differences.add(batch, &run_translated(&host, &runtime, batch));
    }
    differences.assert_none("in translated code");
}

/// One vector in sixteen: every template of every suite is in it several times over.
#[test]
fn translated_code_matches_the_processor() {
    let cases = cases(16, 0);
    assert!(cases.len() > 8000, "{} vectors", cases.len());
    compare(&cases);
}

/// A changed result is seen: the harness compares what the program wrote.
#[test]
fn a_one_bit_difference_is_reported() {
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
    let all = cases(1, 0);
    let (part, parts) = std::env::var("A64_DIFF_PART")
        .ok()
        .and_then(|value| value.split_once('/').and_then(|(n, m)| Some((n.parse::<usize>().ok()?, m.parse::<usize>().ok()?))))
        .unwrap_or((0, 1));
    assert!(part < parts, "A64_DIFF_PART={part}/{parts}");
    let len = all.len().div_ceil(parts);
    compare(all.chunks(len).nth(part).unwrap_or_default());
}

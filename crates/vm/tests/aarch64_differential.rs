//! Translated AArch64 code against an AArch64 processor (`docs/arch.md` §8.15).
//!
//! `crates/aarch64/tests/vectors/` holds instruction words that ran once on a processor from
//! a seeded state, and what each changed there. The executor replays all of them in its own
//! crate. Here the same words are put into an executable, translated by `wasmos-aarch64-aot`
//! and run in an `Os`, and the state each leaves is compared with the processor's. So the
//! executor, the translator and the hardware are held to one answer, on every host.

#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

mod aarch64_diff;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use aarch64_diff::format::{self, Override, Vector};
use aarch64_diff::image::{executable, state_of, BLOCK, PAGE, WINDOW_AT};
use aarch64_diff::stategen::{self, State, WINDOW};
use wasmos_kernel::vfs::BaseImage;
use wasmos_vm::{Host, HostConfig, OsConfig};

/// Tests in one executable.
const BATCH: usize = 2048;
/// Failures shown for each operation of each file.
const SHOWN: usize = 4;

struct Case {
    file: String,
    index: u32,
    words: Vec<u32>,
    start: State,
    /// What the processor left.
    want: State,
}

/// The state a vector starts from: its seed's, with the registers it sets itself. The
/// registers the runner keeps for itself are zero.
fn initial(base_seed: u64, vector: &Vector) -> State {
    let mut state = stategen::generate(base_seed.wrapping_add(u64::from(vector.index)));
    for reg in [16, 17, 18, 29, 30] {
        state.x[reg] = 0;
    }
    for (reg, value) in &vector.overrides {
        state.x[usize::from(*reg)] = match value {
            Override::Value(value) => *value,
            Override::Memory(offset) => {
                let at = usize::from(*offset);
                u64::from_le_bytes(state.memory[at..at + 8].try_into().unwrap_or_default())
            }
        };
    }
    for (reg, value) in &vector.v_overrides {
        state.v[usize::from(*reg)] = *value;
    }
    state
}

fn recorded(start: &State, vector: &Vector) -> State {
    let mut after = start.clone();
    for (reg, value) in &vector.x {
        after.x[usize::from(*reg)] = *value;
    }
    if let Some(nzcv) = vector.nzcv {
        after.nzcv = nzcv;
    }
    for (reg, value) in &vector.v {
        after.v[usize::from(*reg)] = *value;
    }
    for (offset, bytes) in &vector.memory {
        let at = usize::from(*offset);
        after.memory[at..at + bytes.len()].copy_from_slice(bytes);
    }
    after
}

/// One vector in `stride` of every file, from the `phase`th on.
fn cases(stride: usize, phase: usize) -> Vec<Case> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../aarch64/tests/vectors");
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
        .map(|entry| entry.unwrap_or_else(|e| panic!("{e}")).path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "a64v"))
        .collect();
    files.sort();
    assert!(files.len() >= 8, "vector files in {}: {files:?}", dir.display());
    let mut cases = Vec::new();
    for path in files {
        let name = path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
        let file = format::parse(&std::fs::read(&path).unwrap_or_else(|e| panic!("read {name}: {e}")));
        // A word the processor refused has no state to compare.
        let run = file.vectors.iter().filter(|vector| !vector.refused);
        for vector in run.skip(phase % stride).step_by(stride) {
            let start = initial(file.base_seed, vector);
            let want = recorded(&start, vector);
            cases.push(Case { file: name.clone(), index: vector.index, words: vector.words.clone(), start, want });
        }
    }
    cases
}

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

/// The first difference between two states, in words.
fn difference(got: &State, want: &State) -> Option<String> {
    for reg in 0..31 {
        if got.x[reg] != want.x[reg] {
            return Some(format!("x{reg} is {:#x}, hardware has {:#x}", got.x[reg], want.x[reg]));
        }
    }
    if got.nzcv != want.nzcv {
        return Some(format!("nzcv is {:04b}, hardware has {:04b}", got.nzcv, want.nzcv));
    }
    for reg in 0..32 {
        if got.v[reg] != want.v[reg] {
            return Some(format!("v{reg} is {:#034x}, hardware has {:#034x}", got.v[reg], want.v[reg]));
        }
    }
    (0..WINDOW).find(|at| got.memory[*at] != want.memory[*at]).map(|at| {
        let end = (at + 16).min(WINDOW);
        format!("memory at +{at} is {:02x?}, hardware has {:02x?}", &got.memory[at..end], &want.memory[at..end])
    })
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
    let mut failures: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    let mut failed = 0_usize;
    for batch in cases.chunks(BATCH) {
        for (case, got) in batch.iter().zip(run_translated(&host, &runtime, batch)) {
            let Some(what) = difference(&got, &case.want) else { continue };
            failed += 1;
            let ops: Vec<String> =
                case.words.iter().map(|word| format!("{:?}", wasmos_aarch64::decode::decode_word(*word).op)).collect();
            let words: Vec<String> = case.words.iter().map(|word| format!("{word:08x}")).collect();
            failures.entry((case.file.clone(), ops.join("+"))).or_default().push(format!("#{} [{}]: {what}", case.index, words.join(" ")));
        }
    }
    let mut report = String::new();
    for ((file, ops), list) in &failures {
        report += &format!("{file} {ops}: {} differ\n", list.len());
        for line in list.iter().take(SHOWN) {
            report += &format!("    {line}\n");
        }
    }
    assert!(failed == 0, "{failed} of {} vectors differ from hardware in translated code:\n{report}", cases.len());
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

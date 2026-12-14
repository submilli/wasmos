//! The cases as translated programs in an `Os`.

use std::sync::Arc;

use wasmos_kernel::vfs::BaseImage;
use wasmos_vm::{Host, HostConfig, OsConfig};

use wasmos_aarch64::decode::{decode_word, Op};

use super::cases::{difference, Case, Differences};
use super::image::{executable, state_of, BLOCK, PAGE, WINDOW_AT};
use super::stategen::{State, WINDOW};

/// Tests in one executable.
const BATCH: usize = 2048;
/// How often a vector whose exclusive store failed is run again.
const AGAIN: usize = 3;

/// Runs the cases as one translated program and returns the state each left.
pub fn run_translated(host: &Arc<Host>, runtime: &tokio::runtime::Runtime, cases: &[Case]) -> Vec<State> {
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

/// A host and a runtime to run cases on. What the cases run as is what the process was
/// told before this: compiled code (`compiled`), or what the host runs best.
pub fn host_and_runtime() -> (Arc<Host>, tokio::runtime::Runtime) {
    let host = Arc::new(Host::new(HostConfig::default()).unwrap_or_else(|e| panic!("create Host: {e:?}")));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap_or_else(|e| panic!("create runtime: {e}"));
    (host, runtime)
}

/// Runs every case and reports the ones that differ, by file and operation.
pub fn compare(cases: &[Case], how: &str) {
    let (host, runtime) = host_and_runtime();
    let mut differences = Differences::default();
    for batch in cases.chunks(BATCH) {
        differences.add(batch, &run_translated(&host, &runtime, batch));
    }
    differences.assert_none(how);
}

/// The same for code whose exclusive stores are the host processor's own (`docs/arch.md`
/// §8.17). There a store may fail for what is outside the program, an interrupt between
/// its load and it: a program tries again, and a vector, which runs once, shows it as a
/// difference. So a vector with an exclusive store that differs is run again. Code that is
/// wrong differs every time.
pub fn compare_on_the_processor(cases: &[Case], how: &str) {
    let (host, runtime) = host_and_runtime();
    let stores = |case: &Case| case.words.iter().any(|&word| matches!(decode_word(word).op, Op::Stxr | Op::Stxp));
    let mut differences = Differences::default();
    for batch in cases.chunks(BATCH) {
        let mut got = run_translated(&host, &runtime, batch);
        for _ in 0..AGAIN {
            let again: Vec<usize> = (0..batch.len())
                .filter(|&at| stores(&batch[at]) && difference(&got[at], &batch[at].want).is_some())
                .collect();
            if again.is_empty() {
                break;
            }
            let cases: Vec<Case> = again.iter().map(|&at| batch[at].clone()).collect();
            for (at, state) in again.into_iter().zip(run_translated(&host, &runtime, &cases)) {
                got[at] = state;
            }
        }
        differences.add(batch, &got);
    }
    differences.assert_none(how);
}

/// Has the cases run as compiled code (`docs/arch.md` section 8.15) on every host, also
/// one that runs their own instructions. To be called before the first host is made.
pub fn compiled() {
    static ASKED: std::sync::Once = std::sync::Once::new();
    ASKED.call_once(|| std::env::set_var(wasmos_vm::A64_NATIVE_ENV, "0"));
}

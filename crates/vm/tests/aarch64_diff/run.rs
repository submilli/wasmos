//! The cases as translated programs in an `Os`.

use std::sync::Arc;

use wasmos_kernel::vfs::BaseImage;
use wasmos_vm::{Host, HostConfig, OsConfig};

use super::cases::{Case, Differences};
use super::image::{executable, state_of, BLOCK, PAGE, WINDOW_AT};
use super::stategen::{State, WINDOW};

/// Tests in one executable.
const BATCH: usize = 2048;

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

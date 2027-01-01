//! `Os::start` and `Os::inspect` execute their boot work (resolution, compilation, instantiation,
//! dynamic linking) on the `Host`'s worker pool rather than the caller's thread (`SUB-2947`,
//! `docs/arch.md` §13.1).
//!
//! These tests use `current_thread` Tokio runtimes to verify deterministically that:
//! - a single-threaded caller runtime is never stalled while an OS boots or is inspected;
//! - concurrent `Os::start` calls from a single-threaded caller run in parallel across the Host's
//!   workers; and
//! - dropping an in-flight `Os::start` future releases the OS and its Host admission slot.

#![allow(clippy::panic)]

mod support;

use std::sync::{Arc, Barrier, Condvar, Mutex, PoisonError};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use support::{BaseImage, Errno, OsConfig, WasmProg, wasm_config};
use tokio::task::JoinSet;
use wasmos_kernel::entropy::Entropy;
use wasmos_vm::{Host, HostConfig, OsOutcome};

/// Entropy provider that signals when `Os::load_main` reaches `AT_RANDOM` generation and waits
/// until the test releases it, proving whether boot runs off the caller's thread.
#[derive(Default)]
struct GatedEntropy {
    entered: AtomicBool,
    released: Mutex<bool>,
    cv: Condvar,
}

impl GatedEntropy {
    fn release(&self) {
        let mut g = self.released.lock().unwrap_or_else(PoisonError::into_inner);
        *g = true;
        self.cv.notify_all();
    }
}

impl Entropy for GatedEntropy {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), Errno> {
        self.entered.store(true, Ordering::Release);
        let mut g = self.released.lock().unwrap_or_else(PoisonError::into_inner);
        while !*g {
            let (next, res) = self
                .cv
                .wait_timeout(g, Duration::from_secs(10))
                .unwrap_or_else(PoisonError::into_inner);
            g = next;
            if res.timed_out() {
                break;
            }
        }
        dest.fill(0x42);
        Ok(())
    }
}

/// Entropy provider whose first draw synchronizes `N` concurrent boots at a barrier, proving all
/// `N` boots run simultaneously on the Host's workers even when driven from one caller thread.
struct BarrierEntropy {
    barrier: Arc<Barrier>,
    tripped: AtomicBool,
}

impl Entropy for BarrierEntropy {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), Errno> {
        if !self.tripped.swap(true, Ordering::AcqRel) {
            self.barrier.wait();
        }
        dest.fill(0x24);
        Ok(())
    }
}

fn minimal_app_config(entropy: Arc<dyn Entropy>) -> OsConfig {
    let wasm = WasmProg::new().finish();
    let mut cfg = wasm_config(&wasm, &["/bin/app"], &[], b"");
    cfg.entropy = entropy;
    cfg
}

fn host_with_workers(workers: usize) -> Arc<Host> {
    let cfg = HostConfig { workers, ..HostConfig::default() };
    Arc::new(Host::new(cfg).unwrap_or_else(|e| panic!("Host::new: {e:?}")))
}

#[tokio::test(flavor = "current_thread")]
async fn start_runs_on_host_workers_without_stalling_single_threaded_caller() {
    let host = host_with_workers(2);
    let gate = Arc::new(GatedEntropy::default());
    let os = host
        .create_os(minimal_app_config(Arc::clone(&gate) as Arc<dyn Entropy>))
        .unwrap_or_else(|e| panic!("create_os: {e:?}"));

    let start_task = tokio::spawn(os.start());
    // Wait on this single-threaded runtime until the boot worker enters `fill_bytes`. If
    // `Os::start` ran synchronously on the caller's thread, this loop could never execute while
    // `fill_bytes` is blocked.
    let started = tokio::time::Instant::now();
    while !gate.entered.load(Ordering::Acquire) {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "boot did not enter fill_bytes on a Host worker"
        );
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    gate.release();

    let handle = tokio::time::timeout(Duration::from_secs(10), start_task)
        .await
        .unwrap_or_else(|_| panic!("start timed out"))
        .unwrap_or_else(|e| panic!("join: {e}"))
        .unwrap_or_else(|e| panic!("start failed: {e:?}"));
    let out = handle.wait().await;
    assert_eq!(out.outcome, OsOutcome::Exited(0));
    assert_eq!(host.os_count(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn many_oses_start_in_parallel_from_a_single_threaded_caller() {
    const N: usize = 4;
    let host = host_with_workers(N);
    let barrier = Arc::new(Barrier::new(N));
    let mut set = JoinSet::new();

    for _ in 0..N {
        let entropy = Arc::new(BarrierEntropy {
            barrier: Arc::clone(&barrier),
            tripped: AtomicBool::new(false),
        });
        let os = host
            .create_os(minimal_app_config(entropy))
            .unwrap_or_else(|e| panic!("create_os: {e:?}"));
        set.spawn(async move {
            let handle = os.start().await?;
            Ok::<_, wasmos_vm::KernelError>(handle.wait().await)
        });
    }

    let mut succeeded = 0_usize;
    while let Some(joined) = tokio::time::timeout(Duration::from_secs(15), set.join_next())
        .await
        .unwrap_or_else(|_| panic!("concurrent single-threaded starts did not pass barrier"))
    {
        let out = joined
            .unwrap_or_else(|e| panic!("join: {e}"))
            .unwrap_or_else(|e| panic!("start: {e:?}"));
        assert_eq!(out.outcome, OsOutcome::Exited(0));
        succeeded = succeeded.saturating_add(1);
    }
    assert_eq!(succeeded, N);
    assert_eq!(host.os_count(), 0);
    assert_eq!(host.live_address_spaces(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn inspect_runs_on_host_workers_without_stalling_single_threaded_caller() {
    let host = host_with_workers(2);
    let gate = Arc::new(GatedEntropy::default());
    let os = host
        .create_os(minimal_app_config(Arc::clone(&gate) as Arc<dyn Entropy>))
        .unwrap_or_else(|e| panic!("create_os: {e:?}"));

    let inspect_task = tokio::spawn(os.inspect());
    let started = tokio::time::Instant::now();
    while !gate.entered.load(Ordering::Acquire) {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "inspect did not enter fill_bytes on a Host worker"
        );
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    gate.release();

    let info = tokio::time::timeout(Duration::from_secs(10), inspect_task)
        .await
        .unwrap_or_else(|_| panic!("inspect timed out"))
        .unwrap_or_else(|e| panic!("join: {e}"))
        .unwrap_or_else(|e| panic!("inspect failed: {e:?}"));
    assert!(!info.is_dynamic);
    assert_eq!(host.os_count(), 0);
    assert_eq!(host.live_address_spaces(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn dropping_in_flight_start_releases_os_and_admission() {
    let host = host_with_workers(2);
    let gate = Arc::new(GatedEntropy::default());
    let mut root = BaseImage::new();
    root.insert_file("/bin/app", 0o755, WasmProg::new().finish());
    let os = host
        .create_os(OsConfig {
            rootfs: root,
            argv: vec!["/bin/app".into()],
            entropy: Arc::clone(&gate) as Arc<dyn Entropy>,
            ..OsConfig::default()
        })
        .unwrap_or_else(|e| panic!("create_os: {e:?}"));
    assert_eq!(host.os_count(), 1);
    assert!(host.admitted_memory() > 0);

    let mut start_fut = Box::pin(os.start());
    let cancelled = tokio::select! {
        biased;
        _ = &mut start_fut => false,
        () = async {
            let started = tokio::time::Instant::now();
            while !gate.entered.load(Ordering::Acquire) && started.elapsed() < Duration::from_secs(10) {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        } => true,
    };
    assert!(cancelled, "boot should still be gated when cancelled");
    drop(start_fut);
    gate.release();

    let started = tokio::time::Instant::now();
    while host.os_count() > 0 || host.admitted_memory() > 0 || host.live_address_spaces() > 0 {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "cancelled start did not release OS resources (oses={}, admitted={}, as={})",
            host.os_count(),
            host.admitted_memory(),
            host.live_address_spaces(),
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

//! Thread-safe handle registry (`HostId`, `ImageId`, `OsId`) and async completion mailbox so
//! foreign language runtimes hold only opaque `u64` identifiers, never raw pointers.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use tokio::runtime::Runtime;
use tokio::sync::{Mutex as AsyncMutex, watch};
use wasmos_daemon::{
    OsEventInfo, OsLifecycleState, OsStatsInfo, OsSummary, OutcomeInfo,
};
use wasmos_kernel::vfs::BaseImage;
use wasmos_oci::OciRuntimeConfig;
use wasmos_vm::{ConsoleReader, ConsoleWriter, Host, Network, Os, RunOutput};

use crate::error::FfiError;
use crate::protocol::{FfiRunResult, HostStatusInfo};

/// Embedded `Host` instance managed by `FfiRegistry`.
pub struct EmbeddedHost {
    pub id: u64,
    pub vm_host: Arc<Host>,
    pub store_dir: PathBuf,
    pub cache_dir: Option<PathBuf>,
    pub networks: Mutex<BTreeMap<String, Network>>,
}

impl EmbeddedHost {
    pub fn lock_networks(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Network>> {
        self.networks.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[must_use]
    pub fn status_info(&self) -> HostStatusInfo {
        let limits = self.vm_host.limits();
        let mc = self.vm_host.module_cache_stats();
        let net_count = self.lock_networks().len();
        HostStatusInfo {
            host_id: self.id,
            package_version: env!("CARGO_PKG_VERSION").to_string(),
            workers: self.vm_host.worker_count(),
            task_size: self.vm_host.task_size(),
            admission_capacity: limits.admission_capacity,
            admitted_memory: self.vm_host.admitted_memory(),
            os_count: self.vm_host.os_count(),
            network_count: net_count,
            live_address_spaces: self.vm_host.live_address_spaces(),
            committed_address_space_bytes: self.vm_host.committed_address_space_bytes(),
            module_cache_entries: mc.entries,
            module_cache_bytes: mc.used_bytes,
            module_cache_hits: mc.hits,
            module_cache_misses: mc.misses,
            warnings: limits.warnings().into_iter().map(|w| w.to_string()).collect(),
        }
    }
}

/// Unpacked immutable image owned by an `EmbeddedHost`.
pub struct EmbeddedImage {
    pub host_id: u64,
    pub reference: Option<String>,
    pub base_image: BaseImage,
    pub oci_cfg: OciRuntimeConfig,
}

/// Final outcome, captured output, and observability snapshot of a finished OS.
pub struct CompletedRun {
    pub result: FfiRunResult,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stats: Option<OsStatsInfo>,
    pub events: Vec<OsEventInfo>,
}

impl CompletedRun {
    #[must_use]
    pub fn from_output(
        os_id: u64,
        out: RunOutput,
        stats: Option<OsStatsInfo>,
        events: Vec<OsEventInfo>,
    ) -> Self {
        let main_crash = out.main_crash().map(ToString::to_string);
        let result = FfiRunResult {
            os_id,
            exit_code: out.exit_code,
            outcome: OutcomeInfo::from_os_outcome(&out.outcome),
            main_pid: out.main_pid,
            crashes: out.crashes.iter().map(ToString::to_string).collect(),
            main_crash,
            fork_refusals: out.fork_refusals.iter().map(ToString::to_string).collect(),
            oom_count: out.oom_count,
        };
        Self {
            result,
            stdout: out.stdout,
            stderr: out.stderr,
            stats,
            events,
        }
    }
}

pub enum EmbeddedOsPhase {
    Created(Box<Os>),
    Starting,
    Running(Arc<Os>),
    Ended(Arc<CompletedRun>),
}

/// Interactive or inspectable OS entry in `FfiRegistry`.
pub struct EmbeddedOs {
    pub id: u64,
    pub host_id: u64,
    pub vm_id: u64,
    pub name: Option<String>,
    pub vcpus: usize,
    pub memory_max: u64,
    pub hostname: String,
    pub argv: Vec<String>,
    pub phase: Mutex<EmbeddedOsPhase>,
    pub stdin: Option<Arc<ConsoleWriter>>,
    pub stdout_stream: Option<Arc<AsyncMutex<ConsoleReader>>>,
    pub stderr_stream: Option<Arc<AsyncMutex<ConsoleReader>>>,
    pub done_tx: watch::Sender<Option<Arc<CompletedRun>>>,
    pub done_rx: watch::Receiver<Option<Arc<CompletedRun>>>,
}

impl EmbeddedOs {
    pub fn lock_phase(&self) -> std::sync::MutexGuard<'_, EmbeddedOsPhase> {
        self.phase.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[must_use]
    pub fn summarize(&self, host: &Host) -> OsSummary {
        let phase = self.lock_phase();
        let (state, memory_used, exit_code, outcome) = match &*phase {
            EmbeddedOsPhase::Created(os) => (
                OsLifecycleState::Created,
                os.budget().used(),
                None,
                None,
            ),
            EmbeddedOsPhase::Starting => (OsLifecycleState::Starting, 0, None, None),
            EmbeddedOsPhase::Running(os) => (
                OsLifecycleState::from(os.state()),
                os.budget().used(),
                None,
                None,
            ),
            EmbeddedOsPhase::Ended(done) => (
                OsLifecycleState::Ended,
                0,
                Some(done.result.exit_code),
                Some(done.result.outcome.clone()),
            ),
        };
        let _ = host;
        OsSummary {
            id: self.id,
            name: self.name.clone(),
            state,
            vcpus: self.vcpus,
            memory_max: self.memory_max,
            memory_used,
            hostname: self.hostname.clone(),
            argv: self.argv.clone(),
            exit_code,
            outcome,
        }
    }
}

struct CompletionState {
    in_flight: BTreeMap<u64, watch::Sender<bool>>,
    discarded: BTreeSet<u64>,
    ready: BTreeMap<u64, (i32, Box<[u8]>)>,
}

/// Async completion and cancellation table keyed by caller-supplied `req_id`.
pub struct CompletionTable {
    inner: Mutex<CompletionState>,
}

impl Default for CompletionTable {
    fn default() -> Self {
        Self::new()
    }
}

impl CompletionTable {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            inner: Mutex::new(CompletionState {
                in_flight: BTreeMap::new(),
                discarded: BTreeSet::new(),
                ready: BTreeMap::new(),
            }),
        }
    }

    /// Registers `req_id` as in-flight and returns a cancellation receiver.
    pub fn register(&self, req_id: u64) -> Result<watch::Receiver<bool>, FfiError> {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.in_flight.contains_key(&req_id) || guard.ready.contains_key(&req_id) {
            return Err(FfiError::conflict(format!(
                "duplicate FFI async request id {req_id}"
            )));
        }
        guard.discarded.remove(&req_id);
        let (tx, rx) = watch::channel(false);
        guard.in_flight.insert(req_id, tx);
        Ok(rx)
    }

    /// Signals cancellation on `req_id`. If `discard` is true, any eventual completion payload is
    /// dropped instead of stored or notified.
    pub fn cancel(&self, req_id: u64, discard: bool) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if discard {
            let _ = guard.ready.remove(&req_id);
        }
        let hit = if let Some(tx) = guard.in_flight.get(&req_id) {
            let _ = tx.send(true);
            true
        } else {
            false
        };
        if hit && discard {
            guard.discarded.insert(req_id);
        }
        hit
    }

    /// Stores a completed `(status, payload)` unless `req_id` was cancelled with `discard = true`.
    /// Returns `true` if the completion callback should be invoked.
    pub fn finish(&self, req_id: u64, status: i32, payload: Box<[u8]>) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = guard.in_flight.remove(&req_id);
        if guard.discarded.remove(&req_id) {
            return false;
        }
        guard.ready.insert(req_id, (status, payload));
        true
    }

    /// Takes a finished `(status, payload)` out of the mailbox.
    pub fn take(&self, req_id: u64) -> Option<(i32, Box<[u8]>)> {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.ready.remove(&req_id)
    }
}

/// Process-wide FFI handle registry and coordinator runtime.
pub struct FfiRegistry {
    next_id: AtomicU64,
    hosts: Mutex<BTreeMap<u64, Arc<EmbeddedHost>>>,
    images: Mutex<BTreeMap<u64, Arc<EmbeddedImage>>>,
    oses: Mutex<BTreeMap<u64, Arc<EmbeddedOs>>>,
    pub completions: CompletionTable,
    runtime: OnceLock<Result<Runtime, String>>,
}

impl Default for FfiRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl FfiRegistry {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            hosts: Mutex::new(BTreeMap::new()),
            images: Mutex::new(BTreeMap::new()),
            oses: Mutex::new(BTreeMap::new()),
            completions: CompletionTable::new(),
            runtime: OnceLock::new(),
        }
    }

    pub fn alloc_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    pub fn runtime(&self) -> Result<&Runtime, FfiError> {
        let res = self.runtime.get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_name("wasmos-ffi-io")
                .enable_all()
                .build()
                .map_err(|e| format!("failed to build FFI coordinator runtime: {e}"))
        });
        match res {
            Ok(rt) => Ok(rt),
            Err(msg) => Err(FfiError::host_fault(msg.clone())),
        }
    }

    pub fn insert_host(&self, host: Arc<EmbeddedHost>) {
        self.hosts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(host.id, host);
    }

    pub fn get_host(&self, host_id: u64) -> Result<Arc<EmbeddedHost>, FfiError> {
        self.hosts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&host_id)
            .cloned()
            .ok_or_else(|| FfiError::not_found(format!("unknown host_id {host_id}")))
    }

    pub fn remove_host(&self, host_id: u64) -> Option<Arc<EmbeddedHost>> {
        let removed = self
            .hosts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&host_id);
        if removed.is_some() {
            self.images
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .retain(|_, img| img.host_id != host_id);
        }
        removed
    }

    pub fn insert_image(&self, id: u64, img: Arc<EmbeddedImage>) {
        self.images
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, img);
    }

    pub fn get_image(&self, image_id: u64) -> Result<Arc<EmbeddedImage>, FfiError> {
        self.images
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&image_id)
            .cloned()
            .ok_or_else(|| FfiError::not_found(format!("unknown image_id {image_id}")))
    }

    pub fn remove_image(&self, image_id: u64) -> bool {
        self.images
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&image_id)
            .is_some()
    }

    pub fn insert_os(&self, os: Arc<EmbeddedOs>) {
        self.oses
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(os.id, os);
    }

    pub fn get_os(&self, os_id: u64) -> Result<Arc<EmbeddedOs>, FfiError> {
        self.oses
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&os_id)
            .cloned()
            .ok_or_else(|| FfiError::not_found(format!("unknown os_id {os_id}")))
    }

    pub fn remove_os(&self, os_id: u64) -> Option<Arc<EmbeddedOs>> {
        self.oses
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&os_id)
    }

    pub fn take_host_oses(&self, host_id: u64) -> Vec<Arc<EmbeddedOs>> {
        let mut guard = self.oses.lock().unwrap_or_else(PoisonError::into_inner);
        let ids: Vec<u64> = guard
            .iter()
            .filter_map(|(id, os)| (os.host_id == host_id).then_some(*id))
            .collect();
        ids.into_iter().filter_map(|id| guard.remove(&id)).collect()
    }

    pub fn list_host_oses(&self, host_id: u64) -> Vec<Arc<EmbeddedOs>> {
        self.oses
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .filter(|os| os.host_id == host_id)
            .cloned()
            .collect()
    }
}

static GLOBAL_REGISTRY: FfiRegistry = FfiRegistry::new();

#[must_use]
pub fn global_registry() -> &'static FfiRegistry {
    &GLOBAL_REGISTRY
}

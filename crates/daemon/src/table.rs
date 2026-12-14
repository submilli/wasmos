//! Daemon state table managing [`Os`] lifecycles (`create`, `start`), tombstones, virtual
//! networks, and activity tracking (`docs/arch.md` §13.1, §13.5; `docs/arch-plan.md` M8-06).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::{Notify, watch};
use wasmos_vm::{Host, Network, Os, OsConfig, OsId, RunOutput};

use crate::console::ConsoleBroker;
use crate::error::{DaemonError, ErrorCode};
use crate::net_cfg::prepare_network;
use crate::observability::{OsEventInfo, OsStatsInfo};
use crate::protocol::{
    AttachExit, CreateSpec, DaemonInfo, OsLifecycleState, OsSummary, OutcomeInfo, PROTOCOL_VERSION,
    WaitResult,
};
use crate::rootfs::prepare_rootfs_blocking;

pub(crate) struct EndedRecord {
    pub(crate) wait: Arc<WaitResult>,
    pub(crate) stats: Option<OsStatsInfo>,
    pub(crate) events: Vec<OsEventInfo>,
}

pub(crate) enum OsPhase {
    Created(Box<Os>),
    Starting,
    Running(Arc<Os>),
    Ended(Box<EndedRecord>),
}

pub(crate) struct OsEntry {
    pub(crate) id: OsId,
    pub(crate) name: Option<String>,
    pub(crate) rm: bool,
    pub(crate) vcpus: usize,
    pub(crate) memory_max: u64,
    pub(crate) hostname: String,
    pub(crate) argv: Vec<String>,
    pub(crate) phase: OsPhase,
    pub(crate) console: Arc<ConsoleBroker>,
    pub(crate) done_tx: watch::Sender<Option<Arc<WaitResult>>>,
    pub(crate) done_rx: watch::Receiver<Option<Arc<WaitResult>>>,
}

#[derive(Default)]
pub(crate) struct OsTable {
    pub(crate) by_id: BTreeMap<u64, OsEntry>,
    pub(crate) by_name: BTreeMap<String, u64>,
}

/// Shared daemon state across all accepted control and attach connections.
pub struct DaemonState {
    pub(crate) host: Arc<Host>,
    store_dir: PathBuf,
    cache_dir: Option<PathBuf>,
    runtime_dir: PathBuf,
    oses: Mutex<OsTable>,
    networks: Mutex<BTreeMap<String, Network>>,
    active_connections: AtomicUsize,
    shutting_down: AtomicBool,
    pub(crate) activity_notify: Notify,
}

/// RAII guard tracking one active client connection so idle auto-exit never fires mid-session.
pub struct ConnectionGuard<'a> {
    state: &'a DaemonState,
}

impl Drop for ConnectionGuard<'_> {
    fn drop(&mut self) {
        self.state.active_connections.fetch_sub(1, Ordering::AcqRel);
        self.state.activity_notify.notify_waiters();
    }
}

pub(crate) fn validate_os_name(name: &str) -> Result<(), DaemonError> {
    if name.is_empty() || name.len() > 64 {
        return Err(DaemonError::remote(
            ErrorCode::InvalidConfig,
            "OS name must be 1 to 64 characters",
        ));
    }
    if name.bytes().all(|b| b.is_ascii_digit()) {
        return Err(DaemonError::remote(
            ErrorCode::InvalidConfig,
            "OS name cannot be purely numeric (collides with numeric OS IDs)",
        ));
    }
    let valid = name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if !valid {
        return Err(DaemonError::remote(
            ErrorCode::InvalidConfig,
            "OS name may contain only ASCII letters, digits, `-`, `_`, and `.`",
        ));
    }
    Ok(())
}

fn wait_result_from_output(id: u64, out: &RunOutput) -> WaitResult {
    WaitResult {
        id,
        exit_code: out.exit_code,
        outcome: OutcomeInfo::from_os_outcome(&out.outcome),
        main_pid: out.main_pid,
        main_crash: out.main_crash().map(ToString::to_string),
        crashes: out.crashes.iter().map(ToString::to_string).collect(),
        fork_refusals: out.fork_refusals.iter().map(ToString::to_string).collect(),
        oom_count: out.oom_count,
    }
}

impl DaemonState {
    #[must_use]
    pub fn new(
        host: Arc<Host>,
        store_dir: PathBuf,
        cache_dir: Option<PathBuf>,
        runtime_dir: PathBuf,
    ) -> Arc<Self> {
        Arc::new(Self {
            host,
            store_dir,
            cache_dir,
            runtime_dir,
            oses: Mutex::new(OsTable::default()),
            networks: Mutex::new(BTreeMap::new()),
            active_connections: AtomicUsize::new(0),
            shutting_down: AtomicBool::new(false),
            activity_notify: Notify::new(),
        })
    }

    #[must_use]
    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::Acquire)
    }

    pub fn begin_shutdown(&self) {
        self.shutting_down.store(true, Ordering::Release);
        self.activity_notify.notify_waiters();
    }

    #[must_use]
    pub const fn host(&self) -> &Arc<Host> {
        &self.host
    }

    pub fn enter_connection(&self) -> ConnectionGuard<'_> {
        self.active_connections.fetch_add(1, Ordering::AcqRel);
        self.activity_notify.notify_waiters();
        ConnectionGuard { state: self }
    }

    #[must_use]
    pub fn active_connections(&self) -> usize {
        self.active_connections.load(Ordering::Acquire)
    }

    #[must_use]
    pub const fn activity_notify(&self) -> &Notify {
        &self.activity_notify
    }

    pub(crate) fn lock_oses(&self) -> MutexGuard<'_, OsTable> {
        self.oses.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn lock_networks(&self) -> MutexGuard<'_, BTreeMap<String, Network>> {
        self.networks.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns `true` when zero OS records (running or retained), zero named networks, and zero
    /// client connections exist.
    #[must_use]
    pub fn is_idle(&self) -> bool {
        if self.active_connections() > 0 {
            return false;
        }
        let no_oses = self.lock_oses().by_id.is_empty();
        let no_nets = self.lock_networks().is_empty();
        no_oses && no_nets && self.active_connections() == 0
    }

    pub(crate) fn resolve_id(table: &OsTable, target: &str) -> Result<u64, DaemonError> {
        if let Some(&id) = table.by_name.get(target) {
            return Ok(id);
        }
        if let Ok(id) = target.parse::<u64>() {
            if table.by_id.contains_key(&id) {
                return Ok(id);
            }
        }
        Err(DaemonError::remote(
            ErrorCode::NotFound,
            format!("no OS matching `{target}`"),
        ))
    }

    pub(crate) fn summarize(&self, entry: &OsEntry) -> OsSummary {
        let host_info = self.host.os_info(entry.id);
        let (state, memory_used, exit_code, outcome) = match &entry.phase {
            OsPhase::Created(_) => (
                OsLifecycleState::Created,
                host_info.map_or(0, |i| i.memory_used),
                None,
                None,
            ),
            OsPhase::Starting => (
                OsLifecycleState::Starting,
                host_info.map_or(0, |i| i.memory_used),
                None,
                None,
            ),
            OsPhase::Running(os) => (
                OsLifecycleState::from(os.state()),
                os.budget().used(),
                None,
                None,
            ),
            OsPhase::Ended(rec) => (
                OsLifecycleState::Ended,
                0,
                Some(rec.wait.exit_code),
                Some(rec.wait.outcome.clone()),
            ),
        };
        OsSummary {
            id: entry.id.get(),
            name: entry.name.clone(),
            state,
            vcpus: entry.vcpus,
            memory_max: entry.memory_max,
            memory_used,
            hostname: entry.hostname.clone(),
            argv: entry.argv.clone(),
            exit_code,
            outcome,
        }
    }

    #[must_use]
    pub fn info(&self) -> DaemonInfo {
        let os_count = self.lock_oses().by_id.len();
        let network_count = self.lock_networks().len();
        let limits = self.host.limits();
        DaemonInfo {
            protocol_version: PROTOCOL_VERSION,
            package_version: env!("CARGO_PKG_VERSION").to_string(),
            pid: std::process::id(),
            workers: self.host.worker_count(),
            task_size: self.host.task_size(),
            admission_capacity: limits.admission_capacity,
            admitted_memory: self.host.admitted_memory(),
            os_count,
            network_count,
            warnings: limits.warnings().into_iter().map(|w| w.to_string()).collect(),
        }
    }

    pub async fn create(&self, spec: CreateSpec) -> Result<OsSummary, DaemonError> {
        if self.is_shutting_down() {
            return Err(DaemonError::remote(
                ErrorCode::Conflict,
                "daemon is shutting down",
            ));
        }
        if let Some(name) = &spec.name {
            validate_os_name(name)?;
            if self.lock_oses().by_name.contains_key(name) {
                return Err(DaemonError::remote(
                    ErrorCode::Conflict,
                    format!("an OS named `{name}` already exists"),
                ));
            }
        }

        let store_dir = self.store_dir.clone();
        let cache_dir = self.cache_dir.clone();
        let runtime_dir = self.runtime_dir.clone();
        let spec_clone = spec.clone();
        let prepared = tokio::task::spawn_blocking(move || {
            prepare_rootfs_blocking(store_dir, cache_dir, runtime_dir, spec_clone)
        })
        .await
        .map_err(|e| {
            DaemonError::remote(ErrorCode::Internal, format!("rootfs worker failed: {e}"))
        })??;

        let net = {
            let nets = self.lock_networks();
            prepare_network(&self.host, &nets, &spec)?
        };
        let (console, broker) = ConsoleBroker::new(
            spec.tty,
            spec.raw_tty,
            spec.winsize.into(),
            spec.stdin,
            spec.open_stdin,
        );

        let os = self
            .host
            .create_os(OsConfig {
                rootfs: prepared.base_image,
                mounts: prepared.mounts,
                argv: prepared.argv.clone(),
                env: prepared.env,
                cwd: prepared.cwd,
                init: spec.init,
                vcpus: spec.vcpus,
                memory_max: spec.memory_max,
                oom_policy: spec.oom_policy.into(),
                max_vmas: spec.max_vmas,
                pids_max: spec.pids_max,
                hostname: spec.hostname.clone(),
                machine: spec.machine,
                net: net.config,
                host_net: net.host_net,
                network: net.attachment,
                console,
                ..OsConfig::default()
            })
            .map_err(|e| DaemonError::from_kernel_error(&e))?;

        let id = os.id();
        let (done_tx, done_rx) = watch::channel(None);
        let summary = {
            let mut table = self.lock_oses();
            if self.is_shutting_down() {
                drop(os);
                return Err(DaemonError::remote(
                    ErrorCode::Conflict,
                    "daemon is shutting down",
                ));
            }
            if let Some(name) = &spec.name {
                if table.by_name.contains_key(name) {
                    return Err(DaemonError::remote(
                        ErrorCode::Conflict,
                        format!("an OS named `{name}` already exists"),
                    ));
                }
                table.by_name.insert(name.clone(), id.get());
            }
            let entry = OsEntry {
                id,
                name: spec.name,
                rm: spec.rm,
                vcpus: spec.vcpus,
                memory_max: spec.memory_max,
                hostname: spec.hostname,
                argv: prepared.argv,
                phase: OsPhase::Created(Box::new(os)),
                console: broker,
                done_tx,
                done_rx,
            };
            let summary = self.summarize(&entry);
            table.by_id.insert(id.get(), entry);
            summary
        };
        self.activity_notify.notify_waiters();
        Ok(summary)
    }

    pub async fn start(self: &Arc<Self>, target: &str) -> Result<OsSummary, DaemonError> {
        let (id_num, os, broker, done_tx, rm) = {
            let mut table = self.lock_oses();
            if self.is_shutting_down() {
                return Err(DaemonError::remote(
                    ErrorCode::Conflict,
                    "daemon is shutting down",
                ));
            }
            let id_num = Self::resolve_id(&table, target)?;
            let Some(entry) = table.by_id.get_mut(&id_num) else {
                return Err(DaemonError::remote(ErrorCode::NotFound, "OS disappeared"));
            };
            let prev = std::mem::replace(&mut entry.phase, OsPhase::Starting);
            let OsPhase::Created(os) = prev else {
                entry.phase = prev;
                return Err(DaemonError::remote(
                    ErrorCode::Conflict,
                    format!("OS `{target}` has already been started"),
                ));
            };
            (
                id_num,
                *os,
                Arc::clone(&entry.console),
                entry.done_tx.clone(),
                entry.rm,
            )
        };

        let handle = match os.start().await {
            Ok(h) => h,
            Err(err) => {
                // `Os::start` consumed and dropped `os`, returning its admission share.
                let fail_res = Arc::new(WaitResult {
                    id: id_num,
                    exit_code: 125,
                    outcome: OutcomeInfo::Faulted {
                        reason: err.to_string(),
                    },
                    main_pid: 0,
                    crashes: Vec::new(),
                    main_crash: None,
                    fork_refusals: Vec::new(),
                    oom_count: 0,
                });
                {
                    let mut table = self.lock_oses();
                    if rm {
                        if let Some(removed) = table.by_id.remove(&id_num) {
                            if let Some(name) = removed.name {
                                table.by_name.remove(&name);
                            }
                        }
                    } else if let Some(entry) = table.by_id.get_mut(&id_num) {
                        entry.phase = OsPhase::Ended(Box::new(EndedRecord {
                            wait: Arc::clone(&fail_res),
                            stats: None,
                            events: Vec::new(),
                        }));
                    }
                }
                broker
                    .finish(AttachExit {
                        exit_code: fail_res.exit_code,
                        outcome: fail_res.outcome.clone(),
                    })
                    .await;
                let _ = done_tx.send(Some(fail_res));
                self.activity_notify.notify_waiters();
                return Err(DaemonError::from_kernel_error(&err));
            }
        };

        let os_arc = Arc::clone(handle.os());
        let (summary, os_name) = {
            let mut table = self.lock_oses();
            let Some(entry) = table.by_id.get_mut(&id_num) else {
                drop(os_arc);
                drop(handle);
                return Err(DaemonError::remote(ErrorCode::NotFound, "OS deleted during boot"));
            };
            entry.phase = OsPhase::Running(Arc::clone(&os_arc));
            (self.summarize(entry), entry.name.clone())
        };

        let state = Arc::clone(self);
        tokio::spawn(async move {
            let out = handle.wait().await;
            let res = Arc::new(wait_result_from_output(id_num, &out));
            let final_stats = OsStatsInfo::from_vm(&os_arc.stats(), os_name);
            let final_events: Vec<OsEventInfo> =
                os_arc.events().iter().map(OsEventInfo::from).collect();
            drop(os_arc);
            // Drop `Arc<Os>` out of the table BEFORE waking waiters so `Host::admitted_memory()`
            // and `KernelState` are guaranteed reclaimed when `wait` returns.
            let dropped_os = {
                let mut table = state.lock_oses();
                if rm {
                    let removed = table.by_id.remove(&id_num);
                    if let Some(entry) = &removed {
                        if let Some(name) = &entry.name {
                            table.by_name.remove(name);
                        }
                    }
                    removed.map(|e| e.phase)
                } else if let Some(entry) = table.by_id.get_mut(&id_num) {
                    Some(std::mem::replace(
                        &mut entry.phase,
                        OsPhase::Ended(Box::new(EndedRecord {
                            wait: Arc::clone(&res),
                            stats: Some(final_stats),
                            events: final_events,
                        })),
                    ))
                } else {
                    None
                }
            };
            drop(dropped_os);
            drop(out);
            broker
                .finish(AttachExit {
                    exit_code: res.exit_code,
                    outcome: res.outcome.clone(),
                })
                .await;
            let _ = done_tx.send(Some(res));
            state.activity_notify.notify_waiters();
        });

        Ok(summary)
    }
}

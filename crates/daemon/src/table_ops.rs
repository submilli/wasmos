//! OS control operations (`stop`, `delete`, `get`, `list`, `signal`, `resize`, `wait`, `attach`)
//! and named virtual network management on [`DaemonState`].

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use wasmos_vm::{NetworkSpec, Os};

use crate::console::{AttachSession, ConsoleBroker};
use crate::error::{DaemonError, ErrorCode};
use crate::image_cache::load_or_prepare_rootfs_blocking;
use crate::observability::{OsEventInfo, OsStatsInfo, SchedulerStatsInfo};
use crate::protocol::{
    AttachExit, OomPolicySpec, OsLifecycleState, OsSummary, OutcomeInfo, PreparedImageInfo,
    RootfsSpec, WaitResult, WinSizeSpec,
};
use crate::table::{DaemonState, EndedRecord, OsPhase, OsTable, RecentRm, validate_os_name};

/// Maximum number of auto-removed (`rm: true`) exit channels retained so `wait` racing with
/// a fast-exiting OS still observes its `WaitResult`.
const RECENT_RM_CAP: usize = 256;

impl OsTable {
    /// Removes an auto-removed (`rm: true`) OS from active lookup maps while keeping its
    /// `done_rx` channel in a bounded ring so late `wait` callers still observe the result
    /// once `Arc<Os>` has been dropped.
    pub(crate) fn remove_auto(&mut self, id_num: u64) -> Option<OsPhase> {
        let removed = self.by_id.remove(&id_num)?;
        if let Some(name) = &removed.name {
            self.by_name.remove(name);
        }
        if self.recent_rm.len() >= RECENT_RM_CAP {
            self.recent_rm.pop_front();
        }
        self.recent_rm.push_back(RecentRm {
            id: id_num,
            name: removed.name,
            done_rx: removed.done_rx,
        });
        Some(removed.phase)
    }

    pub(crate) fn find_recent_rm(
        &self,
        target: &str,
    ) -> Option<watch::Receiver<Option<Arc<WaitResult>>>> {
        if let Ok(id_num) = target.parse::<u64>() {
            return self
                .recent_rm
                .iter()
                .rev()
                .find(|r| r.id == id_num)
                .map(|r| r.done_rx.clone());
        }
        self.recent_rm
            .iter()
            .rev()
            .find(|r| r.name.as_deref() == Some(target))
            .map(|r| r.done_rx.clone())
    }
}

impl DaemonState {
    pub async fn stop(
        &self,
        target: &str,
        grace: Option<Duration>,
    ) -> Result<OsSummary, DaemonError> {
        enum Action {
            StopRunning(Arc<Os>, watch::Receiver<Option<Arc<WaitResult>>>, u64),
            StopCreated {
                old_os: OsPhase,
                broker: Arc<ConsoleBroker>,
                done_tx: watch::Sender<Option<Arc<WaitResult>>>,
                res: Arc<WaitResult>,
                summary: OsSummary,
            },
            Immediate(OsSummary),
        }
        let action = {
            let mut table = self.lock_oses();
            let id_num = Self::resolve_id(&table, target)?;
            let Some(entry) = table.by_id.get_mut(&id_num) else {
                return Err(DaemonError::remote(ErrorCode::NotFound, "OS not found"));
            };
            match &entry.phase {
                OsPhase::Running(os) => {
                    Action::StopRunning(Arc::clone(os), entry.done_rx.clone(), id_num)
                }
                OsPhase::Created(os) => {
                    let final_stats = OsStatsInfo::from_vm(&os.stats(), entry.name.clone());
                    let final_events: Vec<OsEventInfo> =
                        os.events().iter().map(OsEventInfo::from).collect();
                    let res = Arc::new(WaitResult {
                        id: id_num,
                        exit_code: 143,
                        outcome: OutcomeInfo::Shutdown,
                        main_pid: 0,
                        crashes: Vec::new(),
                        main_crash: None,
                        fork_refusals: Vec::new(),
                        oom_count: final_stats.oom_count,
                    });
                    let old_os = std::mem::replace(
                        &mut entry.phase,
                        OsPhase::Ended(Box::new(EndedRecord {
                            wait: Arc::clone(&res),
                            stats: Some(final_stats),
                            events: final_events,
                        })),
                    );
                    let done_tx = entry.done_tx.clone();
                    let broker = Arc::clone(&entry.console);
                    let summary = self.summarize(entry);
                    if entry.rm {
                        table.remove_auto(id_num);
                    }
                    Action::StopCreated {
                        old_os,
                        broker,
                        done_tx,
                        res,
                        summary,
                    }
                }
                OsPhase::Starting => {
                    return Err(DaemonError::remote(
                        ErrorCode::Conflict,
                        "OS is currently starting; try again once started",
                    ));
                }
                OsPhase::Ended(_) => Action::Immediate(self.summarize(entry)),
            }
        };

        match action {
            Action::Immediate(s) => Ok(s),
            Action::StopCreated {
                old_os,
                broker,
                done_tx,
                res,
                summary,
            } => {
                drop(old_os);
                broker
                    .finish(AttachExit {
                        exit_code: 143,
                        outcome: OutcomeInfo::Shutdown,
                    })
                    .await;
                let _ = done_tx.send(Some(res));
                self.activity_notify.notify_waiters();
                Ok(summary)
            }
            Action::StopRunning(os, mut done_rx, id_num) => {
                match grace {
                    Some(d) => os.shutdown(d),
                    None => os.kill(),
                }
                drop(os);
                while done_rx.borrow().is_none() {
                    if done_rx.changed().await.is_err() {
                        break;
                    }
                }
                let res = done_rx.borrow().clone();
                let table = self.lock_oses();
                if let Some(entry) = table.by_id.get(&id_num) {
                    return Ok(self.summarize(entry));
                }
                Ok(OsSummary {
                    id: id_num,
                    name: None,
                    state: OsLifecycleState::Ended,
                    vcpus: 0,
                    memory_max: 0,
                    memory_used: 0,
                    hostname: String::new(),
                    argv: Vec::new(),
                    exit_code: res.as_ref().map(|r| r.exit_code),
                    outcome: res.as_ref().map(|r| r.outcome.clone()),
                })
            }
        }
    }

    pub async fn delete(&self, target: &str, force: bool) -> Result<(), DaemonError> {
        let running = {
            let mut table = self.lock_oses();
            let id_num = Self::resolve_id(&table, target)?;
            let Some(entry) = table.by_id.get(&id_num) else {
                return Err(DaemonError::remote(ErrorCode::NotFound, "OS not found"));
            };
            match &entry.phase {
                OsPhase::Running(os) => {
                    if !force {
                        return Err(DaemonError::remote(
                            ErrorCode::Conflict,
                            format!("OS `{target}` is running; stop it first or pass force=true"),
                        ));
                    }
                    Some((id_num, Arc::clone(os), entry.done_rx.clone()))
                }
                OsPhase::Starting => {
                    return Err(DaemonError::remote(
                        ErrorCode::Conflict,
                        "OS is currently starting",
                    ));
                }
                OsPhase::Created(_) | OsPhase::Ended(_) => {
                    if let Some(removed) = table.by_id.remove(&id_num) {
                        if let Some(name) = removed.name {
                            table.by_name.remove(&name);
                        }
                    }
                    None
                }
            }
        };

        if let Some((id_num, os, mut done_rx)) = running {
            os.kill();
            drop(os);
            while done_rx.borrow().is_none() {
                if done_rx.changed().await.is_err() {
                    break;
                }
            }
            let mut table = self.lock_oses();
            if let Some(removed) = table.by_id.remove(&id_num) {
                if let Some(name) = removed.name {
                    table.by_name.remove(&name);
                }
            }
        }
        self.activity_notify.notify_waiters();
        Ok(())
    }

    pub fn get(&self, target: &str) -> Result<OsSummary, DaemonError> {
        let table = self.lock_oses();
        let id_num = Self::resolve_id(&table, target)?;
        let entry = table
            .by_id
            .get(&id_num)
            .ok_or_else(|| DaemonError::remote(ErrorCode::NotFound, "OS not found"))?;
        Ok(self.summarize(entry))
    }

    #[must_use]
    pub fn list(&self) -> Vec<OsSummary> {
        let table = self.lock_oses();
        table.by_id.values().map(|e| self.summarize(e)).collect()
    }

    pub fn stats(&self, target: &str) -> Result<OsStatsInfo, DaemonError> {
        let table = self.lock_oses();
        let id_num = Self::resolve_id(&table, target)?;
        let entry = table
            .by_id
            .get(&id_num)
            .ok_or_else(|| DaemonError::remote(ErrorCode::NotFound, "OS not found"))?;
        match &entry.phase {
            OsPhase::Created(os) => Ok(OsStatsInfo::from_vm(&os.stats(), entry.name.clone())),
            OsPhase::Running(os) => Ok(OsStatsInfo::from_vm(&os.stats(), entry.name.clone())),
            OsPhase::Starting => Ok(OsStatsInfo {
                id: id_num,
                name: entry.name.clone(),
                state: OsLifecycleState::Starting,
                uptime_ns: 0,
                vcpus: entry.vcpus,
                cpu_time_ns: 0,
                memory_used: 0,
                memory_peak: 0,
                memory_limit: entry.memory_max,
                vma_count: 0,
                max_vmas: 0,
                oom_count: 0,
                oom_kill_count: 0,
                oom_policy: OomPolicySpec::KillOs,
                live_stores: 0,
                live_instances: 0,
                active_host_socket_tasks: 0,
                scheduler: SchedulerStatsInfo::default(),
            }),
            OsPhase::Ended(rec) => Ok(rec.stats.clone().unwrap_or(OsStatsInfo {
                id: id_num,
                name: entry.name.clone(),
                state: OsLifecycleState::Ended,
                uptime_ns: 0,
                vcpus: entry.vcpus,
                cpu_time_ns: 0,
                memory_used: 0,
                memory_peak: 0,
                memory_limit: entry.memory_max,
                vma_count: 0,
                max_vmas: 0,
                oom_count: rec.wait.oom_count,
                oom_kill_count: 0,
                oom_policy: OomPolicySpec::KillOs,
                live_stores: 0,
                live_instances: 0,
                active_host_socket_tasks: 0,
                scheduler: SchedulerStatsInfo::default(),
            })),
        }
    }

    pub fn events(
        &self,
        target: &str,
        since_seq: Option<u64>,
    ) -> Result<Vec<OsEventInfo>, DaemonError> {
        let table = self.lock_oses();
        let id_num = Self::resolve_id(&table, target)?;
        let entry = table
            .by_id
            .get(&id_num)
            .ok_or_else(|| DaemonError::remote(ErrorCode::NotFound, "OS not found"))?;
        let all = match &entry.phase {
            OsPhase::Created(os) => match since_seq {
                Some(s) => os.events_since(s).iter().map(OsEventInfo::from).collect(),
                None => os.events().iter().map(OsEventInfo::from).collect(),
            },
            OsPhase::Running(os) => match since_seq {
                Some(s) => os.events_since(s).iter().map(OsEventInfo::from).collect(),
                None => os.events().iter().map(OsEventInfo::from).collect(),
            },
            OsPhase::Starting => Vec::new(),
            OsPhase::Ended(rec) => match since_seq {
                Some(s) => rec.events.iter().filter(|e| e.seq > s).cloned().collect(),
                None => rec.events.clone(),
            },
        };
        Ok(all)
    }

    pub fn signal(&self, target: &str, sig: u8, pid: Option<i32>) -> Result<bool, DaemonError> {
        let os = {
            let table = self.lock_oses();
            let id_num = Self::resolve_id(&table, target)?;
            match table.by_id.get(&id_num).map(|e| &e.phase) {
                Some(OsPhase::Running(os)) => Arc::clone(os),
                Some(_) => {
                    return Err(DaemonError::remote(
                        ErrorCode::Conflict,
                        format!("OS `{target}` is not running"),
                    ));
                }
                None => return Err(DaemonError::remote(ErrorCode::NotFound, "OS not found")),
            }
        };
        let delivered = match pid {
            Some(p) => os.send_signal_to_pid(p, sig),
            None => os.send_signal(sig),
        }
        .map_err(|e| DaemonError::remote(ErrorCode::Internal, e.to_string()))?;
        Ok(delivered)
    }

    pub fn resize(&self, target: &str, winsize: WinSizeSpec) -> Result<(), DaemonError> {
        let os = {
            let table = self.lock_oses();
            let id_num = Self::resolve_id(&table, target)?;
            match table.by_id.get(&id_num).map(|e| &e.phase) {
                Some(OsPhase::Running(os)) => Arc::clone(os),
                Some(_) => {
                    return Err(DaemonError::remote(
                        ErrorCode::Conflict,
                        format!("OS `{target}` is not running"),
                    ));
                }
                None => return Err(DaemonError::remote(ErrorCode::NotFound, "OS not found")),
            }
        };
        os.resize_console(winsize.into())
            .map_err(|e| DaemonError::remote(ErrorCode::Internal, e.to_string()))
    }

    pub async fn wait(&self, target: &str) -> Result<WaitResult, DaemonError> {
        let mut done_rx = {
            let table = self.lock_oses();
            match Self::resolve_id(&table, target) {
                Ok(id_num) => table
                    .by_id
                    .get(&id_num)
                    .ok_or_else(|| DaemonError::remote(ErrorCode::NotFound, "OS not found"))?
                    .done_rx
                    .clone(),
                Err(err) => table.find_recent_rm(target).ok_or(err)?,
            }
        };
        while done_rx.borrow().is_none() {
            if done_rx.changed().await.is_err() {
                break;
            }
        }
        let res = done_rx.borrow().clone();
        res.map(|arc| (*arc).clone()).ok_or_else(|| {
            DaemonError::remote(ErrorCode::NotFound, "OS was deleted before starting")
        })
    }

    pub async fn attach(
        &self,
        target: &str,
        replay: bool,
    ) -> Result<(u64, AttachSession), DaemonError> {
        let (id_num, broker) = {
            let table = self.lock_oses();
            let id_num = Self::resolve_id(&table, target)?;
            let entry = table
                .by_id
                .get(&id_num)
                .ok_or_else(|| DaemonError::remote(ErrorCode::NotFound, "OS not found"))?;
            (id_num, Arc::clone(&entry.console))
        };
        let session = broker.attach(replay).await?;
        Ok((id_num, session))
    }

    pub fn create_network(&self, name: String) -> Result<(), DaemonError> {
        if self.is_shutting_down() {
            return Err(DaemonError::remote(
                ErrorCode::Conflict,
                "daemon is shutting down",
            ));
        }
        validate_os_name(&name)?;
        let mut nets = self.lock_networks();
        if nets.contains_key(&name) {
            return Err(DaemonError::remote(
                ErrorCode::Conflict,
                format!("virtual network `{name}` already exists"),
            ));
        }
        let net = self
            .host
            .create_network(NetworkSpec::default())
            .map_err(|e| DaemonError::from_kernel_error(&e))?;
        nets.insert(name, net);
        drop(nets);
        self.activity_notify.notify_waiters();
        Ok(())
    }

    pub fn delete_network(&self, name: &str) -> Result<(), DaemonError> {
        let mut nets = self.lock_networks();
        let Some(net) = nets.get(name) else {
            return Err(DaemonError::remote(
                ErrorCode::NotFound,
                format!("virtual network `{name}` does not exist"),
            ));
        };
        if !net.members().is_empty() {
            return Err(DaemonError::remote(
                ErrorCode::Conflict,
                format!("virtual network `{name}` still has active members"),
            ));
        }
        nets.remove(name);
        drop(nets);
        self.activity_notify.notify_waiters();
        Ok(())
    }

    #[must_use]
    pub fn list_networks(&self) -> Vec<String> {
        self.lock_networks().keys().cloned().collect()
    }

    pub async fn prepare_image(&self, rootfs: RootfsSpec) -> Result<PreparedImageInfo, DaemonError> {
        if self.is_shutting_down() {
            return Err(DaemonError::remote(
                ErrorCode::Conflict,
                "daemon is shutting down",
            ));
        }
        let cache = Arc::clone(&self.images);
        let store_dir = self.store_dir.clone();
        let entry = tokio::task::spawn_blocking(move || {
            load_or_prepare_rootfs_blocking(&cache, &store_dir, &rootfs, true)
        })
        .await
        .map_err(|e| {
            DaemonError::remote(ErrorCode::Internal, format!("image prepare worker failed: {e}"))
        })??;
        Ok(entry.info())
    }

    pub fn release_image(&self, key: &str) {
        let _ = self.images.remove(key);
    }
}

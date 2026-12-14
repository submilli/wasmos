//! OS control operations (`stop`, `delete`, `get`, `list`, `signal`, `resize`, `wait`, `attach`)
//! and named virtual network management on [`DaemonState`].

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use wasmos_vm::{NetworkSpec, Os};

use crate::console::{AttachSession, ConsoleBroker};
use crate::error::{DaemonError, ErrorCode};
use crate::protocol::{
    AttachExit, OsLifecycleState, OsSummary, OutcomeInfo, WaitResult, WinSizeSpec,
};
use crate::table::{DaemonState, OsPhase, validate_os_name};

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
                OsPhase::Created(_) => {
                    let res = Arc::new(WaitResult {
                        id: id_num,
                        exit_code: 143,
                        outcome: OutcomeInfo::Shutdown,
                        main_pid: 0,
                        crashes: Vec::new(),
                        main_crash: None,
                        fork_refusals: Vec::new(),
                        oom_count: 0,
                    });
                    let old_os =
                        std::mem::replace(&mut entry.phase, OsPhase::Ended(Arc::clone(&res)));
                    let done_tx = entry.done_tx.clone();
                    let broker = Arc::clone(&entry.console);
                    let summary = self.summarize(entry);
                    if entry.rm {
                        if let Some(removed) = table.by_id.remove(&id_num) {
                            if let Some(name) = removed.name {
                                table.by_name.remove(&name);
                            }
                        }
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
            let id_num = Self::resolve_id(&table, target)?;
            let entry = table
                .by_id
                .get(&id_num)
                .ok_or_else(|| DaemonError::remote(ErrorCode::NotFound, "OS not found"))?;
            entry.done_rx.clone()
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

    /// Stops and removes every OS on daemon shutdown.
    pub async fn shutdown_all(&self, grace: Duration) {
        let ids: Vec<String> = self
            .lock_oses()
            .by_id
            .keys()
            .map(ToString::to_string)
            .collect();
        for id in &ids {
            let _ = self.stop(id, Some(grace)).await;
            let _ = self.delete(id, true).await;
        }
        self.lock_networks().clear();
    }
}

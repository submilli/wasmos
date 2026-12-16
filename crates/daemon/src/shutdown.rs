//! Ordered daemon shutdown: stop every OS in reverse creation order, drain in-flight starts,
//! tear down virtual networks, and release all host resources (`docs/arch.md` §13.5;
//! `docs/arch-plan.md` M8-09).

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::Duration;

use wasmos_vm::Os;

use crate::protocol::{AttachExit, OutcomeInfo, WaitResult};
use crate::table::{DaemonState, OsPhase};

impl DaemonState {
    /// Immediately kills every currently running OS (used when a second termination signal
    /// interrupts a graceful daemon shutdown).
    pub fn kill_all_now(&self) {
        let running: Vec<Arc<Os>> = {
            let table = self.lock_oses();
            table
                .by_id
                .values()
                .filter_map(|e| match &e.phase {
                    OsPhase::Running(os) => Some(Arc::clone(os)),
                    _ => None,
                })
                .collect()
        };
        for os in running {
            os.kill();
        }
    }

    /// Stops and removes every OS in reverse creation order (newest first), drains any in-flight
    /// `Starting` OSes, and tears down all named virtual networks (`docs/arch.md` §13.5;
    /// `docs/arch-plan.md` M8-09).
    ///
    /// Running OSes receive `SIGTERM` in reverse creation order and share the single `grace`
    /// deadline concurrently so N unresponsive OSes do not multiply total shutdown time by N.
    pub async fn shutdown_all(&self, grace: Duration) -> Vec<u64> {
        self.begin_shutdown();
        let mut stopped_order = Vec::new();

        loop {
            let mut created_cleanup = Vec::new();
            let mut running = Vec::new();
            let mut had_starting = false;

            {
                let mut table = self.lock_oses();
                let ids: Vec<u64> = table.by_id.keys().rev().copied().collect();
                for id in ids {
                    let phase_kind = table.by_id.get(&id).map(|e| match &e.phase {
                        OsPhase::Created(_) => 0_u8,
                        OsPhase::Starting => 1_u8,
                        OsPhase::Running(_) => 2_u8,
                        OsPhase::Ended(_) => 3_u8,
                    });
                    match phase_kind {
                        Some(0) => {
                            if let Some(removed) = table.by_id.remove(&id) {
                                if let Some(name) = removed.name {
                                    table.by_name.remove(&name);
                                }
                                created_cleanup.push((
                                    id,
                                    removed.phase,
                                    removed.console,
                                    removed.done_tx,
                                ));
                                stopped_order.push(id);
                            }
                        }
                        Some(1) => {
                            had_starting = true;
                        }
                        Some(2) => {
                            if let Some(entry) = table.by_id.get(&id) {
                                if let OsPhase::Running(os) = &entry.phase {
                                    running.push((id, Arc::clone(os), entry.done_rx.clone()));
                                }
                            }
                        }
                        Some(3) => {
                            if let Some(removed) = table.by_id.remove(&id) {
                                if let Some(name) = removed.name {
                                    table.by_name.remove(&name);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }

            // Drop unstarted `Created` OSes and notify any attached/waiting clients.
            for (id, phase, broker, done_tx) in created_cleanup {
                drop(phase);
                let res = Arc::new(WaitResult {
                    id,
                    exit_code: 143,
                    outcome: OutcomeInfo::Shutdown,
                    main_pid: 0,
                    crashes: Vec::new(),
                    main_crash: None,
                    fork_refusals: Vec::new(),
                    oom_count: 0,
                });
                broker
                    .finish(AttachExit {
                        exit_code: 143,
                        outcome: OutcomeInfo::Shutdown,
                    })
                    .await;
                let _ = done_tx.send(Some(res));
            }

            // Signal all running OSes in reverse creation order so they share one grace window.
            let mut watchers = Vec::with_capacity(running.len());
            for (id, os, done_rx) in running {
                if grace.is_zero() {
                    os.kill();
                } else {
                    os.shutdown(grace);
                }
                drop(os);
                stopped_order.push(id);
                watchers.push((id, done_rx));
            }

            // Wait for every signaled OS to finish teardown (bounded by grace + safety margin).
            let deadline = tokio::time::Instant::now()
                .checked_add(grace.saturating_add(Duration::from_secs(2)))
                .unwrap_or_else(tokio::time::Instant::now);
            for (id, mut done_rx) in watchers {
                let wait_fut = async {
                    while done_rx.borrow().is_none() {
                        if done_rx.changed().await.is_err() {
                            break;
                        }
                    }
                };
                if tokio::time::timeout_at(deadline, wait_fut).await.is_err() {
                    let stray = {
                        let table = self.lock_oses();
                        table.by_id.get(&id).and_then(|e| match &e.phase {
                            OsPhase::Running(os) => Some(Arc::clone(os)),
                            _ => None,
                        })
                    };
                    if let Some(os) = stray {
                        os.kill();
                        drop(os);
                        while done_rx.borrow().is_none() {
                            if done_rx.changed().await.is_err() {
                                break;
                            }
                        }
                    }
                }
                let mut table = self.lock_oses();
                if let Some(removed) = table.by_id.remove(&id) {
                    if let Some(name) = removed.name {
                        table.by_name.remove(&name);
                    }
                }
            }

            if !had_starting && self.lock_oses().by_id.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        // Tear down all named virtual networks (aborts published host TCP ingress listeners)
        // and release cached unpacked base images.
        self.lock_networks().clear();
        self.images.clear();
        // Yield so aborted listener tasks run their destructors and release host sockets before
        // the caller unlocks `wasmosd.lock`.
        tokio::task::yield_now().await;
        self.activity_notify.notify_waiters();
        stopped_order
    }
}

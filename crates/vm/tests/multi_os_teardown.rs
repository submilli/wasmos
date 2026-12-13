//! M8-02: OSes torn down while every vCPU of the Host is busy leave the other OSes running and
//! nothing of their own behind (`docs/arch.md` §12.2, §13.1; `docs/arch-plan.md` M8-02).
//!
//! The load is shells that keep each of their vCPUs in a loop. Six OSes of three vCPUs run on
//! a Host of four workers, so the worker pool multiplexes them while OSes end around them.

#![allow(clippy::panic)]

mod support;

use std::sync::Arc;
use std::time::Duration;

use support::{OsState, Tenant, busybox, busybox_config, test_runtime};
use wasmos_vm::{Host, HostConfig, OsOutcome};

/// The vCPUs of each OS.
const VCPUS: usize = 3;

/// The workers of the Host: fewer than the vCPUs of two OSes, on any machine.
const WORKERS: usize = 4;

fn new_host() -> Arc<Host> {
    let config = HostConfig { workers: WORKERS, ..HostConfig::default() };
    Arc::new(Host::new(config).unwrap_or_else(|e| panic!("Host::new: {e:?}")))
}

/// A shell that keeps every vCPU of its OS busy, prints `ready`, and when a line comes answers
/// it with its name.
fn busy_script(name: &str) -> String {
    let mut script = String::new();
    for _ in 0..VCPUS {
        script.push_str("(while :; do :; done) &\n");
    }
    script.push_str(&format!("echo ready\nread line\necho \"$line-{name}\"\n"));
    script
}

/// Starts an OS named `name` running [`busy_script`] and waits until it is ready.
async fn start_busy(host: &Arc<Host>, busybox: &Arc<[u8]>, name: &str) -> Tenant {
    let mut config = busybox_config(busybox, &busy_script(name));
    config.vcpus = VCPUS;
    config.memory_max = 64 << 20;
    let mut tenant = Tenant::start(host, name, config).await;
    tenant.await_line("ready").await;
    tenant
}

#[test]
fn oses_stopped_under_load_leave_the_others_running() {
    let host = new_host();
    let busybox = busybox();

    test_runtime().block_on(async {
        let mut tenants = Vec::new();
        for i in 0..6 {
            tenants.push(start_busy(&host, &busybox, &format!("os-{i}")).await);
        }
        let ids: Vec<_> = tenants.iter().map(|t| t.handle.id()).collect();
        let listed = host.oses();
        assert_eq!(listed.iter().map(|info| info.id).collect::<Vec<_>>(), ids);
        assert!(listed.iter().all(|info| info.state == OsState::Running), "{listed:?}");

        // Three OSes end three ways while all six are busy: killed, shut down with a grace
        // period, and their handle dropped.
        let mut tenants = tenants.into_iter();
        let (Some(killed), Some(stopped), Some(dropped)) =
            (tenants.next(), tenants.next(), tenants.next())
        else {
            panic!("six OSes started");
        };
        let survivors: Vec<_> = tenants.collect();

        killed.handle.kill();
        let (run, stdout) = killed.finish().await;
        assert_eq!(run.outcome, OsOutcome::Shutdown, "{run:?}");
        assert_eq!(stdout, "ready\n");

        stopped.handle.shutdown(Duration::from_millis(100));
        let (run, stdout) = stopped.finish().await;
        // `SIGTERM` ends the shell, blocked in `read`, within the grace period.
        assert_eq!(run.outcome, OsOutcome::Signaled(15), "{run:?}");
        assert_eq!(stdout, "ready\n");

        let Tenant { handle, leak, .. } = dropped;
        drop(handle);
        leak.assert_released();

        // The three that ended are gone from the Host; the others still run, still busy.
        let listed = host.oses();
        let survivor_ids: Vec<_> = survivors.iter().map(|t| t.handle.id()).collect();
        assert_eq!(listed.iter().map(|info| info.id).collect::<Vec<_>>(), survivor_ids);
        assert!(listed.iter().all(|info| info.state == OsState::Running), "{listed:?}");
        for tenant in &survivors {
            assert_eq!(tenant.handle.active_vcpu_count(), VCPUS, "{} still busy", tenant.name);
        }
        let vcpus: usize = listed.iter().map(|info| info.vcpus).sum();
        assert!(vcpus > host.worker_count(), "{vcpus} vCPUs share {} workers", host.worker_count());

        for tenant in survivors {
            tenant.send("go").await;
            let name = tenant.name.clone();
            let (run, stdout) = tenant.finish().await;
            assert_eq!(run.outcome, OsOutcome::Exited(0), "{name}: {run:?}");
            assert_eq!(stdout, format!("ready\ngo-{name}\n"), "{name}");
        }
    });
    assert_eq!(host.os_count(), 0);
    assert_eq!(host.live_address_spaces(), 0, "every process memory of every OS is gone");
}

/// OSes that run [`busy_script`] in each wave.
const WAVE: usize = 6;

#[test]
fn waves_of_oses_come_and_go_under_load() {
    let host = new_host();
    let busybox = busybox();

    test_runtime().block_on(async {
        for wave in 0..3 {
            let mut tenants = Vec::new();
            for i in 0..WAVE {
                tenants.push(start_busy(&host, &busybox, &format!("w{wave}-{i}")).await);
            }
            assert_eq!(host.os_count(), WAVE);
            // Every third OS is killed; the others answer and exit, in reverse order of
            // start, while the killed ones are still being torn down.
            let mut ended = Vec::new();
            for (i, tenant) in tenants.iter().enumerate() {
                if i % 3 == 0 {
                    tenant.handle.kill();
                }
            }
            for (i, tenant) in tenants.into_iter().enumerate().rev() {
                if i % 3 != 0 {
                    tenant.send("go").await;
                }
                let name = tenant.name.clone();
                ended.push((i, name, tenant.finish().await));
            }
            for (i, name, (run, stdout)) in ended {
                if i % 3 == 0 {
                    assert_eq!(run.outcome, OsOutcome::Shutdown, "{name}: {run:?}");
                    assert_eq!(stdout, "ready\n", "{name}");
                } else {
                    assert_eq!(run.outcome, OsOutcome::Exited(0), "{name}: {run:?}");
                    assert_eq!(stdout, format!("ready\ngo-{name}\n"), "{name}");
                }
            }
            assert_eq!(host.os_count(), 0, "wave {wave}");
            assert_eq!(host.live_address_spaces(), 0, "wave {wave}");
        }
    });
    let stats = host.module_cache_stats();
    assert_eq!(stats.misses, 1, "eighteen OSes, one compiled busybox: {stats:?}");
}

//! M8-02: many OSes with several vCPUs each in one process keep their namespaces and their
//! budgets apart (`docs/arch.md` §13.1, §13.2; `docs/arch-plan.md` M8-02).
//!
//! Each test runs its OSes at the same time on one Host: every shell prints `ready` once it has
//! set up what is its own and then waits on its console, and the test lets them go on only when
//! all are at that point.

#![allow(clippy::panic)]

mod support;

use std::sync::Arc;

use support::{OsState, Tenant, busybox, busybox_config, new_host, test_runtime};
use wasmos_vm::{OomPolicy, OsOutcome};

/// The OSes of a test.
const OSES: usize = 4;

/// The vCPUs of OS `i`: two to four.
fn vcpus(i: usize) -> usize {
    2_usize.saturating_add(i % 3)
}

/// What OS `name` sets up before `ready`: its own file in `/tmp`, `sleeps` sleeping processes,
/// and a server on TCP port 7000 of its loopback that answers with its name. The same port in
/// every OS: each binds it in its own network namespace. `ready` is printed once the server
/// answers. Sent `kill`, it first kills every process it can and reaps them.
fn namespace_script(name: &str, sleeps: usize) -> String {
    format!(
        "echo {name} > /tmp/mark\n\
         i=0; while [ $i -lt {sleeps} ]; do sleep 600 & i=$((i+1)); done\n\
         nc -ll -p 7000 -e echo {name} &\n\
         until [ \"$(nc 127.0.0.1 7000 </dev/null 2>/dev/null)\" = {name} ]\n\
         do usleep 20000; done\n\
         echo ready\n\
         read cmd\n\
         [ \"$cmd\" = kill ] && kill -9 -1 && wait\n\
         echo \"host=$(hostname) uname=$(uname -n) pid=$$ nproc=$(nproc)\"\n\
         echo \"mark=$(cat /tmp/mark) tmp=$(ls /tmp | tr '\\n' ' ') tenant=$(cat /etc/tenant)\"\n\
         echo \"sleeps=$(pidof sleep | wc -w) net=$(nc 127.0.0.1 7000 </dev/null 2>/dev/null)\"\n"
    )
}

#[test]
fn many_oses_with_several_vcpus_keep_their_namespaces_apart() {
    let host = new_host();
    let busybox = busybox();

    test_runtime().block_on(async {
        let mut tenants = Vec::new();
        for i in 0..OSES {
            let name = format!("os-{i}");
            let script = namespace_script(&name, i.saturating_add(1));
            let mut config = busybox_config(&busybox, &script);
            let tenant = format!("{name}\n").into_bytes();
            config.rootfs.insert_file("/etc/tenant", 0o644, tenant);
            config.hostname = name.clone();
            config.vcpus = vcpus(i);
            config.memory_max = 64 << 20;
            tenants.push(Tenant::start(&host, &name, config).await);
        }
        for tenant in &mut tenants {
            tenant.await_line("ready").await;
        }
        // Every OS is up at once: each has its file, its sleepers and its server on port 7000.
        let listed = host.oses();
        assert_eq!(listed.len(), OSES, "{listed:?}");
        assert!(listed.iter().all(|info| info.state == OsState::Running), "{listed:?}");

        // The first OS kills every process it can (`kill -9 -1`), and ends, before the others
        // go on: their sleepers and servers are still there.
        let mut tenants = tenants.into_iter();
        let mut results = Vec::new();
        if let Some(first) = tenants.next() {
            first.send("kill").await;
            results.push((first.name.clone(), first.finish().await));
        }
        for tenant in tenants {
            tenant.send("check").await;
            results.push((tenant.name.clone(), tenant.finish().await));
        }

        for (i, (name, (run, stdout))) in results.iter().enumerate() {
            assert_eq!(run.outcome, OsOutcome::Exited(0), "{name}: {run:?}\n{stdout}");
            let (sleeps, net) =
                if i == 0 { (0, String::new()) } else { (i.saturating_add(1), name.clone()) };
            let expected = format!(
                "ready\n\
                 host={name} uname={name} pid=1 nproc={}\n\
                 mark={name} tmp=mark  tenant={name}\n\
                 sleeps={sleeps} net={net}\n",
                vcpus(i)
            );
            assert_eq!(stdout, &expected, "{name}");
        }
    });
    assert_eq!(host.os_count(), 0);
    assert_eq!(host.live_address_spaces(), 0, "every process memory of every OS is gone");
    let stats = host.module_cache_stats();
    assert_eq!(stats.misses, 1, "busybox compiled once for all the OSes: {stats:?}");
}

/// Sleepers each budget OS starts.
const SLEEPERS: u64 = 8;

/// The `pids.max` of the OS that runs out of tasks.
const PIDS_MAX: u64 = 6;

/// What an OS does with its budget once it is let go: `hog` grows a shell variable past its
/// memory limit; every other OS grows one of 2 MiB, then starts up to [`SLEEPERS`] sleepers in a
/// subshell, which ends when a fork is refused, notes in `/tmp/n` how many it has started, and
/// kills them all with the built-in `kill`, which needs no fork.
fn budget_script(hog: bool) -> String {
    let len = if hog { 256 << 20 } else { 2 << 20 };
    format!(
        "echo ready\n\
         read go\n\
         x=$(yes 0123456789abcdef | head -c {len})\n\
         wait\n\
         (n=0; while [ $n -lt {SLEEPERS} ]; do sleep 600 & n=$((n+1)); echo $n > /tmp/n; done)\n\
         rc=$?\n\
         kill -9 -1\n\
         wait\n\
         read n < /tmp/n\n\
         echo \"len=${{#x}} started=$n rc=$rc\"\n"
    )
}

#[test]
fn one_os_at_its_limits_leaves_the_budgets_of_the_others_alone() {
    let host = new_host();
    let busybox = busybox();

    test_runtime().block_on(async {
        // OS 0 runs out of memory; OS 1 may hold only six tasks; OSes 2 and 3 have room for both.
        let mut tenants = Vec::new();
        for i in 0..OSES {
            let name = format!("os-{i}");
            let mut config = busybox_config(&busybox, &budget_script(i == 0));
            config.vcpus = vcpus(i);
            // A busybox process is charged about 5.5 MiB: the sleepers fit in 128 MiB.
            config.memory_max = if i == 0 { 48 << 20 } else { 128 << 20 };
            config.oom_policy = OomPolicy::KillOs;
            if i == 1 {
                config.pids_max = PIDS_MAX;
            }
            tenants.push(Tenant::start(&host, &name, config).await);
        }
        for tenant in &mut tenants {
            tenant.await_line("ready").await;
        }
        let budgets: Vec<_> = tenants.iter().map(|t| Arc::clone(t.handle.budget())).collect();
        for (i, budget) in budgets.iter().enumerate() {
            for other in budgets.iter().skip(i.saturating_add(1)) {
                assert!(!Arc::ptr_eq(budget, other), "each OS has a budget of its own");
            }
        }

        for tenant in &tenants {
            tenant.send("go").await;
        }
        let mut results = Vec::new();
        for tenant in tenants {
            let name = tenant.name.clone();
            let (run, stdout) = tenant.finish().await;
            let oom_count = run.oom_count;
            results.push((name, (run, stdout), oom_count));
        }

        for (i, (name, (run, stdout), oom_count)) in results.iter().enumerate() {
            if i == 0 {
                assert!(matches!(run.outcome, OsOutcome::OomKilled(_)), "{name}: {run:?}");
                assert!(*oom_count >= 1, "{name}: {run:?}");
                assert_eq!(stdout, "ready\n", "{name}");
                continue;
            }
            assert_eq!(run.outcome, OsOutcome::Exited(0), "{name}: {run:?}\n{stdout}");
            assert_eq!(*oom_count, 0, "{name}: another OS's limit is not this one's: {run:?}");
            // Under a `pids.max` of six, the shell and the subshell leave room for four
            // sleepers, and the subshell's fifth fork fails (`sh` exits 2).
            let (started, rc) =
                if i == 1 { (PIDS_MAX.saturating_sub(2), 2) } else { (SLEEPERS, 0) };
            let expected = format!("ready\nlen={} started={started} rc={rc}\n", 2 << 20);
            assert_eq!(stdout, &expected, "{name}");
        }
    });
    assert_eq!(host.os_count(), 0);
    assert_eq!(host.live_address_spaces(), 0);
}

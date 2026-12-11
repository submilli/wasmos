//! `/sys/fs/cgroup`: the OS as one cgroup v2, the root of its own namespace, with the files
//! container-aware runtimes size themselves from (`docs/arch.md` §12.7). Each value is the
//! OS's configuration or what it uses now: the CPU limit is its vCPUs, the memory limit its
//! `memory.max`, the task limit its `pids.max`, and `memory.oom.group` its OOM policy. The files
//! are read-only and the cgroup has no children.

#![forbid(unsafe_code)]

use std::fmt::Write as _;

use wasmos_abi::linux::{DT_DIR, DT_REG};
use wasmos_abi::wire::DirEntry;

use super::dev_proc::{ProcNode, ProcView};
use super::path::hash_ino;

/// Where the cgroup is mounted.
pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// Standard Linux cgroup v2 `cpu.max` period in microseconds (100 ms).
pub const CPU_MAX_PERIOD_US: u64 = 100_000;

/// The controllers, in the order Linux lists them.
const CONTROLLERS: [&str; 4] = ["cpuset", "cpu", "memory", "pids"];

/// Every file of the cgroup. What reads them:
/// - `cpu.max` and `cpu.weight`: Go's default `GOMAXPROCS`, Rust's `available_parallelism`,
///   libuv's (Node's `os.availableParallelism()`), the JVM and .NET;
/// - `memory.max` and `memory.high`: libuv's constrained memory, which sizes Node's heap;
///   with `memory.swap.max`, `memory.stat` and `cpuset.cpus`, the JVM's and .NET's limits.
const FILES: [&str; 24] = [
    "cgroup.controllers",
    "cgroup.procs",
    "cgroup.subtree_control",
    "cgroup.threads",
    "cgroup.type",
    "cpu.max",
    "cpu.weight",
    "cpuset.cpus",
    "cpuset.cpus.effective",
    "cpuset.mems",
    "cpuset.mems.effective",
    "memory.current",
    "memory.events",
    "memory.high",
    "memory.low",
    "memory.max",
    "memory.min",
    "memory.oom.group",
    "memory.stat",
    "memory.swap.current",
    "memory.swap.max",
    "pids.current",
    "pids.events",
    "pids.max",
];

/// `/proc/cgroups`: each controller on the unified hierarchy (0), in one cgroup, enabled. The
/// JVM reads it to tell cgroup v2 from v1 before it reads anything else.
#[must_use]
pub fn proc_cgroups() -> Vec<u8> {
    let mut out = String::from("#subsys_name\thierarchy\tnum_cgroups\tenabled\n");
    for c in CONTROLLERS {
        let _ = writeln!(out, "{c}\t0\t1\t1");
    }
    out.into_bytes()
}

/// The node at `norm_path`, `/sys/fs/cgroup` or a file in it.
#[must_use]
pub fn lookup(norm_path: &str, view: &ProcView) -> Option<ProcNode> {
    if norm_path == CGROUP_ROOT {
        let mut entries = vec![
            de(hash_ino(CGROUP_ROOT), DT_DIR, "."),
            de(hash_ino("/sys/fs"), DT_DIR, ".."),
        ];
        for name in FILES {
            entries.push(de(hash_ino(&format!("{CGROUP_ROOT}/{name}")), DT_REG, name));
        }
        return Some(ProcNode::Dir(entries));
    }
    let name = norm_path.strip_prefix(CGROUP_ROOT)?.strip_prefix('/')?;
    file(name, view).map(|text| ProcNode::File(text.into_bytes()))
}

/// `0` or `0-<n-1>`: the CPUs of `vcpu_count` vCPUs, as a Linux CPU list.
#[must_use]
pub fn cpu_list(vcpu_count: usize) -> String {
    match vcpu_count.max(1) {
        1 => "0\n".to_string(),
        nr => format!("0-{}\n", nr.saturating_sub(1)),
    }
}

fn file(name: &str, view: &ProcView) -> Option<String> {
    let nr = u64::try_from(view.vcpu_count.max(1)).unwrap_or(1);
    let used = view.mem_used_bytes;
    Some(match name {
        "cgroup.controllers" => format!("{}\n", CONTROLLERS.join(" ")),
        "cgroup.procs" => ids(view.procs.values().filter(|p| p.state != 'Z').map(|p| p.pid)),
        "cgroup.threads" => ids(view.procs.values().flat_map(|p| p.tasks.iter().map(|&(tid, _)| tid))),
        "cgroup.subtree_control" => "\n".to_string(),
        "cgroup.type" => "domain\n".to_string(),
        "cpu.max" => format!("{} {CPU_MAX_PERIOD_US}\n", nr.saturating_mul(CPU_MAX_PERIOD_US)),
        "cpu.weight" => "100\n".to_string(),
        "cpuset.cpus" | "cpuset.cpus.effective" => cpu_list(view.vcpu_count),
        "cpuset.mems" | "cpuset.mems.effective" => "0\n".to_string(),
        "memory.current" => format!("{used}\n"),
        "memory.events" => {
            let (oom, kill) = (view.mem_oom_count, view.mem_oom_kill_count);
            format!("low 0\nhigh 0\nmax {oom}\noom {oom}\noom_kill {kill}\noom_group_kill {kill}\n")
        }
        // The one limit is `memory.max`: nothing is reclaimed or throttled before it.
        "memory.high" => "max\n".to_string(),
        "memory.low" | "memory.min" => "0\n".to_string(),
        "memory.max" => limit(view.mem_total_bytes),
        "memory.oom.group" => format!("{}\n", u8::from(view.oom_group)),
        "memory.stat" => memory_stat(used),
        // Nothing is ever swapped.
        "memory.swap.current" | "memory.swap.max" => "0\n".to_string(),
        "pids.current" => format!("{}\n", view.pids_current),
        "pids.events" => format!("max {}\n", view.pids_max_events),
        "pids.max" => limit(view.pids_max),
        _ => return None,
    })
}

/// A limit, or `max` for none.
fn limit(value: u64) -> String {
    if value == u64::MAX { "max\n".to_string() } else { format!("{value}\n") }
}

fn ids(ids: impl Iterator<Item = i32>) -> String {
    let mut out = String::new();
    for id in ids {
        let _ = writeln!(out, "{id}");
    }
    out
}

/// What the OS has charged is all counted as anonymous memory in use: there is no page cache
/// to reclaim, so a runtime that subtracts `inactive_file` from `memory.current` (.NET, the
/// JVM) gets the same figure.
fn memory_stat(used: u64) -> String {
    let mut out = format!("anon {used}\n");
    for key in ["file", "kernel", "kernel_stack", "pagetables", "sock", "shmem", "file_mapped", "file_dirty", "file_writeback", "inactive_anon"] {
        let _ = writeln!(out, "{key} 0");
    }
    let _ = writeln!(out, "active_anon {used}");
    for key in ["inactive_file", "active_file", "unevictable"] {
        let _ = writeln!(out, "{key} 0");
    }
    out
}

fn de(ino: u64, dtype: u8, name: &str) -> DirEntry {
    DirEntry { ino, dtype, name: name.to_string() }
}

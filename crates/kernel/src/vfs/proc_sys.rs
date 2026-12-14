//! The files of `/proc` that describe the system rather than a process: `/proc/version`,
//! `/proc/cgroups` and `/proc/sys` (`docs/arch.md` §12.7). The names agree with `uname`
//! (`uts.rs`) and the limits with the OS's cgroup (`cgroup.rs`).

#![forbid(unsafe_code)]

use wasmos_abi::linux::{DT_DIR, DT_REG};
use wasmos_abi::wire::DirEntry;

use super::cgroup;
use super::dev_proc::{ProcNode, ProcView};
use crate::uts;

/// Writable OS-wide `uname -m` setting (`/proc/sys/kernel/arch`).
pub const KERNEL_ARCH_PATH: &str = "/proc/sys/kernel/arch";

/// Highest PID (`/proc/sys/kernel/pid_max`): Linux's `PID_MAX_LIMIT` on 64-bit hosts, the
/// value a container sees on any host with more than 32 CPUs.
pub const PID_MAX: u64 = 4_194_304;

fn de(ino: u64, dtype: u8, name: &str) -> DirEntry {
    DirEntry { ino, dtype, name: name.to_string() }
}

/// The node at `norm_path`, if it is one of these.
#[must_use]
pub fn lookup(norm_path: &str, view: &ProcView) -> Option<ProcNode> {
    let file = |b: Vec<u8>| Some(ProcNode::File(b));
    match norm_path {
        "/proc/version" => file(uts::proc_version().into_bytes()),
        "/proc/cgroups" => file(cgroup::proc_cgroups()),
        "/proc/sys" => Some(ProcNode::Dir(vec![
            de(17, DT_DIR, "."), de(1, DT_DIR, ".."), de(28, DT_DIR, "fs"), de(18, DT_DIR, "kernel"), de(24, DT_DIR, "net"),
        ])),
        "/proc/sys/net" => Some(ProcNode::Dir(vec![de(24, DT_DIR, "."), de(17, DT_DIR, ".."), de(25, DT_DIR, "ipv4")])),
        "/proc/sys/net/ipv4" => Some(ProcNode::Dir(vec![
            de(25, DT_DIR, "."), de(24, DT_DIR, ".."), de(26, DT_REG, "ip_local_port_range"),
        ])),
        "/proc/sys/net/ipv4/ip_local_port_range" => file(
            format!("{}\t{}\n", crate::net::EPHEMERAL_PORT_FIRST, crate::net::EPHEMERAL_PORT_LAST).into_bytes(),
        ),
        "/proc/sys/kernel" => Some(ProcNode::Dir(vec![
            de(18, DT_DIR, "."), de(17, DT_DIR, ".."), de(36, DT_REG, "arch"),
            de(33, DT_REG, "domainname"), de(21, DT_REG, "hostname"), de(23, DT_REG, "ngroups_max"),
            de(19, DT_REG, "osrelease"), de(20, DT_REG, "ostype"), de(22, DT_REG, "pid_max"),
            de(34, DT_REG, "threads-max"), de(35, DT_REG, "version"),
        ])),
        KERNEL_ARCH_PATH => file(view.uts.machine_line()),
        "/proc/sys/kernel/osrelease" => file(format!("{}\n", uts::RELEASE).into_bytes()),
        "/proc/sys/kernel/ostype" => file(format!("{}\n", uts::SYSNAME).into_bytes()),
        "/proc/sys/kernel/version" => file(format!("{}\n", uts::VERSION).into_bytes()),
        "/proc/sys/kernel/hostname" => file(view.uts.hostname_line()),
        "/proc/sys/kernel/domainname" => file(view.uts.domainname_line()),
        "/proc/sys/kernel/pid_max" => file(format!("{PID_MAX}\n").into_bytes()),
        // Tasks the OS may hold: its `pids.max`, which Linux's `threads-max` bounds the same way.
        "/proc/sys/kernel/threads-max" => file(format!("{}\n", view.pids_max.min(PID_MAX)).into_bytes()),
        "/proc/sys/kernel/ngroups_max" => file(b"65536\n".to_vec()),
        _ => crate::inotify::proc_sys_node(norm_path),
    }
}

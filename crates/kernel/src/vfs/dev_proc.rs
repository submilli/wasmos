//! Isolated synthetic `/dev` (`DevFs`) and `/proc` (`ProcFs`) filesystems.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt::Write as _;

use wasmos_abi::linux::{DT_CHR, DT_DIR, DT_LNK, DT_REG, S_IFCHR, S_IFDIR, S_IFLNK, S_IFREG};
use wasmos_abi::wire::{DirEntry, KStat};
use wasmos_abi::{Errno, RV64_ISA};

use super::path::{hash_ino, read_slice_at};
use crate::dyncall_counts::DyncallCounts;

const DEFAULT_MTIME: i64 = 1_700_000_000;

/// Character device kinds exposed under `/dev`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CharDevice {
    Null,
    Zero,
    Full,
    Urandom,
    Tty,
}

impl CharDevice {
    #[must_use]
    pub const fn rdev(self) -> u64 {
        match self {
            Self::Null => (1 << 8) | 3,
            Self::Zero => (1 << 8) | 5,
            Self::Full => (1 << 8) | 7,
            Self::Urandom => (1 << 8) | 9,
            Self::Tty => 5 << 8,
        }
    }
}

/// Snapshot of one process for `/proc` synthesis.
#[derive(Clone, Debug)]
pub struct ProcEntrySnapshot {
    pub pid: i32,
    pub ppid: i32,
    pub pgid: i32,
    pub sid: i32,
    pub state: char,
    pub comm: String,
    pub exe: String,
    pub cwd: String,
    pub argv: Vec<String>,
    pub env: Vec<String>,
    pub vm_size_bytes: u64,
    pub vm_rss_bytes: u64,
    pub num_threads: usize,
    /// Each open descriptor with the target of its `/proc/<pid>/fd/<n>` link.
    pub fds: Vec<(i32, String)>,
    /// `/proc/<pid>/dyncall` (`docs/abi.md` §12.7).
    pub dyncall: DyncallCounts,
    pub utime_ticks: u64,
    pub stime_ticks: u64,
    pub cutime_ticks: u64,
    pub cstime_ticks: u64,
    /// Clock ticks since boot at which the process was created.
    pub start_ticks: u64,
}

impl ProcEntrySnapshot {
    /// Target of the `/proc/<pid>/fd/<fd>` link, if `fd` is open.
    #[must_use]
    pub fn fd_link(&self, fd: i32) -> Option<&str> {
        self.fds.iter().find(|(f, _)| *f == fd).map(|(_, t)| t.as_str())
    }
}

/// Snapshot of system & process state used when reading `/proc` and `/sys`.
#[derive(Clone, Debug)]
pub struct ProcView {
    pub current_pid: i32,
    pub vcpu_count: usize,
    pub mem_total_bytes: u64,
    pub mem_used_bytes: u64,
    pub mem_oom_count: u64,
    pub mem_oom_kill_count: u64,
    pub pids_max: u64,
    pub pids_current: u64,
    pub pids_max_events: u64,
    pub uptime_secs: u64,
    pub procs: BTreeMap<i32, ProcEntrySnapshot>,
}

/// One block per vCPU. The `isa` line is the RV64 instruction set executable memory runs
/// (`docs/arch.md` §8.9), as Linux on riscv64 prints it.
fn format_cpuinfo(vcpu_count: usize) -> Vec<u8> {
    let nr = vcpu_count.max(1);
    let mut out = String::with_capacity(nr.saturating_mul(144));
    for cpu in 0..nr {
        if cpu > 0 {
            out.push('\n');
        }
        let _ = write!(
            out,
            "processor\t: {cpu}\nBogoMIPS\t: 2000.00\nFeatures\t: memory64 bulk-memory exnref simd128 tail-call\nCPU architecture: wasm64\nisa\t\t: {RV64_ISA}\n"
        );
    }
    out.into_bytes()
}

fn format_proc_stat(vcpu_count: usize) -> Vec<u8> {
    let nr = vcpu_count.max(1);
    let nr_u64 = u64::try_from(nr).unwrap_or(1);
    let user = 100_u64.saturating_mul(nr_u64);
    let sys = 50_u64.saturating_mul(nr_u64);
    let idle = 10_000_u64.saturating_mul(nr_u64);
    let mut out = String::with_capacity(nr.saturating_mul(40).saturating_add(128));
    let _ = writeln!(out, "cpu  {user} 0 {sys} {idle} 0 0 0 0 0 0");
    for cpu in 0..nr {
        let _ = writeln!(out, "cpu{cpu} 100 0 50 10000 0 0 0 0 0 0");
    }
    out.push_str("ctxt 250\nbtime 1700000000\nprocesses 1\nprocs_running 1\nprocs_blocked 0\n");
    out.into_bytes()
}

fn de(ino: u64, dtype: u8, name: impl Into<String>) -> DirEntry {
    DirEntry { ino, dtype, name: name.into() }
}

fn join_nul(items: &[String]) -> ProcNode {
    let mut out = Vec::new();
    for item in items {
        out.extend_from_slice(item.as_bytes());
        out.push(0);
    }
    ProcNode::File(out)
}

#[derive(Clone, Copy)]
enum DevNode {
    Dir { ino: u64, mode: u32 },
    Char { ino: u64, mode: u32, dev: CharDevice },
    Symlink { ino: u64, target: &'static str },
}

const DEV_NODES: &[(&str, DevNode)] = &[
    ("/dev", DevNode::Dir { ino: 30, mode: 0o755 }),
    ("/dev/console", DevNode::Char { ino: 37, mode: 0o600, dev: CharDevice::Tty }),
    ("/dev/fd", DevNode::Symlink { ino: 39, target: "/proc/self/fd" }),
    ("/dev/full", DevNode::Char { ino: 43, mode: 0o666, dev: CharDevice::Full }),
    ("/dev/null", DevNode::Char { ino: 32, mode: 0o666, dev: CharDevice::Null }),
    ("/dev/pts", DevNode::Dir { ino: 31, mode: 0o755 }),
    ("/dev/pts/0", DevNode::Char { ino: 38, mode: 0o620, dev: CharDevice::Tty }),
    ("/dev/random", DevNode::Char { ino: 35, mode: 0o666, dev: CharDevice::Urandom }),
    ("/dev/stderr", DevNode::Symlink { ino: 42, target: "/proc/self/fd/2" }),
    ("/dev/stdin", DevNode::Symlink { ino: 40, target: "/proc/self/fd/0" }),
    ("/dev/stdout", DevNode::Symlink { ino: 41, target: "/proc/self/fd/1" }),
    ("/dev/tty", DevNode::Char { ino: 36, mode: 0o666, dev: CharDevice::Tty }),
    ("/dev/urandom", DevNode::Char { ino: 34, mode: 0o666, dev: CharDevice::Urandom }),
    ("/dev/zero", DevNode::Char { ino: 33, mode: 0o666, dev: CharDevice::Zero }),
];

/// Synthetic `/dev` character-device and standard-stream symlink filesystem.
#[derive(Clone, Copy, Debug, Default)]
pub struct DevFs;

impl DevFs {
    fn find(norm_path: &str) -> Option<DevNode> {
        DEV_NODES.iter().find_map(|(p, node)| (*p == norm_path).then_some(*node))
    }

    #[must_use]
    pub fn is_builtin(norm_path: &str) -> bool {
        Self::find(norm_path).is_some()
    }

    #[must_use]
    pub fn char_device(norm_path: &str) -> Option<CharDevice> {
        match Self::find(norm_path)? {
            DevNode::Char { dev, .. } => Some(dev),
            DevNode::Dir { .. } | DevNode::Symlink { .. } => None,
        }
    }

    #[must_use]
    pub fn symlink_target(norm_path: &str) -> Option<String> {
        match Self::find(norm_path)? {
            DevNode::Symlink { target, .. } => Some(target.to_string()),
            DevNode::Dir { .. } | DevNode::Char { .. } => None,
        }
    }

    pub fn stat(norm_path: &str) -> Result<KStat, Errno> {
        match Self::find(norm_path).ok_or(Errno::Enoent)? {
            DevNode::Dir { ino, mode } => Ok(KStat::synthetic(ino, S_IFDIR | mode, 4096, 0, DEFAULT_MTIME)),
            DevNode::Char { ino, mode, dev } => Ok(KStat::synthetic(ino, S_IFCHR | mode, 0, dev.rdev(), DEFAULT_MTIME)),
            DevNode::Symlink { ino, target } => {
                let sz = u64::try_from(target.len()).unwrap_or(0);
                Ok(KStat::synthetic(ino, S_IFLNK | 0o777, sz, 0, DEFAULT_MTIME))
            }
        }
    }

    pub fn readlink(norm_path: &str) -> Result<String, Errno> {
        match Self::find(norm_path).ok_or(Errno::Enoent)? {
            DevNode::Symlink { target, .. } => Ok(target.to_string()),
            DevNode::Dir { .. } | DevNode::Char { .. } => Err(Errno::Einval),
        }
    }

    pub fn readdir(norm_path: &str) -> Result<Vec<DirEntry>, Errno> {
        let dir_ino = match Self::find(norm_path).ok_or(Errno::Enoent)? {
            DevNode::Dir { ino, .. } => ino,
            DevNode::Char { .. } | DevNode::Symlink { .. } => return Err(Errno::Enotdir),
        };
        let mut out = vec![de(dir_ino, DT_DIR, "."), de(1, DT_DIR, "..")];
        let prefix = format!("{norm_path}/");
        for (path, node) in DEV_NODES {
            if let Some(rest) = path.strip_prefix(&prefix) {
                if !rest.is_empty() && !rest.contains('/') {
                    let (ino, dtype) = match *node {
                        DevNode::Dir { ino, .. } => (ino, DT_DIR),
                        DevNode::Char { ino, .. } => (ino, DT_CHR),
                        DevNode::Symlink { ino, .. } => (ino, DT_LNK),
                    };
                    out.push(de(ino, dtype, rest));
                }
            }
        }
        Ok(out)
    }

    pub fn read_all(norm_path: &str) -> Result<Vec<u8>, Errno> {
        match Self::find(norm_path).ok_or(Errno::Enoent)? {
            DevNode::Char { .. } => Ok(Vec::new()),
            DevNode::Dir { .. } => Err(Errno::Eisdir),
            DevNode::Symlink { .. } => Err(Errno::Einval),
        }
    }

    pub fn read_at(norm_path: &str, _offset: u64, _max_len: usize) -> Result<Vec<u8>, Errno> {
        match Self::find(norm_path).ok_or(Errno::Enoent)? {
            DevNode::Dir { .. } => Err(Errno::Eisdir),
            DevNode::Char { .. } | DevNode::Symlink { .. } => Err(Errno::Einval),
        }
    }
}

/// Synthesized `/proc` node kind.
#[derive(Clone, Debug)]
pub enum ProcNode {
    File(Vec<u8>),
    Dir(Vec<DirEntry>),
    Symlink(String),
}

/// Isolated synthetic `/proc` filesystem.
#[derive(Clone, Copy, Debug, Default)]
pub struct ProcFs;

impl ProcFs {
    #[must_use]
    pub fn is_proc_path(norm_path: &str) -> bool {
        norm_path == "/proc" || norm_path.starts_with("/proc/")
    }

    /// Resolves `/proc` symlinks followed during path traversal (`/proc/self`, `exe`, `cwd`).
    #[must_use]
    pub fn traversal_symlink(norm_path: &str, view: &ProcView) -> Option<String> {
        if norm_path == "/proc/self" {
            return Some(format!("/proc/{}", view.current_pid));
        }
        let rest = norm_path.strip_prefix("/proc/")?;
        let mut comps = rest.split('/');
        let pid = comps.next()?.parse::<i32>().ok()?;
        let p = view.procs.get(&pid)?;
        match comps.next()? {
            "exe" if comps.next().is_none() => Some(p.exe.clone()),
            "cwd" if comps.next().is_none() => Some(p.cwd.clone()),
            // A descriptor's link leads to its file; pipes and sockets cannot be reopened by path.
            "fd" => {
                let fd = comps.next()?.parse::<i32>().ok()?;
                let target = p.fd_link(fd).filter(|t| t.starts_with('/'))?;
                comps.next().is_none().then(|| target.to_string())
            }
            _ => None,
        }
    }

    pub fn stat(norm_path: &str, view: &ProcView) -> Result<KStat, Errno> {
        let ino = hash_ino(norm_path);
        match Self::lookup(norm_path, view)? {
            ProcNode::File(b) => Ok(KStat::synthetic(ino, S_IFREG | 0o444, u64::try_from(b.len()).unwrap_or(0), 0, DEFAULT_MTIME)),
            ProcNode::Dir(_) => Ok(KStat::synthetic(ino, S_IFDIR | 0o555, 0, 0, DEFAULT_MTIME)),
            ProcNode::Symlink(t) => Ok(KStat::synthetic(ino, S_IFLNK | 0o777, u64::try_from(t.len()).unwrap_or(0), 0, DEFAULT_MTIME)),
        }
    }

    pub fn readlink(norm_path: &str, view: &ProcView) -> Result<String, Errno> {
        match Self::lookup(norm_path, view)? {
            ProcNode::Symlink(target) => Ok(target),
            ProcNode::File(_) | ProcNode::Dir(_) => Err(Errno::Einval),
        }
    }

    pub fn readdir(norm_path: &str, view: &ProcView) -> Result<Vec<DirEntry>, Errno> {
        match Self::lookup(norm_path, view)? {
            ProcNode::Dir(entries) => Ok(entries),
            ProcNode::File(_) | ProcNode::Symlink(_) => Err(Errno::Enotdir),
        }
    }

    pub fn read_all(norm_path: &str, view: &ProcView) -> Result<Vec<u8>, Errno> {
        match Self::lookup(norm_path, view)? {
            ProcNode::File(bytes) => Ok(bytes),
            ProcNode::Dir(_) => Err(Errno::Eisdir),
            ProcNode::Symlink(_) => Err(Errno::Einval),
        }
    }

    pub fn read_at(norm_path: &str, offset: u64, max_len: usize, view: &ProcView) -> Result<Vec<u8>, Errno> {
        match Self::lookup(norm_path, view)? {
            ProcNode::File(bytes) => Ok(read_slice_at(&bytes, offset, max_len)),
            ProcNode::Dir(_) => Err(Errno::Eisdir),
            ProcNode::Symlink(_) => Err(Errno::Einval),
        }
    }

    pub fn lookup(norm_path: &str, view: &ProcView) -> Result<ProcNode, Errno> {
        if norm_path == "/proc" {
            let mut entries = vec![
                de(1, DT_DIR, "."), de(1, DT_DIR, ".."), de(2, DT_LNK, "self"),
                de(3, DT_REG, "mounts"), de(4, DT_REG, "meminfo"), de(5, DT_REG, "cpuinfo"),
                de(6, DT_REG, "uptime"), de(7, DT_REG, "version"), de(8, DT_REG, "stat"),
                de(9, DT_REG, "filesystems"), de(10, DT_DIR, "net"), de(16, DT_REG, "loadavg"),
                de(17, DT_DIR, "sys"),
            ];
            for &pid in view.procs.keys() {
                let ino = u64::try_from(pid.max(1)).unwrap_or(100).saturating_add(1000);
                entries.push(de(ino, DT_DIR, pid.to_string()));
            }
            return Ok(ProcNode::Dir(entries));
        }
        if let Some(node) = Self::lookup_system(norm_path, view) {
            return Ok(node);
        }
        let rest = norm_path.strip_prefix("/proc/").ok_or(Errno::Enoent)?;
        let parts: Vec<&str> = rest.split('/').collect();
        let pid = parts.first().copied().ok_or(Errno::Enoent)?.parse::<i32>().map_err(|_| Errno::Enoent)?;
        let proc_info = view.procs.get(&pid).ok_or(Errno::Enoent)?;
        Self::lookup_pid_entry(pid, proc_info, &parts)
    }

    fn lookup_system(norm_path: &str, view: &ProcView) -> Option<ProcNode> {
        let file = |b: &[u8]| Some(ProcNode::File(b.to_vec()));
        match norm_path {
            "/proc/self" => Some(ProcNode::Symlink(format!("/proc/{}", view.current_pid))),
            "/proc/net" => Some(ProcNode::Dir(vec![
                de(10, DT_DIR, "."), de(1, DT_DIR, ".."), de(11, DT_REG, "dev"),
                de(12, DT_REG, "tcp"), de(13, DT_REG, "udp"), de(14, DT_REG, "route"),
                de(15, DT_REG, "if_inet6"),
            ])),
            "/proc/net/dev" => file(b"Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    lo:       0       0    0    0    0     0          0         0        0       0    0    0    0     0       0          0\n  eth0:       0       0    0    0    0     0          0         0        0       0    0    0    0     0       0          0\n"),
            "/proc/net/tcp" => file(b"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"),
            "/proc/net/udp" => file(b"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n"),
            "/proc/net/route" => file(b"Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\neth0\t00000000\t0202000A\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"),
            "/proc/net/if_inet6" => file(b"00000000000000000000000000000001 01 80 10 80       lo\n"),
            "/proc/mounts" => file(b"rootfs / rootfs rw 0 0\nproc /proc proc rw,nosuid,nodev,noexec 0 0\ndevtmpfs /dev devtmpfs rw 0 0\nsysfs /sys sysfs ro,nosuid,nodev,noexec 0 0\ncgroup2 /sys/fs/cgroup cgroup2 ro,nosuid,nodev,noexec 0 0\n"),
            "/proc/filesystems" => file(b"nodev\trootfs\nnodev\tproc\nnodev\ttmpfs\nnodev\tdevtmpfs\nnodev\tsysfs\nnodev\tcgroup2\n"),
            "/proc/version" => file(b"Linux version 6.12.0-submilli (wasmos@submilli) #1 SMP PREEMPT_DYNAMIC\n"),
            "/proc/uptime" => Some(ProcNode::File(format!("{}.00 0.00\n", view.uptime_secs).into_bytes())),
            "/proc/loadavg" => file(b"0.10 0.10 0.05 1/1 1\n"),
            "/proc/sys" => Some(ProcNode::Dir(vec![
                de(17, DT_DIR, "."), de(1, DT_DIR, ".."), de(18, DT_DIR, "kernel"), de(24, DT_DIR, "net"),
            ])),
            "/proc/sys/net" => Some(ProcNode::Dir(vec![de(24, DT_DIR, "."), de(17, DT_DIR, ".."), de(25, DT_DIR, "ipv4")])),
            "/proc/sys/net/ipv4" => Some(ProcNode::Dir(vec![
                de(25, DT_DIR, "."), de(24, DT_DIR, ".."), de(26, DT_REG, "ip_local_port_range"),
            ])),
            "/proc/sys/net/ipv4/ip_local_port_range" => Some(ProcNode::File(
                format!("{}\t{}\n", crate::net::EPHEMERAL_PORT_FIRST, crate::net::EPHEMERAL_PORT_LAST).into_bytes(),
            )),
            "/proc/sys/kernel" => Some(ProcNode::Dir(vec![
                de(18, DT_DIR, "."), de(17, DT_DIR, ".."), de(19, DT_REG, "osrelease"),
                de(20, DT_REG, "ostype"), de(21, DT_REG, "hostname"), de(22, DT_REG, "pid_max"),
                de(23, DT_REG, "ngroups_max"),
            ])),
            "/proc/sys/kernel/osrelease" => file(b"6.12.0-submilli\n"),
            "/proc/sys/kernel/ostype" => file(b"Linux\n"),
            "/proc/sys/kernel/hostname" => file(b"wasmos\n"),
            "/proc/sys/kernel/pid_max" => file(b"32768\n"),
            "/proc/sys/kernel/ngroups_max" => file(b"65536\n"),
            "/proc/cpuinfo" => Some(ProcNode::File(format_cpuinfo(view.vcpu_count))),
            "/proc/stat" => Some(ProcNode::File(format_proc_stat(view.vcpu_count))),
            "/proc/meminfo" => {
                let total_kb = view.mem_total_bytes >> 10;
                let used_kb = view.mem_used_bytes >> 10;
                let free_kb = total_kb.saturating_sub(used_kb);
                let txt = format!(
                    "MemTotal:       {total_kb:8} kB\nMemFree:        {free_kb:8} kB\nMemAvailable:   {free_kb:8} kB\nBuffers:               0 kB\nCached:                0 kB\nSwapTotal:             0 kB\nSwapFree:              0 kB\nCommitLimit:    {total_kb:8} kB\nCommitted_AS:   {used_kb:8} kB\n"
                );
                Some(ProcNode::File(txt.into_bytes()))
            }
            _ => None,
        }
    }

    fn lookup_pid_entry(pid: i32, p: &ProcEntrySnapshot, parts: &[&str]) -> Result<ProcNode, Errno> {
        if parts.len() == 1 {
            return Ok(ProcNode::Dir(vec![
                de(1, DT_DIR, "."), de(1, DT_DIR, ".."), de(2, DT_REG, "stat"),
                de(3, DT_REG, "status"), de(4, DT_REG, "cmdline"), de(5, DT_REG, "comm"),
                de(6, DT_LNK, "exe"), de(7, DT_LNK, "cwd"), de(8, DT_DIR, "fd"),
                de(9, DT_REG, "environ"), de(10, DT_REG, "statm"), de(11, DT_REG, "cgroup"),
                de(12, DT_REG, "mountinfo"), de(13, DT_REG, "dyncall"),
            ]));
        }
        match parts.get(1).copied() {
            Some("cgroup") if parts.len() == 2 => Ok(ProcNode::File(b"0::/\n".to_vec())),
            Some("mountinfo") if parts.len() == 2 => Ok(ProcNode::File(
                b"1 1 0:1 / / rw - rootfs rootfs rw\n2 1 0:2 / /proc rw,nosuid,nodev,noexec - proc proc rw\n3 1 0:3 / /dev rw - devtmpfs devtmpfs rw\n4 1 0:4 / /sys ro,nosuid,nodev,noexec - sysfs sysfs ro\n5 4 0:5 / /sys/fs/cgroup ro,nosuid,nodev,noexec - cgroup2 cgroup2 ro\n"
                    .to_vec(),
            )),
            Some("dyncall") if parts.len() == 2 => Ok(ProcNode::File(p.dyncall.render().into_bytes())),
            Some("comm") if parts.len() == 2 => Ok(ProcNode::File(format!("{}\n", p.comm).into_bytes())),
            Some("cmdline") if parts.len() == 2 => Ok(join_nul(&p.argv)),
            Some("environ") if parts.len() == 2 => Ok(join_nul(&p.env)),
            Some("statm") if parts.len() == 2 => {
                let vsize_pages = (p.vm_size_bytes >> 12).max(1);
                let rss_pages = p.vm_rss_bytes >> 12;
                Ok(ProcNode::File(
                    format!("{vsize_pages} {rss_pages} 0 1 0 {rss_pages} 0\n").into_bytes(),
                ))
            }
            Some("stat") if parts.len() == 2 => {
                let vsize = p.vm_size_bytes.max(65_536);
                let rss = p.vm_rss_bytes >> 12;
                let threads = p.num_threads.max(1);
                let line = format!(
                    "{pid} ({}) {} {} {} {} 0 {} 0 0 0 0 0 {} {} {} {} 20 0 {threads} 0 {} {vsize} {rss} 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0\n",
                    p.comm, p.state, p.ppid, p.pgid, p.sid, p.pgid,
                    p.utime_ticks, p.stime_ticks, p.cutime_ticks, p.cstime_ticks, p.start_ticks,
                );
                Ok(ProcNode::File(line.into_bytes()))
            }
            Some("status") if parts.len() == 2 => {
                let vm_kb = (p.vm_size_bytes >> 10).max(64);
                let rss_kb = p.vm_rss_bytes >> 10;
                let threads = p.num_threads.max(1);
                let txt = format!(
                    "Name:\t{}\nState:\t{} (running)\nTgid:\t{pid}\nPid:\t{pid}\nPPid:\t{}\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nVmPeak:\t{vm_kb:8} kB\nVmSize:\t{vm_kb:8} kB\nVmRSS:\t{rss_kb:8} kB\nRssAnon:\t{rss_kb:8} kB\nRssFile:\t       0 kB\nRssShmem:\t       0 kB\nThreads:\t{threads}\n",
                    p.comm, p.state, p.ppid,
                );
                Ok(ProcNode::File(txt.into_bytes()))
            }
            Some("exe") if parts.len() == 2 => Ok(ProcNode::Symlink(p.exe.clone())),
            Some("cwd") if parts.len() == 2 => Ok(ProcNode::Symlink(p.cwd.clone())),
            Some("fd") if parts.len() == 2 => {
                let mut entries = vec![de(1, DT_DIR, "."), de(1, DT_DIR, "..")];
                for &(fd, _) in &p.fds {
                    let ino = u64::try_from(fd.max(0)).unwrap_or(0).saturating_add(10);
                    entries.push(de(ino, DT_LNK, fd.to_string()));
                }
                Ok(ProcNode::Dir(entries))
            }
            Some("fd") if parts.len() == 3 => {
                let fd = parts.get(2).and_then(|s| s.parse::<i32>().ok()).ok_or(Errno::Enoent)?;
                p.fd_link(fd).map(|t| ProcNode::Symlink(t.to_string())).ok_or(Errno::Enoent)
            }
            _ => Err(Errno::Enoent),
        }
    }
}

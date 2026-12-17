//! Isolated synthetic `/dev` (`DevFs`) and `/proc` (`ProcFs`) filesystems.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Arc;

use wasmos_abi::linux::{DT_CHR, DT_DIR, DT_LNK, DT_REG, S_IFCHR, S_IFDIR, S_IFLNK, S_IFREG};
use wasmos_abi::wire::{DirEntry, KStat};
use wasmos_abi::Errno;

use super::path::{hash_ino, read_slice_at};
use super::mounts::{MountEntry, render_mounts};
use crate::dyncall_counts::DyncallCounts;
use crate::uts::Uts;

#[path = "proc_pid.rs"]
mod pid;

pub use pid::{ProcTunable, parse_oom_score_adj};

const DEFAULT_MTIME: i64 = 1_700_000_000;

/// Character device kinds exposed under `/dev`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CharDevice {
    Null,
    Zero,
    Full,
    Urandom,
    /// The session console (`/dev/console`, `/dev/pts/0`).
    Tty,
    /// `/dev/tty`: the caller's controlling terminal, a pty slave or the console.
    CurrentTty,
    /// `/dev/ptmx`: opening it creates a pseudo-terminal pair (`tty/pty.rs`).
    Ptmx,
    /// `/dev/pts/<n>`, `n >= 1`: the slave of pair `n`.
    PtySlave(u32),
}

impl CharDevice {
    #[must_use]
    pub fn rdev(self) -> u64 {
        match self {
            Self::Null => (1 << 8) | 3,
            Self::Zero => (1 << 8) | 5,
            Self::Full => (1 << 8) | 7,
            Self::Urandom => (1 << 8) | 9,
            Self::Tty | Self::CurrentTty => 5 << 8,
            Self::Ptmx => (5 << 8) | 2,
            Self::PtySlave(idx) => super::devpts::pts_rdev(idx),
        }
    }
}

/// What `/proc/<pid>/fdinfo/<fd>` shows of one descriptor.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FdInfo {
    pub fd: i32,
    pub pos: u64,
    /// Status flags, `O_CLOEXEC` included when the descriptor has it.
    pub flags: i32,
    pub mnt_id: u32,
    pub ino: u64,
    /// Lines of the descriptor's type (`eventfd-count`), each ending in a newline.
    pub extra: String,
}

/// Open descriptor links (`/proc/.../fd/<n>`) paired with `/proc/.../fdinfo/<n>`.
pub type ProcTaskFds = (Vec<(i32, String)>, Vec<FdInfo>);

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
    /// `/proc/<pid>/fdinfo/<n>` of each open descriptor, in descriptor order.
    pub fdinfo: Vec<FdInfo>,
    /// Per-thread `(fds, fdinfo)` for threads whose descriptor table differs from `fds`.
    pub task_fds: BTreeMap<i32, ProcTaskFds>,
    /// `/proc/<pid>/dyncall` (`docs/abi.md` §12.7).
    pub dyncall: DyncallCounts,
    pub utime_ticks: u64,
    pub stime_ticks: u64,
    pub cutime_ticks: u64,
    pub cstime_ticks: u64,
    /// Clock ticks since boot at which the process was created.
    pub start_ticks: u64,
    /// `/proc/<pid>/oom_score_adj`.
    pub oom_score_adj: i32,
    /// `/proc/<pid>/limits`.
    pub rlimits: crate::rlimit::Rlimits,
    /// Each thread's TID and `/proc` state letter (`/proc/<pid>/task`).
    pub tasks: Vec<(i32, char)>,
    /// PIDs of the live children (`/proc/<pid>/task/<tid>/children`).
    pub children: Vec<i32>,
}

impl ProcEntrySnapshot {
    /// Target of the `/proc/<pid>/fd/<fd>` link, if `fd` is open.
    #[must_use]
    pub fn fd_link(&self, fd: i32) -> Option<&str> {
        self.fds.iter().find(|(f, _)| *f == fd).map(|(_, t)| t.as_str())
    }

    /// `(fds, fdinfo)` of thread `tid`: its own table when unshared, else the process's.
    #[must_use]
    pub fn fds_of_task(&self, tid: i32) -> (&[(i32, String)], &[FdInfo]) {
        match self.task_fds.get(&tid) {
            Some((fds, info)) => (fds, info),
            None => (&self.fds, &self.fdinfo),
        }
    }

    /// Target of `/proc/<pid>/task/<tid>/fd/<fd>`, if `fd` is open in `tid`'s table.
    #[must_use]
    pub fn task_fd_link(&self, tid: i32, fd: i32) -> Option<&str> {
        let (fds, _) = self.fds_of_task(tid);
        fds.iter().find(|(f, _)| *f == fd).map(|(_, t)| t.as_str())
    }
}

/// Snapshot of system & process state used when reading `/proc` and `/sys`.
#[derive(Clone, Debug)]
pub struct ProcView {
    pub current_pid: i32,
    /// The calling thread, which `/proc/thread-self` names (its process's PID when it has none).
    pub current_tid: i32,
    pub vcpu_count: usize,
    pub mem_total_bytes: u64,
    pub mem_used_bytes: u64,
    pub mem_oom_count: u64,
    pub mem_oom_kill_count: u64,
    pub pids_max: u64,
    pub pids_current: u64,
    pub pids_max_events: u64,
    /// Clock ticks (1/100 s) since boot (`/proc/uptime`).
    pub uptime_ticks: u64,
    /// Wall-clock second the OS booted (`btime` in `/proc/stat`).
    pub boot_time_secs: u64,
    pub procs: BTreeMap<i32, ProcEntrySnapshot>,
    /// The mount table (`mountinfo`, `/proc/mounts`).
    pub mounts: Arc<[MountEntry]>,
    /// The host and domain name (`/proc/sys/kernel/hostname`).
    pub uts: Uts,
    /// The whole OS ends at its memory limit (`OomPolicy::KillOs`): `memory.oom.group`.
    pub oom_group: bool,
    /// The OS's link to a network (`/proc/net`).
    pub link: Option<crate::net::NetLink>,
}

impl ProcView {
    /// The view of an OS that holds nothing yet: no process, no use, no mount but the fixed
    /// ones, under these limits.
    #[must_use]
    pub fn idle(vcpu_count: usize, mem_total_bytes: u64, pids_max: u64) -> Self {
        Self {
            current_pid: 1,
            current_tid: 1,
            vcpu_count,
            mem_total_bytes,
            mem_used_bytes: 0,
            mem_oom_count: 0,
            mem_oom_kill_count: 0,
            pids_max,
            pids_current: 1,
            pids_max_events: 0,
            uptime_ticks: 0,
            boot_time_secs: 0,
            procs: BTreeMap::new(),
            mounts: Arc::from(Vec::new()),
            uts: Uts::default(),
            oom_group: true,
            link: None,
        }
    }
}

/// One block per vCPU.
fn format_cpuinfo(vcpu_count: usize) -> Vec<u8> {
    let nr = vcpu_count.max(1);
    let mut out = String::with_capacity(nr.saturating_mul(128));
    for cpu in 0..nr {
        if cpu > 0 {
            out.push('\n');
        }
        let _ = write!(
            out,
            "processor\t: {cpu}\nBogoMIPS\t: 2000.00\nFeatures\t: memory64 bulk-memory exnref simd128 tail-call\nCPU architecture: wasm64\n"
        );
    }
    out.into_bytes()
}

/// Every vCPU counts the whole uptime as idle: `/proc/stat`'s idle ticks and `/proc/uptime`'s
/// idle seconds are the same figure.
fn idle_ticks(view: &ProcView) -> u64 {
    view.uptime_ticks.saturating_mul(u64::try_from(view.vcpu_count.max(1)).unwrap_or(1))
}

fn format_proc_stat(view: &ProcView) -> Vec<u8> {
    let nr = view.vcpu_count.max(1);
    let nr_u64 = u64::try_from(nr).unwrap_or(1);
    let user = 100_u64.saturating_mul(nr_u64);
    let sys = 50_u64.saturating_mul(nr_u64);
    let (idle, cpu_idle) = (idle_ticks(view), view.uptime_ticks);
    let mut out = String::with_capacity(nr.saturating_mul(40).saturating_add(128));
    let _ = writeln!(out, "cpu  {user} 0 {sys} {idle} 0 0 0 0 0 0");
    for cpu in 0..nr {
        let _ = writeln!(out, "cpu{cpu} 100 0 50 {cpu_idle} 0 0 0 0 0 0");
    }
    let btime = view.boot_time_secs;
    let _ = write!(out, "ctxt 250\nbtime {btime}\nprocesses 1\nprocs_running 1\nprocs_blocked 0\n");
    out.into_bytes()
}

/// `/proc/uptime`: seconds since boot and idle seconds summed over the vCPUs, to 1/100 s.
fn format_uptime(view: &ProcView) -> Vec<u8> {
    let (up, idle) = (view.uptime_ticks, idle_ticks(view));
    format!("{}.{:02} {}.{:02}\n", up / 100, up % 100, idle / 100, idle % 100).into_bytes()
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
    ("/dev/ptmx", DevNode::Char { ino: 44, mode: 0o666, dev: CharDevice::Ptmx }),
    ("/dev/pts", DevNode::Dir { ino: 31, mode: 0o755 }),
    ("/dev/pts/0", DevNode::Char { ino: 38, mode: 0o620, dev: CharDevice::Tty }),
    ("/dev/random", DevNode::Char { ino: 35, mode: 0o666, dev: CharDevice::Urandom }),
    ("/dev/stderr", DevNode::Symlink { ino: 42, target: "/proc/self/fd/2" }),
    ("/dev/stdin", DevNode::Symlink { ino: 40, target: "/proc/self/fd/0" }),
    ("/dev/stdout", DevNode::Symlink { ino: 41, target: "/proc/self/fd/1" }),
    ("/dev/tty", DevNode::Char { ino: 36, mode: 0o666, dev: CharDevice::CurrentTty }),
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
        // Relative, as `readlink` gives them, so `RESOLVE_BENEATH` under `/proc` follows them.
        if norm_path == "/proc/self" {
            return Some(view.current_pid.to_string());
        }
        if norm_path == "/proc/thread-self" {
            return Some(format!("{}/task/{}", view.current_pid, view.current_tid));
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
                let target = p
                    .fd_link(fd)
                    .filter(|t| t.starts_with('/') && !t.ends_with(" (deleted)"))?;
                comps.next().is_none().then(|| target.to_string())
            }
            "task" => {
                let tid = comps.next()?.parse::<i32>().ok()?;
                p.tasks.iter().any(|(t, _)| *t == tid).then_some(())?;
                if comps.next()? != "fd" {
                    return None;
                }
                let fd = comps.next()?.parse::<i32>().ok()?;
                let target = p
                    .task_fd_link(tid, fd)
                    .filter(|t| t.starts_with('/') && !t.ends_with(" (deleted)"))?;
                comps.next().is_none().then(|| target.to_string())
            }
            _ => None,
        }
    }

    /// The process and the file of a `/proc` file that can be written (`docs/arch.md` §12.5).
    #[must_use]
    pub fn tunable(norm_path: &str) -> Option<(i32, ProcTunable)> {
        pid::tunable(norm_path)
    }

    /// Whether `norm_path` is a writable `/proc/sys` knob (`proc_sys.rs`).
    #[must_use]
    pub fn is_sys_tunable(norm_path: &str) -> bool {
        norm_path == super::proc_sys::KERNEL_ARCH_PATH
    }

    /// Whether `norm_path` is a writable `/proc` file (per-process or system-wide).
    #[must_use]
    pub fn is_writable(norm_path: &str) -> bool {
        Self::tunable(norm_path).is_some() || Self::is_sys_tunable(norm_path)
    }

    pub fn stat(norm_path: &str, view: &ProcView) -> Result<KStat, Errno> {
        let ino = hash_ino(norm_path);
        match Self::lookup(norm_path, view)? {
            ProcNode::File(b) => {
                let mode = if Self::is_writable(norm_path) { 0o644 } else { 0o444 };
                Ok(KStat::synthetic(ino, S_IFREG | mode, u64::try_from(b.len()).unwrap_or(0), 0, DEFAULT_MTIME))
            }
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
                de(17, DT_DIR, "sys"), de(27, DT_LNK, "thread-self"), de(36, DT_REG, "cgroups"),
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
        pid::lookup(pid, proc_info, &parts, view)
    }

    fn lookup_system(norm_path: &str, view: &ProcView) -> Option<ProcNode> {
        let file = |b: &[u8]| Some(ProcNode::File(b.to_vec()));
        match norm_path {
            "/proc/self" => Some(ProcNode::Symlink(view.current_pid.to_string())),
            "/proc/thread-self" => Some(ProcNode::Symlink(format!("{}/task/{}", view.current_pid, view.current_tid))),
            "/proc/net" => Some(ProcNode::Dir(vec![
                de(10, DT_DIR, "."), de(1, DT_DIR, ".."), de(11, DT_REG, "dev"),
                de(12, DT_REG, "tcp"), de(13, DT_REG, "udp"), de(14, DT_REG, "route"),
                de(15, DT_REG, "if_inet6"),
            ])),
            "/proc/net/dev" => Some(ProcNode::File(super::proc_net::dev(view.link.as_ref()))),
            "/proc/net/tcp" => file(b"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"),
            "/proc/net/udp" => file(b"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n"),
            "/proc/net/route" => Some(ProcNode::File(super::proc_net::route(view.link.as_ref()))),
            "/proc/net/if_inet6" => file(b"00000000000000000000000000000001 01 80 10 80       lo\n"),
            "/proc/mounts" => Some(ProcNode::File(render_mounts(&view.mounts))),
            "/proc/filesystems" => file(b"nodev\trootfs\nnodev\tproc\nnodev\ttmpfs\nnodev\tdevtmpfs\nnodev\tsysfs\nnodev\tcgroup2\n"),
            "/proc/uptime" => Some(ProcNode::File(format_uptime(view))),
            "/proc/loadavg" => file(b"0.10 0.10 0.05 1/1 1\n"),
            "/proc/cpuinfo" => Some(ProcNode::File(format_cpuinfo(view.vcpu_count))),
            "/proc/stat" => Some(ProcNode::File(format_proc_stat(view))),
            "/proc/meminfo" => {
                let total_kb = view.mem_total_bytes >> 10;
                let used_kb = view.mem_used_bytes >> 10;
                let free_kb = total_kb.saturating_sub(used_kb);
                let txt = format!(
                    "MemTotal:       {total_kb:8} kB\nMemFree:        {free_kb:8} kB\nMemAvailable:   {free_kb:8} kB\nBuffers:               0 kB\nCached:                0 kB\nSwapTotal:             0 kB\nSwapFree:              0 kB\nCommitLimit:    {total_kb:8} kB\nCommitted_AS:   {used_kb:8} kB\n"
                );
                Some(ProcNode::File(txt.into_bytes()))
            }
            _ => super::proc_sys::lookup(norm_path, view),
        }
    }
}

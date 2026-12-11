//! A process's resource limits: `getrlimit(2)` / `setrlimit(2)` / `prlimit64(2)` and
//! `/proc/<pid>/limits` (`docs/arch.md` §12.5).
//!
//! Every resource round-trips and is inherited by a forked, cloned or spawned child and kept
//! across `execve`, as on Linux. The kernel acts on seven (`docs/arch.md` §6.5):
//! `RLIMIT_NOFILE` (descriptor allocation), `RLIMIT_NPROC` (process and thread creation),
//! `RLIMIT_SIGPENDING` (queued signals), `RLIMIT_CPU` and `RLIMIT_FSIZE`
//! (`rlimit_enforce.rs`), `RLIMIT_AS` and `RLIMIT_DATA` (`syscall/mm_limits.rs`).
//!
//! The others are only kept, each for a reason. `RLIMIT_CORE`: there are no core dumps.
//! `RLIMIT_RSS` and `RLIMIT_LOCKS`: Linux does not act on them either (record locks are
//! charged to the OS's budget instead). `RLIMIT_MEMLOCK`, `RLIMIT_NICE` and `RLIMIT_RTPRIO`:
//! every process is root, which they do not bind, and memory is never swapped.
//! `RLIMIT_RTTIME`: there is no real-time scheduling class. `RLIMIT_MSGQUEUE`: there are no
//! POSIX message queues. `RLIMIT_STACK`: a thread's stack is laid out by the image or
//! allocated by its creator, and does not grow on a fault.

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{RLIMIT_NOFILE, RLIMIT_NPROC, RLIMIT_SIGPENDING};

use crate::signal::DEFAULT_RLIMIT_SIGPENDING;
use crate::state::DEFAULT_PIDS_MAX;

/// The number of resources (`RLIM_NLIMITS` in `asm-generic/resource.h`).
pub const RLIM_NLIMITS: usize = 16;

/// `RLIM_INFINITY`: no limit.
pub const RLIM_INFINITY: u64 = u64::MAX;

const UNLIMITED: (u64, u64) = (RLIM_INFINITY, RLIM_INFINITY);

/// systemd's default: a soft limit that keeps descriptors within `select()`'s `FD_SETSIZE`, and a
/// hard limit that programs which need many descriptors raise it to (Node.js does at start-up;
/// each worker thread holds several).
pub const DEFAULT_RLIMIT_NOFILE: (u64, u64) = (1024, 524_288);
pub const DEFAULT_RLIMIT_NPROC: (u64, u64) = (DEFAULT_PIDS_MAX, DEFAULT_PIDS_MAX);
/// Linux's default soft limit, and a hard limit twice that.
pub const DEFAULT_RLIMIT_STACK: (u64, u64) = (8 << 20, 16 << 20);

/// `/proc/<pid>/limits` names and units, in resource-number order (`fs/proc/base.c`).
const NAMES: [(&str, &str); RLIM_NLIMITS] = [
    ("Max cpu time", "seconds"),
    ("Max file size", "bytes"),
    ("Max data size", "bytes"),
    ("Max stack size", "bytes"),
    ("Max core file size", "bytes"),
    ("Max resident set", "bytes"),
    ("Max processes", "processes"),
    ("Max open files", "files"),
    ("Max locked memory", "bytes"),
    ("Max address space", "bytes"),
    ("Max file locks", "locks"),
    ("Max pending signals", "signals"),
    ("Max msgqueue size", "bytes"),
    ("Max nice priority", ""),
    ("Max realtime priority", ""),
    ("Max realtime timeout", "us"),
];

/// The (soft, hard) limit of each resource, indexed by its `RLIMIT_*` number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rlimits([(u64, u64); RLIM_NLIMITS]);

impl Rlimits {
    /// What a process starts with. `RLIMIT_AS` and `RLIMIT_DATA` are unlimited: the memory
    /// budget is the OS's `memory.max`, a limit on what is committed, as a cgroup's is, not on
    /// address space. Runtimes size reservations by `RLIMIT_AS` (V8's Wasm guard regions).
    pub const DEFAULT: Self = Self([
        UNLIMITED,                 // RLIMIT_CPU
        UNLIMITED,                 // RLIMIT_FSIZE
        UNLIMITED,                 // RLIMIT_DATA
        DEFAULT_RLIMIT_STACK,      // RLIMIT_STACK
        UNLIMITED,                 // RLIMIT_CORE
        UNLIMITED,                 // RLIMIT_RSS
        DEFAULT_RLIMIT_NPROC,      // RLIMIT_NPROC
        DEFAULT_RLIMIT_NOFILE,     // RLIMIT_NOFILE
        UNLIMITED,                 // RLIMIT_MEMLOCK
        UNLIMITED,                 // RLIMIT_AS
        UNLIMITED,                 // RLIMIT_LOCKS
        DEFAULT_RLIMIT_SIGPENDING, // RLIMIT_SIGPENDING
        UNLIMITED,                 // RLIMIT_MSGQUEUE
        UNLIMITED,                 // RLIMIT_NICE
        UNLIMITED,                 // RLIMIT_RTPRIO
        UNLIMITED,                 // RLIMIT_RTTIME
    ]);

    /// The (soft, hard) limit of `resource`; `EINVAL` if it names none.
    pub fn get(&self, resource: i32) -> Result<(u64, u64), Errno> {
        let idx = usize::try_from(resource).map_err(|_| Errno::Einval)?;
        self.0.get(idx).copied().ok_or(Errno::Einval)
    }

    /// Sets the (soft, hard) limit of `resource`; `EINVAL` if it names none. The caller checks
    /// the values.
    pub fn set(&mut self, resource: i32, lim: (u64, u64)) -> Result<(), Errno> {
        let idx = usize::try_from(resource).map_err(|_| Errno::Einval)?;
        let slot = self.0.get_mut(idx).ok_or(Errno::Einval)?;
        *slot = lim;
        Ok(())
    }

    /// These limits with `resource` set to `lim`; unchanged if `resource` names none.
    #[must_use]
    pub fn with(mut self, resource: i32, lim: (u64, u64)) -> Self {
        let _ = self.set(resource, lim);
        self
    }

    /// The soft limit of `resource`; no limit if it names none.
    #[must_use]
    pub fn soft(&self, resource: i32) -> u64 {
        self.get(resource).map_or(RLIM_INFINITY, |(soft, _)| soft)
    }

    /// `RLIMIT_NOFILE`.
    #[must_use]
    pub fn nofile(&self) -> (u64, u64) {
        self.get(RLIMIT_NOFILE).unwrap_or(DEFAULT_RLIMIT_NOFILE)
    }

    /// `RLIMIT_NPROC`.
    #[must_use]
    pub fn nproc(&self) -> (u64, u64) {
        self.get(RLIMIT_NPROC).unwrap_or(DEFAULT_RLIMIT_NPROC)
    }

    /// `RLIMIT_SIGPENDING`.
    #[must_use]
    pub fn sigpending(&self) -> (u64, u64) {
        self.get(RLIMIT_SIGPENDING).unwrap_or(DEFAULT_RLIMIT_SIGPENDING)
    }

    /// `/proc/<pid>/limits`, as Linux's `proc_pid_limits` prints it.
    #[must_use]
    pub fn render_proc_limits(&self) -> String {
        let shown = |v: u64| if v == RLIM_INFINITY { "unlimited".to_string() } else { v.to_string() };
        let mut out = format!("{:<25} {:<20} {:<20} {:<10}\n", "Limit", "Soft Limit", "Hard Limit", "Units");
        for (&(name, unit), &(soft, hard)) in NAMES.iter().zip(self.0.iter()) {
            out.push_str(&format!("{name:<25} {:<20} {:<20} ", shown(soft), shown(hard)));
            if !unit.is_empty() {
                out.push_str(&format!("{unit:<10}"));
            }
            out.push('\n');
        }
        out
    }
}

impl Default for Rlimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[cfg(test)]
mod tests {
    use wasmos_abi::Errno;
    use wasmos_abi::linux::{RLIMIT_CORE, RLIMIT_NOFILE, RLIMIT_RTTIME};

    use super::Rlimits;

    #[test]
    fn get_and_set_cover_every_resource_and_refuse_others() {
        let mut lims = Rlimits::default();
        assert_eq!(lims.get(RLIMIT_CORE), Ok((u64::MAX, u64::MAX)));
        assert_eq!(lims.set(RLIMIT_CORE, (1 << 20, 1 << 20)), Ok(()));
        assert_eq!(lims.get(RLIMIT_CORE), Ok((1 << 20, 1 << 20)));
        assert_eq!(lims.set(RLIMIT_RTTIME, (5, 6)), Ok(()));
        assert_eq!(lims.get(RLIMIT_RTTIME), Ok((5, 6)));
        for bad in [-1, 16, i32::MAX] {
            assert_eq!(lims.get(bad), Err(Errno::Einval));
            assert_eq!(lims.set(bad, (0, 0)), Err(Errno::Einval));
            assert_eq!(lims.with(bad, (0, 0)), lims);
        }
        assert_eq!(Rlimits::default().with(RLIMIT_NOFILE, (5, 5)).nofile(), (5, 5));
    }

    #[test]
    fn proc_limits_is_linux_s_table() {
        let text = Rlimits::default().with(RLIMIT_CORE, (1_048_576, 1_048_576)).render_proc_limits();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 17);
        assert_eq!(lines.first(), Some(&"Limit                     Soft Limit           Hard Limit           Units     "));
        assert_eq!(lines.get(1), Some(&"Max cpu time              unlimited            unlimited            seconds   "));
        assert_eq!(lines.get(4), Some(&"Max stack size            8388608              16777216             bytes     "));
        assert_eq!(lines.get(5), Some(&"Max core file size        1048576              1048576              bytes     "));
        assert_eq!(lines.get(8), Some(&"Max open files            1024                 524288               files     "));
        assert_eq!(lines.get(14), Some(&"Max nice priority         unlimited            unlimited            "));
        assert_eq!(lines.get(16), Some(&"Max realtime timeout      unlimited            unlimited            us        "));
        assert!(text.ends_with("us        \n"));
    }
}

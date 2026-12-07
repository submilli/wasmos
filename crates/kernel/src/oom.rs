//! Out-of-memory limit policy (`OomPolicy`), structured OOM diagnosis (`OomDiagnosis`), and
//! per-OS VMA cap constants (`docs/arch.md` §6.2–§6.4; `docs/arch-plan.md` M3-05).

#![forbid(unsafe_code)]

use std::fmt;

use crate::state::KernelState;

/// Default maximum number of VMAs across all processes of one OS (`docs/arch.md` §6.2,
/// Appendix D risk 8; `docs/arch-plan.md` M3-05).
///
/// Each run of guest pages with one protection is a host mapping, and Linux defaults
/// `vm.max_map_count` to `65,530` per host process. Bounding VMAs per OS prevents a guest
/// creating free `PROT_NONE` mappings from exhausting host mappings or starving sibling OSes.
pub const DEFAULT_MAX_VMAS_PER_OS: u64 = 16_384;

/// Fixed budget charge per live VMA (`docs/arch.md` §6.3; `docs/arch-plan.md` M3-05), covering
/// the kernel `Vma` entry, tree node, and host mapping bookkeeping overhead.
pub const VMA_METADATA_BYTES: u64 = 256;

/// Maximum number of top memory consumers captured in an [`OomDiagnosis`].
const MAX_DIAGNOSIS_CONSUMERS: usize = 8;

/// Policy applied when a commit-accounted memory charge would exceed an OS's `memory.max`
/// (`docs/arch.md` §6.4; `docs/arch-plan.md` M3-05).
///
/// Under every policy:
/// - A single request larger than `memory.max` (cannot fit even in an empty OS) fails with
///   `ENOMEM` and never ends the OS.
/// - Stored-data growth (`tmpfs`, pipe/socket buffers) fails with `ENOSPC` / `EAGAIN` / `ENOBUFS`
///   and never ends the OS.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OomPolicy {
    /// Default: crossing the OS memory limit terminates the whole OS with `OomKilled`, attaching
    /// an [`OomDiagnosis`] recording what crossed the limit and the largest consumers.
    #[default]
    KillOs,
    /// Strict commit accounting: crossing the limit fails the request with `ENOMEM`; nothing is
    /// killed.
    Fail,
}

impl fmt::Display for OomPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KillOs => f.write_str("kill-os"),
            Self::Fail => f.write_str("fail"),
        }
    }
}

/// Reason a commit-accounted memory reservation against [`crate::budget::MemoryBudget`] did not
/// succeed (`docs/arch.md` §6.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChargeError {
    /// A single request is larger than `limit` itself (cannot fit even in an empty OS): always
    /// returns `ENOMEM` without ending the OS.
    ExceedsLimit,
    /// `used + bytes > limit` under [`OomPolicy::Fail`]: `oom` counter incremented, fails with
    /// `ENOMEM`, nothing is killed.
    FailedLimit,
    /// `used + bytes > limit` under [`OomPolicy::KillOs`]: `oom` and `oom_kill` counters
    /// incremented; the OS must terminate with `OomKilled`.
    KillOs {
        requested: u64,
        used: u64,
        limit: u64,
    },
}

/// One memory consumer captured at the moment an OS crossed its memory limit (`docs/arch.md` §6.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OomConsumer {
    /// Process ID, or `0` for OS-wide non-process consumers (`tmpfs`, `pipes`, `buffers`, `kernel`).
    pub pid: i32,
    /// Executable path / process name, or OS-wide subsystem label when `pid == 0`.
    pub name: String,
    /// Charged bytes held by this consumer at OOM time.
    pub bytes: u64,
}

/// Diagnostic payload attached to `OsOutcome::OomKilled` (`docs/arch.md` §6.4, §12.3;
/// `docs/arch-plan.md` M3-05).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OomDiagnosis {
    /// PID of the process whose request crossed the limit (`0` if pre-boot or OS-wide).
    pub pid: i32,
    /// Executable path or name of the triggering process.
    pub process_name: String,
    /// Operation or syscall that attempted the charge (e.g. `"mmap"`, `"brk"`, `"fork"`).
    pub operation: String,
    /// Bytes requested by the failing charge.
    pub requested_bytes: u64,
    /// OS budget bytes already used at the moment of the failed charge.
    pub used_bytes: u64,
    /// Hard OS memory limit (`memory.max`) in bytes.
    pub limit_bytes: u64,
    /// Largest memory consumers in the OS at the moment of OOM, sorted descending by `bytes`.
    pub largest_consumers: Vec<OomConsumer>,
}

impl fmt::Display for OomDiagnosis {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "OS out of memory: pid {} ({}) requested {} bytes in {} (used {} / limit {} bytes)",
            self.pid,
            self.process_name,
            self.requested_bytes,
            self.operation,
            self.used_bytes,
            self.limit_bytes,
        )?;
        if !self.largest_consumers.is_empty() {
            f.write_str("; largest consumers: ")?;
            for (idx, c) in self.largest_consumers.iter().enumerate() {
                if idx > 0 {
                    f.write_str(", ")?;
                }
                if c.pid > 0 {
                    write!(f, "pid {} ({}) {} B", c.pid, c.name, c.bytes)?;
                } else {
                    write!(f, "{} {} B", c.name, c.bytes)?;
                }
            }
        }
        Ok(())
    }
}

impl KernelState {
    /// Captures an [`OomDiagnosis`] snapshot under the kernel lock: what crossed the limit and
    /// the largest memory consumers at this instant (`docs/arch.md` §6.4).
    #[must_use]
    pub fn build_oom_diagnosis(
        &self,
        pid: i32,
        operation: &str,
        requested_bytes: u64,
        used_bytes: u64,
        limit_bytes: u64,
    ) -> OomDiagnosis {
        let process_name = self
            .processes
            .get(&pid)
            .map(|p| {
                if p.exe_path.is_empty() {
                    p.argv.first().cloned().unwrap_or_else(|| "unknown".to_string())
                } else {
                    p.exe_path.clone()
                }
            })
            .unwrap_or_else(|| "boot".to_string());

        let mut consumers = Vec::new();
        let mut accounted = 0_u64;

        for (&proc_pid, p) in &self.processes {
            let mm_bytes = p.mm.charged_bytes();
            let wasm_bytes = p.wasm_budget.as_ref().map_or(0, |g| g.0.bytes());
            let fiber_bytes = u64::try_from(p.threads.len())
                .unwrap_or(u64::MAX)
                .saturating_mul(self.fiber_stack_bytes);
            let total = mm_bytes
                .saturating_add(wasm_bytes)
                .saturating_add(fiber_bytes);
            if total > 0 {
                let name = if p.exe_path.is_empty() {
                    p.argv.first().cloned().unwrap_or_else(|| "wasm".to_string())
                } else {
                    p.exe_path.clone()
                };
                consumers.push(OomConsumer {
                    pid: proc_pid,
                    name,
                    bytes: total,
                });
                accounted = accounted.saturating_add(total);
            }
        }

        let shm_bytes = self.shm.live_bytes();
        if shm_bytes > 0 {
            consumers.push(OomConsumer {
                pid: 0,
                name: "shm".to_string(),
                bytes: shm_bytes,
            });
            accounted = accounted.saturating_add(shm_bytes);
        }

        let tmpfs_bytes = self.vfs.tmpfs_used_bytes();
        if tmpfs_bytes > 0 {
            consumers.push(OomConsumer {
                pid: 0,
                name: "tmpfs".to_string(),
                bytes: tmpfs_bytes,
            });
            accounted = accounted.saturating_add(tmpfs_bytes);
        }

        let pipe_bytes = self.pipes.values().fold(0_u64, |acc, p| {
            acc.saturating_add(u64::try_from(p.buf.capacity()).unwrap_or(0))
        });
        if pipe_bytes > 0 {
            consumers.push(OomConsumer {
                pid: 0,
                name: "pipes".to_string(),
                bytes: pipe_bytes,
            });
            accounted = accounted.saturating_add(pipe_bytes);
        }

        let io_buf_bytes = u64::try_from(self.stdout_buf.len())
            .unwrap_or(0)
            .saturating_add(u64::try_from(self.stderr_buf.len()).unwrap_or(0));
        if io_buf_bytes > 0 {
            consumers.push(OomConsumer {
                pid: 0,
                name: "stdio".to_string(),
                bytes: io_buf_bytes,
            });
            accounted = accounted.saturating_add(io_buf_bytes);
        }

        let residual = used_bytes.saturating_sub(accounted);
        if residual > 0 {
            consumers.push(OomConsumer {
                pid: 0,
                name: "kernel".to_string(),
                bytes: residual,
            });
        }

        consumers.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.pid.cmp(&b.pid)));
        consumers.truncate(MAX_DIAGNOSIS_CONSUMERS);

        OomDiagnosis {
            pid,
            process_name,
            operation: operation.to_string(),
            requested_bytes,
            used_bytes,
            limit_bytes,
            largest_consumers: consumers,
        }
    }
}

//! Public VM configuration, interactive host events, run outcomes, and fault/bug error split
//! (`docs/arch.md` §3.5).
//!
//! Errors are partitioned strictly into:
//! - [`GuestFault`]: caused by guest code, an invalid guest binary, or guest resource exhaustion.
//!   Inside a running OS, guest faults never escape the scheduler — they become a fatal signal or
//!   an `Errno` for that process. They surface in [`KernelError::Guest`] only when compiling or
//!   booting the main process's initial image, before the vCPUs start.
//! - [`KernelBug`]: broken kernel/VM invariant, host provider failure, internal bug of the Wasm engine, or
//!   a panic. Ends the current OS run with [`OsOutcome::Faulted`] without affecting other OSes.
//!
//! Blanket conversions from the engine's error are intentionally absent so every engine error
//! must be explicitly classified at its call site.

#![forbid(unsafe_code)]

use std::fmt;

use wasmos_abi::Errno;
use wasmos_kernel::crash::CrashReport;
use wasmos_kernel::fork_policy::{ForkRefusalRecord, ProcessForkInfo};
use wasmos_kernel::oom::OomDiagnosis;
use wasmos_kernel::signal::SIGSEGV;
use wasmos_kernel::tty::WinSize;

use crate::admission::Oversubscribed;
use crate::metrics::SchedulerMetrics;
use crate::runtime_snapshot::RuntimeRestoreStatus;

/// CLI exit code for [`OsOutcome::Deadlocked`] (`docs/arch.md` §12.3; `docs/arch-plan.md` M2-09).
pub const DEADLOCK_EXIT_CODE: i32 = 125;

/// CLI exit code for [`OsOutcome::OomKilled`] (`docs/arch.md` §6.4, §12.3; `docs/arch-plan.md`
/// M3-05).
pub const OOM_KILLED_EXIT_CODE: i32 = 137;

/// CLI exit code for [`OsOutcome::Faulted`] (`docs/arch.md` §12.3), Docker's code for a failure
/// of the runtime rather than of the command.
pub const FAULTED_EXIT_CODE: i32 = 125;

/// CLI exit code for [`OsOutcome::Shutdown`] (`docs/arch.md` §12.3): `128 + SIGTERM`, what a
/// container stopped by `docker stop` reports.
pub const SHUTDOWN_EXIT_CODE: i32 = 143;

/// How an [`crate::Os`] ended (`docs/arch.md` §4.8, §6.4, §12.3; `docs/arch-plan.md` M2-09,
/// M3-05, M7-02). An OS ends with exactly one.
///
/// The main process is the command: PID 1, or PID 2 under the built-in init
/// ([`crate::OsConfig::init`]). Nothing is reported as success (`Exited(0)`) unless it
/// explicitly exited with status 0.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OsOutcome {
    /// The main process exited normally with the given exit status (`0..=255`).
    Exited(i32),
    /// The main process was terminated by a fatal signal (`1..=64`).
    Signaled(u8),
    /// No thread can ever run again: every live thread is blocked or stopped with no armed timer,
    /// no active host socket/FS waiter, and no live host event source (`docs/arch.md` §4.8).
    Deadlocked,
    /// The OS exceeded its memory limit under `OomPolicy::KillOs` (`docs/arch.md` §6.4).
    OomKilled(Box<OomDiagnosis>),
    /// A kernel bug or a host failure inside this OS ended it (`docs/arch.md` §3.5): the
    /// [`KernelBug`], as text. It takes precedence over any other outcome, since whatever the
    /// main process did after it cannot be trusted. Other OSes on the Host continue.
    Faulted(String),
    /// The embedder stopped the OS ([`crate::Os::kill`]) before it ended on its own.
    Shutdown,
}

impl OsOutcome {
    /// Decodes a POSIX `wait_status` recorded for the main process into an [`OsOutcome`].
    #[must_use]
    pub fn from_wait_status(wait_status: i32) -> Self {
        let sig = wait_status & 0x7f;
        if sig != 0 {
            Self::Signaled(u8::try_from(sig).unwrap_or(0))
        } else {
            Self::Exited((wait_status >> 8) & 0xff)
        }
    }

    /// The outcome of an OS that `bug` ended.
    #[must_use]
    pub fn faulted(bug: &KernelBug) -> Self {
        Self::Faulted(bug.to_string())
    }

    /// Maps this OS outcome to the CLI exit code defined in `docs/arch.md` §12.3:
    /// - `Exited(code)` -> `code`
    /// - `Signaled(sig)` -> `128 + sig`
    /// - `OomKilled(_)` -> [`OOM_KILLED_EXIT_CODE`] (`137`)
    /// - `Deadlocked` -> [`DEADLOCK_EXIT_CODE`] (`125`)
    /// - `Faulted(_)` -> [`FAULTED_EXIT_CODE`] (`125`)
    /// - `Shutdown` -> [`SHUTDOWN_EXIT_CODE`] (`143`)
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Exited(code) => *code,
            Self::Signaled(sig) => 128_i32.saturating_add(i32::from(*sig)),
            Self::Deadlocked => DEADLOCK_EXIT_CODE,
            Self::OomKilled(_) => OOM_KILLED_EXIT_CODE,
            Self::Faulted(_) => FAULTED_EXIT_CODE,
            Self::Shutdown => SHUTDOWN_EXIT_CODE,
        }
    }
}

impl fmt::Display for OsOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exited(code) => write!(f, "exited({code})"),
            Self::Signaled(sig) => write!(f, "signaled({sig})"),
            Self::Deadlocked => write!(f, "deadlocked"),
            Self::OomKilled(diag) => write!(f, "oom-killed({diag})"),
            Self::Faulted(reason) => write!(f, "faulted({reason})"),
            Self::Shutdown => write!(f, "shutdown"),
        }
    }
}

/// A failure caused by guest actions, an untrusted guest binary, or per-OS resource limits
/// (`docs/arch.md` §3.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GuestFault {
    /// Guest Wasm trapped or triggered a synchronous fault mapped to a fatal signal
    /// (`SIGSEGV`, `SIGILL`, `SIGFPE`, `SIGBUS`, `SIGABRT`).
    TrapSignal {
        signal: u8,
        detail: String,
    },
    /// Malformed binary, missing/mistyped export, missing shared library, or oversized `argv`
    /// (`ENOEXEC`, `ENOENT`, `E2BIG`, `EFAULT`).
    InvalidBinary {
        errno: Errno,
        detail: String,
    },
    /// Guest or per-OS resource/memory limit exceeded (`ENOMEM`).
    OutOfMemory {
        detail: String,
    },
    /// Host process virtual address space exhausted while reserving a guest process's
    /// `TASK_SIZE` address space (`ENOMEM`). Distinct from [`Self::OutOfMemory`], which
    /// reports the OS's own memory limit.
    AddressSpaceExhausted {
        detail: String,
    },
}

impl GuestFault {
    #[must_use]
    pub fn trap(signal: u8, detail: impl Into<String>) -> Self {
        Self::TrapSignal {
            signal,
            detail: detail.into(),
        }
    }

    #[must_use]
    pub fn invalid_binary(errno: Errno, detail: impl Into<String>) -> Self {
        Self::InvalidBinary {
            errno,
            detail: detail.into(),
        }
    }

    #[must_use]
    pub fn enoexec(detail: impl Into<String>) -> Self {
        Self::invalid_binary(Errno::Enoexec, detail)
    }

    #[must_use]
    pub fn missing_export(name: &'static str) -> Self {
        Self::invalid_binary(
            Errno::Enoexec,
            format!("missing required guest export `{name}`"),
        )
    }

    #[must_use]
    pub fn oom(detail: impl Into<String>) -> Self {
        Self::OutOfMemory {
            detail: detail.into(),
        }
    }

    #[must_use]
    pub fn address_space_exhausted(detail: impl Into<String>) -> Self {
        Self::AddressSpaceExhausted {
            detail: detail.into(),
        }
    }

    /// Human-readable diagnostic message (also used for `dlerror()` buffers).
    #[must_use]
    pub fn message(&self) -> &str {
        match self {
            Self::TrapSignal { detail, .. }
            | Self::InvalidBinary { detail, .. }
            | Self::OutOfMemory { detail }
            | Self::AddressSpaceExhausted { detail } => detail,
        }
    }

    /// Maps this guest fault to the `Errno` returned when the calling process can still receive
    /// a synchronous error (`SYS_spawn`, `fork` child creation, `SYS_thread_clone` setup).
    #[must_use]
    pub const fn errno(&self) -> Errno {
        match self {
            Self::InvalidBinary { errno, .. } => *errno,
            Self::OutOfMemory { .. } | Self::AddressSpaceExhausted { .. } => Errno::Enomem,
            Self::TrapSignal { .. } => Errno::Enoexec,
        }
    }

    /// Maps this guest fault to the fatal termination signal used when a process is already past
    /// its point of no return (Wasm trap, post-unwind `execve` failure, or late TLS setup).
    #[must_use]
    pub const fn termination_signal(&self) -> u8 {
        match self {
            Self::TrapSignal { signal, .. } => *signal,
            Self::InvalidBinary { .. }
            | Self::OutOfMemory { .. }
            | Self::AddressSpaceExhausted { .. } => SIGSEGV,
        }
    }
}

impl fmt::Display for GuestFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TrapSignal { signal, detail } => {
                write!(f, "guest trap signal {signal}: {detail}")
            }
            Self::InvalidBinary { errno, detail } => {
                write!(f, "invalid guest binary ({errno:?}): {detail}")
            }
            Self::OutOfMemory { detail } => write!(f, "OS memory budget exhausted: {detail}"),
            Self::AddressSpaceExhausted { detail } => {
                write!(f, "host address space exhausted: {detail}")
            }
        }
    }
}

impl std::error::Error for GuestFault {}

/// Internal kernel/VM invariant violation, host provider error, or internal bug of the Wasm engine
/// (`docs/arch.md` §3.5).
#[derive(Debug)]
pub enum KernelBug {
    /// Broken invariant between `KernelState` and `VmState`.
    Invariant(&'static str),
    /// Host capability/provider failure (e.g. host CSPRNG failure, engine/cache creation error).
    Host(String),
    /// Unexpected internal error of the Wasm engine.
    Engine(wasmos_wasm_engine::Error),
    /// A panic, caught at the boundary of the task of the OS it happened in (`docs/arch.md`
    /// §13.3): which task, and the panic's message.
    Panic(String),
}

impl fmt::Display for KernelBug {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invariant(msg) => write!(f, "kernel invariant violated: {msg}"),
            Self::Host(msg) => write!(f, "host failure: {msg}"),
            Self::Engine(e) => write!(f, "internal engine error: {e}"),
            Self::Panic(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for KernelBug {}

/// Top-level error returned by [`crate::Host`] construction, compilation, [`crate::Host::create_os`]
/// and [`crate::Os::start`].
#[derive(Debug)]
pub enum KernelError {
    /// A [`crate::HostConfig`] or [`crate::OsConfig`] no Host or OS can run with: the
    /// embedder's mistake, refused before anything runs (`EINVAL`).
    InvalidConfig(String),
    /// [`crate::Host::create_os`] refused an OS because the memory limits of the Host's OSes
    /// would add up to more than it admits (`docs/arch.md` §13.4): a valid configuration that
    /// may fit once another OS has ended.
    Oversubscribed(Oversubscribed),
    /// Guest-caused failure while validating, compiling, or booting the main process's image.
    Guest(GuestFault),
    /// Kernel bug or host/engine failure. Inside a running OS it is the outcome
    /// [`OsOutcome::Faulted`] instead.
    Bug(KernelBug),
}

impl KernelError {
    /// A configuration refused for the reason `detail`.
    pub fn invalid_config(detail: impl Into<String>) -> Self {
        Self::InvalidConfig(detail.into())
    }
}

impl fmt::Display for KernelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(detail) => write!(f, "invalid configuration: {detail}"),
            Self::Oversubscribed(refused) => Display::fmt(refused, f),
            Self::Guest(g) => Display::fmt(g, f),
            Self::Bug(b) => Display::fmt(b, f),
        }
    }
}

use fmt::Display;

impl std::error::Error for KernelError {}

impl From<Oversubscribed> for KernelError {
    fn from(value: Oversubscribed) -> Self {
        Self::Oversubscribed(value)
    }
}

impl From<GuestFault> for KernelError {
    fn from(value: GuestFault) -> Self {
        Self::Guest(value)
    }
}

impl From<KernelBug> for KernelError {
    fn from(value: KernelBug) -> Self {
        Self::Bug(value)
    }
}

/// An event the embedder sends a running [`crate::Os`] (`docs/arch.md` §4.6, §12.4;
/// `docs/arch-plan.md` M2-04, M7-06). Console input is not one: it is a stream with
/// back-pressure ([`crate::console_input`]), and these never wait behind it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VmInputEvent {
    /// The terminal's new window size; `SIGWINCH` to its foreground group when it changed.
    Resize(WinSize),
    /// Host/embedder signal routed to the main process (or the controlling TTY's foreground
    /// process group for terminal signals `SIGINT`, `SIGQUIT`, `SIGTSTP`, `SIGWINCH`).
    Signal(u8),
}

/// What a run of an [`crate::Os`] produced, returned by [`crate::OsHandle::wait`].
#[derive(Debug)]
pub struct RunOutput {
    /// How the OS ended.
    pub outcome: OsOutcome,
    /// CLI-compatible exit code derived from [`Self::outcome`].
    pub exit_code: i32,
    /// Standard output, when the console captured it; empty when it was a stream
    /// (`crate::Console::stdout`).
    pub stdout: Vec<u8>,
    /// Standard error, when the console captured it; empty when it was a stream.
    pub stderr: Vec<u8>,
    /// Structured crash reports captured for any guest processes that trapped or died by a
    /// crash signal during this run (`SUB-2567`).
    pub crashes: Vec<CrashReport>,
    /// Structured fork refusal log recorded when `sys_fork` returned `-ENOSYS` (`docs/arch.md` §8.7).
    pub fork_refusals: Vec<ForkRefusalRecord>,
    /// The main process: PID 1, or PID 2 under the built-in init.
    pub main_pid: i32,
    /// Final load-time fork classification of the main process (`docs/arch.md` §8.7; M3-08).
    pub main_fork_info: Option<ProcessForkInfo>,
    /// Final per-OS scheduler and kernel-lock metrics snapshot (`docs/arch-plan.md` M2-11).
    pub scheduler_metrics: SchedulerMetrics,
    /// Number of times a memory charge hit the OS limit during this run (`docs/arch.md` §6.4).
    pub oom_count: u64,
    /// Outcome of initialized language-runtime snapshot restoration (`docs/arch.md` §13.8).
    pub runtime_restore: RuntimeRestoreStatus,
}

impl RunOutput {
    /// Returns the crash report for the main process, if it crashed during this run.
    #[must_use]
    pub fn main_crash(&self) -> Option<&CrashReport> {
        self.crashes.iter().rev().find(|r| r.pid == self.main_pid)
    }

    /// This output, or the reason of the fault that ended the run if its outcome is
    /// [`OsOutcome::Faulted`]: for a caller that has nothing to do with a faulted run's output.
    pub fn unless_faulted(self) -> Result<Self, String> {
        match self.outcome {
            OsOutcome::Faulted(reason) => Err(reason),
            _ => Ok(self),
        }
    }
}

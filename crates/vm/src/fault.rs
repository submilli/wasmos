//! Fault-boundary classification and Wasm trap-to-signal mapping (`docs/arch.md` §3.5).
//!
//! Every error of the engine that reaches `wasmos-vm` passes through an explicit classifier
//! here so guest traps, uncaught exceptions, bad binaries, and budget refusals become
//! [`GuestFault`]s while internal engine errors and invariant breaks stay [`KernelBug`]s.
//! Nothing here reads the text of an error: what a trap was, where it faulted and why a
//! module could not be instantiated are fields the engine gives.

#![forbid(unsafe_code)]

use std::fmt;

use wasmos_kernel::oom::OomDiagnosis;
use wasmos_kernel::signal::{SIGABRT, SIGBUS, SIGFPE, SIGILL, SIGSEGV};
use wasmos_wasm_engine::{CompileError, Error as EngineError, Frame, Trap, TrapCode};

use crate::error::{GuestFault, KernelBug, KernelError};
use crate::proc_store::Store;
use crate::state::take_store_oom_kill;

/// Scheduler control action after stepping or servicing a thread lifecycle transition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StepControl {
    Continue,
    ExitMain,
}

/// Internal VM result type before the scheduler boundary handles [`GuestFault`]s.
#[derive(Debug)]
pub(crate) enum VmError {
    Guest(GuestFault),
    OomKill(Box<OomDiagnosis>),
    Bug(KernelBug),
}

pub(crate) type VmResult<T> = Result<T, VmError>;

impl From<GuestFault> for VmError {
    fn from(value: GuestFault) -> Self {
        Self::Guest(value)
    }
}

impl From<KernelBug> for VmError {
    fn from(value: KernelBug) -> Self {
        Self::Bug(value)
    }
}

impl From<VmError> for KernelError {
    fn from(value: VmError) -> Self {
        match value {
            VmError::Guest(g) => Self::Guest(g),
            VmError::OomKill(diag) => Self::Guest(GuestFault::oom(diag.to_string())),
            VmError::Bug(b) => Self::Bug(b),
        }
    }
}

/// Typed host-raised trap: what a host import of ours ends a call of guest code with.
#[derive(Debug)]
pub(crate) enum HostTrap {
    /// Planned fiber unwind after recording `execve`, `exit`, `exit_group`, or `TerminateSignal`.
    ControlUnwind,
    /// Synchronous guest fault raised by a host stub (a `dyncall_*` import whose type has no
    /// bridge -> `SIGILL`, unresolved/mistyped `GOT.func` -> `SIGSEGV`).
    FaultSignal(u8),
    /// AArch64 code under the interpreter or reference executor did what ends its process with
    /// `sig` (`docs/abi.md` §12.9, §18.9). `what` says it, with the `pc`; `addr` is the address
    /// of a refused access.
    A64Fault { sig: u8, addr: Option<u64>, what: String },
    /// Broken kernel/VM invariant inside a host callback (`missing active memory`, a suspension
    /// outside a guest thread).
    KernelBug(String),
}

impl fmt::Display for HostTrap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ControlUnwind => f.write_str("planned guest fiber control unwind"),
            Self::FaultSignal(sig) => write!(f, "guest host-stub fault signal {sig}"),
            Self::A64Fault { what, .. } => write!(f, "AArch64 code: {what}"),
            Self::KernelBug(msg) => write!(f, "kernel bug in host import: {msg}"),
        }
    }
}

impl std::error::Error for HostTrap {}

/// A [`HostTrap`] on its way through the engine, with the compiled code that was above the
/// host function when it was raised (innermost first; empty if nobody looked).
#[derive(Debug)]
struct Carried {
    trap: HostTrap,
    frames: Vec<Frame>,
}

impl fmt::Display for Carried {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.trap.fmt(f)
    }
}

impl std::error::Error for Carried {}

/// What a call of guest code, or a host import of ours, ends with when it does not return:
/// the VM's own error type, in which a [`HostTrap`] travels through the engine and comes out
/// as it went in.
#[derive(Debug)]
pub(crate) enum ExecError {
    /// A host import of ours ended the call. `frames`: the compiled code above it.
    Host { trap: HostTrap, frames: Vec<Frame> },
    /// Anything else: a trap, an exception nothing caught, a refusal, a bug of the engine.
    Engine(EngineError),
}

pub(crate) type ExecResult<T> = Result<T, ExecError>;

impl ExecError {
    /// The host trap, if one of ours ended the call.
    pub(crate) const fn host_trap(&self) -> Option<&HostTrap> {
        match self {
            Self::Host { trap, .. } => Some(trap),
            Self::Engine(_) => None,
        }
    }

    /// The engine's trap, if compiled code trapped.
    pub(crate) fn trap(&self) -> Option<&Trap> {
        match self {
            Self::Engine(err) => err.as_trap(),
            Self::Host { .. } => None,
        }
    }

    /// The frames of compiled code the call ended in, innermost first.
    pub(crate) fn frames(&self) -> &[Frame] {
        match self {
            Self::Host { frames, .. } => frames,
            Self::Engine(err) => err.as_trap().map_or(&[], Trap::frames),
        }
    }

    /// `self` with `frames`, if it is a host trap that has none yet.
    #[must_use]
    pub(crate) fn with_frames(self, capture: impl FnOnce() -> Vec<Frame>) -> Self {
        match self {
            Self::Host { trap, frames } if frames.is_empty() && trap.is_fault() => {
                Self::Host { trap, frames: capture() }
            }
            other => other,
        }
    }
}

impl HostTrap {
    /// Whether the trap is a fault of the guest's, which a crash report is written for.
    const fn is_fault(&self) -> bool {
        matches!(self, Self::FaultSignal(_) | Self::A64Fault { .. })
    }
}

impl fmt::Display for ExecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Host { trap, .. } => trap.fmt(f),
            Self::Engine(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for ExecError {}

impl From<HostTrap> for ExecError {
    fn from(trap: HostTrap) -> Self {
        Self::Host { trap, frames: Vec::new() }
    }
}

impl From<EngineError> for ExecError {
    /// An error as the engine returned it: a host trap of ours that crossed it is itself again.
    fn from(err: EngineError) -> Self {
        match err {
            EngineError::Host(inner) => match inner.downcast::<Carried>() {
                Ok(carried) => {
                    let Carried { trap, frames } = *carried;
                    Self::Host { trap, frames }
                }
                Err(other) => Self::Engine(EngineError::Host(other)),
            },
            other => Self::Engine(other),
        }
    }
}

impl From<ExecError> for EngineError {
    fn from(err: ExecError) -> Self {
        match err {
            ExecError::Host { trap, frames } => Self::host(Carried { trap, frames }),
            ExecError::Engine(err) => err,
        }
    }
}

/// Maps the code of a trap of compiled code to its Linux fatal signal (`docs/arch.md` §3.5).
///
/// Returns `None` for what is no fault of the guest's (`Host`, which carries a host function's
/// own error, and `Interrupted`, which the kernel asked for), so they surface as
/// [`KernelBug::Engine`].
#[must_use]
pub fn trap_to_signal(code: TrapCode) -> Option<u8> {
    match code {
        TrapCode::MemoryOutOfBounds
        | TrapCode::TableOutOfBounds
        | TrapCode::UndefinedElement
        | TrapCode::UninitializedElement
        | TrapCode::IndirectCallTypeMismatch
        | TrapCode::StackExhausted
        | TrapCode::NullException => Some(SIGSEGV),
        TrapCode::Unreachable | TrapCode::ExpectedSharedMemory => Some(SIGILL),
        TrapCode::IntegerDivideByZero
        | TrapCode::IntegerOverflow
        | TrapCode::InvalidConversionToInteger => Some(SIGFPE),
        TrapCode::UnalignedAtomic => Some(SIGBUS),
        TrapCode::Host | TrapCode::Interrupted => None,
    }
}

/// Extracts a [`KernelBug`] if `err` is an engine bug or [`HostTrap::KernelBug`], without
/// consuming `err` when it is a guest fault or control unwind.
pub(crate) fn take_if_kernel_bug(err: ExecError) -> Result<ExecError, KernelBug> {
    match err {
        ExecError::Engine(bug @ (EngineError::Internal(_) | EngineError::WrongStore | EngineError::Busy)) => {
            Err(KernelBug::Engine(bug))
        }
        ExecError::Host { trap: HostTrap::KernelBug(msg), .. } => Err(KernelBug::Host(msg)),
        other => Ok(other),
    }
}

/// Classifies an error returned from executing guest Wasm (a step of a thread,
/// `__wasm_init_tls`, `__wasm_apply_global_tls_relocs`) into either the faulting process's
/// fatal signal or a [`KernelBug`].
pub(crate) fn classify_wasm_exec_error(err: ExecError) -> Result<u8, KernelBug> {
    match take_if_kernel_bug(err)? {
        ExecError::Host { trap, .. } => match trap {
            HostTrap::FaultSignal(sig) | HostTrap::A64Fault { sig, .. } => Ok(sig),
            HostTrap::ControlUnwind => Err(KernelBug::Invariant(
                "unexpected ControlUnwind without thread/process exit or exec state",
            )),
            HostTrap::KernelBug(msg) => Err(KernelBug::Host(msg)),
        },
        ExecError::Engine(EngineError::Exception(_)) => Ok(SIGABRT),
        ExecError::Engine(EngineError::Trap(trap)) => {
            trap_to_signal(trap.code()).ok_or(KernelBug::Engine(EngineError::Trap(trap)))
        }
        // The host refused memory or address space in the middle of a call.
        ExecError::Engine(EngineError::Resource(_)) => Ok(SIGSEGV),
        ExecError::Engine(err) => Err(KernelBug::Engine(err)),
    }
}

/// Classifies a compilation or validation error into [`GuestFault`] vs [`KernelBug`]: a
/// binary the engine refuses is the guest's, and a compiler that fails on a valid one is ours.
pub(crate) fn classify_compile_error(err: EngineError) -> VmError {
    match err {
        EngineError::Compile(CompileError::Codegen(_) | CompileError::Internal(_)) | EngineError::Internal(_) => {
            VmError::Bug(KernelBug::Engine(err))
        }
        other => VmError::Guest(GuestFault::enoexec(other.to_string())),
    }
}

/// Classifies resource allocation/growth errors (`Memory`, `Table`, `Global`, `Tag`, a
/// thread's stack).
pub(crate) fn classify_resource_error(err: EngineError) -> VmError {
    match err {
        EngineError::Internal(_) | EngineError::WrongStore => VmError::Bug(KernelBug::Engine(err)),
        other => VmError::Guest(GuestFault::oom(other.to_string())),
    }
}

/// Classifies a `Store`-backed resource error (`Table::new`, `Table::grow`, etc.), surfacing any
/// `KillOs` OOM trigger recorded on `store`'s [`crate::state::StoreBudgetLimiter`].
pub(crate) fn classify_store_resource_error(store: &Store, err: EngineError) -> VmError {
    if let Some(diag) = take_store_oom_kill(store.data()) {
        return VmError::OomKill(Box::new(diag));
    }
    classify_resource_error(err)
}

/// What a table of `store` that would not grow means: the OS is out of memory and is to be
/// killed, if the store's limiter recorded that, or the process has no room for it.
pub(crate) fn classify_store_resource_refusal(store: &Store) -> VmError {
    match take_store_oom_kill(store.data()) {
        Some(diag) => VmError::OomKill(Box::new(diag)),
        None => VmError::Guest(GuestFault::oom("a table of the process could not grow")),
    }
}

/// Classifies an error of instantiating a module or of a DSO's data relocations
/// (`docs/arch.md` §3.4, §3.5) into [`GuestFault`] (`TrapSignal`, `OutOfMemory`,
/// `InvalidBinary`) vs [`KernelBug`], by what kind of error the engine says it is.
pub(crate) fn classify_instantiation_error(store: &Store, err: impl Into<ExecError>) -> VmError {
    if let Some(diag) = take_store_oom_kill(store.data()) {
        return VmError::OomKill(Box::new(diag));
    }
    let err = match take_if_kernel_bug(err.into()) {
        Err(bug) => return VmError::Bug(bug),
        Ok(e) => e,
    };
    let text = err.to_string();
    match err {
        ExecError::Host { trap, .. } => match trap {
            HostTrap::FaultSignal(sig) | HostTrap::A64Fault { sig, .. } => VmError::Guest(GuestFault::trap(sig, text)),
            HostTrap::ControlUnwind => VmError::Guest(GuestFault::enoexec(text)),
            HostTrap::KernelBug(msg) => VmError::Bug(KernelBug::Host(msg)),
        },
        ExecError::Engine(EngineError::Exception(_)) => VmError::Guest(GuestFault::trap(SIGABRT, text)),
        ExecError::Engine(EngineError::Trap(trap)) => match trap_to_signal(trap.code()) {
            Some(sig) => VmError::Guest(GuestFault::trap(sig, text)),
            None => VmError::Bug(KernelBug::Engine(EngineError::Trap(trap))),
        },
        // A limit of the store, or memory the host does not have.
        ExecError::Engine(EngineError::Resource(_)) => VmError::Guest(GuestFault::oom(text)),
        // An import that is missing or of another type, a segment that does not fit, a module
        // the engine does not compile.
        ExecError::Engine(_) => VmError::Guest(GuestFault::enoexec(text)),
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use wasmos_abi::Errno;

    use super::*;

    #[test]
    fn trap_to_signal_matches_arch_3_5_table() {
        for segv in [
            TrapCode::MemoryOutOfBounds,
            TrapCode::TableOutOfBounds,
            TrapCode::UndefinedElement,
            TrapCode::UninitializedElement,
            TrapCode::IndirectCallTypeMismatch,
            TrapCode::StackExhausted,
            TrapCode::NullException,
        ] {
            assert_eq!(trap_to_signal(segv), Some(SIGSEGV), "{segv:?}");
        }
        assert_eq!(trap_to_signal(TrapCode::Unreachable), Some(SIGILL));
        assert_eq!(trap_to_signal(TrapCode::ExpectedSharedMemory), Some(SIGILL));
        assert_eq!(trap_to_signal(TrapCode::IntegerDivideByZero), Some(SIGFPE));
        assert_eq!(trap_to_signal(TrapCode::IntegerOverflow), Some(SIGFPE));
        assert_eq!(trap_to_signal(TrapCode::InvalidConversionToInteger), Some(SIGFPE));
        assert_eq!(trap_to_signal(TrapCode::UnalignedAtomic), Some(SIGBUS));
        // Every code is decided here: one the engine adds has to be given a signal or none.
        for code in TrapCode::ALL {
            let bug = matches!(code, TrapCode::Host | TrapCode::Interrupted);
            assert_eq!(trap_to_signal(code).is_none(), bug, "{code:?}");
        }
    }

    #[test]
    fn a_host_trap_crosses_the_engine_and_comes_out_as_it_went_in() {
        let through: EngineError = ExecError::from(HostTrap::FaultSignal(SIGILL)).into();
        assert!(matches!(through, EngineError::Host(_)));
        let back = ExecError::from(through);
        assert!(matches!(back.host_trap(), Some(HostTrap::FaultSignal(SIGILL))));
        assert_eq!(classify_wasm_exec_error(back).ok(), Some(SIGILL));

        let bug = ExecError::from(EngineError::from(ExecError::from(HostTrap::KernelBug("missing mem".into()))));
        assert!(matches!(take_if_kernel_bug(bug), Err(KernelBug::Host(msg)) if msg == "missing mem"));
        // Another host error is the engine's to report, and no fault of the guest's.
        let other = ExecError::from(EngineError::host("not ours"));
        assert!(other.host_trap().is_none());
        assert!(classify_wasm_exec_error(other).is_err());
        // A trap of compiled code is the signal of its code.
        let trap = ExecError::from(EngineError::Trap(Trap::new(TrapCode::IntegerDivideByZero)));
        assert_eq!(classify_wasm_exec_error(trap).ok(), Some(SIGFPE));
    }

    #[test]
    fn guest_fault_helpers_preserve_signals_and_errnos() {
        let f_bin = GuestFault::invalid_binary(Errno::E2big, "argv too large");
        assert_eq!(f_bin.errno(), Errno::E2big);
        assert_eq!(f_bin.termination_signal(), SIGSEGV);

        let f_oom = GuestFault::oom("budget full");
        assert_eq!(f_oom.errno(), Errno::Enomem);
        assert_eq!(f_oom.termination_signal(), SIGSEGV);

        let f_trap = GuestFault::trap(SIGFPE, "div by zero");
        assert_eq!(f_trap.errno(), Errno::Enoexec);
        assert_eq!(f_trap.termination_signal(), SIGFPE);
    }
}

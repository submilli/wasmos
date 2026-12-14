//! Fault-boundary classification and Wasm trap-to-signal mapping (`docs/arch.md` §3.5).
//!
//! Every `wasmtime::Error` produced inside `wasmos-vm` passes through an explicit classifier here
//! so guest traps, uncaught exceptions, bad binaries, and budget refusals become [`GuestFault`]s
//! while internal engine errors (`WasmtimeBug`, unknown fibers, invariant breaks) stay [`KernelBug`]s.

#![forbid(unsafe_code)]

use std::fmt;

use wasmos_kernel::oom::OomDiagnosis;
use wasmos_kernel::signal::{SIGABRT, SIGBUS, SIGFPE, SIGILL, SIGSEGV};
use wasmtime::{
    AsContextMut, GcHeapOutOfMemory, OutOfMemory, RootScope, Store, ThrownException, Trap,
    WasmtimeBug,
};

use crate::error::{GuestFault, KernelBug, KernelError};
use crate::state::{StoreData, take_store_oom_kill};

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

/// Typed host-raised trap payload attached to `wasmtime::Error` from synchronous host imports.
#[derive(Debug)]
pub(crate) enum HostTrap {
    /// Planned fiber unwind after recording `execve`, `exit`, `exit_group`, or `TerminateSignal`.
    ControlUnwind,
    /// Synchronous guest fault raised by a host stub (a `dyncall_*` import whose type has no
    /// bridge -> `SIGILL`, unresolved/mistyped `GOT.func` -> `SIGSEGV`).
    FaultSignal(u8),
    /// RV64 code under the interpreter did what ends its process with `sig` (`docs/abi.md`
    /// §12.3). `what` says it, with the `pc`; `addr` is the address of a refused access.
    Rv64Fault { sig: u8, addr: Option<u64>, what: String },
    /// The same of an instruction of a translated AArch64 executable that the reference
    /// executor ran for it (`docs/abi.md` §18.9).
    A64Fault { sig: u8, addr: Option<u64>, what: String },
    /// Broken kernel/VM invariant inside a host callback (`missing active memory`, `suspend_fiber`
    /// invoked outside a task fiber).
    KernelBug(String),
}

impl fmt::Display for HostTrap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ControlUnwind => f.write_str("planned guest fiber control unwind"),
            Self::FaultSignal(sig) => write!(f, "guest host-stub fault signal {sig}"),
            Self::Rv64Fault { what, .. } => write!(f, "RV64 code: {what}"),
            Self::A64Fault { what, .. } => write!(f, "AArch64 code: {what}"),
            Self::KernelBug(msg) => write!(f, "kernel bug in host import: {msg}"),
        }
    }
}

impl std::error::Error for HostTrap {}

/// Maps a guest-reachable [`wasmtime::Trap`] to its Linux fatal signal (`docs/arch.md` §3.5).
///
/// Returns `None` for Wasmtime internal/embedder-misuse traps (`InternalAssert`, `GcHeapCorrupt`,
/// `Interrupt`, `OutOfFuel`, `CannotBlockSyncTask`, etc.) so they surface as [`KernelBug::Engine`].
#[must_use]
pub fn trap_to_signal(trap: Trap) -> Option<u8> {
    match trap {
        Trap::MemoryOutOfBounds
        | Trap::TableOutOfBounds
        | Trap::IndirectCallToNull
        | Trap::BadSignature
        | Trap::StackOverflow
        | Trap::NullReference
        | Trap::ArrayOutOfBounds
        | Trap::CastFailure
        | Trap::AllocationTooLarge
        | Trap::ReferenceCountOverflow
        | Trap::ThreadNewIndirectInvalidType
        | Trap::ThreadNewIndirectUninitialized => Some(SIGSEGV),
        Trap::UnreachableCodeReached | Trap::AtomicWaitNonSharedMemory | Trap::DisabledOpcode => {
            Some(SIGILL)
        }
        Trap::IntegerDivisionByZero | Trap::IntegerOverflow | Trap::BadConversionToInteger => {
            Some(SIGFPE)
        }
        Trap::HeapMisaligned => Some(SIGBUS),
        Trap::UncaughtException | Trap::UnhandledTag => Some(SIGABRT),
        Trap::Interrupt
        | Trap::OutOfFuel
        | Trap::CannotBlockSyncTask
        | Trap::AsyncDeadlock
        | _ => None,
    }
}

/// Clears and unroots any pending Wasm `exnref` left on `store` after an uncaught `throw` so
/// subsequent fibers/processes in the same `Store` observe a clean exception state.
pub(crate) fn clear_pending_wasm_exception(store: &mut Store<StoreData>) {
    if store.has_pending_exception() {
        let mut scope = RootScope::new(&mut *store);
        let _ = scope.as_context_mut().take_pending_exception();
    }
}

/// Extracts a [`KernelBug`] if `err` is an engine bug or [`HostTrap::KernelBug`], without
/// consuming `err` when it is a guest fault or control unwind.
pub(crate) fn take_if_kernel_bug(err: wasmtime::Error) -> Result<wasmtime::Error, KernelBug> {
    if err.is::<WasmtimeBug>() {
        return Err(KernelBug::Engine(err));
    }
    if let Some(HostTrap::KernelBug(msg)) = err.downcast_ref::<HostTrap>() {
        return Err(KernelBug::Host(msg.clone()));
    }
    Ok(err)
}

/// Classifies an error returned from executing guest Wasm (`step_task_fiber`, `__wasm_init_tls`,
/// `__wasm_apply_global_tls_relocs`) into either the faulting process's fatal signal or a
/// [`KernelBug`].
pub(crate) fn classify_wasm_exec_error(
    store: &mut Store<StoreData>,
    err: wasmtime::Error,
) -> Result<u8, KernelBug> {
    clear_pending_wasm_exception(store);
    let err = take_if_kernel_bug(err)?;
    if let Some(ht) = err.downcast_ref::<HostTrap>() {
        return match ht {
            HostTrap::FaultSignal(sig)
            | HostTrap::Rv64Fault { sig, .. }
            | HostTrap::A64Fault { sig, .. } => Ok(*sig),
            HostTrap::ControlUnwind => Err(KernelBug::Invariant(
                "unexpected ControlUnwind without thread/process exit or exec state",
            )),
            HostTrap::KernelBug(msg) => Err(KernelBug::Host(msg.clone())),
        };
    }
    if err.is::<ThrownException>() {
        return Ok(SIGABRT);
    }
    if let Some(&trap) = err.downcast_ref::<Trap>() {
        return trap_to_signal(trap).ok_or(KernelBug::Engine(err));
    }
    if err.is::<GcHeapOutOfMemory<()>>() {
        return Ok(SIGABRT);
    }
    if err.is::<OutOfMemory>() {
        return Ok(SIGSEGV);
    }
    Err(KernelBug::Engine(err))
}

/// Classifies a `Module::new` compilation/validation error into [`GuestFault`] vs [`KernelBug`].
pub(crate) fn classify_compile_error(err: wasmtime::Error) -> VmError {
    match take_if_kernel_bug(err) {
        Err(bug) => VmError::Bug(bug),
        Ok(e) => VmError::Guest(GuestFault::enoexec(e.to_string())),
    }
}

/// Classifies resource allocation/growth errors (`Memory`, `Table`, `Global`, `Tag`, fiber stack).
pub(crate) fn classify_resource_error(err: wasmtime::Error) -> VmError {
    match take_if_kernel_bug(err) {
        Err(bug) => VmError::Bug(bug),
        Ok(e) => VmError::Guest(GuestFault::oom(e.to_string())),
    }
}

/// Classifies a `Store`-backed resource error (`Table::new`, `Table::grow`, etc.), surfacing any
/// `KillOs` OOM trigger recorded on `store`'s [`crate::state::StoreBudgetLimiter`].
pub(crate) fn classify_store_resource_error(
    store: &mut Store<StoreData>,
    err: wasmtime::Error,
) -> VmError {
    if let Some(diag) = take_store_oom_kill(store) {
        return VmError::OomKill(Box::new(diag));
    }
    classify_resource_error(err)
}

/// Classifies an error from `Instance::new_async` or DSO data relocations (`docs/arch.md` §3.4, §3.5).
/// relocation into [`GuestFault`] (`TrapSignal`, `OutOfMemory`, `InvalidBinary`) vs [`KernelBug`].
pub(crate) fn classify_instantiation_error(
    store: &mut Store<StoreData>,
    err: wasmtime::Error,
) -> VmError {
    clear_pending_wasm_exception(store);
    if let Some(diag) = take_store_oom_kill(store) {
        return VmError::OomKill(Box::new(diag));
    }
    let err = match take_if_kernel_bug(err) {
        Err(bug) => return VmError::Bug(bug),
        Ok(e) => e,
    };
    if let Some(ht) = err.downcast_ref::<HostTrap>() {
        return match ht {
            HostTrap::FaultSignal(sig)
            | HostTrap::Rv64Fault { sig, .. }
            | HostTrap::A64Fault { sig, .. } => {
                VmError::Guest(GuestFault::trap(*sig, err.to_string()))
            }
            HostTrap::ControlUnwind => VmError::Guest(GuestFault::enoexec(err.to_string())),
            HostTrap::KernelBug(msg) => VmError::Bug(KernelBug::Host(msg.clone())),
        };
    }
    if err.is::<ThrownException>() {
        return VmError::Guest(GuestFault::trap(SIGABRT, err.to_string()));
    }
    if let Some(&trap) = err.downcast_ref::<Trap>() {
        return match trap_to_signal(trap) {
            Some(sig) => VmError::Guest(GuestFault::trap(sig, err.to_string())),
            None => VmError::Bug(KernelBug::Engine(err)),
        };
    }
    if err.is::<OutOfMemory>() || err.is::<GcHeapOutOfMemory<()>>() {
        return VmError::Guest(GuestFault::oom(err.to_string()));
    }
    let msg = format!("{err:#}");
    if msg.contains("cross-`Store`") || msg.contains("cross-`Engine`") {
        return VmError::Bug(KernelBug::Engine(err));
    }
    if msg.contains("memory failed to grow")
        || msg.contains("table failed to grow")
        || msg.contains("count too high")
        || msg.contains("out of memory")
    {
        return VmError::Guest(GuestFault::oom(msg));
    }
    VmError::Guest(GuestFault::enoexec(msg))
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use wasmos_abi::Errno;

    use super::*;

    #[test]
    fn trap_to_signal_matches_arch_3_5_table() {
        for segv_trap in [
            Trap::MemoryOutOfBounds,
            Trap::TableOutOfBounds,
            Trap::IndirectCallToNull,
            Trap::BadSignature,
            Trap::StackOverflow,
            Trap::NullReference,
            Trap::ArrayOutOfBounds,
            Trap::CastFailure,
            Trap::AllocationTooLarge,
        ] {
            assert_eq!(trap_to_signal(segv_trap), Some(SIGSEGV), "{segv_trap:?}");
        }
        assert_eq!(trap_to_signal(Trap::UnreachableCodeReached), Some(SIGILL));
        assert_eq!(trap_to_signal(Trap::AtomicWaitNonSharedMemory), Some(SIGILL));
        assert_eq!(trap_to_signal(Trap::DisabledOpcode), Some(SIGILL));
        assert_eq!(trap_to_signal(Trap::IntegerDivisionByZero), Some(SIGFPE));
        assert_eq!(trap_to_signal(Trap::IntegerOverflow), Some(SIGFPE));
        assert_eq!(trap_to_signal(Trap::BadConversionToInteger), Some(SIGFPE));
        assert_eq!(trap_to_signal(Trap::HeapMisaligned), Some(SIGBUS));
        assert_eq!(trap_to_signal(Trap::UncaughtException), Some(SIGABRT));
        assert_eq!(trap_to_signal(Trap::UnhandledTag), Some(SIGABRT));

        // Internal engine/scheduler traps are never misclassified as guest signals.
        for bug_trap in [
            Trap::Interrupt,
            Trap::OutOfFuel,
            Trap::CannotBlockSyncTask,
            Trap::AsyncDeadlock,
        ] {
            assert_eq!(trap_to_signal(bug_trap), None, "{bug_trap:?}");
        }
    }

    #[test]
    fn host_trap_and_guest_fault_helpers_preserve_signals_and_errnos() {
        let err: wasmtime::Error = HostTrap::FaultSignal(SIGILL).into();
        let err_with_ctx = err.context("nested frame");
        assert!(matches!(
            err_with_ctx.downcast_ref::<HostTrap>(),
            Some(HostTrap::FaultSignal(SIGILL))
        ));

        let kbug: wasmtime::Error = HostTrap::KernelBug("missing mem".into()).into();
        assert!(take_if_kernel_bug(kbug).is_err());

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

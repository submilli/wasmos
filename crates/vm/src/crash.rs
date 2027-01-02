//! Crash report construction from trapping `crate::fault::ExecError`s and live `WasmBacktrace`s
//! (`SUB-2567`; `docs/arch.md` §3.5).

#![forbid(unsafe_code)]

use wasmos_abi::backtrace::MAX_BACKTRACE_FRAMES;
use wasmos_kernel::crash::{CrashReason, CrashReport, signal_name};
use wasmos_wasm_engine::{Error as EngineError, Frame, Trap, TrapCode};

use crate::backtrace::{ProcessModuleEntry, symbolize_wasm_backtrace};
use crate::fault::{ExecError, HostTrap};

/// The address of the access that ended a call, which the engine and our own imports give
/// as a field of what they end it with.
#[must_use]
pub(crate) fn extract_fault_address(err: &ExecError) -> Option<u64> {
    match err.host_trap() {
        Some(HostTrap::A64Fault { addr, .. }) => *addr,
        Some(_) => None,
        None => err.trap().and_then(Trap::fault_address),
    }
}

/// Why a process crashed, from what ended its thread's call.
#[must_use]
pub(crate) fn classify_crash_reason(err: &ExecError) -> CrashReason {
    match err {
        // What the code did, not the engine's note that it happened under a frame of its own.
        ExecError::Host { trap, .. } => CrashReason::HostStubFault(trap.to_string()),
        ExecError::Engine(EngineError::Exception(_)) => CrashReason::UncaughtException,
        ExecError::Engine(engine) => match engine.as_trap().map(Trap::code) {
            Some(TrapCode::MemoryOutOfBounds) => CrashReason::MemoryOutOfBounds,
            Some(TrapCode::UndefinedElement | TrapCode::TableOutOfBounds) => CrashReason::TableOutOfBounds,
            Some(TrapCode::UninitializedElement) => CrashReason::IndirectCallToNull,
            Some(TrapCode::IndirectCallTypeMismatch) => CrashReason::BadSignature,
            Some(TrapCode::StackExhausted) => CrashReason::StackOverflow,
            Some(TrapCode::Unreachable) => CrashReason::Unreachable,
            Some(TrapCode::IntegerDivideByZero) => CrashReason::IntegerDivisionByZero,
            Some(TrapCode::IntegerOverflow) => CrashReason::IntegerOverflow,
            Some(TrapCode::InvalidConversionToInteger) => CrashReason::BadConversionToInteger,
            Some(TrapCode::UnalignedAtomic) => CrashReason::HeapMisaligned,
            Some(TrapCode::ExpectedSharedMemory) => CrashReason::AtomicWaitNonSharedMemory,
            Some(TrapCode::NullException) => CrashReason::UncaughtException,
            Some(TrapCode::Host | TrapCode::Interrupted) | None => CrashReason::Other(engine.to_string()),
        },
    }
}

/// Builds a structured [`CrashReport`] from a trapping `crate::fault::ExecError`.
#[must_use]
pub(crate) fn build_crash_report_from_error(
    pid: i32,
    tid: i32,
    exe_path: String,
    signal: u8,
    err: &ExecError,
    modules: &[ProcessModuleEntry],
) -> CrashReport {
    let reason = classify_crash_reason(err);
    let fault_address = extract_fault_address(err);
    // arm64's link register: where native code was called from, if its function keeps no frame.
    let link = err.trap().and_then(|trap| trap.registers()).and_then(|registers| registers.gprs.get(30).copied());
    let (pairs, truncated_frames) =
        symbolize_wasm_backtrace(err.frames(), link, modules, &exe_path, MAX_BACKTRACE_FRAMES);
    let frames = pairs.into_iter().map(|(_, f)| f).collect();
    CrashReport {
        pid,
        tid,
        exe_path,
        signal,
        signal_name: signal_name(signal),
        reason,
        fault_address,
        frames,
        truncated_frames,
    }
}

/// Builds a structured [`CrashReport`] from a live [`WasmBacktrace`] (e.g. `abort()` -> `SIGABRT`).
#[must_use]
pub(crate) fn build_crash_report_from_backtrace(
    pid: i32,
    tid: i32,
    exe_path: String,
    signal: u8,
    reason: CrashReason,
    frames: &[Frame],
    modules: &[ProcessModuleEntry],
) -> CrashReport {
    let (pairs, truncated_frames) =
        symbolize_wasm_backtrace(frames, None, modules, &exe_path, MAX_BACKTRACE_FRAMES);
    CrashReport {
        pid,
        tid,
        exe_path,
        signal,
        signal_name: signal_name(signal),
        reason,
        fault_address: None,
        frames: pairs.into_iter().map(|(_, f)| f).collect(),
        truncated_frames,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fault_address_is_a_field_of_what_ended_the_call() {
        let ours = ExecError::from(HostTrap::A64Fault { sig: 11, addr: Some(0x1000_0000), what: String::new() });
        assert_eq!(extract_fault_address(&ours), Some(0x1000_0000));
        let signal = ExecError::from(HostTrap::FaultSignal(11));
        assert_eq!(extract_fault_address(&signal), None);
        let trap = ExecError::from(EngineError::Trap(Trap::new(TrapCode::Unreachable)));
        assert_eq!(extract_fault_address(&trap), None);
        assert_eq!(classify_crash_reason(&trap), CrashReason::Unreachable);
    }
}

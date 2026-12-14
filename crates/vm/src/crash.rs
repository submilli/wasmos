//! Crash report construction from trapping `wasmtime::Error`s and live `WasmBacktrace`s
//! (`SUB-2567`; `docs/arch.md` §3.5).

#![forbid(unsafe_code)]

use wasmos_abi::backtrace::MAX_BACKTRACE_FRAMES;
use wasmos_kernel::crash::{CrashReason, CrashReport, signal_name};
use wasmtime::{GcHeapOutOfMemory, OutOfMemory, ThrownException, Trap, WasmBacktrace};

use crate::backtrace::{ProcessModuleEntry, symbolize_wasm_backtrace};
use crate::fault::HostTrap;

/// Extracts the guest linear-memory fault address attached by Wasmtime (`vm::WasmFault`), if any.
#[must_use]
pub(crate) fn extract_fault_address(err: &wasmtime::Error) -> Option<u64> {
    if let Some(HostTrap::Rv64Fault { addr, .. } | HostTrap::A64Fault { addr, .. }) =
        err.downcast_ref::<HostTrap>()
    {
        return *addr;
    }
    for cause in err.chain() {
        let msg = cause.to_string();
        if let Some(rest) = msg.strip_prefix("memory fault at wasm address 0x") {
            let hex = rest.split_whitespace().next().unwrap_or("");
            if let Ok(addr) = u64::from_str_radix(hex, 16) {
                return Some(addr);
            }
        }
    }
    None
}

/// Classifies the structured [`CrashReason`] for a guest-fault `wasmtime::Error`.
#[must_use]
pub(crate) fn classify_crash_reason(err: &wasmtime::Error) -> CrashReason {
    match err.downcast_ref::<HostTrap>() {
        Some(HostTrap::FaultSignal(_)) => return CrashReason::HostStubFault(err.to_string()),
        // What the code did, not the engine's note that it happened under a Wasm frame.
        Some(trap @ (HostTrap::Rv64Fault { .. } | HostTrap::A64Fault { .. })) => {
            return CrashReason::HostStubFault(trap.to_string());
        }
        _ => {}
    }
    if err.is::<ThrownException>() {
        return CrashReason::UncaughtException;
    }
    if let Some(&trap) = err.downcast_ref::<Trap>() {
        return match trap {
            Trap::MemoryOutOfBounds => CrashReason::MemoryOutOfBounds,
            Trap::TableOutOfBounds => CrashReason::TableOutOfBounds,
            Trap::IndirectCallToNull => CrashReason::IndirectCallToNull,
            Trap::BadSignature => CrashReason::BadSignature,
            Trap::StackOverflow => CrashReason::StackOverflow,
            Trap::UnreachableCodeReached => CrashReason::Unreachable,
            Trap::IntegerDivisionByZero => CrashReason::IntegerDivisionByZero,
            Trap::IntegerOverflow => CrashReason::IntegerOverflow,
            Trap::BadConversionToInteger => CrashReason::BadConversionToInteger,
            Trap::HeapMisaligned => CrashReason::HeapMisaligned,
            Trap::AtomicWaitNonSharedMemory => CrashReason::AtomicWaitNonSharedMemory,
            Trap::UncaughtException | Trap::UnhandledTag => CrashReason::UncaughtException,
            other => CrashReason::Other(other.to_string()),
        };
    }
    if err.is::<GcHeapOutOfMemory<()>>() {
        return CrashReason::Other("GC heap out of memory".to_string());
    }
    if err.is::<OutOfMemory>() {
        return CrashReason::Other("out of memory".to_string());
    }
    CrashReason::Other(err.to_string())
}

/// Builds a structured [`CrashReport`] from a trapping `wasmtime::Error`.
#[must_use]
pub(crate) fn build_crash_report_from_error(
    pid: i32,
    tid: i32,
    exe_path: String,
    signal: u8,
    err: &wasmtime::Error,
    modules: &[ProcessModuleEntry],
) -> CrashReport {
    let reason = classify_crash_reason(err);
    let fault_address = extract_fault_address(err);
    let (frames, truncated_frames) = if let Some(bt) = err.downcast_ref::<WasmBacktrace>() {
        let (pairs, trunc) =
            symbolize_wasm_backtrace(bt, modules, &exe_path, MAX_BACKTRACE_FRAMES);
        (pairs.into_iter().map(|(_, f)| f).collect(), trunc)
    } else {
        (Vec::new(), false)
    };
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
    bt: &WasmBacktrace,
    modules: &[ProcessModuleEntry],
) -> CrashReport {
    let (pairs, truncated_frames) =
        symbolize_wasm_backtrace(bt, modules, &exe_path, MAX_BACKTRACE_FRAMES);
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
    fn extracts_fault_address_from_wasmtime_error_chain() {
        let err = wasmtime::Error::msg(
            "memory fault at wasm address 0x10000000 in linear memory of size 0x40000",
        )
        .context("outer context");
        assert_eq!(extract_fault_address(&err), Some(0x1000_0000));

        let other = wasmtime::Error::msg("unreachable");
        assert_eq!(extract_fault_address(&other), None);
    }
}

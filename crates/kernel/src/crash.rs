//! Engine-free structured crash reports, symbolicated stack frames, and bounded per-OS crash log
//! (`SUB-2567`; `docs/arch.md` §3.5, §12.3).
//!
//! Kept strictly Wasmtime-free inside `wasmos-kernel` so `KernelState`, `RunOutput`, CLI
//! diagnostics, and future `wasmosd` outcomes share one clean representation.

#![forbid(unsafe_code)]

use std::fmt;

use wasmos_abi::signal::{SIGABRT, SIGBUS, SIGFPE, SIGILL, SIGQUIT, SIGSEGV, SIGSYS, SIGTRAP};

/// Maximum crash reports retained per OS run so looping child crashes cannot exhaust host memory
/// (Invariant I1).
pub const MAX_CRASH_REPORTS_PER_OS: usize = 64;

/// Execution tier that produced a captured stack frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrashFrameKind {
    /// Compiled WebAssembly frame captured from the engine stack.
    Wasm,
    /// Dynamic RV64GC frame (reserved for M4 dynamic code).
    Rv64,
}

/// One symbolicated call-stack frame inside a [`CrashReport`] or live `SYS_backtrace` capture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrashFrame {
    pub kind: CrashFrameKind,
    /// Executable or shared-library path inside the guest rootfs (e.g. `/bin/app`, `/lib/libc.so`).
    pub module: Option<String>,
    /// WebAssembly function index within `module` (if `kind == CrashFrameKind::Wasm`).
    pub func_index: Option<u32>,
    /// Human-readable demangled function name (from DWARF or Wasm `name` section).
    pub func_name: Option<String>,
    /// Original mangled symbol name if distinct from `func_name` (or raw name when unmangled).
    pub raw_name: Option<String>,
    /// Source file path from DWARF `.debug_line`.
    pub file: Option<String>,
    /// 1-based source line number from DWARF `.debug_line`.
    pub line: Option<u32>,
    /// 1-based source column number from DWARF `.debug_line`.
    pub column: Option<u32>,
    /// Byte offset inside the `.wasm` module (or guest RV64 PC).
    pub module_offset: Option<u64>,
    /// Byte offset from the start of the enclosing function.
    pub func_offset: Option<u64>,
    /// `true` when this frame came from an inlined DWARF subroutine entry.
    pub inlined: bool,
    /// `true` when DWARF debug info contributed symbol or file/line metadata.
    pub has_dwarf: bool,
}

impl CrashFrame {
    /// Returns the best display name for this frame.
    #[must_use]
    pub fn display_symbol(&self) -> String {
        if let Some(name) = self.func_name.as_deref().filter(|s| !s.is_empty()) {
            return name.to_string();
        }
        if let Some(raw) = self.raw_name.as_deref().filter(|s| !s.is_empty()) {
            return raw.to_string();
        }
        if self.inlined {
            return "<inlined function>".to_string();
        }
        match self.func_index {
            Some(idx) => format!("wasm-function[{idx}]"),
            None => "<unknown>".to_string(),
        }
    }
}

/// Root fault classification for a [`CrashReport`] (`docs/arch.md` §3.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CrashReason {
    MemoryOutOfBounds,
    TableOutOfBounds,
    IndirectCallToNull,
    BadSignature,
    StackOverflow,
    Unreachable,
    IntegerDivisionByZero,
    IntegerOverflow,
    BadConversionToInteger,
    HeapMisaligned,
    AtomicWaitNonSharedMemory,
    UncaughtException,
    HostStubFault(String),
    Signal,
    Other(String),
}

impl CrashReason {
    /// Short machine- and human-readable description of the trap or fault.
    #[must_use]
    pub fn description(&self) -> &str {
        match self {
            Self::MemoryOutOfBounds => "memory out of bounds",
            Self::TableOutOfBounds => "table out of bounds",
            Self::IndirectCallToNull => "indirect call to null",
            Self::BadSignature => "indirect call signature mismatch",
            Self::StackOverflow => "call stack exhausted",
            Self::Unreachable => "unreachable instruction executed",
            Self::IntegerDivisionByZero => "integer divide by zero",
            Self::IntegerOverflow => "integer overflow",
            Self::BadConversionToInteger => "invalid float-to-integer conversion",
            Self::HeapMisaligned => "misaligned atomic memory access",
            Self::AtomicWaitNonSharedMemory => "atomic wait on unshared memory",
            Self::UncaughtException => "uncaught exception",
            Self::HostStubFault(msg) | Self::Other(msg) => msg.as_str(),
            Self::Signal => "terminated by fatal signal",
        }
    }
}

impl fmt::Display for CrashReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.description())
    }
}

/// Returns the POSIX signal name for common crash signals.
#[must_use]
pub const fn signal_name(sig: u8) -> &'static str {
    match sig {
        SIGQUIT => "SIGQUIT",
        SIGILL => "SIGILL",
        SIGTRAP => "SIGTRAP",
        SIGABRT => "SIGABRT",
        SIGBUS => "SIGBUS",
        SIGFPE => "SIGFPE",
        SIGSEGV => "SIGSEGV",
        SIGSYS => "SIGSYS",
        _ => "SIGNAL",
    }
}

/// Returns `true` for core-dumping crash signals whose default termination should capture a
/// [`CrashReport`].
#[must_use]
pub const fn is_crash_signal(sig: u8) -> bool {
    matches!(
        sig,
        SIGQUIT | SIGILL | SIGTRAP | SIGABRT | SIGBUS | SIGFPE | SIGSEGV | SIGSYS
    )
}

/// Structured crash record for a trapped or fatally signaled guest process (`SUB-2567`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrashReport {
    pub pid: i32,
    pub tid: i32,
    pub exe_path: String,
    pub signal: u8,
    pub signal_name: &'static str,
    pub reason: CrashReason,
    /// Guest linear-memory fault address when available (e.g. `MemoryOutOfBounds`).
    pub fault_address: Option<u64>,
    /// Symbolicated frames ordered innermost-first (`frames[0]` is the faulting site).
    pub frames: Vec<CrashFrame>,
    /// `true` if the engine hit its per-capture frame limit and truncated deeper frames.
    pub truncated_frames: bool,
}

impl fmt::Display for CrashReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "wasmos: process {} ({}) tid {} crashed with {} (signal {}): {}",
            self.pid, self.exe_path, self.tid, self.signal_name, self.signal, self.reason
        )?;
        if let Some(addr) = self.fault_address {
            write!(f, " at {addr:#x}")?;
        }
        for (idx, frame) in self.frames.iter().enumerate() {
            writeln!(f)?;
            let sym = frame.display_symbol();
            let inline_tag = if frame.inlined { " [inlined]" } else { "" };
            let loc_off = frame.module_offset.map_or_else(
                || "----------".to_string(),
                |off| format!("{off:#010x}"),
            );
            let module = frame.module.as_deref().unwrap_or(&self.exe_path);
            write!(f, "  #{idx:<2} {loc_off}  {sym}{inline_tag}")?;
            match frame.module_offset {
                Some(off) => write!(f, "  ({module}+{off:#x})")?,
                None => write!(f, "  ({module})")?,
            }
            if let Some(file) = frame.file.as_deref() {
                write!(f, "\n      at {file}")?;
                if let Some(line) = frame.line {
                    write!(f, ":{line}")?;
                    if let Some(col) = frame.column {
                        write!(f, ":{col}")?;
                    }
                }
            }
        }
        if self.truncated_frames {
            write!(f, "\n  ... (additional frames truncated)")?;
        }
        Ok(())
    }
}

/// Bounded per-OS collection of [`CrashReport`]s stored in [`crate::state::KernelState`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrashLog {
    reports: Vec<CrashReport>,
    dropped: usize,
    /// The main process ([`crate::state::KernelState::main_pid`]), whose crash is always kept.
    main_pid: i32,
}

impl Default for CrashLog {
    fn default() -> Self {
        Self::new()
    }
}

impl CrashLog {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            reports: Vec::new(),
            dropped: 0,
            main_pid: 1,
        }
    }

    /// Makes `pid` the main process whose crash [`Self::push`] always keeps.
    pub const fn set_main_pid(&mut self, pid: i32) {
        self.main_pid = pid;
    }

    /// Appends `report` unless [`MAX_CRASH_REPORTS_PER_OS`] has been reached.
    ///
    /// Always retains a crash of the main process (PID 1, or PID 2 under the built-in init) even
    /// if other crashes previously filled the buffer (evicting the last report of another
    /// process if necessary) so the top-level failure is never lost.
    pub fn push(&mut self, report: CrashReport) {
        if self.reports.len() < MAX_CRASH_REPORTS_PER_OS {
            self.reports.push(report);
            return;
        }
        let main = self.main_pid;
        if report.pid == main {
            if let Some(pos) = self.reports.iter().rposition(|r| r.pid != main) {
                self.reports.remove(pos);
                self.reports.push(report);
                self.dropped = self.dropped.saturating_add(1);
                return;
            }
        }
        self.dropped = self.dropped.saturating_add(1);
    }

    #[must_use]
    pub fn reports(&self) -> &[CrashReport] {
        &self.reports
    }

    #[must_use]
    pub const fn dropped(&self) -> usize {
        self.dropped
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.reports.is_empty()
    }

    /// The last crash report of the main process.
    #[must_use]
    pub fn main_crash(&self) -> Option<&CrashReport> {
        self.reports.iter().rev().find(|r| r.pid == self.main_pid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_report(pid: i32) -> CrashReport {
        CrashReport {
            pid,
            tid: pid,
            exe_path: "/bin/crasher".to_string(),
            signal: SIGSEGV,
            signal_name: signal_name(SIGSEGV),
            reason: CrashReason::MemoryOutOfBounds,
            fault_address: Some(0x1000_0000),
            frames: vec![
                CrashFrame {
                    kind: CrashFrameKind::Wasm,
                    module: Some("/bin/crasher".to_string()),
                    func_index: Some(4),
                    func_name: Some("app::bad_load".to_string()),
                    raw_name: Some("_ZN3app8bad_load17h1234567890abcdefE".to_string()),
                    file: Some("src/main.rs".to_string()),
                    line: Some(42),
                    column: Some(9),
                    module_offset: Some(0x12a),
                    func_offset: Some(0x12),
                    inlined: true,
                    has_dwarf: true,
                },
                CrashFrame {
                    kind: CrashFrameKind::Wasm,
                    module: Some("/bin/crasher".to_string()),
                    func_index: Some(2),
                    func_name: Some("_start".to_string()),
                    raw_name: Some("_start".to_string()),
                    file: None,
                    line: None,
                    column: None,
                    module_offset: Some(0x90),
                    func_offset: Some(0x04),
                    inlined: false,
                    has_dwarf: false,
                },
            ],
            truncated_frames: false,
        }
    }

    #[test]
    fn crash_report_display_formats_signal_fault_address_and_dwarf_locations() {
        let rendered = sample_report(1).to_string();
        assert!(rendered.contains("process 1 (/bin/crasher) tid 1 crashed with SIGSEGV (signal 11)"));
        assert!(rendered.contains("memory out of bounds at 0x10000000"));
        assert!(rendered.contains("#0  0x0000012a  app::bad_load [inlined]  (/bin/crasher+0x12a)"));
        assert!(rendered.contains("at src/main.rs:42:9"));
        assert!(rendered.contains("#1  0x00000090  _start  (/bin/crasher+0x90)"));
    }

    #[test]
    fn crash_log_bounds_reports_and_preserves_the_main_crash() {
        let mut log = CrashLog::new();
        for i in 0..MAX_CRASH_REPORTS_PER_OS.saturating_add(5) {
            let pid = i32::try_from(i.saturating_add(2)).unwrap_or(2);
            log.push(sample_report(pid));
        }
        assert_eq!(log.reports().len(), MAX_CRASH_REPORTS_PER_OS);
        assert_eq!(log.dropped(), 5);
        assert!(log.main_crash().is_none());

        log.push(sample_report(1));
        assert_eq!(log.reports().len(), MAX_CRASH_REPORTS_PER_OS);
        assert_eq!(log.dropped(), 6);
        assert_eq!(log.main_crash().map(|r| r.pid), Some(1));
    }

    #[test]
    fn crash_log_preserves_the_crash_of_a_main_process_other_than_pid1() {
        let mut log = CrashLog::new();
        log.set_main_pid(2);
        for _ in 0..MAX_CRASH_REPORTS_PER_OS {
            log.push(sample_report(3));
        }
        log.push(sample_report(1));
        assert!(log.main_crash().is_none(), "PID 1 is not the main process");
        log.push(sample_report(2));
        assert_eq!(log.reports().len(), MAX_CRASH_REPORTS_PER_OS);
        assert_eq!(log.main_crash().map(|r| r.pid), Some(2));
    }
}

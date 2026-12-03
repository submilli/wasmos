//! Engine-free process fork classification, refusal rules, and bounded refusal log
//! (`docs/abi.md` §2.3, §8.3, §12.6, §16.5; `docs/arch.md` §7.2, §8.7, §8.12; M3-08).

#![forbid(unsafe_code)]

use std::fmt;

use wasmos_abi::TargetHeader;

/// Maximum fork-refusal records retained per OS run so a looping guest cannot exhaust host memory
/// (Invariant I1).
pub const MAX_FORK_REFUSALS_PER_OS: usize = 64;

/// Load-time fork reachability and instrumentation class of a process (`docs/arch.md` §8.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForkClass {
    /// No loaded module carries `FORK_INSTRUMENTED` (no call path reaches `fork`).
    CannotFork,
    /// At least one module carries `FORK_INSTRUMENTED`, and no fork-reaching function is in the
    /// indirect function table (including translated `linux/riscv64` executables).
    NotReachableFromDynamic,
    /// `fork` is reachable from the indirect function table and every loaded module carries
    /// `DYNCALL_MAY_FORK`.
    ReachableInstrumented,
    /// `fork` is reachable from the indirect function table and at least one loaded module lacks
    /// `DYNCALL_MAY_FORK`; `fork` under dynamic-call / RV64 frames returns `ENOSYS`.
    ReachableNotInstrumented,
}

impl ForkClass {
    /// Canonical class label matching `docs/arch.md` §8.7.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CannotFork => "cannot fork",
            Self::NotReachableFromDynamic => "fork not reachable from dynamic code",
            Self::ReachableInstrumented => "reachable, instrumented",
            Self::ReachableNotInstrumented => "reachable, not instrumented",
        }
    }
}

impl fmt::Display for ForkClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Per-module target header flags and dynamic-linker table-slot summary for one loaded module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadedModuleForkInfo {
    /// Normalized guest path (or host path when inspected offline).
    pub path: String,
    /// Shared-object SONAME when dynamically linked, if present.
    pub soname: Option<String>,
    /// Raw `TargetHeader::flags` bitmask (`docs/abi.md` §2.3).
    pub flags: u32,
    /// `true` when this module was translated ahead of time from a `linux/riscv64` ELF executable.
    pub is_riscv_aot: bool,
    /// Exported function symbols in this module to which the dynamic linker assigned indirect
    /// function-table slots (`GOT.func`, function-valued `GOT.mem`, or `dlsym`).
    pub dylink_table_slots: Vec<String>,
}

impl LoadedModuleForkInfo {
    #[must_use]
    pub const fn fork_instrumented(&self) -> bool {
        (self.flags & TargetHeader::FLAG_FORK_INSTRUMENTED) != 0
    }

    #[must_use]
    pub const fn dyncall_may_fork(&self) -> bool {
        (self.flags & TargetHeader::FLAG_DYNCALL_MAY_FORK) != 0
    }

    #[must_use]
    pub const fn header_fork_from_table(&self) -> bool {
        (self.flags & TargetHeader::FLAG_FORK_FROM_TABLE) != 0
    }

    /// `true` when the dynamic linker assigned at least one function-table slot to an exported
    /// symbol of a `FORK_INSTRUMENTED` module (`docs/arch.md` §8.7).
    #[must_use]
    pub fn dylink_table_exposes_fork(&self) -> bool {
        self.fork_instrumented() && !self.dylink_table_slots.is_empty()
    }

    /// `true` when a fork-reaching function in this module is reachable through the function
    /// table, either via link-time `FORK_FROM_TABLE` or via dynamic-linker slot assignment.
    #[must_use]
    pub fn fork_from_table(&self) -> bool {
        self.header_fork_from_table() || self.dylink_table_exposes_fork()
    }

    /// Human-readable module name used in diagnostics and `inspect`.
    #[must_use]
    pub fn display_name(&self) -> &str {
        if !self.path.is_empty() {
            &self.path
        } else if let Some(so) = self.soname.as_deref().filter(|s| !s.is_empty()) {
            so
        } else {
            "<module>"
        }
    }

    /// Symbolic names of the `TargetHeader` flags set on this module.
    #[must_use]
    pub fn flag_names(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.fork_instrumented() {
            out.push("FORK_INSTRUMENTED");
        }
        if self.dyncall_may_fork() {
            out.push("DYNCALL_MAY_FORK");
        }
        if self.header_fork_from_table() {
            out.push("FORK_FROM_TABLE");
        }
        out
    }
}

/// Combined load-time fork capability and classification of a process (`docs/arch.md` §8.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessForkInfo {
    pub class: ForkClass,
    pub is_dynamic: bool,
    pub is_riscv_aot: bool,
    pub any_fork_instrumented: bool,
    pub all_dyncall_may_fork: bool,
    pub any_fork_from_table: bool,
    pub modules: Vec<LoadedModuleForkInfo>,
}

impl ProcessForkInfo {
    /// Combines loaded modules' header flags and dynamic-linker table slots into a process class.
    #[must_use]
    pub fn from_modules(modules: Vec<LoadedModuleForkInfo>, is_dynamic: bool) -> Self {
        let is_riscv_aot = !is_dynamic
            && modules.len() == 1
            && modules.first().is_some_and(|m| m.is_riscv_aot);
        let any_fork_instrumented = modules.iter().any(LoadedModuleForkInfo::fork_instrumented);
        let all_dyncall_may_fork =
            !modules.is_empty() && modules.iter().all(LoadedModuleForkInfo::dyncall_may_fork);
        let any_fork_from_table = modules.iter().any(LoadedModuleForkInfo::fork_from_table);

        let class = if !any_fork_instrumented {
            ForkClass::CannotFork
        } else if !any_fork_from_table {
            ForkClass::NotReachableFromDynamic
        } else if all_dyncall_may_fork {
            ForkClass::ReachableInstrumented
        } else {
            ForkClass::ReachableNotInstrumented
        };

        Self {
            class,
            is_dynamic,
            is_riscv_aot,
            any_fork_instrumented,
            all_dyncall_may_fork,
            any_fork_from_table,
            modules,
        }
    }

    /// Constructs [`Self`] for a statically linked Wasm or translated RISC-V executable.
    #[must_use]
    pub fn static_module(path: String, flags: u32, is_riscv_aot: bool) -> Self {
        Self::from_modules(
            vec![LoadedModuleForkInfo {
                path,
                soname: None,
                flags,
                is_riscv_aot,
                dylink_table_slots: Vec::new(),
            }],
            false,
        )
    }

    /// Default fork-instrumented static process info for engine-free kernel unit tests.
    #[must_use]
    pub fn default_instrumented(path: impl Into<String>) -> Self {
        Self::static_module(path.into(), TargetHeader::FLAG_FORK_INSTRUMENTED, false)
    }

    /// Display names of all loaded modules lacking `DYNCALL_MAY_FORK`.
    #[must_use]
    pub fn modules_without_dyncall_flag(&self) -> Vec<String> {
        self.modules
            .iter()
            .filter(|m| !m.dyncall_may_fork())
            .map(|m| m.display_name().to_string())
            .collect()
    }

    /// Display names of all loaded modules whose table entries can reach `fork`.
    #[must_use]
    pub fn fork_from_table_modules(&self) -> Vec<String> {
        self.modules
            .iter()
            .filter(|m| m.fork_from_table())
            .map(|m| m.display_name().to_string())
            .collect()
    }

    /// Evaluates the three ABI v2 §8.3 `fork` refusal rules, returning a structured
    /// [`ForkRefusalRecord`] when `sys_fork` must fail with `-ENOSYS`.
    #[must_use]
    pub fn check_refusal(
        &self,
        pid: i32,
        tid: i32,
        exe_path: &str,
        sig_depth: u32,
        dyncall_depth: u32,
    ) -> Option<ForkRefusalRecord> {
        if !self.any_fork_instrumented {
            let modules = if self.modules.is_empty() {
                vec![exe_path.to_string()]
            } else {
                self.modules
                    .iter()
                    .map(|m| m.display_name().to_string())
                    .collect()
            };
            return Some(ForkRefusalRecord {
                pid,
                tid,
                exe_path: exe_path.to_string(),
                reason: ForkRefusalReason::NotForkInstrumented,
                fork_class: self.class,
                modules,
                fork_from_table_modules: self.fork_from_table_modules(),
            });
        }
        if sig_depth != 0 {
            return Some(ForkRefusalRecord {
                pid,
                tid,
                exe_path: exe_path.to_string(),
                reason: ForkRefusalReason::InSignalHandler { sig_depth },
                fork_class: self.class,
                modules: vec![exe_path.to_string()],
                fork_from_table_modules: self.fork_from_table_modules(),
            });
        }
        if dyncall_depth != 0 {
            // With the flag the Wasm frames can be unwound, but nothing saves the RV64 frames
            // between them yet (`docs/arch-plan.md` M4-10), so that case is refused as well.
            let reason = if self.all_dyncall_may_fork {
                ForkRefusalReason::DyncallFramesNotSaved { dyncall_depth }
            } else {
                ForkRefusalReason::DyncallWithoutFlag { dyncall_depth }
            };
            let mut modules = self.modules_without_dyncall_flag();
            if modules.is_empty() {
                modules.push(exe_path.to_string());
            }
            return Some(ForkRefusalRecord {
                pid,
                tid,
                exe_path: exe_path.to_string(),
                reason,
                fork_class: self.class,
                modules,
                fork_from_table_modules: self.fork_from_table_modules(),
            });
        }
        None
    }
}

/// Reason `sys_fork` returned `-ENOSYS` (`docs/abi.md` §8.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForkRefusalReason {
    /// No loaded module has `FORK_INSTRUMENTED`.
    NotForkInstrumented,
    /// Calling thread is inside a signal handler (`sig_depth != 0`).
    InSignalHandler { sig_depth: u32 },
    /// Calling thread has active dynamic-call / RV64 frames (`dyncall_depth != 0`) and at least
    /// one loaded module lacks `DYNCALL_MAY_FORK`.
    DyncallWithoutFlag { dyncall_depth: u32 },
    /// Calling thread has active RV64 frames and every module has `DYNCALL_MAY_FORK`, but the
    /// kernel cannot save those frames yet (`docs/arch-plan.md` M4-10).
    DyncallFramesNotSaved { dyncall_depth: u32 },
}

/// Structured log entry recorded whenever the kernel refuses a `fork`/`clone` (`docs/arch.md` §8.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForkRefusalRecord {
    pub pid: i32,
    pub tid: i32,
    pub exe_path: String,
    pub reason: ForkRefusalReason,
    pub fork_class: ForkClass,
    /// Offending module(s) named in the refusal log.
    pub modules: Vec<String>,
    /// Loaded module(s) with `FORK_FROM_TABLE` or dynamic-linker table exposure, if any.
    pub fork_from_table_modules: Vec<String>,
}

impl fmt::Display for ForkRefusalRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "wasmos: pid {} tid {} ({}): fork refused (ENOSYS): ",
            self.pid, self.tid, self.exe_path
        )?;
        match self.reason {
            ForkRefusalReason::NotForkInstrumented => {
                write!(
                    f,
                    "no loaded module has FORK_INSTRUMENTED (class: {}; module(s): {})",
                    self.fork_class,
                    self.modules.join(", ")
                )
            }
            ForkRefusalReason::InSignalHandler { sig_depth } => {
                write!(
                    f,
                    "inside signal handler (sig_depth={sig_depth}; module(s): {})",
                    self.modules.join(", ")
                )
            }
            ForkRefusalReason::DyncallFramesNotSaved { dyncall_depth } => write!(
                f,
                "RV64 frames active (depth={dyncall_depth}); fork under them is not supported \
                 yet (class: {})",
                self.fork_class
            ),
            ForkRefusalReason::DyncallWithoutFlag { dyncall_depth } => {
                write!(
                    f,
                    "dynamic-call frames active (depth={dyncall_depth}) without DYNCALL_MAY_FORK \
                     (class: {}; missing flag in: {})",
                    self.fork_class,
                    self.modules.join(", ")
                )?;
                if !self.fork_from_table_modules.is_empty() {
                    write!(
                        f,
                        " [FORK_FROM_TABLE: {}]",
                        self.fork_from_table_modules.join(", ")
                    )?;
                }
                Ok(())
            }
        }
    }
}

/// Bounded per-OS collection of [`ForkRefusalRecord`]s stored in [`crate::state::KernelState`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ForkRefusalLog {
    records: Vec<ForkRefusalRecord>,
    dropped: usize,
}

impl ForkRefusalLog {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            records: Vec::new(),
            dropped: 0,
        }
    }

    /// Appends `record` unless [`MAX_FORK_REFUSALS_PER_OS`] has been reached.
    pub fn push(&mut self, record: ForkRefusalRecord) {
        if self.records.len() < MAX_FORK_REFUSALS_PER_OS {
            self.records.push(record);
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
    }

    #[must_use]
    pub fn records(&self) -> &[ForkRefusalRecord] {
        &self.records
    }

    #[must_use]
    pub const fn dropped(&self) -> usize {
        self.dropped
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FI: u32 = TargetHeader::FLAG_FORK_INSTRUMENTED;
    const DMF: u32 = TargetHeader::FLAG_DYNCALL_MAY_FORK;
    const FFT: u32 = TargetHeader::FLAG_FORK_FROM_TABLE;

    #[test]
    fn static_and_riscv_aot_modules_classify_per_arch_8_7() {
        let cannot = ProcessForkInfo::static_module("/bin/true".into(), 0, false);
        assert_eq!(cannot.class, ForkClass::CannotFork);
        assert_eq!(cannot.class.as_str(), "cannot fork");
        assert!(!cannot.any_fork_instrumented);

        let not_reach = ProcessForkInfo::static_module("/bin/forker".into(), FI, false);
        assert_eq!(not_reach.class, ForkClass::NotReachableFromDynamic);
        assert_eq!(not_reach.class.as_str(), "fork not reachable from dynamic code");

        let rv64 = ProcessForkInfo::static_module("/bin/rv64_app".into(), FI, true);
        assert!(rv64.is_riscv_aot);
        assert_eq!(rv64.class, ForkClass::NotReachableFromDynamic);
        assert_eq!(rv64.class.as_str(), "fork not reachable from dynamic code");

        let reach_uninst = ProcessForkInfo::static_module("/bin/busybox".into(), FI | FFT, false);
        assert_eq!(reach_uninst.class, ForkClass::ReachableNotInstrumented);
        assert_eq!(reach_uninst.class.as_str(), "reachable, not instrumented");
        assert_eq!(reach_uninst.modules_without_dyncall_flag(), vec!["/bin/busybox"]);
        assert_eq!(reach_uninst.fork_from_table_modules(), vec!["/bin/busybox"]);

        let reach_inst =
            ProcessForkInfo::static_module("/bin/python".into(), FI | FFT | DMF, false);
        assert_eq!(reach_inst.class, ForkClass::ReachableInstrumented);
        assert_eq!(reach_inst.class.as_str(), "reachable, instrumented");
        assert!(reach_inst.modules_without_dyncall_flag().is_empty());
    }

    #[test]
    fn dynamic_linker_table_slots_combine_with_fork_from_table_and_dyncall_flags() {
        // Non-forking library getting a table slot does not promote the process to reachable.
        let benign = ProcessForkInfo::from_modules(
            vec![
                LoadedModuleForkInfo {
                    path: "/bin/app".into(),
                    soname: None,
                    flags: FI,
                    is_riscv_aot: false,
                    dylink_table_slots: Vec::new(),
                },
                LoadedModuleForkInfo {
                    path: "/lib/libmath.so".into(),
                    soname: Some("libmath.so".into()),
                    flags: 0,
                    is_riscv_aot: false,
                    dylink_table_slots: vec!["sin".into()],
                },
            ],
            true,
        );
        assert_eq!(benign.class, ForkClass::NotReachableFromDynamic);
        assert!(benign.fork_from_table_modules().is_empty());

        // A `FORK_INSTRUMENTED` library with `FORK_FROM_TABLE == 0` that gets a dynamic-linker
        // table slot promotes the process to reachable.
        let promoted = ProcessForkInfo::from_modules(
            vec![
                LoadedModuleForkInfo {
                    path: "/bin/app".into(),
                    soname: None,
                    flags: FI | DMF,
                    is_riscv_aot: false,
                    dylink_table_slots: Vec::new(),
                },
                LoadedModuleForkInfo {
                    path: "/lib/libc.so".into(),
                    soname: Some("libc.so".into()),
                    flags: FI,
                    is_riscv_aot: false,
                    dylink_table_slots: vec!["fork".into()],
                },
            ],
            true,
        );
        assert_eq!(promoted.class, ForkClass::ReachableNotInstrumented);
        assert_eq!(promoted.fork_from_table_modules(), vec!["/lib/libc.so"]);
        assert_eq!(promoted.modules_without_dyncall_flag(), vec!["/lib/libc.so"]);

        // Once every loaded module carries `DYNCALL_MAY_FORK`, it becomes `ReachableInstrumented`.
        let all_dmf = ProcessForkInfo::from_modules(
            vec![
                LoadedModuleForkInfo {
                    path: "/bin/app".into(),
                    soname: None,
                    flags: FI | DMF,
                    is_riscv_aot: false,
                    dylink_table_slots: Vec::new(),
                },
                LoadedModuleForkInfo {
                    path: "/lib/libc.so".into(),
                    soname: Some("libc.so".into()),
                    flags: FI | DMF,
                    is_riscv_aot: false,
                    dylink_table_slots: vec!["fork".into()],
                },
            ],
            true,
        );
        assert_eq!(all_dmf.class, ForkClass::ReachableInstrumented);
        assert!(all_dmf.all_dyncall_may_fork);
    }

    #[test]
    fn refusal_log_is_bounded_and_formats_module_names() {
        let mut log = ForkRefusalLog::new();
        for i in 0..MAX_FORK_REFUSALS_PER_OS.saturating_add(4) {
            log.push(ForkRefusalRecord {
                pid: i32::try_from(i.saturating_add(1)).unwrap_or(1),
                tid: 1,
                exe_path: "/bin/app".into(),
                reason: ForkRefusalReason::DyncallWithoutFlag { dyncall_depth: 2 },
                fork_class: ForkClass::ReachableNotInstrumented,
                modules: vec!["/lib/libfoo.so".into()],
                fork_from_table_modules: vec!["/lib/libc.so".into()],
            });
        }
        assert_eq!(log.records().len(), MAX_FORK_REFUSALS_PER_OS);
        assert_eq!(log.dropped(), 4);
        let rendered = log.records().first().map(ToString::to_string).unwrap_or_default();
        assert!(rendered.contains("fork refused (ENOSYS)"));
        assert!(rendered.contains("depth=2"));
        assert!(rendered.contains("/lib/libfoo.so"));
        assert!(rendered.contains("FORK_FROM_TABLE: /lib/libc.so"));
    }
}

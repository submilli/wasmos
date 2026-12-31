//! Load-time and live process fork-class inspection (`docs/arch.md` §8.7, §8.15; M3-08).
//!
//! Computes a process's [`ForkClass`] by combining every loaded module's `TargetHeader` flags
//! with the indirect-function-table slots assigned by the dynamic linker — before `_start` runs.
//! Translated `linux/aarch64` ELF executables carry `FORK_INSTRUMENTED` only and classify as
//! [`ForkClass::NotReachableFromDynamic`] (`"fork not reachable from dynamic code"`) without
//! expecting a `postlink` report.

#![forbid(unsafe_code)]

use std::sync::{Mutex, PoisonError};

use wasmos_kernel::dylink::{has_dylink_section, parse_module_soname};
use wasmos_kernel::fork_policy::{
    ForkClass, ForkRefusalRecord, LoadedModuleForkInfo, ProcessForkInfo,
};

use crate::aarch64_report::A64NativeInspection;
use crate::error::KernelError;
use crate::host::Host;
use crate::os::Os;
use crate::runtime_snapshot::RuntimeRestoreStatus;
use crate::elf_image::ElfArch;

/// The main process of an [`Os`]: the one whose exit ends the run (PID 1, or PID 2 under the
/// built-in init), and its latest fork classification, reported in [`crate::RunOutput`].
pub(crate) struct MainProcess {
    pid: i32,
    fork_info: Mutex<Option<ProcessForkInfo>>,
    runtime_restore: Mutex<RuntimeRestoreStatus>,
}

impl MainProcess {
    pub(crate) const fn new(pid: i32) -> Self {
        Self {
            pid,
            fork_info: Mutex::new(None),
            runtime_restore: Mutex::new(RuntimeRestoreStatus::NotConfigured),
        }
    }
}

impl Os {
    /// The main process's pid (`KernelState::main_pid`).
    #[must_use]
    pub(crate) const fn main_pid(&self) -> i32 {
        self.main.pid
    }

    /// Records which process is the main one, once booting has decided it.
    pub(crate) fn set_main_pid(&mut self, pid: i32) {
        self.main.pid = pid;
        *self.main.fork_info.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// Records the runtime-snapshot restore outcome decided during [`Os::start`].
    pub(crate) fn note_runtime_restore(&self, status: RuntimeRestoreStatus) {
        *self.main.runtime_restore.lock().unwrap_or_else(PoisonError::into_inner) = status;
    }

    /// Returns the runtime-snapshot restore outcome for this OS (`docs/arch.md` §13.8).
    #[must_use]
    pub fn runtime_restore_status(&self) -> RuntimeRestoreStatus {
        self.main
            .runtime_restore
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Records `info` as the main process's fork classification if `pid` is the main process.
    pub(crate) fn note_fork_info(&self, pid: i32, info: &ProcessForkInfo) {
        if pid == self.main.pid {
            let mut slot = self.main.fork_info.lock().unwrap_or_else(PoisonError::into_inner);
            *slot = Some(info.clone());
        }
    }

    pub(crate) fn main_fork_info(&self) -> Option<ProcessForkInfo> {
        self.main.fork_info.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Returns the load-time (and `dlopen`/`dlsym`-updated) [`ProcessForkInfo`] for live process
    /// `pid`, or `None` if `pid` does not exist (`docs/arch.md` §8.7; M3-08).
    #[must_use]
    pub fn process_fork_info(&self, pid: i32) -> Option<ProcessForkInfo> {
        let k = self.lock_kernel().ok()?;
        k.processes.get(&pid).map(|p| p.fork_info.clone())
    }

    /// Returns the current [`ForkClass`] for live process `pid`, or `None` if `pid` does not exist.
    #[must_use]
    pub fn process_fork_class(&self, pid: i32) -> Option<ForkClass> {
        self.process_fork_info(pid).map(|info| info.class)
    }

    /// Returns all structured fork refusal records logged so far in this [`Os`].
    #[must_use]
    pub fn fork_refusals(&self) -> Vec<ForkRefusalRecord> {
        self.lock_kernel()
            .map_or_else(|_| Vec::new(), |k| k.fork_refusals.records().to_vec())
    }
}

impl Host {
    /// Inspects a single standalone executable (static Wasm, PIE/DSO Wasm, or statically linked
    /// `linux/aarch64` ELF) without executing it (`docs/arch.md` §8.7, §8.15; M3-08).
    ///
    /// For a dynamically linked program inside a root filesystem, prefer [`Os::inspect`], which
    /// includes its `DT_NEEDED` libraries and the dynamic linker's table slots in the class.
    pub fn inspect_binary(
        &self,
        path_label: &str,
        bytes: &[u8],
    ) -> Result<ProcessForkInfo, KernelError> {
        let (_module, header) = self.compile_cached(bytes, Some(path_label))?;
        if let Some(arch) = ElfArch::of(bytes) {
            let info = ProcessForkInfo::static_module(path_label.to_string(), header.flags);
            return Ok(info.translated_from_aarch64(arch == ElfArch::Aarch64));
        }
        if has_dylink_section(bytes) {
            return Ok(ProcessForkInfo::from_modules(
                vec![LoadedModuleForkInfo {
                    path: path_label.to_string(),
                    soname: parse_module_soname(bytes),
                    flags: header.flags,
                    is_aarch64_aot: false,
                    dylink_table_slots: Vec::new(),
                }],
                true,
            ));
        }
        Ok(ProcessForkInfo::static_module(path_label.to_string(), header.flags))
    }

    /// Inspects whether a `linux/aarch64` ELF executable runs as own code on this host, why not
    /// if it does not, and what the arm64 own-code builder and verifier produce for it
    /// (`docs/arch.md` §8.17). Returns `Ok(None)` for non-AArch64 binaries.
    pub fn inspect_aarch64_native(
        &self,
        bytes: &[u8],
    ) -> Result<Option<A64NativeInspection>, KernelError> {
        if ElfArch::of(bytes) != Some(ElfArch::Aarch64) {
            return Ok(None);
        }
        crate::aarch64::inspect(bytes, self.task_size())
            .map(Some)
            .map_err(KernelError::from)
    }
}

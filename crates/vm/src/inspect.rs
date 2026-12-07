//! Load-time and live process fork-class inspection (`docs/arch.md` §8.7, §8.12; M3-08).
//!
//! Computes a process's [`ForkClass`] by combining every loaded module's `TargetHeader` flags
//! with the indirect-function-table slots assigned by the dynamic linker — before `_start` runs.
//! Translated `linux/riscv64` ELF executables carry `FORK_INSTRUMENTED` only and classify as
//! [`ForkClass::NotReachableFromDynamic`] (`"fork not reachable from dynamic code"`) without
//! expecting a `postlink` report.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use wasmos_kernel::dylink::{PreloadedDsoCache, has_dylink_section, parse_module_soname};
use wasmos_kernel::fork_policy::{
    ForkClass, ForkRefusalRecord, LoadedModuleForkInfo, ProcessForkInfo,
};
use wasmos_kernel::syscall::process::resolve_executable_or_shebang;
use wasmos_kernel::vfs::{BaseImage, ProcView, Vfs, normalize_lexical};

use crate::error::{GuestFault, KernelError};
use crate::loader::spawn_image_into_new_store;
use crate::os::{Os, WasmOs};
use crate::rv64;
use crate::session::{SessionBootstrap, SessionInit, build_os};

/// The main process of an [`Os`]: the one whose exit ends the run (PID 1, or PID 2 under the
/// built-in init), and its latest fork classification, reported in [`crate::RunOutput`].
pub(crate) struct MainProcess {
    pid: i32,
    fork_info: Mutex<Option<ProcessForkInfo>>,
}

impl MainProcess {
    pub(crate) const fn new(pid: i32) -> Self {
        Self { pid, fork_info: Mutex::new(None) }
    }
}

impl Os {
    /// The main process's pid (`KernelState::main_pid`).
    #[must_use]
    pub(crate) const fn main_pid(&self) -> i32 {
        self.main.pid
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

impl WasmOs {
    /// Inspects a single standalone executable (static Wasm, PIE/DSO Wasm, or statically linked
    /// `linux/riscv64` ELF) without executing it (`docs/arch.md` §8.7, §8.12; M3-08).
    ///
    /// For dynamically linked programs inside a rootfs image, prefer
    /// [`Self::inspect_image_executable`] so `DT_NEEDED` libraries and dynamic-linker table slots
    /// are included in the process class.
    pub fn inspect_binary(
        &self,
        path_label: &str,
        bytes: &[u8],
    ) -> Result<ProcessForkInfo, KernelError> {
        let (_module, header) = self.compile(bytes)?;
        let is_riscv_aot = rv64::is_image(bytes);
        if is_riscv_aot {
            return Ok(ProcessForkInfo::static_module(
                path_label.to_string(),
                header.flags,
                true,
            ));
        }
        if has_dylink_section(bytes) {
            return Ok(ProcessForkInfo::from_modules(
                vec![LoadedModuleForkInfo {
                    path: path_label.to_string(),
                    soname: parse_module_soname(bytes),
                    flags: header.flags,
                    is_riscv_aot: false,
                    dylink_table_slots: Vec::new(),
                }],
                true,
            ));
        }
        Ok(ProcessForkInfo::static_module(
            path_label.to_string(),
            header.flags,
            false,
        ))
    }

    /// Loads and links `exe_path` inside `base_image` (resolving `PATH`, `#!` scripts, `DT_NEEDED`
    /// shared libraries, and dynamic-linker indirect-table slots) without executing `_start`,
    /// returning the process's complete load-time [`ProcessForkInfo`] (`docs/arch.md` §8.7; M3-08).
    pub async fn inspect_image_executable(
        &self,
        mut base_image: BaseImage,
        exe_path: &str,
        env: &[&str],
        workdir: &str,
    ) -> Result<ProcessForkInfo, KernelError> {
        for (p, bytes) in &self.bin_bytes {
            base_image.insert_file(p, 0o755, Arc::clone(bytes));
        }
        let env_owned: Vec<String> = env.iter().map(|&s| s.to_string()).collect();
        let argv_owned = vec![exe_path.to_string()];
        let empty_view = ProcView {
            current_pid: 1,
            current_tid: 1,
            mounts: Default::default(),
            vcpu_count: self.vcpus.max(1),
            mem_total_bytes: self.budget.limit(),
            mem_used_bytes: 0,
            mem_oom_count: 0,
            mem_oom_kill_count: 0,
            pids_max: self.pids_max,
            pids_current: 1,
            pids_max_events: 0,
            uptime_ticks: 0,
            boot_time_secs: 0,
            procs: BTreeMap::new(),
        };
        let vfs_probe = Vfs::with_host_fs(
            &base_image,
            Arc::clone(&self.budget),
            Arc::clone(&self.host_fs),
        );
        let (resolved_exe, final_argv, wasm_bytes) = resolve_executable_or_shebang(
            &vfs_probe,
            workdir,
            exe_path,
            &argv_owned,
            &env_owned,
            &empty_view,
        )
        .map_err(|errno| {
            KernelError::Guest(GuestFault::invalid_binary(
                errno,
                format!("failed to resolve `{exe_path}`"),
            ))
        })?;
        drop(vfs_probe);

        let (root_module, root_header) = self.host.compile_cached_arc(&wasm_bytes)?;
        let argv_refs: Vec<&str> = final_argv.iter().map(String::as_str).collect();
        let norm_exe = normalize_lexical(&resolved_exe);
        let norm_cwd = normalize_lexical(workdir);
        let mut init = SessionInit {
            exe_path: &norm_exe,
            wasm_bytes: Arc::clone(&wasm_bytes),
            wasm_budget: None,
            module: root_module.clone(),
            target_header: root_header,
            base_image,
            binds: Vec::new(),
            argv: &argv_refs,
            env,
            workdir: &norm_cwd,
            interactive_tty: false,
            raw_host_tty: false,
            initial_winsize: wasmos_kernel::tty::WinSize::default(),
            stdin: b"",
            network: wasmos_kernel::net::NetworkConfig::default(),
            input_rx: None,
            output_tx: None,
        };
        let SessionBootstrap { os, .. } = build_os(self, &mut init)?;
        let empty_preloaded = PreloadedDsoCache::new();
        let prepared = spawn_image_into_new_store(
            &os,
            os.main_pid(),
            &norm_exe,
            &norm_cwd,
            wasm_bytes,
            &root_module,
            root_header,
            &argv_refs,
            env,
            &empty_preloaded,
        )
        .await;
        let result = match prepared {
            Ok(p) => {
                let info = p.spawned.fork_info.clone();
                drop(p);
                Ok(info)
            }
            Err(e) => Err(e.into()),
        };
        os.sched.shutdown_all();
        drop(os);
        result
    }
}

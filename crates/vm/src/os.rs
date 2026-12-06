//! `WasmOs` runtime factory and [`Os`] re-export (`docs/arch.md` §3.2, §3.4, §4.4, §12.1).

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use tokio::sync::mpsc;
use wasmos_abi::{DEFAULT_TASK_SIZE, Errno, TargetHeader};
use wasmos_kernel::budget::MemoryBudget;
use wasmos_kernel::clock::{Clock, HostClock};
use wasmos_kernel::entropy::{Entropy, HostEntropy};
use wasmos_kernel::net::{HostNetProvider, TokioHostNet};
use wasmos_kernel::oom::OomPolicy;
use wasmos_kernel::state::DEFAULT_PIDS_MAX;
use wasmos_kernel::syscall::process::resolve_executable_or_shebang;
use wasmos_kernel::vfs::{HostFs, ProcView, StdHostFs, Vfs};
use wasmtime::Module;

use crate::epoch::{DEFAULT_SLICE_TICKS, duration_to_slice_ticks, slice_ticks_to_duration};
use crate::error::{GuestFault, KernelError, RunOutput, VmInputEvent, VmRunConfig};
use crate::host::Host;
use crate::module_cache::{DEFAULT_MODULE_CACHE_BYTES, ModuleCacheStats};
pub use crate::os_instance::Os;
use crate::session::SessionInit;
use crate::state::{DEFAULT_PROCESS_STORE_LIMITS, StoreResourceLimits};

/// Default number of vCPU scheduling loops spawned per [`Os`] (`docs/arch.md` §4.1; M2-03).
pub const DEFAULT_OS_VCPUS: usize = 1;

/// Maximum supported vCPU count per [`Os`] (matches Linux/musl `CPU_SETSIZE = 1024`; M2-08).
pub const MAX_OS_VCPUS: usize = 1024;

/// Guest OS runtime factory (`1 VM run = 1 Os + N vCPUs`), backed by a shared [`Host`].
pub struct WasmOs {
    pub(crate) host: Arc<Host>,
    pub(crate) budget: Arc<MemoryBudget>,
    pub(crate) vcpus: usize,
    pub(crate) pids_max: u64,
    pub(crate) slice_ticks: u64,
    pub(crate) store_limits: StoreResourceLimits,
    pub(crate) bins: BTreeMap<String, (Module, TargetHeader)>,
    pub(crate) bin_bytes: BTreeMap<String, Arc<[u8]>>,
    pub(crate) entropy: Arc<dyn Entropy>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) host_fs: Arc<dyn HostFs>,
    pub(crate) host_net: Arc<dyn HostNetProvider>,
    active_os: Mutex<Option<Weak<Os>>>,
}

impl WasmOs {
    pub fn new(memory_limit_bytes: u64) -> Result<Self, KernelError> {
        Self::with_cache_dir(memory_limit_bytes, None)
    }

    /// Create a [`WasmOs`] instance backed by a fresh [`Host`] using the default on-disk
    /// compiled-module cache (`$SUBMILLI_HOME/wasmos/cache`, defaulting to `~/.submilli/wasmos/cache`,
    /// unless overridden by `WASMOS_CACHE_DIR` or disabled via `WASMOS_NO_CACHE`).
    pub fn with_default_cache(memory_limit_bytes: u64) -> Result<Self, KernelError> {
        let cache_dir = crate::disk_cache::resolve_disk_cache_dir(None, false);
        Self::with_cache_dir(memory_limit_bytes, cache_dir.as_deref())
    }

    /// Create a [`WasmOs`] instance backed by a fresh [`Host`] with an optional on-disk cache.
    pub fn with_cache_dir(
        memory_limit_bytes: u64,
        cache_dir: Option<&Path>,
    ) -> Result<Self, KernelError> {
        Self::with_cache_and_task_size(memory_limit_bytes, DEFAULT_TASK_SIZE, cache_dir)
    }

    /// Create a [`WasmOs`] instance backed by a fresh [`Host`] with explicit `task_size_bytes`
    /// (`TASK_SIZE`) and an optional on-disk cache.
    pub fn with_cache_and_task_size(
        memory_limit_bytes: u64,
        task_size_bytes: u64,
        cache_dir: Option<&Path>,
    ) -> Result<Self, KernelError> {
        let host = Arc::new(Host::with_task_size(
            cache_dir,
            DEFAULT_MODULE_CACHE_BYTES,
            task_size_bytes,
        )?);
        Ok(Self::with_host(host, memory_limit_bytes))
    }

    /// Create a [`WasmOs`] instance sharing an existing [`Host`] (`Engine`, worker pool,
    /// immutable `Linker`, LRU `ModuleCache`, and epoch ticker).
    #[must_use]
    pub fn with_host(host: Arc<Host>, memory_limit_bytes: u64) -> Self {
        Self {
            host,
            budget: MemoryBudget::new(memory_limit_bytes),
            vcpus: DEFAULT_OS_VCPUS,
            pids_max: DEFAULT_PIDS_MAX,
            slice_ticks: DEFAULT_SLICE_TICKS,
            store_limits: DEFAULT_PROCESS_STORE_LIMITS,
            bins: BTreeMap::new(),
            bin_bytes: BTreeMap::new(),
            entropy: Arc::new(HostEntropy),
            clock: Arc::new(HostClock::new()),
            host_fs: Arc::new(StdHostFs),
            host_net: Arc::new(TokioHostNet),
            active_os: Mutex::new(None),
        }
    }

    /// Configure the number of parallel vCPU loops spawned per [`Os`] run
    /// (`docs/arch.md` §4.1, §4.2; `docs/arch-plan.md` M2-03).
    #[must_use]
    pub const fn with_vcpus(mut self, vcpus: usize) -> Self {
        self.vcpus = vcpus;
        self
    }

    /// Returns the configured vCPU count (`N`) for [`Os`] instances created by this [`WasmOs`].
    #[must_use]
    pub const fn vcpu_count(&self) -> usize {
        self.vcpus
    }

    /// Configure the per-OS maximum task count (`pids.max`, counting processes and threads;
    /// `docs/arch.md` §6.5, §9.6).
    #[must_use]
    pub const fn with_pids_max(mut self, pids_max: u64) -> Self {
        self.pids_max = pids_max;
        self
    }

    /// Returns the configured per-OS task limit (`pids.max`).
    #[must_use]
    pub const fn pids_max(&self) -> u64 {
        self.pids_max
    }

    /// Returns the Host's configured per-thread fiber stack size in bytes (`docs/arch.md` §9.5).
    #[must_use]
    pub fn fiber_stack_size(&self) -> usize {
        self.host.fiber_stack_size()
    }

    /// Configure the per-step time-slice length in Host epoch ticks (`docs/arch.md` §4.2, §4.5;
    /// `docs/arch-plan.md` M2-06).
    ///
    /// Must be within `1..=MAX_SLICE_TICKS`; invalid values fail OS startup with `EINVAL`.
    #[must_use]
    pub const fn with_slice_ticks(mut self, slice_ticks: u64) -> Self {
        self.slice_ticks = slice_ticks;
        self
    }

    /// Configure the per-step time-slice length as a [`Duration`], quantized against this
    /// [`Host`]'s epoch tick interval (`docs/arch.md` §4.5; `docs/arch-plan.md` M2-06).
    ///
    /// Zero durations map to `0` ticks (rejected with `EINVAL` on startup); non-zero durations
    /// quantize to `floor(slice / tick_interval).max(1)` ticks so a tight loop never exceeds the
    /// configured duration once `slice >= tick_interval`.
    #[must_use]
    pub fn with_slice_duration(mut self, slice: Duration) -> Self {
        self.slice_ticks = duration_to_slice_ticks(slice, self.host.epoch_tick_interval());
        self
    }

    /// Returns the configured per-step time-slice length in Host epoch ticks.
    #[must_use]
    pub const fn slice_ticks(&self) -> u64 {
        self.slice_ticks
    }

    /// Returns the nominal per-step time-slice [`Duration`] (`slice_ticks * host.epoch_tick_interval()`).
    #[must_use]
    pub fn slice_duration(&self) -> Duration {
        slice_ticks_to_duration(self.slice_ticks, self.host.epoch_tick_interval())
    }

    /// Returns the shared [`Host`] backing this [`WasmOs`].
    #[must_use]
    pub fn host(&self) -> &Arc<Host> {
        &self.host
    }

    /// Returns the configured per-process virtual address-space reservation (`TASK_SIZE`) in bytes.
    #[must_use]
    pub fn task_size(&self) -> u64 {
        self.host.task_size()
    }

    pub(crate) fn record_active_os(&self, os: &Arc<Os>) {
        let mut slot = self.active_os.lock().unwrap_or_else(PoisonError::into_inner);
        *slot = Some(Arc::downgrade(os));
    }

    /// Returns a handle to the currently running [`Os`] instance, if a run is in flight.
    #[must_use]
    pub fn active_os(&self) -> Option<Arc<Os>> {
        let slot = self.active_os.lock().unwrap_or_else(PoisonError::into_inner);
        slot.as_ref().and_then(Weak::upgrade)
    }

    /// Override the entropy provider (`getrandom`, `/dev/urandom`, `/dev/random`, `AT_RANDOM`).
    #[must_use]
    pub fn with_entropy(mut self, entropy: Arc<dyn Entropy>) -> Self {
        self.entropy = entropy;
        self
    }

    /// Override the clock provider used for guest clocks and sleep timers.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Override the host filesystem backend used for sandboxed bind mounts.
    #[must_use]
    pub fn with_host_fs(mut self, host_fs: Arc<dyn HostFs>) -> Self {
        self.host_fs = host_fs;
        self
    }

    /// Override the host network provider used for outbound/inbound host TCP and UDP sockets.
    #[must_use]
    pub fn with_host_net(mut self, host_net: Arc<dyn HostNetProvider>) -> Self {
        self.host_net = host_net;
        self
    }

    /// Override explicit per-process `wasmtime::Store` instance/table/memory caps
    /// (`docs/arch.md` §3.7; `docs/arch-plan.md` M1-11).
    #[must_use]
    pub const fn with_store_limits(mut self, limits: StoreResourceLimits) -> Self {
        self.store_limits = limits;
        self
    }

    /// Returns the configured per-process `Store` resource count limits.
    #[must_use]
    pub const fn store_limits(&self) -> StoreResourceLimits {
        self.store_limits
    }

    /// Returns `(hits, misses)` for the on-disk compilation cache, if enabled.
    #[must_use]
    pub fn cache_stats(&self) -> Option<(usize, usize)> {
        self.host.cache_stats()
    }

    /// Returns stats for the Host-level in-memory compiled-module LRU cache.
    #[must_use]
    pub fn module_cache_stats(&self) -> ModuleCacheStats {
        self.host.module_cache_stats()
    }

    #[must_use]
    pub fn budget(&self) -> &Arc<MemoryBudget> {
        &self.budget
    }

    /// Configures the memory-limit policy for OS runs launched by this [`WasmOs`]
    /// (`docs/arch.md` §6.4; default [`OomPolicy::KillOs`]).
    #[must_use]
    pub fn with_oom_policy(mut self, policy: OomPolicy) -> Self {
        let limit = self.budget.limit();
        let max_vmas = self.budget.max_vmas();
        self.budget = MemoryBudget::with_config(limit, policy, max_vmas);
        self
    }

    /// Returns the configured [`OomPolicy`].
    #[must_use]
    pub fn oom_policy(&self) -> OomPolicy {
        self.budget.oom_policy()
    }

    /// Configures the maximum number of VMAs (host mappings) an OS may hold simultaneously
    /// (`docs/arch.md` §6.2, Appendix D risk 8; default `DEFAULT_MAX_VMAS_PER_OS`).
    #[must_use]
    pub fn with_max_vmas(mut self, max_vmas: u64) -> Self {
        let limit = self.budget.limit();
        let policy = self.budget.oom_policy();
        self.budget = MemoryBudget::with_config(limit, policy, max_vmas);
        self
    }

    /// Returns the configured per-OS VMA cap.
    #[must_use]
    pub fn max_vmas(&self) -> u64 {
        self.budget.max_vmas()
    }

    /// Parse and validate the `submilli.target` section and compile (or hit the Host cache for)
    /// the Wasm module.
    pub fn compile(&self, wasm_bytes: &[u8]) -> Result<(Module, TargetHeader), KernelError> {
        self.host.compile(wasm_bytes)
    }

    /// Register an executable at `path` for `execve` and `run_registered`.
    pub fn register_binary(
        &mut self,
        path: &str,
        wasm_bytes: &[u8],
    ) -> Result<TargetHeader, KernelError> {
        let (module, hdr) = self.compile(wasm_bytes)?;
        let shared: Arc<[u8]> = Arc::from(wasm_bytes.to_vec());
        self.bins.insert(path.to_string(), (module, hdr));
        self.bin_bytes.insert(path.to_string(), shared);
        Ok(hdr)
    }

    /// Compile `wasm_bytes` once and mount it at `primary_path` plus `symlinks`.
    pub fn register_multicall_binary(
        &mut self,
        primary_path: &str,
        symlinks: &[&str],
        wasm_bytes: &[u8],
    ) -> Result<TargetHeader, KernelError> {
        let (module, hdr) = self.compile(wasm_bytes)?;
        let shared: Arc<[u8]> = Arc::from(wasm_bytes.to_vec());
        for &sym in symlinks {
            self.bins.insert(sym.to_string(), (module.clone(), hdr));
            self.bin_bytes.insert(sym.to_string(), Arc::clone(&shared));
        }
        self.bins.insert(primary_path.to_string(), (module, hdr));
        self.bin_bytes.insert(primary_path.to_string(), shared);
        Ok(hdr)
    }

    /// Execute a previously registered VFS binary in an isolated [`Os`] (`1 Store per process`).
    pub async fn run_registered(
        &self,
        path: &str,
        argv: &[&str],
        env: &[&str],
        stdin: &[u8],
    ) -> Result<RunOutput, KernelError> {
        let enoent = || {
            KernelError::Guest(GuestFault::invalid_binary(
                Errno::Enoent,
                format!("unregistered executable `{path}`"),
            ))
        };
        let (module, hdr) = self.bins.get(path).cloned().ok_or_else(enoent)?;
        let wasm_bytes = self.bin_bytes.get(path).cloned().ok_or_else(enoent)?;
        self.run_module_with_vfs(SessionInit::batch(
            path, wasm_bytes, module, hdr, argv, env, stdin,
        ))
        .await
    }

    /// Execute `wasm_bytes` with `argv`, `env`, and `stdin` in an isolated [`Os`].
    pub async fn run_command(
        &self,
        wasm_bytes: &[u8],
        argv: &[&str],
        env: &[&str],
        stdin: &[u8],
    ) -> Result<RunOutput, KernelError> {
        let (module, hdr) = self.compile(wasm_bytes)?;
        let exe_path = argv.first().copied().unwrap_or("/bin/app");
        let shared: Arc<[u8]> = Arc::from(wasm_bytes.to_vec());
        self.run_module_with_vfs(SessionInit::batch(
            exe_path, shared, module, hdr, argv, env, stdin,
        ))
        .await
    }

    /// Boots a full interactive or batch [`Os`] from [`VmRunConfig`] (`1 Store per process`).
    pub async fn run_vm(
        &self,
        mut config: VmRunConfig,
        input_rx: Option<mpsc::UnboundedReceiver<VmInputEvent>>,
        output_tx: Option<mpsc::UnboundedSender<Vec<u8>>>,
    ) -> Result<RunOutput, KernelError> {
        for (p, bytes) in &self.bin_bytes {
            config.base_image.insert_file(p, 0o755, Arc::clone(bytes));
        }
        let raw_prog = config
            .argv
            .first()
            .cloned()
            .unwrap_or_else(|| "/bin/sh".to_string());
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

        let (resolved_exe, final_argv, wasm_bytes, wasm_budget) = if config.binds.is_empty() {
            let vfs_probe = Vfs::with_host_fs(
                &config.base_image,
                Arc::clone(&self.budget),
                Arc::clone(&self.host_fs),
            );
            let (exe, argv, bytes) = resolve_executable_or_shebang(
                &vfs_probe,
                &config.workdir,
                &raw_prog,
                &config.argv,
                &config.env,
                &empty_view,
            )
            .map_err(|errno| {
                KernelError::Guest(GuestFault::invalid_binary(
                    errno,
                    format!("failed to resolve `{raw_prog}`"),
                ))
            })?;
            (exe, argv, bytes, None)
        } else {
            let base_for_probe = config.base_image.clone();
            let budget = Arc::clone(&self.budget);
            let host_fs = Arc::clone(&self.host_fs);
            let binds = std::mem::take(&mut config.binds);
            let workdir = config.workdir.clone();
            let raw_prog_cl = raw_prog.clone();
            let argv_cl = config.argv.clone();
            let env_cl = config.env.clone();
            let (canon_binds, resolved) = self
                .host
                .worker_pool()
                .spawn_blocking(move || {
                    let mut vfs_probe =
                        Vfs::with_host_fs(&base_for_probe, Arc::clone(&budget), Arc::clone(&host_fs));
                    let mut canon = Vec::with_capacity(binds.len());
                    for mut b in binds {
                        b.host_root = host_fs.canonicalize(&b.host_root).unwrap_or(b.host_root);
                        vfs_probe.add_canonical_bind_mount(
                            &b.guest_prefix,
                            b.host_root.clone(),
                            b.read_only,
                        );
                        canon.push(b);
                    }
                    let (exe, argv, bytes) = resolve_executable_or_shebang(
                        &vfs_probe,
                        &workdir,
                        &raw_prog_cl,
                        &argv_cl,
                        &env_cl,
                        &empty_view,
                    )?;
                    let guard = if vfs_probe.is_bind_path(&exe) {
                        let len_u64 = u64::try_from(bytes.len()).map_err(|_| Errno::Enomem)?;
                        Some(wasmos_kernel::budget::SharedBudgetGuard(Arc::new(
                            budget.try_reserve(len_u64)?,
                        )))
                    } else {
                        None
                    };
                    Ok::<_, Errno>((canon, (exe, argv, bytes, guard)))
                })
                .await
                .map_err(|_| {
                    KernelError::Bug(crate::error::KernelBug::Invariant(
                        "blocking boot VFS probe task panicked",
                    ))
                })?
                .map_err(|errno| {
                    KernelError::Guest(GuestFault::invalid_binary(
                        errno,
                        format!("failed to resolve `{raw_prog}`"),
                    ))
                })?;
            config.binds = canon_binds;
            resolved
        };

        let (root_module, root_header) = self.host.compile_cached_arc(&wasm_bytes)?;
        let argv_refs: Vec<&str> = final_argv.iter().map(String::as_str).collect();
        let env_refs: Vec<&str> = config.env.iter().map(String::as_str).collect();

        self.run_module_with_vfs(SessionInit {
            exe_path: &resolved_exe,
            wasm_bytes,
            wasm_budget,
            module: root_module,
            target_header: root_header,
            base_image: config.base_image,
            binds: config.binds,
            argv: &argv_refs,
            env: &env_refs,
            workdir: &config.workdir,
            interactive_tty: config.interactive_tty,
            raw_host_tty: config.raw_host_tty,
            initial_winsize: config.initial_winsize,
            stdin: &config.initial_stdin,
            network: config.network,
            input_rx,
            output_tx,
        })
        .await
    }
}

//! `WasmOs` runtime factory and [`Os`] re-export (`docs/arch.md` §3.2, §4.4, §12.1).

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex, PoisonError, Weak};
use std::time::Duration;

use tokio::sync::mpsc;
use wasmos_abi::{Errno, TargetHeader};
use wasmos_kernel::budget::MemoryBudget;
use wasmos_kernel::clock::{Clock, HostClock};
use wasmos_kernel::entropy::{Entropy, HostEntropy};
use wasmos_kernel::syscall::process::resolve_executable_or_shebang;
use wasmos_kernel::vfs::{ProcView, Vfs};
use wasmtime::{Cache, CacheConfig, Config, Engine, Module};

pub use crate::os_instance::Os;
use crate::error::{GuestFault, KernelBug, KernelError, RunOutput, VmInputEvent, VmRunConfig};
use crate::fault::classify_compile_error;
use crate::loader::{extract_target_header, validate_v2_module};
use crate::session::SessionInit;
use crate::state::{EpochTickerInner, EpochTickerState};

/// Single OS runtime factory (`1 VM run = 1 Os + 1 vCPU`).
pub struct WasmOs {
    pub(crate) engine: Engine,
    cache: Option<Cache>,
    pub(crate) budget: Arc<MemoryBudget>,
    pub(crate) ticker: Arc<EpochTickerInner>,
    pub(crate) bins: BTreeMap<String, Module>,
    pub(crate) bin_bytes: BTreeMap<String, Arc<[u8]>>,
    pub(crate) entropy: Arc<dyn Entropy>,
    pub(crate) clock: Arc<dyn Clock>,
    active_os: Mutex<Option<Weak<Os>>>,
}

impl Drop for WasmOs {
    fn drop(&mut self) {
        if let Ok(mut st) = self.ticker.state.lock() {
            st.shutdown = true;
            self.ticker.cvar.notify_all();
        }
    }
}

fn spawn_epoch_ticker(engine: Engine, ticker: Arc<EpochTickerInner>) {
    let _ = std::thread::Builder::new()
        .name("wasmos-epoch".into())
        .spawn(move || loop {
            let should_tick = {
                let Ok(mut guard) = ticker.state.lock() else { break };
                while !guard.shutdown && guard.active_runs == 0 {
                    let Ok(next) = ticker.cvar.wait(guard) else { return };
                    guard = next;
                }
                if guard.shutdown {
                    break;
                }
                guard.active_runs > 0
            };
            if should_tick {
                std::thread::sleep(Duration::from_millis(2));
                engine.increment_epoch();
            }
        });
}

impl WasmOs {
    pub fn new(memory_limit_bytes: u64) -> Result<Self, KernelError> {
        Self::with_cache_dir(memory_limit_bytes, None)
    }

    /// Create a [`WasmOs`] instance optionally backed by an on-disk Wasmtime compilation cache.
    pub fn with_cache_dir(
        memory_limit_bytes: u64,
        cache_dir: Option<&Path>,
    ) -> Result<Self, KernelError> {
        let mut cfg = Config::new();
        cfg.wasm_memory64(true);
        cfg.wasm_exceptions(true);
        cfg.wasm_function_references(true);
        cfg.wasm_gc(true);
        cfg.wasm_tail_call(true);
        cfg.wasm_extended_const(true);
        cfg.wasm_bulk_memory(true);
        cfg.wasm_multi_value(true);
        cfg.wasm_reference_types(true);
        cfg.wasm_simd(true);
        cfg.wasm_threads(true);
        cfg.epoch_interruption(true);
        cfg.max_wasm_stack(8 << 20);
        cfg.async_stack_size(16 << 20);
        cfg.memory_reservation(512 << 20);
        cfg.memory_may_move(false);

        let cache = if let Some(dir) = cache_dir {
            let abs_dir = if dir.is_absolute() {
                dir.to_path_buf()
            } else {
                std::env::current_dir()
                    .map(|cwd| cwd.join(dir))
                    .unwrap_or_else(|_| dir.to_path_buf())
            };
            let mut cache_cfg = CacheConfig::new();
            cache_cfg.with_directory(abs_dir);
            cache_cfg.with_baseline_compression_level(1);
            let c = Cache::new(cache_cfg).map_err(KernelBug::Engine)?;
            cfg.cache(Some(c.clone()));
            Some(c)
        } else {
            None
        };

        let engine = Engine::new(&cfg).map_err(KernelBug::Engine)?;
        let budget = MemoryBudget::new(memory_limit_bytes);
        let ticker = Arc::new(EpochTickerInner {
            state: Mutex::new(EpochTickerState { active_runs: 0, shutdown: false }),
            cvar: Condvar::new(),
        });
        spawn_epoch_ticker(engine.clone(), Arc::clone(&ticker));

        Ok(Self {
            engine,
            cache,
            budget,
            ticker,
            bins: BTreeMap::new(),
            bin_bytes: BTreeMap::new(),
            entropy: Arc::new(HostEntropy),
            clock: Arc::new(HostClock::new()),
            active_os: Mutex::new(None),
        })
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

    /// Returns `(hits, misses)` for the on-disk compilation cache, if enabled.
    #[must_use]
    pub fn cache_stats(&self) -> Option<(usize, usize)> {
        self.cache.as_ref().map(|c| (c.cache_hits(), c.cache_misses()))
    }

    #[must_use]
    pub fn budget(&self) -> &Arc<MemoryBudget> {
        &self.budget
    }

    /// Parse and validate the `submilli.target` section and compile the Wasm module.
    pub fn compile(&self, wasm_bytes: &[u8]) -> Result<(Module, TargetHeader), KernelError> {
        let header = extract_target_header(wasm_bytes)?;
        let module = Module::new(&self.engine, wasm_bytes).map_err(classify_compile_error)?;
        validate_v2_module(wasm_bytes, &module)?;
        Ok((module, header))
    }

    /// Register an executable at `path` for `execve` and `run_registered`.
    pub fn register_binary(
        &mut self,
        path: &str,
        wasm_bytes: &[u8],
    ) -> Result<TargetHeader, KernelError> {
        let (module, hdr) = self.compile(wasm_bytes)?;
        let shared: Arc<[u8]> = Arc::from(wasm_bytes.to_vec());
        self.bins.insert(path.to_string(), module);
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
            self.bins.insert(sym.to_string(), module.clone());
            self.bin_bytes.insert(sym.to_string(), Arc::clone(&shared));
        }
        self.bins.insert(primary_path.to_string(), module);
        self.bin_bytes.insert(primary_path.to_string(), shared);
        Ok(hdr)
    }

    /// Execute a previously registered VFS binary inside one `wasmtime::Store`.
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
        let module = self.bins.get(path).cloned().ok_or_else(enoent)?;
        let wasm_bytes = self.bin_bytes.get(path).cloned().ok_or_else(enoent)?;
        self.run_module_with_vfs(SessionInit::batch(path, wasm_bytes, module, argv, env, stdin)).await
    }

    /// Execute `wasm_bytes` with `argv`, `env`, and `stdin` inside one `wasmtime::Store`.
    pub async fn run_command(
        &self,
        wasm_bytes: &[u8],
        argv: &[&str],
        env: &[&str],
        stdin: &[u8],
    ) -> Result<RunOutput, KernelError> {
        let (module, _) = self.compile(wasm_bytes)?;
        let exe_path = argv.first().copied().unwrap_or("/bin/app");
        let shared: Arc<[u8]> = Arc::from(wasm_bytes.to_vec());
        self.run_module_with_vfs(SessionInit::batch(exe_path, shared, module, argv, env, stdin)).await
    }

    /// Boots a full interactive or batch VM from [`VmRunConfig`] inside a single `wasmtime::Store`.
    pub async fn run_vm(
        &self,
        mut config: VmRunConfig,
        input_rx: Option<mpsc::UnboundedReceiver<VmInputEvent>>,
        output_tx: Option<mpsc::UnboundedSender<Vec<u8>>>,
    ) -> Result<RunOutput, KernelError> {
        for (p, bytes) in &self.bin_bytes {
            config.base_image.insert_file(p, 0o755, Arc::clone(bytes));
        }
        let mut vfs_probe = Vfs::from_base_image(&config.base_image, Arc::clone(&self.budget));
        for b in &config.binds {
            vfs_probe.add_bind_mount(&b.guest_prefix, b.host_root.clone(), b.read_only);
        }

        let raw_prog = config.argv.first().cloned().unwrap_or_else(|| "/bin/sh".to_string());
        let empty_view = ProcView {
            current_pid: 1,
            mem_total_bytes: self.budget.limit(),
            mem_used_bytes: 0,
            uptime_secs: 0,
            procs: BTreeMap::new(),
        };
        let (resolved_exe, final_argv, wasm_bytes) = resolve_executable_or_shebang(
            &vfs_probe, &config.workdir, &raw_prog, &config.argv, &config.env, &empty_view,
        )
        .map_err(|errno| {
            KernelError::Guest(GuestFault::invalid_binary(
                errno,
                format!("failed to resolve `{raw_prog}`"),
            ))
        })?;

        let (root_module, _) = self.compile(&wasm_bytes)?;
        let argv_refs: Vec<&str> = final_argv.iter().map(String::as_str).collect();
        let env_refs: Vec<&str> = config.env.iter().map(String::as_str).collect();

        let shared_root: Arc<[u8]> = Arc::from(wasm_bytes);
        self.run_module_with_vfs(SessionInit {
            exe_path: &resolved_exe,
            wasm_bytes: shared_root,
            module: root_module,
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

//! Host-level shared runtime (`Engine`, worker pool, immutable `Linker`, LRU `ModuleCache`,
//! epoch ticker, OS registry) (`docs/arch.md` §1, §3.2, §3.4, §4.2, §13.1; `docs/arch-plan.md`
//! M1-07, M2-03, M8-01).
//!
//! Upholds `docs/arch.md` §3.4 & §4.2:
//! - One immutable [`Linker`] holding host syscall functions is constructed once at [`Host`]
//!   start-up and shared across every process of every [`crate::Os`].
//! - Compiled modules are cached at the [`Host`] level, keyed by `(content_sha256,
//!   engine_config_hash)`, with a byte budget and LRU eviction.
//! - Every [`crate::Os`] spawns its `vcpu_loop` tasks onto [`Host`]'s shared multi-threaded Tokio
//!   worker pool so multiple processes execute in parallel across host worker threads.

#![forbid(unsafe_code)]

use std::hash::{Hash, Hasher};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::runtime::{Handle, Runtime};
use wasmos_abi::TargetHeader;
use wasmos_hostmem::{HostMemoryCreator, ReservationRegistry};
use wasmtime::{
    Config, Engine, Linker, MemoryCreator, Module, ModuleVersionStrategy, WasmBacktraceDetails,
};

use crate::admission::{PROCESS_MEMORY_GUARD_BYTES, reservation_va_cost};
use crate::backtrace::ENGINE_BACKTRACE_MAX_FRAMES;
use crate::disk_cache::cache_module_version;
use crate::disk_store::DiskModuleCache;
use crate::dylink::GotTrampolineCache;
use crate::epoch::{EpochRunGuard, EpochTicker, EpochTickerInner};
use crate::error::{KernelBug, KernelError};
use crate::fault::VmResult;
use crate::safepoint::{ActiveSafepoint, SafepointStepGuard};
pub use crate::host_config::{
    DEFAULT_FIBER_STACK_SIZE, DEFAULT_HOST_MEMORY_SHARE, HostConfig, MIN_FIBER_STACK_SIZE,
    MemoryAdmission, default_worker_count,
};
use crate::host_config::{max_wasm_stack_for_fiber, validate_host_config};
use crate::host_limits::HostLimits;
use crate::linker::build_shared_linker;
use crate::module_cache::{CompileCtx, ModuleCache, ModuleCacheStats};
use crate::os_registry::{OsId, OsInfo, OsRegistry};
use crate::runtime_snapshot::compat::ArcSha256Cache;
use crate::tier::RegionModules;
use crate::state::StoreData;

const ENGINE_GC_HEAP_RESERVATION: u64 = 512 << 20;

thread_local! {
    static HOST_WORKER_POLL_DEPTH: AtomicUsize = const { AtomicUsize::new(0) };
}

/// RAII scope marking the current thread as actively polling a `vcpu_loop` task on a [`Host`]
/// worker thread, so synchronous `Drop` guards never self-deadlock on the worker pool.
pub(crate) struct HostWorkerScope;

impl HostWorkerScope {
    #[must_use]
    pub(crate) fn enter() -> Self {
        HOST_WORKER_POLL_DEPTH.with(|d| {
            d.store(d.load(Ordering::Relaxed).saturating_add(1), Ordering::Relaxed);
        });
        Self
    }
}

impl Drop for HostWorkerScope {
    fn drop(&mut self) {
        HOST_WORKER_POLL_DEPTH.with(|d| {
            d.store(d.load(Ordering::Relaxed).saturating_sub(1), Ordering::Relaxed);
        });
    }
}

/// Returns `true` when called from inside an active `vcpu_loop` poll on a [`Host`] worker thread.
#[must_use]
pub(crate) fn is_in_host_worker() -> bool {
    HOST_WORKER_POLL_DEPTH.with(|d| d.load(Ordering::Relaxed) > 0)
}

/// Process-wide host runtime shared across every [`crate::Os`] (`docs/arch.md` §1, §3.2, §3.4,
/// §4.2, §13.1).
///
/// Owns the Wasmtime [`Engine`], the multi-threaded Tokio worker pool, the single immutable
/// host-function [`Linker`], the byte-budgeted LRU [`ModuleCache`], the optional uncompressed
/// `.cwasm` disk cache, the epoch ticker thread, and the registry of its OSes ([`Self::oses`]).
pub struct Host {
    engine: Engine,
    address_spaces: Arc<ReservationRegistry>,
    task_size: u64,
    fiber_stack_size: usize,
    workers: usize,
    worker_handle: Handle,
    worker_pool: Option<Runtime>,
    engine_config_hash: [u8; 32],
    linker: Linker<StoreData>,
    module_cache: ModuleCache,
    arc_hashes: ArcSha256Cache,
    /// Translated regions of generated RV64 code, by what they were translated from
    /// (`docs/arch.md` §8.13).
    region_modules: RegionModules,
    got_trampolines: GotTrampolineCache,
    disk_cache: Option<DiskModuleCache>,
    ticker: EpochTicker,
    /// Every OS this Host made that still exists, and what they hold for admission
    /// (`docs/arch.md` §13.1, §13.4).
    oses: Arc<OsRegistry>,
    /// What the host allowed when this Host was made (`docs/arch.md` §13.4).
    limits: HostLimits,
}

impl Drop for Host {
    fn drop(&mut self) {
        self.ticker.shutdown();
        if let Some(pool) = self.worker_pool.take() {
            pool.shutdown_background();
        }
    }
}

struct Sha256Hasher(Sha256);

impl Hasher for Sha256Hasher {
    fn finish(&self) -> u64 {
        0
    }

    fn write(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }
}

fn compute_engine_config_hash(
    engine: &Engine,
    task_size: u64,
    module_version: &str,
) -> [u8; 32] {
    let mut hasher = Sha256Hasher(Sha256::new());
    hasher.0.update(b"wasmos-engine-v8");
    hasher.0.update(module_version.as_bytes());
    hasher.0.update(task_size.to_le_bytes());
    engine.precompile_compatibility_hash().hash(&mut hasher);
    let mut out = [0_u8; 32];
    out.copy_from_slice(&hasher.0.finalize());
    out
}

impl Host {
    /// Creates a [`Host`] from `config` (`docs/arch.md` §12.2, §13.1): its engine, worker pool,
    /// epoch ticker, module cache and, with [`HostConfig::cache_dir`], the on-disk compilation
    /// cache. `Host::new(HostConfig::default())` is a Host with no disk cache.
    ///
    /// It reads the host's limits first ([`Self::limits`]; `docs/arch.md` §13.4): a share of
    /// the host's memory ([`HostConfig::memory_admission`]) is a number of bytes from then on.
    ///
    /// A configuration no Host can run with is [`KernelError::InvalidConfig`], as is a share of
    /// the memory of a host that does not report it.
    pub fn new(config: HostConfig<'_>) -> Result<Self, KernelError> {
        let version = cache_module_version();
        Self::build(config, &version)
    }

    #[cfg(test)]
    pub(crate) fn build_for_test(
        cache_dir: Option<&std::path::Path>,
        module_cache_bytes: usize,
        task_size_bytes: u64,
        module_version: &str,
        disk_cache_max_bytes: u64,
    ) -> Result<Self, KernelError> {
        Self::build(
            HostConfig {
                cache_dir,
                disk_cache_max_bytes,
                module_cache_bytes,
                task_size: task_size_bytes,
                ..HostConfig::default()
            },
            module_version,
        )
    }

    fn build(config: HostConfig<'_>, module_version: &str) -> Result<Self, KernelError> {
        validate_host_config(&config)?;
        let HostConfig {
            cache_dir,
            disk_cache_max_bytes,
            module_cache_bytes,
            task_size: task_size_bytes,
            workers,
            epoch_tick_interval: tick_interval,
            fiber_stack_size,
            memory_admission,
        } = config;
        let limits = HostLimits::probe(memory_admission)?;

        let spawned_threads = Arc::new(AtomicUsize::new(0));
        let worker_pool = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(workers)
            .thread_name_fn(move || {
                if spawned_threads.fetch_add(1, Ordering::Relaxed) < workers {
                    "wasmos-worker".into()
                } else {
                    "wasmos-blocking".into()
                }
            })
            .enable_all()
            .build()
            .map_err(|e| KernelBug::Host(format!("failed to build Host worker pool: {e}")))?;
        let worker_handle = worker_pool.handle().clone();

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
        cfg.wasm_backtrace_details(WasmBacktraceDetails::Enable);
        cfg.wasm_backtrace_max_frames(NonZeroUsize::new(ENGINE_BACKTRACE_MAX_FRAMES));
        // Enough of each frame's host stack for a record per frame of a report: where the
        // guest's calls are in native code (`native_frames`).
        cfg.wasm_backtrace_frame_stack(ENGINE_BACKTRACE_MAX_FRAMES.saturating_mul(16));
        cfg.max_wasm_stack(max_wasm_stack_for_fiber(fiber_stack_size));
        cfg.async_stack_size(fiber_stack_size);
        cfg.memory_reservation(task_size_bytes);
        cfg.memory_guard_size(PROCESS_MEMORY_GUARD_BYTES);
        cfg.memory_may_move(false);
        // Every linear memory is a `hostmem` reservation in which the engine commits nothing:
        // the kernel maps each page a process may touch (`docs/arch.md` §6.2). A bounded reuse
        // pool keeps rapid `fork`/`exec`/exit cycles off the host `mmap`/`munmap` lock and drains
        // automatically when the last OS leaves the Host.
        let pool_cap = workers.saturating_mul(2).clamp(16, 64);
        let memory_creator = Arc::new(HostMemoryCreator::kernel_managed().with_pool(pool_cap));
        let pool_creator = Arc::clone(&memory_creator);
        let address_spaces = Arc::clone(memory_creator.registry());
        cfg.with_host_memory(memory_creator as Arc<dyn MemoryCreator>);
        // A table's contents are computed at compile time, not written by a startup function
        // that sets each element in turn, up to the largest table the kernel allows. A
        // translated RISC-V executable has one slot per sixteen bytes of code, so 16 MiB of it
        // is past Wasmtime's default limit, and its startup function would take gigabytes to
        // compile.
        cfg.precomputed_table_limit(wasmos_abi::DYN_BASE);
        cfg.gc_heap_reservation(ENGINE_GC_HEAP_RESERVATION);
        cfg.gc_heap_may_move(false);
        cfg.module_version(ModuleVersionStrategy::Custom(module_version.to_string()))
            .map_err(KernelBug::Engine)?;

        let engine = Engine::new(&cfg).map_err(KernelBug::Engine)?;
        let engine_config_hash =
            compute_engine_config_hash(&engine, task_size_bytes, module_version);
        let disk_cache = if let Some(dir) = cache_dir {
            let abs_dir = if dir.is_absolute() {
                dir.to_path_buf()
            } else {
                std::env::current_dir()
                    .map(|cwd| cwd.join(dir))
                    .unwrap_or_else(|_| dir.to_path_buf())
            };
            Some(DiskModuleCache::new(
                &abs_dir,
                module_version,
                engine_config_hash,
                disk_cache_max_bytes,
            )?)
        } else {
            None
        };

        let linker = build_shared_linker(&engine)?;
        let module_cache = ModuleCache::new(module_cache_bytes);
        let ticker = EpochTicker::spawn(engine.clone(), tick_interval)?;

        Ok(Self {
            engine,
            address_spaces,
            task_size: task_size_bytes,
            fiber_stack_size,
            workers,
            worker_handle,
            worker_pool: Some(worker_pool),
            engine_config_hash,
            linker,
            module_cache,
            arc_hashes: ArcSha256Cache::default(),
            region_modules: RegionModules::default(),
            got_trampolines: GotTrampolineCache::default(),
            disk_cache,
            ticker,
            oses: Arc::new(OsRegistry::with_on_empty(
                limits.admission_capacity,
                limits.address_space_capacity,
                reservation_va_cost(task_size_bytes),
                Arc::new(move || pool_creator.drain_pool()),
            )),
            limits,
        })
    }

    /// Returns the configured per-process virtual address-space reservation (`TASK_SIZE`) in bytes.
    #[must_use]
    pub const fn task_size(&self) -> u64 {
        self.task_size
    }

    /// Returns the configured per-thread host fiber stack size in bytes (`docs/arch.md` §9.5).
    #[must_use]
    pub const fn fiber_stack_size(&self) -> usize {
        self.fiber_stack_size
    }

    /// Returns the Wasm value-stack budget inside each fiber stack.
    #[must_use]
    pub const fn max_wasm_stack(&self) -> usize {
        max_wasm_stack_for_fiber(self.fiber_stack_size)
    }

    /// The `hostmem` reservations behind the linear memories this [`Host`]'s engine holds
    /// (`docs/arch.md` §6.2; `docs/arch-plan.md` M3-02).
    #[must_use]
    pub(crate) fn address_spaces(&self) -> &ReservationRegistry {
        &self.address_spaces
    }

    /// Returns the number of live `hostmem` reservations: one per process memory, plus one per
    /// `Store` that has allocated an engine GC heap. Zero once every [`crate::Os`] is gone.
    #[must_use]
    pub fn live_address_spaces(&self) -> usize {
        self.address_spaces.live_count()
    }

    /// Returns the host bytes currently committed across all live `hostmem` reservations.
    #[must_use]
    pub fn committed_address_space_bytes(&self) -> u64 {
        self.address_spaces.committed_bytes()
    }

    /// Returns the number of host threads in this [`Host`]'s shared worker pool.
    #[must_use]
    pub const fn worker_count(&self) -> usize {
        self.workers
    }

    /// Returns a handle to this [`Host`]'s shared multi-threaded Tokio worker pool.
    #[must_use]
    pub(crate) fn worker_pool(&self) -> &Handle {
        &self.worker_handle
    }

    pub(crate) const fn region_modules(&self) -> &RegionModules {
        &self.region_modules
    }

    pub(crate) const fn got_trampolines(&self) -> &GotTrampolineCache {
        &self.got_trampolines
    }

    pub(crate) fn os_registry(&self) -> &Arc<OsRegistry> {
        &self.oses
    }

    /// The OSes of this Host, by id: every [`crate::Os`] made by [`Self::create_os`] that has
    /// not been dropped yet, whatever its state (`docs/arch.md` §13.1). An OS that has ended
    /// stays listed while something holds it, because its kernel state still holds memory.
    ///
    /// [`Self::create_os`]: crate::Host::create_os
    #[must_use]
    pub fn oses(&self) -> Vec<OsInfo> {
        self.oses.list()
    }

    /// The OS with the id `id`, while it exists ([`Self::oses`]).
    #[must_use]
    pub fn os_info(&self, id: OsId) -> Option<OsInfo> {
        self.oses.get(id)
    }

    /// How many OSes this Host has ([`Self::oses`]).
    #[must_use]
    pub fn os_count(&self) -> usize {
        self.oses.len()
    }

    /// What the host allowed when this Host was made, and what the Host admits
    /// (`docs/arch.md` §13.4). [`HostLimits::warnings`] are the ones that fall short.
    #[must_use]
    pub const fn limits(&self) -> &HostLimits {
        &self.limits
    }

    /// What this Host's OSes hold for admission: the memory limit of each, plus
    /// [`crate::OS_OVERHEAD`], the OSes [`Self::create_os`] is making included
    /// (`docs/arch.md` §13.4). [`HostLimits::admission_capacity`] less this is what is left.
    ///
    /// [`Self::create_os`]: crate::Host::create_os
    #[must_use]
    pub fn admitted_memory(&self) -> u64 {
        self.oses.admitted()
    }

    /// Host virtual address space held by this Host's OSes for admission: one `TASK_SIZE`
    /// reservation (plus table and guards) per admitted OS, or per live process when an OS
    /// has forked (`docs/arch.md` §13.4).
    #[must_use]
    pub fn admitted_address_space(&self) -> u64 {
        self.oses.admitted_va()
    }

    fn compile_ctx(&self) -> CompileCtx<'_> {
        CompileCtx {
            engine: &self.engine,
            engine_config_hash: self.engine_config_hash,
            task_size: self.task_size,
            disk_cache: self.disk_cache.as_ref(),
        }
    }

    /// Parses `submilli.target`, validates ABI v2 imports, and compiles (or retrieves from the
    /// Host-level LRU / `.cwasm` disk cache) `wasm_bytes`.
    pub fn compile(&self, wasm_bytes: &[u8]) -> Result<(Module, TargetHeader), KernelError> {
        self.compile_cached(wasm_bytes, None).map_err(KernelError::from)
    }

    pub(crate) fn compile_cached(
        &self,
        wasm_bytes: &[u8],
        label: Option<&str>,
    ) -> VmResult<(Module, TargetHeader)> {
        self.module_cache.compile_or_get(&self.compile_ctx(), wasm_bytes, label)
    }

    /// A `linux/aarch64` shared object or dynamic linker, compiled once for every program
    /// that maps it (or per load address when own code is built).
    pub(crate) fn compile_object_cached(
        &self,
        elf: &[u8],
        at: Option<u64>,
        label: Option<&str>,
    ) -> VmResult<Module> {
        self.module_cache.compile_or_get_object(&self.compile_ctx(), elf, at, label)
    }

    pub(crate) fn compile_cached_arc(
        &self,
        wasm_bytes: &Arc<[u8]>,
        label: Option<&str>,
    ) -> VmResult<(Module, TargetHeader)> {
        self.module_cache.compile_or_get_arc(&self.compile_ctx(), wasm_bytes, label)
    }

    pub(crate) fn content_sha256_arc(&self, bytes: &Arc<[u8]>) -> [u8; 32] {
        self.arc_hashes.sha256(bytes)
    }

    /// Returns `(hits, misses)` for the on-disk compilation cache, if enabled.
    #[must_use]
    pub fn cache_stats(&self) -> Option<(usize, usize)> {
        self.disk_cache.as_ref().map(DiskModuleCache::stats)
    }

    /// Returns occupancy and hit/miss/eviction statistics for the Host-level in-memory
    /// compiled-module cache.
    #[must_use]
    pub fn module_cache_stats(&self) -> ModuleCacheStats {
        self.module_cache.stats()
    }

    #[must_use]
    pub(crate) fn engine(&self) -> &Engine {
        &self.engine
    }

    /// Returns the single immutable host-function [`Linker`] built at [`Host`] start-up.
    #[must_use]
    pub(crate) fn linker(&self) -> &Linker<StoreData> {
        &self.linker
    }

    /// Returns the configured tick interval of this [`Host`]'s single epoch ticker thread
    /// (`docs/arch.md` §4.5).
    #[must_use]
    pub const fn epoch_tick_interval(&self) -> Duration {
        self.ticker.tick_interval()
    }

    /// Returns the current engine epoch counter mirrored by this [`Host`]'s ticker.
    #[must_use]
    pub fn current_epoch(&self) -> u64 {
        self.ticker.current_epoch()
    }

    /// Returns the number of ticks emitted by this [`Host`]'s background epoch ticker thread.
    #[must_use]
    pub fn epoch_ticker_ticks(&self) -> u64 {
        self.ticker.ticker_ticks()
    }

    /// Returns the number of active OS runs currently keeping this [`Host`]'s epoch ticker awake.
    #[must_use]
    pub fn active_epoch_runs(&self) -> usize {
        self.ticker.active_runs()
    }

    /// Keeps this [`Host`]'s single epoch ticker awake for the lifetime of the returned guard.
    #[must_use]
    pub fn enter_epoch_run(&self) -> EpochRunGuard {
        self.ticker.enter_run()
    }

    /// Advances the shared engine epoch by `ticks` ticks so spinning vCPUs in a shutting-down OS
    /// exit their active slice immediately without waiting for remaining ticks.
    pub(crate) fn bump_epoch(&self, ticks: u64) {
        self.ticker.bump_epoch(ticks);
    }

    pub(crate) fn enter_safepoint_step(
        &self,
        slot: &Arc<ActiveSafepoint>,
        deadline: u64,
        want_poll: bool,
    ) -> SafepointStepGuard {
        self.ticker.enter_safepoint_step(slot, deadline, want_poll)
    }

    pub(crate) fn ticker_inner(&self) -> Arc<EpochTickerInner> {
        self.ticker.ticker_inner()
    }
}

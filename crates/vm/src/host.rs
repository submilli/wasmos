//! Host-level shared runtime (`Engine`, immutable `Linker`, LRU `ModuleCache`, epoch ticker)
//! (`docs/arch.md` §3.2, §3.4, §13.1; `docs/arch-plan.md` M1-07).
//!
//! Upholds `docs/arch.md` §3.4:
//! - One immutable [`Linker`] holding host syscall functions is constructed once at [`Host`]
//!   start-up and shared across every process of every [`crate::Os`].
//! - Compiled modules are cached at the [`Host`] level, keyed by `(content_sha256,
//!   engine_config_hash)`, with a byte budget and LRU eviction.

#![forbid(unsafe_code)]

use std::path::Path;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use sha2::{Digest, Sha256};
use wasmos_abi::{DEFAULT_TASK_SIZE, Errno, PAGE_SIZE, TargetHeader};
use wasmtime::{Cache, CacheConfig, Config, Engine, Linker, Module, ModuleVersionStrategy};

use crate::disk_cache::{
    DEFAULT_DISK_CACHE_SOFT_LIMIT_BYTES, cache_module_version, prepare_disk_cache_dir,
    resolve_disk_cache_dir,
};
use crate::error::{GuestFault, KernelBug, KernelError};
use crate::fault::VmResult;
use crate::linker::build_shared_linker;
use crate::module_cache::{DEFAULT_MODULE_CACHE_BYTES, ModuleCache, ModuleCacheStats};
use crate::state::{EpochTickerInner, EpochTickerState, StoreData};

const ENGINE_MAX_WASM_STACK: usize = 8 << 20;
const ENGINE_ASYNC_STACK_SIZE: usize = 16 << 20;
const ENGINE_GC_HEAP_RESERVATION: u64 = 512 << 20;

/// Process-wide host runtime shared across every [`crate::Os`] (`docs/arch.md` §3.2, §3.4).
///
/// Owns the Wasmtime [`Engine`], the single immutable host-function [`Linker`], the
/// byte-budgeted LRU [`ModuleCache`], the optional on-disk compilation cache, and the epoch
/// ticker thread.
pub struct Host {
    engine: Engine,
    task_size: u64,
    engine_config_hash: [u8; 32],
    linker: Linker<StoreData>,
    module_cache: ModuleCache,
    disk_cache: Option<Cache>,
    ticker: Arc<EpochTickerInner>,
}

impl Drop for Host {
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
                let Ok(mut guard) = ticker.state.lock() else {
                    break;
                };
                while !guard.shutdown && guard.active_runs == 0 {
                    let Ok(next) = ticker.cvar.wait(guard) else {
                        return;
                    };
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

fn compute_engine_config_hash(
    task_size: u64,
    has_disk_cache: bool,
    module_version: &str,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"wasmos-engine-v4");
    hasher.update(module_version.as_bytes());
    hasher.update(std::env::consts::ARCH.as_bytes());
    hasher.update(std::env::consts::OS.as_bytes());
    hasher.update((ENGINE_MAX_WASM_STACK as u64).to_le_bytes());
    hasher.update((ENGINE_ASYNC_STACK_SIZE as u64).to_le_bytes());
    hasher.update(task_size.to_le_bytes());
    hasher.update(ENGINE_GC_HEAP_RESERVATION.to_le_bytes());
    hasher.update([u8::from(has_disk_cache)]);
    let mut out = [0_u8; 32];
    out.copy_from_slice(&hasher.finalize());
    out
}

impl Host {
    /// Creates a [`Host`] with the default in-memory module cache budget, default `TASK_SIZE`
    /// (`16 GiB`), and no on-disk cache.
    pub fn new() -> Result<Self, KernelError> {
        Self::with_options(None, DEFAULT_MODULE_CACHE_BYTES)
    }

    /// Creates a [`Host`] using the default on-disk compiled-module cache resolved from
    /// `WASMOS_NO_CACHE` / `WASMOS_CACHE_DIR` / `$SUBMILLI_HOME/wasmos/cache`
    /// (`~/.submilli/wasmos/cache`).
    pub fn with_default_cache() -> Result<Self, KernelError> {
        let dir = resolve_disk_cache_dir(None, false);
        Self::with_cache_dir(dir.as_deref())
    }

    /// Creates a [`Host`] optionally backed by an on-disk Wasmtime compilation cache.
    pub fn with_cache_dir(cache_dir: Option<&Path>) -> Result<Self, KernelError> {
        Self::with_options(cache_dir, DEFAULT_MODULE_CACHE_BYTES)
    }

    /// Creates a [`Host`] with an optional on-disk cache directory and explicit in-memory
    /// compiled-module cache byte budget, using [`DEFAULT_TASK_SIZE`].
    pub fn with_options(
        cache_dir: Option<&Path>,
        module_cache_bytes: usize,
    ) -> Result<Self, KernelError> {
        Self::with_task_size(cache_dir, module_cache_bytes, DEFAULT_TASK_SIZE)
    }

    /// Creates a [`Host`] with an optional on-disk cache directory, in-memory compiled-module
    /// cache byte budget, and per-process virtual address-space reservation (`task_size_bytes`).
    pub fn with_task_size(
        cache_dir: Option<&Path>,
        module_cache_bytes: usize,
        task_size_bytes: u64,
    ) -> Result<Self, KernelError> {
        let version = cache_module_version();
        Self::build(cache_dir, module_cache_bytes, task_size_bytes, &version)
    }

    fn build(
        cache_dir: Option<&Path>,
        module_cache_bytes: usize,
        task_size_bytes: u64,
        module_version: &str,
    ) -> Result<Self, KernelError> {
        if task_size_bytes < PAGE_SIZE || (task_size_bytes & PAGE_SIZE.saturating_sub(1)) != 0 {
            return Err(KernelError::Guest(GuestFault::invalid_binary(
                Errno::Einval,
                format!("task_size ({task_size_bytes} bytes) must be a non-zero multiple of {PAGE_SIZE}"),
            )));
        }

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
        cfg.max_wasm_stack(ENGINE_MAX_WASM_STACK);
        cfg.async_stack_size(ENGINE_ASYNC_STACK_SIZE);
        cfg.memory_reservation(task_size_bytes);
        cfg.memory_may_move(false);
        cfg.gc_heap_reservation(ENGINE_GC_HEAP_RESERVATION);
        cfg.gc_heap_may_move(false);
        cfg.module_version(ModuleVersionStrategy::Custom(module_version.to_string()))
            .map_err(KernelBug::Engine)?;

        let disk_cache = if let Some(dir) = cache_dir {
            let abs_dir = if dir.is_absolute() {
                dir.to_path_buf()
            } else {
                std::env::current_dir()
                    .map(|cwd| cwd.join(dir))
                    .unwrap_or_else(|_| dir.to_path_buf())
            };
            prepare_disk_cache_dir(&abs_dir)?;
            let mut cache_cfg = CacheConfig::new();
            cache_cfg.with_directory(abs_dir);
            cache_cfg.with_baseline_compression_level(1);
            cache_cfg.with_files_total_size_soft_limit(DEFAULT_DISK_CACHE_SOFT_LIMIT_BYTES);
            let c = Cache::new(cache_cfg).map_err(KernelBug::Engine)?;
            cfg.cache(Some(c.clone()));
            Some(c)
        } else {
            None
        };

        let engine = Engine::new(&cfg).map_err(KernelBug::Engine)?;
        let engine_config_hash =
            compute_engine_config_hash(task_size_bytes, disk_cache.is_some(), module_version);
        let linker = build_shared_linker(&engine)?;
        let module_cache = ModuleCache::new(module_cache_bytes);
        let ticker = Arc::new(EpochTickerInner {
            state: Mutex::new(EpochTickerState {
                active_runs: 0,
                shutdown: false,
            }),
            cvar: Condvar::new(),
        });
        spawn_epoch_ticker(engine.clone(), Arc::clone(&ticker));

        Ok(Self {
            engine,
            task_size: task_size_bytes,
            engine_config_hash,
            linker,
            module_cache,
            disk_cache,
            ticker,
        })
    }

    /// Returns the configured per-process virtual address-space reservation (`TASK_SIZE`) in bytes.
    #[must_use]
    pub const fn task_size(&self) -> u64 {
        self.task_size
    }

    /// Parses `submilli.target`, validates ABI v2 imports, and compiles (or retrieves from the
    /// Host-level LRU cache) `wasm_bytes`.
    pub fn compile(&self, wasm_bytes: &[u8]) -> Result<(Module, TargetHeader), KernelError> {
        self.compile_cached(wasm_bytes).map_err(KernelError::from)
    }

    pub(crate) fn compile_cached(&self, wasm_bytes: &[u8]) -> VmResult<(Module, TargetHeader)> {
        self.module_cache
            .compile_or_get(&self.engine, self.engine_config_hash, wasm_bytes)
    }

    /// Returns `(hits, misses)` for the on-disk compilation cache, if enabled.
    #[must_use]
    pub fn cache_stats(&self) -> Option<(usize, usize)> {
        self.disk_cache
            .as_ref()
            .map(|c| (c.cache_hits(), c.cache_misses()))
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

    #[must_use]
    pub(crate) fn ticker(&self) -> &Arc<EpochTickerInner> {
        &self.ticker
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use wasmos_abi::{TARGET_ABI_MAJOR, TARGET_ABI_MINOR, TARGET_SECTION_NAME, TargetHeader};

    use super::*;

    fn push_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
        out.push(id);
        let mut len = payload.len();
        loop {
            let mut b = (len & 0x7f) as u8;
            len >>= 7;
            if len != 0 {
                b |= 0x80;
            }
            out.push(b);
            if len == 0 {
                break;
            }
        }
        out.extend_from_slice(payload);
    }

    fn minimal_v2_wasm64() -> Vec<u8> {
        let mut out = b"\0asm\x01\0\0\0".to_vec();
        // Type 0: () -> ()
        push_section(&mut out, 1, &[1, 0x60, 0, 0]);
        // Import: submilli.memory (memory64, min 4 pages)
        let mut imp = vec![1, 8];
        imp.extend_from_slice(b"submilli");
        imp.push(6);
        imp.extend_from_slice(b"memory");
        imp.extend_from_slice(&[0x02, 0x04, 4]);
        push_section(&mut out, 2, &imp);
        // Function 0 -> type 0
        push_section(&mut out, 3, &[1, 0]);
        // Globals: __stack_pointer (mut i64 = 0x30000), __tls_base (mut i64 = 0x10000)
        push_section(
            &mut out,
            6,
            &[
                2, 0x7e, 1, 0x42, 0x80, 0x80, 0x0c, 0x0b, 0x7e, 1, 0x42, 0x80, 0x80, 0x04, 0x0b,
            ],
        );
        // Exports: _start, __stack_pointer, __tls_base
        let mut exp = vec![3];
        for (name, kind, idx) in [
            ("_start", 0x00_u8, 0_u8),
            ("__stack_pointer", 0x03, 0),
            ("__tls_base", 0x03, 1),
        ] {
            exp.push(u8::try_from(name.len()).unwrap_or(0));
            exp.extend_from_slice(name.as_bytes());
            exp.push(kind);
            exp.push(idx);
        }
        push_section(&mut out, 7, &exp);
        // Code: func 0 = empty nop body
        push_section(&mut out, 10, &[1, 2, 0, 0x0b]);
        // Custom section: submilli.target v2
        let hdr = TargetHeader {
            major: TARGET_ABI_MAJOR,
            minor: TARGET_ABI_MINOR,
            profile: 0,
            flags: 0,
        };
        let mut custom = vec![u8::try_from(TARGET_SECTION_NAME.len()).unwrap_or(0)];
        custom.extend_from_slice(TARGET_SECTION_NAME.as_bytes());
        custom.extend_from_slice(&hdr.encode());
        push_section(&mut out, 0, &custom);
        out
    }

    fn temp_submilli_cache_dir(tag: &str) -> (PathBuf, PathBuf) {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "wasmos-disk-cache-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let cache = root.join("wasmos").join("cache");
        (root, cache)
    }

    #[test]
    fn disk_cache_keys_by_wasmos_version_abi_version_and_task_size() {
        let wasm = minimal_v2_wasm64();
        let (root, cache_dir) = temp_submilli_cache_dir("ver");
        let base_ver = "wasmos-0.2.4-abi-2.0-wt49";
        let bumped_wasmos_ver = "wasmos-0.2.5-abi-2.0-wt49";
        let bumped_abi_ver = "wasmos-0.2.4-abi-2.1-wt49";

        // 1. Cold compile populates nested `$SUBMILLI_HOME/wasmos/cache`.
        let h1 = Host::build(
            Some(&cache_dir),
            DEFAULT_MODULE_CACHE_BYTES,
            DEFAULT_TASK_SIZE,
            base_ver,
        )
        .unwrap_or_else(|e| panic!("cold host: {e:?}"));
        assert!(cache_dir.is_dir(), "nested cache directory must be created");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&cache_dir)
                .unwrap_or_else(|e| panic!("metadata: {e}"))
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700, "new cache directory must be owner-only (0700)");
        }
        assert!(h1.compile(&wasm).is_ok());
        assert_eq!(h1.cache_stats(), Some((0, 1)), "cold compile must miss");
        drop(h1);

        // 2. Fresh Host with same version & task_size hits disk cache.
        let h2 = Host::build(
            Some(&cache_dir),
            DEFAULT_MODULE_CACHE_BYTES,
            DEFAULT_TASK_SIZE,
            base_ver,
        )
        .unwrap_or_else(|e| panic!("warm host: {e:?}"));
        assert!(h2.compile(&wasm).is_ok());
        assert_eq!(h2.cache_stats(), Some((1, 0)), "matching version must hit");
        drop(h2);

        // 3. Bumped wasmos version misses disk cache.
        let h3 = Host::build(
            Some(&cache_dir),
            DEFAULT_MODULE_CACHE_BYTES,
            DEFAULT_TASK_SIZE,
            bumped_wasmos_ver,
        )
        .unwrap_or_else(|e| panic!("bumped wasmos host: {e:?}"));
        assert!(h3.compile(&wasm).is_ok());
        assert_eq!(
            h3.cache_stats(),
            Some((0, 1)),
            "bumped wasmos version must invalidate disk cache"
        );
        drop(h3);

        // 4. Bumped ABI version misses disk cache.
        let h4 = Host::build(
            Some(&cache_dir),
            DEFAULT_MODULE_CACHE_BYTES,
            DEFAULT_TASK_SIZE,
            bumped_abi_ver,
        )
        .unwrap_or_else(|e| panic!("bumped abi host: {e:?}"));
        assert!(h4.compile(&wasm).is_ok());
        assert_eq!(
            h4.cache_stats(),
            Some((0, 1)),
            "bumped ABI version must invalidate disk cache"
        );
        drop(h4);

        // 5. Different TASK_SIZE misses disk cache.
        let h5 = Host::build(
            Some(&cache_dir),
            DEFAULT_MODULE_CACHE_BYTES,
            4 << 20,
            base_ver,
        )
        .unwrap_or_else(|e| panic!("different task_size host: {e:?}"));
        assert!(h5.compile(&wasm).is_ok());
        assert_eq!(
            h5.cache_stats(),
            Some((0, 1)),
            "different task_size must isolate disk cache entries"
        );
        drop(h5);

        // 6. Original (base_ver, DEFAULT_TASK_SIZE) entry is still warm on disk.
        let h6 = Host::build(
            Some(&cache_dir),
            DEFAULT_MODULE_CACHE_BYTES,
            DEFAULT_TASK_SIZE,
            base_ver,
        )
        .unwrap_or_else(|e| panic!("recheck warm host: {e:?}"));
        assert!(h6.compile(&wasm).is_ok());
        assert_eq!(h6.cache_stats(), Some((1, 0)));
        drop(h6);

        let _ = fs::remove_dir_all(&root);
    }
}

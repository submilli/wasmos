//! What a [`Host`] compiles, and what it keeps of it: the module cache, the disk cache and
//! the engine's trampolines (`docs/arch.md` §3.6, §15).

#![forbid(unsafe_code)]

use std::sync::Arc;

use wasmos_abi::TargetHeader;
use wasmos_wasm_engine::Module;

use super::Host;
use crate::disk_store::DiskModuleCache;
use crate::error::KernelError;
use crate::fault::VmResult;
use crate::module_cache::{CompileCtx, ModuleCacheStats};

impl Host {
    /// Stores the engine's trampolines in the disk cache if it has new ones since they were
    /// stored (`docs/arch.md` §15): called where a program has been loaded and where an OS
    /// has ended, which is when the engine has met the types a program uses.
    pub(crate) fn keep_trampolines(&self) {
        if let Some(cache) = &self.disk_cache {
            cache.store_trampolines(&self.engine);
        }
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
}

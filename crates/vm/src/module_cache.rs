//! Host-level LRU compiled-module cache with a byte budget (`docs/arch.md` §3.4; M1-07).
//!
//! Entries are keyed by `(content_sha256, engine_config_hash)` so compiled native modules are
//! shared across every [`crate::Os`] on a [`crate::Host`] while remaining strictly isolated across
//! differing engine configurations and bounded by `max_bytes`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Condvar, Mutex, PoisonError, Weak};

use sha2::{Digest, Sha256};
use wasmos_abi::TargetHeader;
use wasmtime::{Engine, Module};

use crate::aarch64_report::{self, A64NativeInfo};
use crate::disk_store::DiskModuleCache;
use crate::fault::{VmResult, classify_compile_error};
use crate::loader::{extract_target_header, validate_v2_module};
use crate::elf_image::{self, ElfArch, ElfAs};

/// Default in-memory compiled-module cache budget per [`crate::Host`] (2 GiB).
///
/// Sized so self-hosted build toolchains (`rustc` ~542 MiB + `clang-21` ~414 MiB + `wasm-ld`
/// ~232 MiB + `cargo` ~146 MiB + `clippy-driver` ~587 MiB) stay resident without thrashing
/// and repeatedly tearing down massive native unwind tables on every spawn.
pub const DEFAULT_MODULE_CACHE_BYTES: usize = 2 << 30;

/// Snapshot of in-memory [`ModuleCache`] occupancy and hit/miss/eviction counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ModuleCacheStats {
    pub entries: usize,
    pub used_bytes: usize,
    pub max_bytes: usize,
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct ModuleCacheKey {
    content_sha256: [u8; 32],
    engine_config_hash: [u8; 32],
}

impl ModuleCacheKey {
    #[cfg(test)]
    pub(crate) fn new(wasm_bytes: &[u8], engine_config_hash: [u8; 32]) -> Self {
        Self::of(wasm_bytes, engine_config_hash, ElfAs::Executable)
    }

    /// The key of `wasm_bytes`, compiled as `what`: an ELF file compiled as what a dynamic
    /// linker maps (`ElfArch::compile`) is other code than the same file compiled as an
    /// executable, and one built for an address other code than one built for another.
    fn of(wasm_bytes: &[u8], engine_config_hash: [u8; 32], what: ElfAs) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(wasm_bytes);
        elf_image::mix_cache_key(&mut hasher, wasm_bytes);
        match what {
            ElfAs::Executable => {}
            ElfAs::Object { at: None } => hasher.update(b"\0object\0"),
            ElfAs::Object { at: Some(at) } => {
                hasher.update(b"\0object at\0");
                hasher.update(at.to_le_bytes());
            }
        }
        let mut content_sha256 = [0_u8; 32];
        content_sha256.copy_from_slice(&hasher.finalize());
        Self {
            content_sha256,
            engine_config_hash,
        }
    }
}

struct CacheEntry {
    module: Module,
    header: TargetHeader,
    a64_native: Option<A64NativeInfo>,
    bytes: usize,
    last_used_seq: u64,
}

type CachedModule = (Module, TargetHeader, Option<A64NativeInfo>);

pub(crate) struct CompileCtx<'a> {
    pub(crate) engine: &'a Engine,
    pub(crate) engine_config_hash: [u8; 32],
    pub(crate) task_size: u64,
    pub(crate) disk_cache: Option<&'a DiskModuleCache>,
}

type ArcCacheId = (usize, usize, [u8; 32]);

fn arc_cache_id(wasm_bytes: &Arc<[u8]>, engine_config_hash: [u8; 32]) -> ArcCacheId {
    (
        Arc::as_ptr(wasm_bytes).cast::<u8>().addr(),
        wasm_bytes.len(),
        engine_config_hash,
    )
}

struct ModuleCacheInner {
    entries: BTreeMap<ModuleCacheKey, CacheEntry>,
    lru: BTreeMap<u64, ModuleCacheKey>,
    arc_index: BTreeMap<ArcCacheId, (Weak<[u8]>, ModuleCacheKey)>,
    in_flight: BTreeSet<ModuleCacheKey>,
    next_seq: u64,
    used_bytes: usize,
    max_bytes: usize,
    hits: u64,
    misses: u64,
    evictions: u64,
}

impl ModuleCacheInner {
    fn new(max_bytes: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            lru: BTreeMap::new(),
            arc_index: BTreeMap::new(),
            in_flight: BTreeSet::new(),
            next_seq: 0,
            used_bytes: 0,
            max_bytes,
            hits: 0,
            misses: 0,
            evictions: 0,
        }
    }

    fn record_arc(&mut self, arc_id: ArcCacheId, wasm_bytes: &Arc<[u8]>, key: ModuleCacheKey) {
        let prune_limit = self.entries.len().saturating_mul(4).saturating_add(64);
        if self.arc_index.len() > prune_limit {
            self.arc_index
                .retain(|_, (weak, k)| weak.strong_count() > 0 && self.entries.contains_key(k));
        }
        self.arc_index
            .insert(arc_id, (Arc::downgrade(wasm_bytes), key));
    }

    fn lookup_arc(
        &mut self,
        arc_id: ArcCacheId,
        wasm_bytes: &Arc<[u8]>,
    ) -> Option<CachedModule> {
        let key = match self.arc_index.get(&arc_id) {
            Some((weak, key))
                if weak
                    .upgrade()
                    .is_some_and(|live| Arc::ptr_eq(&live, wasm_bytes)) =>
            {
                *key
            }
            Some(_) => {
                self.arc_index.remove(&arc_id);
                return None;
            }
            None => return None,
        };
        let hit = self.touch_and_get(key);
        if hit.is_none() {
            self.arc_index.remove(&arc_id);
        }
        hit
    }

    fn alloc_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        seq
    }

    fn touch_and_get(&mut self, key: ModuleCacheKey) -> Option<CachedModule> {
        let old_seq = self.entries.get(&key)?.last_used_seq;
        self.lru.remove(&old_seq);
        let new_seq = self.alloc_seq();
        let entry = self.entries.get_mut(&key)?;
        entry.last_used_seq = new_seq;
        let out = (entry.module.clone(), entry.header, entry.a64_native);
        self.lru.insert(new_seq, key);
        Some(out)
    }

    fn insert(
        &mut self,
        key: ModuleCacheKey,
        module: Module,
        header: TargetHeader,
        a64_native: Option<A64NativeInfo>,
        bytes: usize,
    ) -> Vec<CacheEntry> {
        let mut evicted = Vec::new();
        if let Some(prev) = self.entries.remove(&key) {
            self.lru.remove(&prev.last_used_seq);
            self.used_bytes = self.used_bytes.saturating_sub(prev.bytes);
            evicted.push(prev);
        }
        if bytes > self.max_bytes {
            return evicted;
        }
        while self.used_bytes.saturating_add(bytes) > self.max_bytes {
            let Some((_, victim_key)) = self.lru.pop_first() else {
                break;
            };
            if let Some(victim) = self.entries.remove(&victim_key) {
                self.used_bytes = self.used_bytes.saturating_sub(victim.bytes);
                self.evictions = self.evictions.saturating_add(1);
                evicted.push(victim);
            }
        }
        let seq = self.alloc_seq();
        self.entries.insert(
            key,
            CacheEntry {
                module,
                header,
                a64_native,
                bytes,
                last_used_seq: seq,
            },
        );
        self.lru.insert(seq, key);
        self.used_bytes = self.used_bytes.saturating_add(bytes);
        evicted
    }

    fn stats(&self) -> ModuleCacheStats {
        ModuleCacheStats {
            entries: self.entries.len(),
            used_bytes: self.used_bytes,
            max_bytes: self.max_bytes,
            hits: self.hits,
            misses: self.misses,
            evictions: self.evictions,
        }
    }
}

/// Estimates the host memory footprint of a compiled [`Module`] image.
#[must_use]
pub(crate) fn estimate_module_bytes(module: &Module, wasm_bytes_len: usize) -> usize {
    let range = module.image_range();
    let image_bytes = range.end.addr().saturating_sub(range.start.addr());
    image_bytes
        .max(module.text().len())
        .max(wasm_bytes_len)
        .max(1)
}

/// Thread-safe, byte-budgeted LRU cache of validated ABI v2 [`Module`]s.
pub(crate) struct ModuleCache {
    inner: Mutex<ModuleCacheInner>,
    in_flight_cv: Condvar,
}

struct InFlightGuard<'a> {
    cache: &'a ModuleCache,
    key: ModuleCacheKey,
    active: bool,
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            let mut inner = self
                .cache
                .inner
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            inner.in_flight.remove(&self.key);
            drop(inner);
            self.cache.in_flight_cv.notify_all();
        }
    }
}

impl ModuleCache {
    #[must_use]
    pub(crate) fn new(max_bytes: usize) -> Self {
        Self {
            inner: Mutex::new(ModuleCacheInner::new(max_bytes)),
            in_flight_cv: Condvar::new(),
        }
    }

    #[must_use]
    pub(crate) fn stats(&self) -> ModuleCacheStats {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .stats()
    }

    /// Returns a cached `(Module, TargetHeader)` or loads from `disk_cache` / compiles, validates,
    /// and caches `wasm_bytes`.
    ///
    /// Disk load and compilation run outside the cache lock so concurrent OSes do not block hits.
    pub(crate) fn compile_or_get(
        &self,
        ctx: &CompileCtx<'_>,
        wasm_bytes: &[u8],
        label: Option<&str>,
    ) -> VmResult<(Module, TargetHeader)> {
        self.compile_or_get_inner(ctx, wasm_bytes, None, ElfAs::Executable, label)
    }

    /// [`Self::compile_or_get`] for a shared object or dynamic linker: one entry per file,
    /// whichever programs map it (`docs/abi.md` §16.10), or with `at` one per file and the
    /// address it is mapped at (`ElfArch::objects_at_address`).
    pub(crate) fn compile_or_get_object(
        &self,
        ctx: &CompileCtx<'_>,
        elf: &[u8],
        at: Option<u64>,
        label: Option<&str>,
    ) -> VmResult<Module> {
        let what = ElfAs::Object { at };
        let found = self.compile_or_get_inner(ctx, elf, None, what, label);
        found.map(|(module, _)| module)
    }

    /// Zero-hash fast-path variant of [`Self::compile_or_get`] for shared `Arc<[u8]>` binaries.
    ///
    /// Warm hits resolve directly by live `Arc` identity without re-hashing `wasm_bytes`.
    pub(crate) fn compile_or_get_arc(
        &self,
        ctx: &CompileCtx<'_>,
        wasm_bytes: &Arc<[u8]>,
        label: Option<&str>,
    ) -> VmResult<(Module, TargetHeader)> {
        self.compile_or_get_inner(ctx, wasm_bytes.as_ref(), Some(wasm_bytes), ElfAs::Executable, label)
    }

    fn report_hit(
        &self,
        ctx: &CompileCtx<'_>,
        wasm_bytes: &[u8],
        what: ElfAs,
        label: Option<&str>,
        a64_native: Option<A64NativeInfo>,
    ) {
        if let Some(info) = a64_native {
            aarch64_report::emit_outcome(label, &info, false);
        } else if aarch64_report::log_enabled() {
            if let Some(info) = ElfArch::of(wasm_bytes)
                .and_then(|arch| arch.analyze_native(wasm_bytes, what, ctx.task_size))
            {
                aarch64_report::emit_outcome(label, &info, false);
            }
        }
    }

    fn compile_or_get_inner(
        &self,
        ctx: &CompileCtx<'_>,
        wasm_bytes: &[u8],
        wasm_arc: Option<&Arc<[u8]>>,
        what: ElfAs,
        label: Option<&str>,
    ) -> VmResult<(Module, TargetHeader)> {
        let arc_id = wasm_arc.map(|arc| arc_cache_id(arc, ctx.engine_config_hash));
        if let (Some(id), Some(arc)) = (arc_id, wasm_arc) {
            let mut cache = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some((module, header, a64_native)) = cache.lookup_arc(id, arc) {
                cache.hits = cache.hits.saturating_add(1);
                drop(cache);
                self.report_hit(ctx, wasm_bytes, what, label, a64_native);
                return Ok((module, header));
            }
        }

        let key = ModuleCacheKey::of(wasm_bytes, ctx.engine_config_hash, what);
        let ((module, header, a64_native), fresh_load) = self.load_or_coalesce(key, arc_id, wasm_arc, || {
            // An ELF executable is translated to a module with a fixed header (`elf_image`).
            let elf = ElfArch::of(wasm_bytes);
            let header = match elf {
                Some(arch) => arch.target_header(),
                None => extract_target_header(wasm_bytes)?,
            };
            let (compiled, a64_native) = if let Some(loaded) =
                ctx.disk_cache.and_then(|dc| dc.load(ctx.engine, key.content_sha256))
            {
                validate_v2_module(wasm_bytes, &loaded)?;
                let mut info = elf.and_then(|_| ctx.disk_cache.and_then(|dc| dc.load_a64_native(key.content_sha256)));
                if info.is_none() && aarch64_report::log_enabled() {
                    info = elf.and_then(|arch| arch.analyze_native(wasm_bytes, what, ctx.task_size));
                    if let (Some(dc), Some(recomputed)) = (ctx.disk_cache, info.as_ref()) {
                        dc.store_a64_native(key.content_sha256, recomputed);
                    }
                }
                (loaded, info)
            } else {
                let (fresh, info) = match elf {
                    Some(arch) => arch.compile(ctx.engine, wasm_bytes, what)?,
                    None => (Module::new(ctx.engine, wasm_bytes).map_err(classify_compile_error)?, None),
                };
                validate_v2_module(wasm_bytes, &fresh)?;
                if let Some(dc) = ctx.disk_cache {
                    dc.record_miss();
                    dc.store(key.content_sha256, &fresh);
                    if let Some(info) = info.as_ref() {
                        dc.store_a64_native(key.content_sha256, info);
                    }
                }
                (fresh, info)
            };
            if elf.is_some() {
                crate::aarch64::register_safepoints(&compiled);
            }
            let est_bytes = estimate_module_bytes(&compiled, wasm_bytes.len());
            Ok((compiled, header, a64_native, est_bytes))
        })?;
        if fresh_load {
            if let Some(info) = a64_native {
                aarch64_report::emit_outcome(label, &info, true);
            }
        } else {
            self.report_hit(ctx, wasm_bytes, what, label, a64_native);
        }
        Ok((module, header))
    }

    /// Single-flight cache lookup and population: concurrent misses on the same `key` wait for
    /// the first loader instead of deserializing/compiling duplicate copies of a large module
    /// (and immediately dropping the duplicates). Evicted entries are dropped outside the lock.
    fn load_or_coalesce<F>(
        &self,
        key: ModuleCacheKey,
        arc_id: Option<ArcCacheId>,
        wasm_arc: Option<&Arc<[u8]>>,
        load_fn: F,
    ) -> VmResult<(CachedModule, bool)>
    where
        F: FnOnce() -> VmResult<(Module, TargetHeader, Option<A64NativeInfo>, usize)>,
    {
        {
            let mut cache = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            loop {
                if let Some(hit) = cache.touch_and_get(key) {
                    cache.hits = cache.hits.saturating_add(1);
                    if let (Some(id), Some(arc)) = (arc_id, wasm_arc) {
                        cache.record_arc(id, arc, key);
                    }
                    return Ok((hit, false));
                }
                if cache.in_flight.contains(&key) {
                    cache = self
                        .in_flight_cv
                        .wait(cache)
                        .unwrap_or_else(PoisonError::into_inner);
                    continue;
                }
                cache.in_flight.insert(key);
                break;
            }
        }

        let mut guard = InFlightGuard {
            cache: self,
            key,
            active: true,
        };
        let (compiled, header, a64_native, est_bytes) = load_fn()?;

        let evicted = {
            let mut cache = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            cache.misses = cache.misses.saturating_add(1);
            let evicted = cache.insert(key, compiled.clone(), header, a64_native, est_bytes);
            cache.in_flight.remove(&key);
            guard.active = false;
            if let (Some(id), Some(arc)) = (arc_id, wasm_arc) {
                cache.record_arc(id, arc, key);
            }
            evicted
        };
        self.in_flight_cv.notify_all();
        // Drop evicted modules outside the mutex so native unwind deregistration never blocks
        // concurrent cache lookups on other vCPUs.
        drop(evicted);
        Ok(((compiled, header, a64_native), true))
    }

    #[cfg(test)]
    fn insert_sized_for_test(
        &self,
        key: ModuleCacheKey,
        module: Module,
        header: TargetHeader,
        bytes: usize,
    ) {
        let evicted = {
            let mut cache = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            cache.insert(key, module, header, None, bytes)
        };
        drop(evicted);
    }

    #[cfg(test)]
    fn lookup_for_test(&self, key: ModuleCacheKey) -> Option<Module> {
        let mut cache = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((m, _, _)) = cache.touch_and_get(key) {
            cache.hits = cache.hits.saturating_add(1);
            Some(m)
        } else {
            cache.misses = cache.misses.saturating_add(1);
            None
        }
    }
}

#[cfg(test)]
#[path = "module_cache_tests.rs"]
#[allow(clippy::panic)]
mod tests;

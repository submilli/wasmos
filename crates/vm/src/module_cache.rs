//! Host-level LRU compiled-module cache with a byte budget (`docs/arch.md` §3.4; M1-07).
//!
//! Entries are keyed by `(content_sha256, engine_config_hash)` so compiled native modules are
//! shared across every [`crate::Os`] on a [`crate::Host`] while remaining strictly isolated across
//! differing engine configurations and bounded by `max_bytes`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use sha2::{Digest, Sha256};
use wasmos_abi::TargetHeader;
use wasmtime::{Engine, Module};

use crate::disk_store::DiskModuleCache;
use crate::fault::{VmResult, classify_compile_error};
use crate::loader::{extract_target_header, validate_v2_module};
use crate::rv64;

/// Default in-memory compiled-module cache budget per [`crate::Host`] (1 GiB).
///
/// Sized so self-hosted build toolchains (`clang-21` ~160 MiB + `lld` ~86 MiB +
/// `cmake` ~42 MiB + `rustc`) stay resident without thrashing on every spawn.
pub const DEFAULT_MODULE_CACHE_BYTES: usize = 1 << 30;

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
        Self::of(wasm_bytes, engine_config_hash, false)
    }

    /// The key of `wasm_bytes`; with `object`, of a RISC-V file compiled as what a dynamic
    /// linker maps (`rv64::compile_object`), which is other code than the same file compiled
    /// as an executable.
    fn of(wasm_bytes: &[u8], engine_config_hash: [u8; 32], object: bool) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(wasm_bytes);
        rv64::mix_cache_key(&mut hasher, wasm_bytes);
        if object {
            hasher.update(b"\0object\0");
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
    bytes: usize,
    last_used_seq: u64,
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
    ) -> Option<(Module, TargetHeader)> {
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

    fn touch_and_get(&mut self, key: ModuleCacheKey) -> Option<(Module, TargetHeader)> {
        let old_seq = self.entries.get(&key)?.last_used_seq;
        self.lru.remove(&old_seq);
        let new_seq = self.alloc_seq();
        let entry = self.entries.get_mut(&key)?;
        entry.last_used_seq = new_seq;
        let out = (entry.module.clone(), entry.header);
        self.lru.insert(new_seq, key);
        Some(out)
    }

    fn insert(
        &mut self,
        key: ModuleCacheKey,
        module: Module,
        header: TargetHeader,
        bytes: usize,
    ) {
        if let Some(prev) = self.entries.remove(&key) {
            self.lru.remove(&prev.last_used_seq);
            self.used_bytes = self.used_bytes.saturating_sub(prev.bytes);
        }
        if bytes > self.max_bytes {
            return;
        }
        while self.used_bytes.saturating_add(bytes) > self.max_bytes {
            let Some((_, victim_key)) = self.lru.pop_first() else {
                break;
            };
            if let Some(victim) = self.entries.remove(&victim_key) {
                self.used_bytes = self.used_bytes.saturating_sub(victim.bytes);
                self.evictions = self.evictions.saturating_add(1);
            }
        }
        let seq = self.alloc_seq();
        self.entries.insert(
            key,
            CacheEntry {
                module,
                header,
                bytes,
                last_used_seq: seq,
            },
        );
        self.lru.insert(seq, key);
        self.used_bytes = self.used_bytes.saturating_add(bytes);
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
}

impl ModuleCache {
    #[must_use]
    pub(crate) fn new(max_bytes: usize) -> Self {
        Self {
            inner: Mutex::new(ModuleCacheInner::new(max_bytes)),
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
        engine: &Engine,
        engine_config_hash: [u8; 32],
        disk_cache: Option<&DiskModuleCache>,
        wasm_bytes: &[u8],
    ) -> VmResult<(Module, TargetHeader)> {
        self.compile_or_get_inner(engine, engine_config_hash, disk_cache, wasm_bytes, None, false)
    }

    /// [`Self::compile_or_get`] for a `linux/riscv64` shared object or dynamic linker: one
    /// entry per file, whichever programs map it (`docs/abi.md` §16.10).
    pub(crate) fn compile_or_get_object(
        &self,
        engine: &Engine,
        engine_config_hash: [u8; 32],
        disk_cache: Option<&DiskModuleCache>,
        elf: &[u8],
    ) -> VmResult<Module> {
        let found = self.compile_or_get_inner(engine, engine_config_hash, disk_cache, elf, None, true);
        found.map(|(module, _)| module)
    }

    /// Zero-hash fast-path variant of [`Self::compile_or_get`] for shared `Arc<[u8]>` binaries.
    ///
    /// Warm hits resolve directly by live `Arc` identity without re-hashing `wasm_bytes`.
    pub(crate) fn compile_or_get_arc(
        &self,
        engine: &Engine,
        engine_config_hash: [u8; 32],
        disk_cache: Option<&DiskModuleCache>,
        wasm_bytes: &Arc<[u8]>,
    ) -> VmResult<(Module, TargetHeader)> {
        self.compile_or_get_inner(
            engine,
            engine_config_hash,
            disk_cache,
            wasm_bytes.as_ref(),
            Some(wasm_bytes),
            false,
        )
    }

    fn compile_or_get_inner(
        &self,
        engine: &Engine,
        engine_config_hash: [u8; 32],
        disk_cache: Option<&DiskModuleCache>,
        wasm_bytes: &[u8],
        wasm_arc: Option<&Arc<[u8]>>,
        object: bool,
    ) -> VmResult<(Module, TargetHeader)> {
        let arc_id = wasm_arc.map(|arc| arc_cache_id(arc, engine_config_hash));
        if let (Some(id), Some(arc)) = (arc_id, wasm_arc) {
            let mut cache = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(hit) = cache.lookup_arc(id, arc) {
                cache.hits = cache.hits.saturating_add(1);
                return Ok(hit);
            }
        }

        let key = ModuleCacheKey::of(wasm_bytes, engine_config_hash, object);
        {
            let mut cache = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(hit) = cache.touch_and_get(key) {
                cache.hits = cache.hits.saturating_add(1);
                if let (Some(id), Some(arc)) = (arc_id, wasm_arc) {
                    cache.record_arc(id, arc, key);
                }
                return Ok(hit);
            }
        }

        // A RISC-V executable is translated to a module with a fixed header (`rv64`).
        let riscv = rv64::is_image(wasm_bytes);
        let header = match riscv {
            true => rv64::TARGET_HEADER,
            false => extract_target_header(wasm_bytes)?,
        };
        let compiled = if let Some(loaded) =
            disk_cache.and_then(|dc| dc.load(engine, key.content_sha256))
        {
            validate_v2_module(wasm_bytes, &loaded)?;
            loaded
        } else {
            let fresh = match riscv {
                true if object => rv64::compile_object(engine, wasm_bytes)?,
                true => rv64::compile(engine, wasm_bytes)?,
                false => Module::new(engine, wasm_bytes).map_err(classify_compile_error)?,
            };
            validate_v2_module(wasm_bytes, &fresh)?;
            if let Some(dc) = disk_cache {
                dc.record_miss();
                dc.store(key.content_sha256, &fresh);
            }
            fresh
        };
        let est_bytes = estimate_module_bytes(&compiled, wasm_bytes.len());

        let mut cache = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        cache.misses = cache.misses.saturating_add(1);
        if let Some(existing) = cache.touch_and_get(key) {
            if let (Some(id), Some(arc)) = (arc_id, wasm_arc) {
                cache.record_arc(id, arc, key);
            }
            return Ok(existing);
        }
        cache.insert(key, compiled.clone(), header, est_bytes);
        if let (Some(id), Some(arc)) = (arc_id, wasm_arc) {
            cache.record_arc(id, arc, key);
        }
        Ok((compiled, header))
    }

    #[cfg(test)]
    fn insert_sized_for_test(
        &self,
        key: ModuleCacheKey,
        module: Module,
        header: TargetHeader,
        bytes: usize,
    ) {
        let mut cache = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        cache.insert(key, module, header, bytes);
    }

    #[cfg(test)]
    fn lookup_for_test(&self, key: ModuleCacheKey) -> Option<Module> {
        let mut cache = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((m, _)) = cache.touch_and_get(key) {
            cache.hits = cache.hits.saturating_add(1);
            Some(m)
        } else {
            cache.misses = cache.misses.saturating_add(1);
            None
        }
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::*;
    use wasmtime::Config;

    const TEST_HDR: TargetHeader = TargetHeader {
        major: 2,
        minor: 0,
        profile: 0,
        flags: 0,
    };

    fn test_engine_and_module() -> (Engine, Module) {
        let mut cfg = Config::new();
        cfg.wasm_memory64(true);
        let engine = Engine::new(&cfg).unwrap_or_else(|e| panic!("engine: {e}"));
        // Minimal valid Wasm module (magic + version only).
        let module = Module::new(&engine, b"\0asm\x01\0\0\0")
            .unwrap_or_else(|e| panic!("module: {e}"));
        (engine, module)
    }

    #[test]
    fn lru_evicts_least_recently_used_entry_within_byte_budget() {
        let (_engine, module) = test_engine_and_module();
        let cfg_hash = [0x11_u8; 32];
        let k_a = ModuleCacheKey::new(b"mod-a", cfg_hash);
        let k_b = ModuleCacheKey::new(b"mod-b", cfg_hash);
        let k_c = ModuleCacheKey::new(b"mod-c", cfg_hash);

        let cache = ModuleCache::new(100);
        cache.insert_sized_for_test(k_a, module.clone(), TEST_HDR, 50);
        cache.insert_sized_for_test(k_b, module.clone(), TEST_HDR, 50);
        assert_eq!(cache.stats().entries, 2);
        assert_eq!(cache.stats().used_bytes, 100);
        assert_eq!(cache.stats().evictions, 0);

        // Promote `k_a` so `k_b` becomes the least recently used entry.
        assert!(cache.lookup_for_test(k_a).is_some());
        cache.insert_sized_for_test(k_c, module, TEST_HDR, 50);

        let st = cache.stats();
        assert_eq!(st.entries, 2);
        assert_eq!(st.used_bytes, 100);
        assert_eq!(st.evictions, 1);
        assert!(cache.lookup_for_test(k_a).is_some(), "MRU entry must stay cached");
        assert!(cache.lookup_for_test(k_c).is_some(), "new entry must be cached");
        assert!(cache.lookup_for_test(k_b).is_none(), "LRU entry must be evicted");
    }

    #[test]
    fn oversized_entry_is_skipped_without_evicting_existing_entries() {
        let (_engine, module) = test_engine_and_module();
        let cfg_hash = [0x22_u8; 32];
        let k_small = ModuleCacheKey::new(b"small", cfg_hash);
        let k_huge = ModuleCacheKey::new(b"huge", cfg_hash);

        let cache = ModuleCache::new(64);
        cache.insert_sized_for_test(k_small, module.clone(), TEST_HDR, 32);
        cache.insert_sized_for_test(k_huge, module, TEST_HDR, 128);

        let st = cache.stats();
        assert_eq!(st.entries, 1);
        assert_eq!(st.used_bytes, 32);
        assert_eq!(st.evictions, 0);
        assert!(cache.lookup_for_test(k_small).is_some());
        assert!(cache.lookup_for_test(k_huge).is_none());
    }

    #[test]
    fn keys_isolate_distinct_engine_configurations() {
        let (_engine, module) = test_engine_and_module();
        let k1 = ModuleCacheKey::new(b"same-bytes", [0x01_u8; 32]);
        let k2 = ModuleCacheKey::new(b"same-bytes", [0x02_u8; 32]);

        let cache = ModuleCache::new(1024);
        cache.insert_sized_for_test(k1, module, TEST_HDR, 64);

        assert!(cache.lookup_for_test(k1).is_some());
        assert!(
            cache.lookup_for_test(k2).is_none(),
            "different engine_config_hash must not hit cached entry"
        );
    }

    #[test]
    fn arc_fast_path_hits_without_rehashing_and_prunes_dropped_arcs() {
        let (_engine, module) = test_engine_and_module();
        let cfg_hash = [0x33_u8; 32];
        let shared: Arc<[u8]> = Arc::from(b"arc-wasm-image".as_slice());
        let key = ModuleCacheKey::new(&shared, cfg_hash);
        let arc_id = arc_cache_id(&shared, cfg_hash);

        let cache = ModuleCache::new(1024);
        {
            let mut inner = cache.inner.lock().unwrap_or_else(PoisonError::into_inner);
            inner.insert(key, module, TEST_HDR, 64);
            inner.record_arc(arc_id, &shared, key);
            assert!(inner.lookup_arc(arc_id, &shared).is_some());
        }

        // Different Arc with same bytes does not match `shared`'s pointer slot, and dropping
        // `shared` invalidates its weak reference so stale pointers can never alias.
        let other: Arc<[u8]> = Arc::from(b"arc-wasm-image".as_slice());
        drop(shared);
        {
            let mut inner = cache.inner.lock().unwrap_or_else(PoisonError::into_inner);
            assert!(
                inner.lookup_arc(arc_id, &other).is_none(),
                "dropped Arc weak entry must not match a distinct Arc"
            );
            assert!(
                !inner.arc_index.contains_key(&arc_id),
                "stale weak entry must be pruned on mismatch"
            );
        }
    }
}

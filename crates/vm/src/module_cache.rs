//! Host-level LRU compiled-module cache with a byte budget (`docs/arch.md` §3.4; M1-07).
//!
//! Entries are keyed by `(content_sha256, engine_config_hash)` so compiled native modules are
//! shared across every [`crate::Os`] on a [`crate::Host`] while remaining strictly isolated across
//! differing engine configurations and bounded by `max_bytes`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use sha2::{Digest, Sha256};
use wasmos_abi::TargetHeader;
use wasmtime::{Engine, Module};

use crate::fault::{VmResult, classify_compile_error};
use crate::loader::{extract_target_header, validate_v2_module};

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
    #[must_use]
    pub(crate) fn new(wasm_bytes: &[u8], engine_config_hash: [u8; 32]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(wasm_bytes);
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

struct ModuleCacheInner {
    entries: BTreeMap<ModuleCacheKey, CacheEntry>,
    lru: BTreeMap<u64, ModuleCacheKey>,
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
            next_seq: 0,
            used_bytes: 0,
            max_bytes,
            hits: 0,
            misses: 0,
            evictions: 0,
        }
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

    /// Returns a cached `(Module, TargetHeader)` or compiles, validates, and caches `wasm_bytes`.
    ///
    /// Compilation runs outside the cache lock so concurrent OSes do not block cache lookups.
    pub(crate) fn compile_or_get(
        &self,
        engine: &Engine,
        engine_config_hash: [u8; 32],
        wasm_bytes: &[u8],
    ) -> VmResult<(Module, TargetHeader)> {
        let key = ModuleCacheKey::new(wasm_bytes, engine_config_hash);
        {
            let mut cache = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(hit) = cache.touch_and_get(key) {
                cache.hits = cache.hits.saturating_add(1);
                return Ok(hit);
            }
        }

        let header = extract_target_header(wasm_bytes)?;
        let compiled = Module::new(engine, wasm_bytes).map_err(classify_compile_error)?;
        validate_v2_module(wasm_bytes, &compiled)?;
        let est_bytes = estimate_module_bytes(&compiled, wasm_bytes.len());

        let mut cache = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        cache.misses = cache.misses.saturating_add(1);
        if let Some(existing) = cache.touch_and_get(key) {
            return Ok(existing);
        }
        cache.insert(key, compiled.clone(), header, est_bytes);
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
}

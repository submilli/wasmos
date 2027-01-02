#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

use wasmos_wasm_engine::Config;

use super::*;

const TEST_HDR: TargetHeader = TargetHeader {
    major: 2,
    minor: 0,
    profile: 0,
    flags: 0,
};

impl ModuleCache {
    fn insert_sized_for_test(&self, key: ModuleCacheKey, module: Module, header: TargetHeader, bytes: usize) {
        let evicted = {
            let mut cache = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            cache.insert(key, module, header, None, bytes)
        };
        drop(evicted);
    }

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

fn test_engine_and_module() -> (Engine, Module) {
    let engine = Engine::new(&Config::default()).unwrap_or_else(|e| panic!("engine: {e}"));
    // Minimal valid Wasm module (magic + version only).
    let module = Module::new(&engine, b"\0asm\x01\0\0\0").unwrap_or_else(|e| panic!("module: {e}"));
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
    assert!(
        cache.lookup_for_test(k_a).is_some(),
        "MRU entry must stay cached"
    );
    assert!(
        cache.lookup_for_test(k_c).is_some(),
        "new entry must be cached"
    );
    assert!(
        cache.lookup_for_test(k_b).is_none(),
        "LRU entry must be evicted"
    );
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
        let evicted = inner.insert(key, module, TEST_HDR, None, 64);
        assert!(evicted.is_empty());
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

#[test]
fn concurrent_misses_on_same_key_coalesce_to_single_load() {
    let (_engine, module) = test_engine_and_module();
    let cache = Arc::new(ModuleCache::new(1024 * 1024));
    let key = ModuleCacheKey::new(b"shared-heavy-tool", [0x44_u8; 32]);
    let barrier = Arc::new(Barrier::new(4));
    let loads = Arc::new(AtomicUsize::new(0));

    let mut handles = Vec::new();
    for _ in 0..4 {
        let cache = Arc::clone(&cache);
        let barrier = Arc::clone(&barrier);
        let loads = Arc::clone(&loads);
        let module = module.clone();
        handles.push(thread::spawn(move || {
            barrier.wait();
            cache.load_or_coalesce(key, None, None, || {
                loads.fetch_add(1, Ordering::SeqCst);
                thread::sleep(Duration::from_millis(40));
                Ok((module.clone(), TEST_HDR, None, 64))
            })
        }));
    }

    for h in handles {
        let res = h.join().unwrap_or_else(|_| panic!("worker panicked"));
        assert!(res.is_ok(), "coalesced load failed: {:?}", res.err());
    }
    assert_eq!(
        loads.load(Ordering::SeqCst),
        1,
        "concurrent misses on the same key must coalesce into a single load"
    );
    let st = cache.stats();
    assert_eq!(st.misses, 1);
    assert_eq!(st.hits, 3);
}

#[test]
fn failed_in_flight_load_releases_waiters_without_deadlock() {
    let (_engine, module) = test_engine_and_module();
    let cache = Arc::new(ModuleCache::new(1024 * 1024));
    let key = ModuleCacheKey::new(b"flaky-tool", [0x55_u8; 32]);
    let barrier = Arc::new(Barrier::new(2));
    let calls = Arc::new(AtomicUsize::new(0));

    let c1 = Arc::clone(&cache);
    let b1 = Arc::clone(&barrier);
    let n1 = Arc::clone(&calls);
    let m1 = module.clone();
    let h1 = thread::spawn(move || {
        b1.wait();
        c1.load_or_coalesce(key, None, None, || {
            let attempt = n1.fetch_add(1, Ordering::SeqCst);
            thread::sleep(Duration::from_millis(30));
            if attempt == 0 {
                Err(crate::fault::VmError::Guest(
                    crate::error::GuestFault::enoexec("simulated load error"),
                ))
            } else {
                Ok((m1.clone(), TEST_HDR, None, 64))
            }
        })
    });

    let c2 = Arc::clone(&cache);
    let b2 = Arc::clone(&barrier);
    let n2 = Arc::clone(&calls);
    let h2 = thread::spawn(move || {
        b2.wait();
        c2.load_or_coalesce(key, None, None, || {
            let attempt = n2.fetch_add(1, Ordering::SeqCst);
            thread::sleep(Duration::from_millis(30));
            if attempt == 0 {
                Err(crate::fault::VmError::Guest(
                    crate::error::GuestFault::enoexec("simulated load error"),
                ))
            } else {
                Ok((module.clone(), TEST_HDR, None, 64))
            }
        })
    });

    let r1 = h1.join().unwrap_or_else(|_| panic!("h1 panicked"));
    let r2 = h2.join().unwrap_or_else(|_| panic!("h2 panicked"));
    assert_eq!(
        usize::from(r1.is_ok()) + usize::from(r2.is_ok()),
        1,
        "first caller fails and releases waiter, second caller succeeds"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

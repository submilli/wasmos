//! Bounded LRU cache of unpacked [`BaseImage`] + [`OciRuntimeConfig`] entries on [`DaemonState`]
//! (`Request::PrepareImage` / `Request::ReleaseImage` and `RootfsSpec::Image` reuse).
//!
//! OCI entries resolve mutable tags to their `manifest_digest` *before* lookup, key by content
//! digest and [`UNPACKED_CACHE_FORMAT_VERSION`], bound both entry count and memory bytes, and
//! coalesce concurrent cold fills per key so duplicate loads never happen in parallel.

#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::UNIX_EPOCH;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use wasmos_kernel::vfs::BaseImage;
use wasmos_oci::{ImageStore, OciRuntimeConfig, UNPACKED_CACHE_FORMAT_VERSION};

use crate::error::{DaemonError, ErrorCode};
use crate::protocol::{PreparedImageInfo, PullPolicy, RootfsSpec, SeedFile};
use crate::rootfs::resolve_image_alias;

/// Maximum number of unpacked images retained in memory by one daemon process.
pub const MAX_PREPARED_IMAGES: usize = 16;

/// Default total memory cap for unpacked images retained in memory by one daemon process (2 GiB).
pub const DEFAULT_MAX_PREPARED_BYTES: u64 = 2 << 30;

/// Unpacked immutable base image and OCI runtime defaults cached in memory.
#[derive(Clone, Debug)]
pub struct CachedImage {
    pub key: String,
    pub reference: Option<String>,
    pub base_image: BaseImage,
    pub oci_cfg: OciRuntimeConfig,
    pub estimated_bytes: u64,
}

impl CachedImage {
    #[must_use]
    pub fn new(
        key: String,
        reference: Option<String>,
        base_image: BaseImage,
        oci_cfg: OciRuntimeConfig,
    ) -> Self {
        let estimated_bytes = base_image.estimated_bytes();
        Self {
            key,
            reference,
            base_image,
            oci_cfg,
            estimated_bytes,
        }
    }

    #[must_use]
    pub fn info(&self) -> PreparedImageInfo {
        PreparedImageInfo {
            key: self.key.clone(),
            reference: self.reference.clone(),
            entrypoint: self.oci_cfg.entrypoint.clone(),
            cmd: self.oci_cfg.cmd.clone(),
            env: self.oci_cfg.env.clone(),
            working_dir: self.oci_cfg.working_dir.clone(),
        }
    }
}

enum InFlightOutcome {
    Running,
    Done(Arc<CachedImage>),
    Failed,
}

struct InFlightSlot {
    state: Mutex<InFlightOutcome>,
    ready: Condvar,
}

impl InFlightSlot {
    fn new() -> Self {
        Self {
            state: Mutex::new(InFlightOutcome::Running),
            ready: Condvar::new(),
        }
    }

    fn finish(&self, result: Option<Arc<CachedImage>>) {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        *st = match result {
            Some(img) => InFlightOutcome::Done(img),
            None => InFlightOutcome::Failed,
        };
        self.ready.notify_all();
    }

    fn wait(&self) -> Option<Arc<CachedImage>> {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            match &*st {
                InFlightOutcome::Running => {
                    st = self
                        .ready
                        .wait(st)
                        .unwrap_or_else(PoisonError::into_inner);
                }
                InFlightOutcome::Done(img) => return Some(Arc::clone(img)),
                InFlightOutcome::Failed => return None,
            }
        }
    }
}

struct CacheInner {
    entries: VecDeque<Arc<CachedImage>>,
    total_bytes: u64,
    max_entries: usize,
    max_bytes: u64,
    next_custom_id: u64,
    in_flight: HashMap<String, Arc<InFlightSlot>>,
}

/// Thread-safe bounded LRU cache of unpacked rootfs images with single-flight coalescing.
pub struct PreparedImageCache {
    inner: Mutex<CacheInner>,
    hits: AtomicUsize,
    misses: AtomicUsize,
}

impl Default for PreparedImageCache {
    fn default() -> Self {
        Self::new()
    }
}

struct InFlightGuard<'a> {
    cache: &'a PreparedImageCache,
    key: String,
    slot: Arc<InFlightSlot>,
    completed: bool,
}

impl<'a> InFlightGuard<'a> {
    fn finish(mut self, img: Arc<CachedImage>) -> Arc<CachedImage> {
        self.completed = true;
        {
            let mut guard = self
                .cache
                .inner
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.in_flight.remove(&self.key);
        }
        self.slot.finish(Some(Arc::clone(&img)));
        img
    }
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            {
                let mut guard = self
                    .cache
                    .inner
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                guard.in_flight.remove(&self.key);
            }
            self.slot.finish(None);
        }
    }
}

impl PreparedImageCache {
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(MAX_PREPARED_IMAGES, DEFAULT_MAX_PREPARED_BYTES)
    }

    #[must_use]
    pub fn with_limits(max_entries: usize, max_bytes: u64) -> Self {
        Self {
            inner: Mutex::new(CacheInner {
                entries: VecDeque::new(),
                total_bytes: 0,
                max_entries,
                max_bytes,
                next_custom_id: 1,
                in_flight: HashMap::new(),
            }),
            hits: AtomicUsize::new(0),
            misses: AtomicUsize::new(0),
        }
    }

    /// Looks up a cached image by `key`, promoting it to most-recently-used.
    pub fn get(&self, key: &str) -> Option<Arc<CachedImage>> {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = Self::get_locked(&mut guard, key)?;
        self.hits.fetch_add(1, Ordering::Relaxed);
        Some(entry)
    }

    fn get_locked(guard: &mut CacheInner, key: &str) -> Option<Arc<CachedImage>> {
        let pos = guard.entries.iter().position(|e| e.key == key)?;
        let entry = guard.entries.remove(pos)?;
        guard.entries.push_back(Arc::clone(&entry));
        Some(entry)
    }

    /// Inserts or refreshes `entry`, evicting oldest entries to stay within both
    /// `max_entries` and `max_bytes`. Entries larger than `max_bytes` are returned uncached.
    pub fn insert(&self, entry: CachedImage) -> Arc<CachedImage> {
        let arc = Arc::new(entry);
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        Self::insert_locked(&mut guard, Arc::clone(&arc));
        arc
    }

    fn insert_locked(guard: &mut CacheInner, arc: Arc<CachedImage>) {
        if let Some(pos) = guard.entries.iter().position(|e| e.key == arc.key) {
            if let Some(old) = guard.entries.remove(pos) {
                guard.total_bytes = guard.total_bytes.saturating_sub(old.estimated_bytes);
            }
        }
        if guard.max_entries == 0 || arc.estimated_bytes > guard.max_bytes {
            return;
        }
        while guard.entries.len() >= guard.max_entries
            || guard.total_bytes.saturating_add(arc.estimated_bytes) > guard.max_bytes
        {
            let Some(evicted) = guard.entries.pop_front() else {
                break;
            };
            guard.total_bytes = guard.total_bytes.saturating_sub(evicted.estimated_bytes);
        }
        guard.total_bytes = guard.total_bytes.saturating_add(arc.estimated_bytes);
        guard.entries.push_back(arc);
    }

    /// Returns a cached image for `key` or loads it once across concurrent callers.
    pub fn get_or_load<F>(&self, key: &str, load: F) -> Result<Arc<CachedImage>, DaemonError>
    where
        F: FnOnce() -> Result<CachedImage, DaemonError>,
    {
        loop {
            enum Action {
                Hit(Arc<CachedImage>),
                Wait(Arc<InFlightSlot>),
                Lead(Arc<InFlightSlot>),
            }
            let action = {
                let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(hit) = Self::get_locked(&mut guard, key) {
                    self.hits.fetch_add(1, Ordering::Relaxed);
                    Action::Hit(hit)
                } else if let Some(slot) = guard.in_flight.get(key) {
                    Action::Wait(Arc::clone(slot))
                } else {
                    let slot = Arc::new(InFlightSlot::new());
                    guard.in_flight.insert(key.to_string(), Arc::clone(&slot));
                    self.misses.fetch_add(1, Ordering::Relaxed);
                    Action::Lead(slot)
                }
            };

            match action {
                Action::Hit(hit) => return Ok(hit),
                Action::Wait(slot) => {
                    if let Some(img) = slot.wait() {
                        self.hits.fetch_add(1, Ordering::Relaxed);
                        return Ok(img);
                    }
                    // The leader failed; retry so this caller either hits or observes the error.
                }
                Action::Lead(slot) => {
                    let in_flight = InFlightGuard {
                        cache: self,
                        key: key.to_string(),
                        slot,
                        completed: false,
                    };
                    let entry = load()?;
                    let arc = self.insert(entry);
                    return Ok(in_flight.finish(arc));
                }
            }
        }
    }

    /// Allocates a monotonically increasing cache key for custom `Files`/`Empty` prepared images.
    pub fn next_custom_key(&self) -> String {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let id = guard.next_custom_id;
        guard.next_custom_id = guard.next_custom_id.saturating_add(1);
        format!("custom:{id}")
    }

    /// Removes a specific cached entry if present.
    pub fn remove(&self, key: &str) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(pos) = guard.entries.iter().position(|e| e.key == key) {
            if let Some(old) = guard.entries.remove(pos) {
                guard.total_bytes = guard.total_bytes.saturating_sub(old.estimated_bytes);
            }
            true
        } else {
            false
        }
    }

    /// Drops all cached images (called during daemon shutdown).
    pub fn clear(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.entries.clear();
        guard.total_bytes = 0;
    }

    /// Number of images currently retained in memory.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .len()
    }

    /// Whether the in-memory image cache is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Total estimated memory bytes retained across cached images.
    #[must_use]
    pub fn cached_bytes(&self) -> u64 {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .total_bytes
    }

    /// Cumulative `(hits, misses)` counters for this cache instance.
    #[must_use]
    pub fn stats(&self) -> (usize, usize) {
        (
            self.hits.load(Ordering::Relaxed),
            self.misses.load(Ordering::Relaxed),
        )
    }
}

/// Applies base64-encoded `files` and `(link_path, target)` `symlinks` onto `img`, creating
/// intermediate directories automatically.
pub fn apply_seed_entries(
    img: &mut BaseImage,
    files: &[SeedFile],
    symlinks: &[(String, String)],
) -> Result<(), DaemonError> {
    for f in files {
        let bytes = BASE64.decode(&f.data_base64).map_err(|e| {
            DaemonError::remote(
                ErrorCode::InvalidConfig,
                format!("invalid base64 for `{}`: {e}", f.guest_path),
            )
        })?;
        let mode = if f.mode == 0 { 0o755 } else { f.mode & 0o7777 };
        img.insert_file(&f.guest_path, mode, bytes);
    }
    for (link_path, target) in symlinks {
        img.insert_symlink(link_path, target);
    }
    Ok(())
}

fn archive_cache_key(path: &Path) -> Option<String> {
    let canon = fs::canonicalize(path).ok()?;
    let meta = fs::metadata(&canon).ok()?;
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos());
    Some(format!(
        "archive:v{UNPACKED_CACHE_FORMAT_VERSION}:{}:{}:{mtime_ns}",
        canon.display(),
        meta.len()
    ))
}

/// Resolves, optionally pulls, unpacks, and caches a [`RootfsSpec`] synchronously.
pub fn load_or_prepare_rootfs_blocking(
    cache: &PreparedImageCache,
    store_dir: &Path,
    rootfs: &RootfsSpec,
    insert_into_cache: bool,
) -> Result<Arc<CachedImage>, DaemonError> {
    match rootfs {
        RootfsSpec::Prepared { key } => cache.get(key).ok_or_else(|| {
            DaemonError::remote(
                ErrorCode::NotFound,
                format!("prepared image `{key}` not found (expired or released)"),
            )
        }),
        RootfsSpec::Empty => {
            let mut img = BaseImage::new();
            img.ensure_default_skeleton();
            let entry = CachedImage::new(
                cache.next_custom_key(),
                None,
                img,
                OciRuntimeConfig::default(),
            );
            Ok(if insert_into_cache {
                cache.insert(entry)
            } else {
                Arc::new(entry)
            })
        }
        RootfsSpec::Files { files, symlinks } => {
            let mut img = BaseImage::new();
            img.ensure_default_skeleton();
            apply_seed_entries(&mut img, files, symlinks)?;
            let entry = CachedImage::new(
                cache.next_custom_key(),
                None,
                img,
                OciRuntimeConfig::default(),
            );
            Ok(if insert_into_cache {
                cache.insert(entry)
            } else {
                Arc::new(entry)
            })
        }
        RootfsSpec::Image {
            reference,
            pull_policy,
        } => {
            let store = ImageStore::new(store_dir);
            let resolved = resolve_image_alias(&store, reference);
            let direct_path = Path::new(&resolved);
            if direct_path.is_file() {
                let key = archive_cache_key(direct_path).unwrap_or_else(|| {
                    format!("archive:v{UNPACKED_CACHE_FORMAT_VERSION}:{resolved}")
                });
                return cache.get_or_load(&key, || {
                    let (base_image, oci_cfg, _) = store
                        .load(&resolved)
                        .map_err(|e| DaemonError::remote(ErrorCode::ImageOrBoot, e))?;
                    Ok(CachedImage::new(
                        key.clone(),
                        Some(resolved.clone()),
                        base_image,
                        oci_cfg,
                    ))
                });
            }

            let should_pull = match pull_policy {
                PullPolicy::Always => true,
                PullPolicy::Never => false,
                PullPolicy::Missing => !store.has_reference(&resolved),
            };
            if should_pull {
                store
                    .pull(&resolved, &mut |_| {})
                    .map_err(|e| DaemonError::remote(ErrorCode::ImageOrBoot, e))?;
            }
            // Resolve mutable tag to its immutable manifest digest BEFORE lookup and load by
            // that exact digest so concurrent retagging cannot poison the cache entry.
            let digest = store
                .manifest_digest(&resolved)
                .map_err(|e| DaemonError::remote(ErrorCode::ImageOrBoot, e))?;
            let key = format!("oci:v{UNPACKED_CACHE_FORMAT_VERSION}:{digest}");
            cache.get_or_load(&key, || {
                let (base_image, oci_cfg, _, _) = store
                    .load_manifest_digest_with_report(&digest, &resolved)
                    .map_err(|e| DaemonError::remote(ErrorCode::ImageOrBoot, e))?;
                Ok(CachedImage::new(
                    key.clone(),
                    Some(resolved.clone()),
                    base_image,
                    oci_cfg,
                ))
            })
        }
    }
}

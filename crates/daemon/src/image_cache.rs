//! Bounded LRU cache of unpacked [`BaseImage`] + [`OciRuntimeConfig`] entries on [`DaemonState`]
//! (`Request::PrepareImage` / `Request::ReleaseImage` and `RootfsSpec::Image` reuse).

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::UNIX_EPOCH;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use wasmos_kernel::vfs::BaseImage;
use wasmos_oci::{ImageStore, OciRuntimeConfig};

use crate::error::{DaemonError, ErrorCode};
use crate::protocol::{PreparedImageInfo, PullPolicy, RootfsSpec, SeedFile};
use crate::rootfs::resolve_image_alias;

/// Maximum number of unpacked images retained in memory by one daemon process.
pub const MAX_PREPARED_IMAGES: usize = 16;

/// Unpacked immutable base image and OCI runtime defaults cached in memory.
#[derive(Clone, Debug)]
pub struct CachedImage {
    pub key: String,
    pub reference: Option<String>,
    pub base_image: BaseImage,
    pub oci_cfg: OciRuntimeConfig,
}

impl CachedImage {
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

struct CacheInner {
    entries: VecDeque<Arc<CachedImage>>,
    next_custom_id: u64,
}

/// Thread-safe bounded LRU cache of unpacked rootfs images.
pub struct PreparedImageCache {
    inner: Mutex<CacheInner>,
}

impl Default for PreparedImageCache {
    fn default() -> Self {
        Self::new()
    }
}

impl PreparedImageCache {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            inner: Mutex::new(CacheInner {
                entries: VecDeque::new(),
                next_custom_id: 1,
            }),
        }
    }

    /// Looks up a cached image by `key`, promoting it to most-recently-used.
    pub fn get(&self, key: &str) -> Option<Arc<CachedImage>> {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let pos = guard.entries.iter().position(|e| e.key == key)?;
        let entry = guard.entries.remove(pos)?;
        guard.entries.push_back(Arc::clone(&entry));
        Some(entry)
    }

    /// Inserts or refreshes `entry`, evicting the oldest entry if above [`MAX_PREPARED_IMAGES`].
    pub fn insert(&self, entry: CachedImage) -> Arc<CachedImage> {
        let arc = Arc::new(entry);
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(pos) = guard.entries.iter().position(|e| e.key == arc.key) {
            let _ = guard.entries.remove(pos);
        }
        while guard.entries.len() >= MAX_PREPARED_IMAGES {
            let _ = guard.entries.pop_front();
        }
        guard.entries.push_back(Arc::clone(&arc));
        arc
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
            let _ = guard.entries.remove(pos);
            true
        } else {
            false
        }
    }

    /// Drops all cached images (called during daemon shutdown).
    pub fn clear(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.entries.clear();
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
        "archive:{}:{}:{mtime_ns}",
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
            let entry = CachedImage {
                key: cache.next_custom_key(),
                reference: None,
                base_image: img,
                oci_cfg: OciRuntimeConfig::default(),
            };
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
            let entry = CachedImage {
                key: cache.next_custom_key(),
                reference: None,
                base_image: img,
                oci_cfg: OciRuntimeConfig::default(),
            };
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
            let key = if direct_path.is_file() {
                archive_cache_key(direct_path).unwrap_or_else(|| format!("archive:{resolved}"))
            } else {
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
                let digest = store
                    .manifest_digest(&resolved)
                    .map_err(|e| DaemonError::remote(ErrorCode::ImageOrBoot, e))?;
                format!("oci:{digest}")
            };

            if let Some(hit) = cache.get(&key) {
                return Ok(hit);
            }
            let (base_image, oci_cfg, _) = store
                .load(&resolved)
                .map_err(|e| DaemonError::remote(ErrorCode::ImageOrBoot, e))?;
            Ok(cache.insert(CachedImage {
                key,
                reference: Some(resolved),
                base_image,
                oci_cfg,
            }))
        }
    }
}

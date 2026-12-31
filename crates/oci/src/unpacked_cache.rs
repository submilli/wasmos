//! Bounded, content-addressed, cross-process on-disk cache for verified unpacked OCI images
//! (`<store>/unpacked/v1/<aa>/<key>.img`; `docs/arch.md` §13.6).
//!
//! Entries are keyed by format version, resolved manifest digest, image config digest, and
//! ordered layer descriptors (`unpacked_codec.rs`). Writes stage into `<store>/unpacked/tmp/`
//! and publish via `sync_all` + atomic `rename` behind a per-key [`BlobLock`], so concurrent
//! fills deduplicate unpacking and interrupted writes never expose partial files. Corrupt
//! entries are detected via header/payload CRC-32 and structural validation, removed, and
//! transparently refilled from verified OCI blobs.

#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use wasmos_kernel::vfs::BaseImage;

use crate::config::OciRuntimeConfig;
use crate::ingest::{BlobLock, Staged};
use crate::store::{ImageStore, LayerDesc};
use crate::unpacked_codec::{
    compute_cache_key, decode_from_file, encode_to_writer, DecodeError, UnpackedStats,
    UNPACKED_CACHE_FORMAT_VERSION,
};

const MTIME_REFRESH_INTERVAL: Duration = Duration::from_secs(60);
const STALE_TMP_AGE: Duration = Duration::from_secs(600);

/// Whether [`ImageStore::load_with_report`] unpacked OCI layers or reused a cached snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadSource {
    /// Decompressed and extracted layers from OCI blobs (or a direct archive file).
    Unpacked,
    /// Reused a verified on-disk unpacked snapshot without decompressing or extracting layers.
    UnpackedCacheHit,
}

/// Diagnostic details returned by [`ImageStore::load_with_report`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadReport {
    pub source: LoadSource,
    pub manifest_digest: Option<String>,
    pub cache_key: Option<String>,
    pub cache_bytes: Option<u64>,
}

/// Current size and entry count of a store's on-disk unpacked image cache.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UnpackedCacheStats {
    pub entries: usize,
    pub total_bytes: u64,
}

impl ImageStore {
    /// Directory containing cached unpacked OCI images (`<store>/unpacked`).
    #[must_use]
    pub fn unpacked_cache_dir(&self) -> PathBuf {
        self.root.join("unpacked")
    }

    /// Current entry count and total bytes stored across `<store>/unpacked/`.
    #[must_use]
    pub fn unpacked_cache_stats(&self) -> UnpackedCacheStats {
        let mut entries = Vec::new();
        let mut total_bytes = 0_u64;
        collect_cache_entries(
            &self.unpacked_cache_dir(),
            SystemTime::now(),
            false,
            &mut entries,
            &mut total_bytes,
        );
        UnpackedCacheStats {
            entries: entries.len(),
            total_bytes,
        }
    }

    /// Removes all cached unpacked images from `<store>/unpacked/`.
    pub fn clear_unpacked_cache(&self) -> Result<(), String> {
        let dir = self.unpacked_cache_dir();
        if !dir.exists() {
            return Ok(());
        }
        fs::remove_dir_all(&dir).map_err(|e| format!("clear unpacked cache {}: {e}", dir.display()))
    }

    pub(crate) fn unpacked_entry_path(&self, key_hex: &str) -> PathBuf {
        let bucket = key_hex.get(..2).unwrap_or("00");
        self.unpacked_cache_dir()
            .join(format!("v{UNPACKED_CACHE_FORMAT_VERSION}"))
            .join(bucket)
            .join(format!("{key_hex}.img"))
    }

    pub(crate) fn load_or_fill_unpacked<F>(
        &self,
        manifest_digest: &str,
        config_digest: &str,
        layers: &[LayerDesc],
        runtime_cfg: &OciRuntimeConfig,
        unpack_fn: F,
    ) -> Result<(BaseImage, LoadReport), String>
    where
        F: FnOnce() -> Result<(BaseImage, UnpackedStats), String>,
    {
        let (key_bytes, key_hex) = compute_cache_key(manifest_digest, config_digest, layers);
        if self.limits.max_unpacked_cache_bytes == 0 {
            let (base, _) = unpack_fn()?;
            return Ok((
                base,
                LoadReport {
                    source: LoadSource::Unpacked,
                    manifest_digest: Some(manifest_digest.to_string()),
                    cache_key: Some(key_hex),
                    cache_bytes: None,
                },
            ));
        }

        let cache_path = self.unpacked_entry_path(&key_hex);
        if let Some((base, file_len)) =
            self.try_read_unpacked(&cache_path, key_bytes, runtime_cfg)?
        {
            return Ok((
                base,
                LoadReport {
                    source: LoadSource::UnpackedCacheHit,
                    manifest_digest: Some(manifest_digest.to_string()),
                    cache_key: Some(key_hex),
                    cache_bytes: Some(file_len),
                },
            ));
        }

        // If the store root is read-only or cannot hold lock files, fall back cleanly to
        // unpacking without writing to disk.
        let lock = BlobLock::acquire(&self.root, &format!("unpacked-{key_hex}")).ok();

        if lock.is_some() {
            if let Some((base, file_len)) =
                self.try_read_unpacked(&cache_path, key_bytes, runtime_cfg)?
            {
                if let Some(l) = lock {
                    l.release_committed();
                }
                return Ok((
                    base,
                    LoadReport {
                        source: LoadSource::UnpackedCacheHit,
                        manifest_digest: Some(manifest_digest.to_string()),
                        cache_key: Some(key_hex),
                        cache_bytes: Some(file_len),
                    },
                ));
            }
            remove_corrupt_path(&cache_path);
        }

        let (base, stats) = unpack_fn()?;

        let cache_bytes = if lock.is_some() {
            self.try_write_unpacked(&cache_path, key_bytes, stats, &base, runtime_cfg)
        } else {
            None
        };
        if let Some(l) = lock {
            l.release_committed();
        }

        Ok((
            base,
            LoadReport {
                source: LoadSource::Unpacked,
                manifest_digest: Some(manifest_digest.to_string()),
                cache_key: Some(key_hex),
                cache_bytes,
            },
        ))
    }

    fn try_read_unpacked(
        &self,
        cache_path: &Path,
        key_bytes: [u8; 32],
        runtime_cfg: &OciRuntimeConfig,
    ) -> Result<Option<(BaseImage, u64)>, String> {
        let meta = match fs::symlink_metadata(cache_path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Ok(None),
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Ok(None);
        }
        let Ok(file) = File::open(cache_path) else {
            return Ok(None);
        };
        match decode_from_file(file, key_bytes, runtime_cfg, &self.limits) {
            Ok((base, len)) => {
                refresh_mtime_if_stale(cache_path);
                Ok(Some((base, len)))
            }
            Err(DecodeError::LimitExceeded(msg)) => Err(msg),
            Err(DecodeError::Corrupt) => Ok(None),
        }
    }

    fn try_write_unpacked(
        &self,
        cache_path: &Path,
        key_bytes: [u8; 32],
        stats: UnpackedStats,
        base: &BaseImage,
        runtime_cfg: &OciRuntimeConfig,
    ) -> Option<u64> {
        let tmp_dir = self.unpacked_cache_dir().join("tmp");
        let mut staged = Staged::create_unhashed_in(&tmp_dir).ok()?;
        let written = encode_to_writer(&mut staged, key_bytes, stats, base, runtime_cfg).ok()?;
        if written > self.limits.max_unpacked_cache_bytes {
            drop(staged);
            return None;
        }
        staged.commit_cache(cache_path).ok()?;
        self.prune_unpacked_if_over_budget(cache_path);
        Some(written)
    }

    fn prune_unpacked_if_over_budget(&self, keep_path: &Path) {
        let now = SystemTime::now();
        let mut entries = Vec::new();
        let mut total_bytes = 0_u64;
        collect_cache_entries(
            &self.unpacked_cache_dir(),
            now,
            true,
            &mut entries,
            &mut total_bytes,
        );
        if total_bytes <= self.limits.max_unpacked_cache_bytes {
            return;
        }
        let target_bytes = self
            .limits
            .max_unpacked_cache_bytes
            .saturating_mul(4)
            .checked_div(5)
            .unwrap_or(0);
        entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.2.cmp(&b.2)));
        for (_, size, path) in entries {
            if total_bytes <= target_bytes {
                break;
            }
            if path == keep_path {
                continue;
            }
            if fs::remove_file(&path).is_ok() {
                total_bytes = total_bytes.saturating_sub(size);
            }
        }
    }
}

fn remove_corrupt_path(path: &Path) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_dir() {
        let _ = fs::remove_dir_all(path);
    } else {
        let _ = fs::remove_file(path);
    }
}

fn collect_cache_entries(
    dir: &Path,
    now: SystemTime,
    reap_stale_tmp: bool,
    out: &mut Vec<(SystemTime, u64, PathBuf)>,
    total_bytes: &mut u64,
) {
    let Ok(read_dir) = fs::read_dir(dir) else {
        return;
    };
    let is_tmp_dir = dir.file_name().and_then(|n| n.to_str()) == Some("tmp");
    for entry in read_dir.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            if reap_stale_tmp {
                let _ = fs::remove_file(&path);
            }
            continue;
        }
        if meta.file_type().is_dir() {
            collect_cache_entries(&path, now, reap_stale_tmp, out, total_bytes);
            continue;
        }
        if !meta.file_type().is_file() {
            continue;
        }
        let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        if is_tmp_dir {
            if reap_stale_tmp
                && now
                    .duration_since(mtime)
                    .is_ok_and(|age| age >= STALE_TMP_AGE)
            {
                let _ = fs::remove_file(&path);
            }
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) == Some("img") {
            let size = meta.len();
            *total_bytes = total_bytes.saturating_add(size);
            out.push((mtime, size, path));
        }
    }
}

#[cfg(unix)]
fn refresh_mtime_if_stale(path: &Path) {
    let now = SystemTime::now();
    let is_stale = fs::metadata(path)
        .and_then(|m| m.modified())
        .is_ok_and(|mtime| {
            now.duration_since(mtime)
                .is_ok_and(|age| age >= MTIME_REFRESH_INTERVAL)
        });
    if is_stale {
        if let Ok(file) = fs::OpenOptions::new().write(true).open(path) {
            let _ = file.set_modified(now);
        }
    }
}

#[cfg(not(unix))]
fn refresh_mtime_if_stale(_path: &Path) {}

#[cfg(test)]
#[path = "unpacked_cache_tests.rs"]
mod tests;

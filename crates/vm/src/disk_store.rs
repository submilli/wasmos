//! The on-disk cache of compiled modules: the engine's artifacts, uncompressed
//! (`docs/wasm-engine.md` §5.4).
//!
//! Layout under `<cache_dir>`:
//! ```text
//! cwasm-v2/
//!   <module_version>-<engine_hash_hex16>/
//!     <sha256_hex[0..2]>/
//!       <sha256_hex>.cwasm   the module, as `Module::save_to` wrote it
//!       <sha256_hex>.sym     the symbols of a translated ELF file (`crate::symbols`)
//!       <sha256_hex>.a64     what its native code was built of (`crate::aarch64_report`)
//!     trampolines.bin        the engine's trampolines (`Engine::save_trampolines`)
//! ```
//!
//! A file is loaded by the engine (`Module::load`, `Engine::load_trampolines`), which runs
//! what it holds unchecked: the
//! directory is the host's own, made private to its user (`crate::disk_cache`), and a file
//! another build or another setting of the engine wrote is a miss, not an error.

#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use wasmos_wasm_engine::{Engine, Module};

use crate::aarch64_report::{self, A64NativeInfo};
use crate::disk_cache::prepare_disk_cache_dir;
use crate::error::KernelBug;
use crate::symbols::ModuleSymbols;

/// The directory of this format of the cache, under the cache directory. `cwasm-v1` held
/// modules Wasmtime compiled, which nothing loads any more. What is in it is run unchecked,
/// so whoever vouches for the cache directory vouches for this tree (the daemon does, at
/// start-up).
pub const CACHE_FORMAT_SUBDIR: &str = "cwasm-v2";
const MTIME_REFRESH_INTERVAL: Duration = Duration::from_secs(60);
const STALE_TMP_AGE: Duration = Duration::from_secs(600);

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn sanitize_namespace_component(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Thread-safe, uncompressed `.cwasm` disk cache backed by atomic publish and mtime-LRU eviction.
pub(crate) struct DiskModuleCache {
    root_dir: PathBuf,
    namespace_dir: PathBuf,
    max_bytes: u64,
    hits: AtomicUsize,
    misses: AtomicUsize,
    tmp_seq: AtomicU64,
    /// How many trampolines the file of them holds, as far as this cache knows.
    trampolines: AtomicUsize,
}

impl DiskModuleCache {
    pub(crate) fn new(
        cache_dir: &Path,
        module_version: &str,
        engine_config_hash: [u8; 32],
        max_bytes: u64,
    ) -> Result<Self, KernelBug> {
        prepare_disk_cache_dir(cache_dir)?;
        let root_dir = cache_dir.join(CACHE_FORMAT_SUBDIR);
        prepare_disk_cache_dir(&root_dir)?;
        let hash_prefix = hex_encode(engine_config_hash.get(..8).unwrap_or(&engine_config_hash));
        let namespace = format!("{}-{hash_prefix}", sanitize_namespace_component(module_version));
        let namespace_dir = root_dir.join(namespace);
        prepare_disk_cache_dir(&namespace_dir)?;
        let cache = Self {
            root_dir,
            namespace_dir,
            max_bytes,
            hits: AtomicUsize::new(0),
            misses: AtomicUsize::new(0),
            tmp_seq: AtomicU64::new(0),
            trampolines: AtomicUsize::new(0),
        };
        cache.prune_if_over_budget(Path::new(""));
        Ok(cache)
    }

    #[must_use]
    pub(crate) fn entry_path(&self, content_sha256: [u8; 32]) -> PathBuf {
        let hex = hex_encode(&content_sha256);
        let bucket = hex.get(..2).unwrap_or("00");
        self.namespace_dir.join(bucket).join(format!("{hex}.cwasm"))
    }

    /// Attempts a zero-copy `mmap` load of an existing `.cwasm` artifact for `content_sha256`.
    ///
    /// Removes corrupted or incompatible cache files automatically and returns `None` on miss.
    /// The module stored for `content_sha256`, if there is one this engine wrote. With
    /// `symbols`, the module's symbols are stored beside it and come with it
    /// ([`ModuleSymbols`]); a module stored without them is not a hit.
    ///
    /// The engine runs a stored module as it runs code it compiled: the directory is the
    /// user's own and private to them (`prepare_disk_cache_dir`), which is what makes a file
    /// in it one this kernel wrote.
    pub(crate) fn load(&self, engine: &Engine, content_sha256: [u8; 32], symbols: bool) -> Option<Module> {
        let path = self.entry_path(content_sha256);
        if !path.is_file() {
            return None;
        }
        let kept = match symbols {
            true => fs::read(symbols_path(&path)).ok().and_then(|bytes| ModuleSymbols::decode(&bytes)).map(Some),
            false => Some(None),
        };
        match (Module::load(engine, &path), kept) {
            (Ok(Some(module)), Some(kept)) => {
                if let Some(kept) = kept {
                    kept.attach(&module);
                }
                self.hits.fetch_add(1, Ordering::Relaxed);
                refresh_mtime_if_stale(&path);
                Some(module)
            }
            _ => {
                remove_entry(&path);
                None
            }
        }
    }

    /// Loads the cached AArch64 native-code report sidecar for `content_sha256`, if present.
    #[must_use]
    pub(crate) fn load_a64_native(&self, content_sha256: [u8; 32]) -> Option<A64NativeInfo> {
        aarch64_report::load_sidecar(&self.entry_path(content_sha256))
            .map(|info| info.with_current_host_reason(crate::aarch64::a64_host_reason()))
    }

    /// Stores the AArch64 native-code report sidecar alongside `content_sha256`'s `.cwasm`.
    pub(crate) fn store_a64_native(&self, content_sha256: [u8; 32], info: &A64NativeInfo) {
        let seq = self.tmp_seq.fetch_add(1, Ordering::Relaxed);
        aarch64_report::store_sidecar(&self.entry_path(content_sha256), info, seq);
    }

    /// Gives the engine the trampolines an earlier start stored, so that this one compiles
    /// none of them: the ones of the syscalls' types are asked for before anything runs.
    /// A file that is not there or cannot be read leaves the engine to compile its own,
    /// and the next [`Self::store_trampolines`] writes it anew.
    pub(crate) fn load_trampolines(&self, engine: &Engine) {
        if matches!(engine.load_trampolines(&self.trampolines_path()), Ok(true)) {
            self.trampolines.store(engine.trampolines(), Ordering::Relaxed);
        }
    }

    /// Stores the engine's trampolines if it has others than the file holds. Cheap to call
    /// when it has not, which is nearly always.
    pub(crate) fn store_trampolines(&self, engine: &Engine) {
        let count = engine.trampolines();
        if self.trampolines.swap(count, Ordering::Relaxed) == count {
            return;
        }
        let mut bytes = Vec::new();
        if engine.save_trampolines(&mut bytes).is_err() {
            return;
        }
        let seq = self.tmp_seq.fetch_add(1, Ordering::Relaxed);
        let tmp = self.namespace_dir.join(format!(".trampolines.tmp.{}.{seq}", std::process::id()));
        if fs::write(&tmp, &bytes).is_err() || !publish(&tmp, &self.trampolines_path()) {
            let _ = fs::remove_file(&tmp);
        }
    }

    fn trampolines_path(&self) -> PathBuf {
        self.namespace_dir.join("trampolines.bin")
    }

    pub(crate) fn record_miss(&self) {
        self.misses.fetch_add(1, Ordering::Relaxed);
    }

    /// Serializes `module` uncompressed and atomically publishes it under `content_sha256`,
    /// pruning oldest `.cwasm` entries across the cache's root if total size exceeds `max_bytes`.
    /// Stores `module` for `content_sha256`, and beside it the symbols of a translated
    /// module. Nothing is stored of a module larger than the whole cache may be.
    pub(crate) fn store(&self, content_sha256: [u8; 32], module: &Module) {
        if u64::try_from(module.code_len()).unwrap_or(u64::MAX) > self.max_bytes {
            return;
        }
        let symbols = ModuleSymbols::of(module).and_then(ModuleSymbols::encode);

        let final_path = self.entry_path(content_sha256);
        let Some(parent) = final_path.parent() else {
            return;
        };
        if prepare_disk_cache_dir(parent).is_err() {
            return;
        }

        let seq = self.tmp_seq.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(
            ".{}.tmp.{}.{seq}",
            hex_encode(content_sha256.get(..8).unwrap_or(&content_sha256)),
            std::process::id()
        );
        let tmp_path = parent.join(&tmp_name);
        // The symbols first: a module is a hit only with them.
        if let Some(symbols) = symbols {
            let tmp_symbols = parent.join(format!("{tmp_name}.sym"));
            if fs::write(&tmp_symbols, &symbols).is_err() || !publish(&tmp_symbols, &symbols_path(&final_path)) {
                return;
            }
        }
        if module.save_to(&tmp_path).is_err() {
            let _ = fs::remove_file(&tmp_path);
            return;
        }
        if publish(&tmp_path, &final_path) {
            self.prune_if_over_budget(&final_path);
        }
    }

    #[must_use]
    pub(crate) fn stats(&self) -> (usize, usize) {
        (
            self.hits.load(Ordering::Relaxed),
            self.misses.load(Ordering::Relaxed),
        )
    }

    fn prune_if_over_budget(&self, keep_path: &Path) {
        let now = SystemTime::now();
        let mut entries: Vec<(SystemTime, u64, PathBuf)> = Vec::new();
        let mut total_bytes = 0_u64;
        collect_cwasm_files(&self.root_dir, now, &mut entries, &mut total_bytes);
        if total_bytes <= self.max_bytes {
            return;
        }
        // Evict oldest `.cwasm` entries down to 80% of the soft limit.
        let target_bytes = self.max_bytes.saturating_mul(4) / 5;
        entries.sort_by_key(|(mtime, _, _)| *mtime);
        for (_, size, path) in entries {
            if total_bytes <= target_bytes {
                break;
            }
            if path == keep_path {
                continue;
            }
            if fs::remove_file(&path).is_ok() {
                remove_entry(&path);
                total_bytes = total_bytes.saturating_sub(size);
            }
        }
    }
}

/// Where the symbols of the module stored at `cwasm_path` are.
fn symbols_path(cwasm_path: &Path) -> PathBuf {
    cwasm_path.with_extension("sym")
}

/// Removes a stored module and what is stored beside it.
fn remove_entry(cwasm_path: &Path) {
    let _ = fs::remove_file(cwasm_path);
    let _ = fs::remove_file(symbols_path(cwasm_path));
    aarch64_report::remove_sidecar(cwasm_path);
}

/// Makes the finished file `tmp` the file at `to`, readable by its owner only. A module that
/// is mapped from the old file keeps it: the new one is another file under the same name.
fn publish(tmp: &Path, to: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(tmp, fs::Permissions::from_mode(0o600));
    }
    let moved = fs::rename(tmp, to).is_ok();
    if !moved {
        let _ = fs::remove_file(tmp);
    }
    moved
}

fn collect_cwasm_files(
    dir: &Path,
    now: SystemTime,
    out: &mut Vec<(SystemTime, u64, PathBuf)>,
    total_bytes: &mut u64,
) {
    let Ok(read_dir) = fs::read_dir(dir) else {
        return;
    };
    for entry in read_dir.flatten() {
        let path = entry.path();
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.is_dir() {
            collect_cwasm_files(&path, now, out, total_bytes);
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        let extension = path.extension().and_then(|e| e.to_str());
        if extension == Some("sym") {
            // Stored beside a module, and removed with it.
            *total_bytes = total_bytes.saturating_add(meta.len());
        } else if extension == Some("cwasm") {
            let sz = meta.len();
            *total_bytes = total_bytes.saturating_add(sz);
            out.push((mtime, sz, path));
        } else if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.contains(".tmp."))
            && now.duration_since(mtime).is_ok_and(|age| age >= STALE_TMP_AGE)
        {
            let _ = fs::remove_file(&path);
        }
    }
}

#[cfg(unix)]
fn refresh_mtime_if_stale(path: &Path) {
    let now = SystemTime::now();
    let is_stale = fs::metadata(path)
        .and_then(|m| m.modified())
        .is_ok_and(|mtime| now.duration_since(mtime).is_ok_and(|age| age >= MTIME_REFRESH_INTERVAL));
    if is_stale {
        if let Ok(file) = fs::OpenOptions::new().write(true).open(path) {
            let _ = file.set_modified(now);
        }
    }
}

#[cfg(not(unix))]
fn refresh_mtime_if_stale(_path: &Path) {}

#[cfg(test)]
#[allow(clippy::panic)]
#[path = "disk_store_tests.rs"]
mod tests;

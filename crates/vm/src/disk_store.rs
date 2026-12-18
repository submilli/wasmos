//! Uncompressed, zero-copy `mmap`-backed `.cwasm` on-disk module cache store.
//!
//! Layout under `<cache_dir>`:
//! ```text
//! cwasm-v1/
//!   <module_version>-<engine_hash_hex16>/
//!     <sha256_hex[0..2]>/
//!       <sha256_hex>.cwasm
//! ```
//!
//! Eliminates zstd compression/decompression and double SHA-256 hashing on cold-process hits,
//! while keeping `wasmos-vm` `#![forbid(unsafe_code)]` by delegating `Module::deserialize_file`
//! to the minimal audited `wasmos-cwasm` crate.

#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use wasmtime::{Engine, Module};

use crate::aarch64_report::{self, A64NativeInfo};
use crate::disk_cache::prepare_disk_cache_dir;
use crate::error::KernelBug;

const CACHE_FORMAT_SUBDIR: &str = "cwasm-v1";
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
    pub(crate) fn load(&self, engine: &Engine, content_sha256: [u8; 32]) -> Option<Module> {
        let path = self.entry_path(content_sha256);
        if !path.is_file() {
            return None;
        }
        match wasmos_cwasm::deserialize_trusted_cwasm_file(engine, &path) {
            Ok(module) => {
                self.hits.fetch_add(1, Ordering::Relaxed);
                refresh_mtime_if_stale(&path);
                Some(module)
            }
            Err(_) => {
                let _ = fs::remove_file(&path);
                aarch64_report::remove_sidecar(&path);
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

    pub(crate) fn record_miss(&self) {
        self.misses.fetch_add(1, Ordering::Relaxed);
    }

    /// Serializes `module` uncompressed and atomically publishes it under `content_sha256`,
    /// pruning oldest `.cwasm` entries across `cwasm-v1/` if total size exceeds `max_bytes`.
    pub(crate) fn store(&self, content_sha256: [u8; 32], module: &Module) {
        let Ok(bytes) = module.serialize() else {
            return;
        };
        let bytes_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if bytes_len > self.max_bytes {
            return;
        }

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
        let tmp_path = parent.join(tmp_name);
        if fs::write(&tmp_path, &bytes).is_err() {
            let _ = fs::remove_file(&tmp_path);
            return;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
        }

        if fs::rename(&tmp_path, &final_path).is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        self.prune_if_over_budget(&final_path);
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
                aarch64_report::remove_sidecar(&path);
                total_bytes = total_bytes.saturating_sub(size);
            }
        }
    }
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
        let is_cwasm = path.extension().and_then(|e| e.to_str()) == Some("cwasm");
        if is_cwasm {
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
mod tests {
    use wasmos_abi::{
        DEFAULT_TASK_SIZE, TARGET_ABI_MAJOR, TARGET_ABI_MINOR, TARGET_SECTION_NAME, TargetHeader,
    };

    use super::*;
    use crate::disk_cache::DEFAULT_DISK_CACHE_SOFT_LIMIT_BYTES;
    use crate::host::Host;
    use crate::module_cache::DEFAULT_MODULE_CACHE_BYTES;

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

    fn minimal_v2_wasm64(tag: u8) -> Vec<u8> {
        let mut out = b"\0asm\x01\0\0\0".to_vec();
        push_section(&mut out, 1, &[1, 0x60, 0, 0]);
        let mut imp = vec![1, 8];
        imp.extend_from_slice(b"submilli");
        imp.push(6);
        imp.extend_from_slice(b"memory");
        imp.extend_from_slice(&[0x02, 0x04, 4]);
        push_section(&mut out, 2, &imp);
        push_section(&mut out, 3, &[1, 0]);
        push_section(
            &mut out,
            6,
            &[
                2, 0x7e, 1, 0x42, 0x80, 0x80, 0x0c, 0x0b, 0x7e, 1, 0x42, 0x80, 0x80, 0x04, 0x0b,
            ],
        );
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
        // Unique body per `tag`: i32.const <tag>; drop; end
        push_section(&mut out, 10, &[1, 5, 0, 0x41, tag & 0x3f, 0x1a, 0x0b]);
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
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "wasmos-cwasm-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let cache = root.join("wasmos").join("cache");
        (root, cache)
    }

    fn find_cwasm_files(dir: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut total = 0_u64;
        collect_cwasm_files(dir, SystemTime::now(), &mut out, &mut total);
        out.into_iter().map(|(_, _, p)| p).collect()
    }

    #[test]
    fn cwasm_disk_cache_is_uncompressed_elf_and_keys_by_version_abi_and_task_size() {
        let wasm = minimal_v2_wasm64(1);
        let (root, cache_dir) = temp_submilli_cache_dir("ver");
        let base_ver = "wasmos-0.2.5-abi-2.0-wt49";
        let bumped_wasmos_ver = "wasmos-0.2.6-abi-2.0-wt49";
        let bumped_abi_ver = "wasmos-0.2.5-abi-2.1-wt49";

        // 1. Cold compile writes an uncompressed ELF `.cwasm` inside owner-only cache dir.
        let h1 = Host::build_for_test(
            Some(&cache_dir),
            DEFAULT_MODULE_CACHE_BYTES,
            DEFAULT_TASK_SIZE,
            base_ver,
            DEFAULT_DISK_CACHE_SOFT_LIMIT_BYTES,
        )
        .unwrap_or_else(|e| panic!("cold host: {e:?}"));
        assert!(h1.compile(&wasm).is_ok());
        assert_eq!(h1.cache_stats(), Some((0, 1)));
        drop(h1);

        let files = find_cwasm_files(&cache_dir);
        assert_eq!(files.len(), 1, "expected 1 .cwasm file on disk");
        let raw = files
            .first()
            .and_then(|p| fs::read(p).ok())
            .unwrap_or_default();
        assert_eq!(
            raw.get(..4),
            Some(b"\x7fELF".as_slice()),
            ".cwasm artifact must be uncompressed ELF for zero-copy mmap"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(&cache_dir)
                .unwrap_or_else(|e| panic!("dir meta: {e}"))
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
            if let Some(f) = files.first() {
                let file_mode = fs::metadata(f)
                    .unwrap_or_else(|e| panic!("file meta: {e}"))
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(file_mode, 0o600);
            }
        }

        // 2. Fresh Host with same version & task_size hits via mmap.
        let h2 = Host::build_for_test(
            Some(&cache_dir),
            DEFAULT_MODULE_CACHE_BYTES,
            DEFAULT_TASK_SIZE,
            base_ver,
            DEFAULT_DISK_CACHE_SOFT_LIMIT_BYTES,
        )
        .unwrap_or_else(|e| panic!("warm host: {e:?}"));
        assert!(h2.compile(&wasm).is_ok());
        assert_eq!(h2.cache_stats(), Some((1, 0)));
        drop(h2);

        // 3. Bumped wasmos version, bumped ABI version, and different TASK_SIZE all miss.
        for (ver, ts, label) in [
            (bumped_wasmos_ver, DEFAULT_TASK_SIZE, "bumped wasmos"),
            (bumped_abi_ver, DEFAULT_TASK_SIZE, "bumped abi"),
            (base_ver, 4 << 20, "different task_size"),
        ] {
            let h = Host::build_for_test(
                Some(&cache_dir),
                DEFAULT_MODULE_CACHE_BYTES,
                ts,
                ver,
                DEFAULT_DISK_CACHE_SOFT_LIMIT_BYTES,
            )
            .unwrap_or_else(|e| panic!("{label}: {e:?}"));
            assert!(h.compile(&wasm).is_ok());
            assert_eq!(h.cache_stats(), Some((0, 1)), "{label} must miss disk cache");
        }

        // 4. Original key still hits.
        let h_final = Host::build_for_test(
            Some(&cache_dir),
            DEFAULT_MODULE_CACHE_BYTES,
            DEFAULT_TASK_SIZE,
            base_ver,
            DEFAULT_DISK_CACHE_SOFT_LIMIT_BYTES,
        )
        .unwrap_or_else(|e| panic!("recheck host: {e:?}"));
        assert!(h_final.compile(&wasm).is_ok());
        assert_eq!(h_final.cache_stats(), Some((1, 0)));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn cwasm_disk_cache_recovers_from_corruption_and_prunes_over_budget() {
        let wasm_a = minimal_v2_wasm64(10);
        let wasm_b = minimal_v2_wasm64(20);
        let (root, cache_dir) = temp_submilli_cache_dir("recover");
        let ver = "wasmos-0.2.5-abi-2.0-wt49";

        let h1 = Host::build_for_test(
            Some(&cache_dir),
            DEFAULT_MODULE_CACHE_BYTES,
            DEFAULT_TASK_SIZE,
            ver,
            DEFAULT_DISK_CACHE_SOFT_LIMIT_BYTES,
        )
        .unwrap_or_else(|e| panic!("h1: {e:?}"));
        assert!(h1.compile(&wasm_a).is_ok());
        drop(h1);

        let files = find_cwasm_files(&cache_dir);
        let first_file = files
            .first()
            .cloned()
            .unwrap_or_else(|| panic!("expected cached .cwasm file"));
        let one_size = fs::metadata(&first_file)
            .unwrap_or_else(|e| panic!("meta: {e}"))
            .len();

        // Corrupt the cached file; a fresh Host must recover cleanly and rewrite a valid artifact.
        assert!(fs::write(&first_file, b"corrupted-not-an-elf").is_ok());
        let h2 = Host::build_for_test(
            Some(&cache_dir),
            DEFAULT_MODULE_CACHE_BYTES,
            DEFAULT_TASK_SIZE,
            ver,
            DEFAULT_DISK_CACHE_SOFT_LIMIT_BYTES,
        )
        .unwrap_or_else(|e| panic!("h2: {e:?}"));
        assert!(h2.compile(&wasm_a).is_ok());
        assert_eq!(h2.cache_stats(), Some((0, 1)), "corrupted entry must recompile");
        drop(h2);

        let h3 = Host::build_for_test(
            Some(&cache_dir),
            DEFAULT_MODULE_CACHE_BYTES,
            DEFAULT_TASK_SIZE,
            ver,
            DEFAULT_DISK_CACHE_SOFT_LIMIT_BYTES,
        )
        .unwrap_or_else(|e| panic!("h3: {e:?}"));
        assert!(h3.compile(&wasm_a).is_ok());
        assert_eq!(h3.cache_stats(), Some((1, 0)), "rewritten entry must hit");
        drop(h3);

        // With a tight soft limit fitting only one artifact, writing `wasm_b` prunes `wasm_a`.
        let tight_limit = one_size.saturating_add(one_size / 2);
        let h4 = Host::build_for_test(
            Some(&cache_dir),
            DEFAULT_MODULE_CACHE_BYTES,
            DEFAULT_TASK_SIZE,
            ver,
            tight_limit,
        )
        .unwrap_or_else(|e| panic!("h4: {e:?}"));
        assert!(h4.compile(&wasm_b).is_ok());
        drop(h4);

        let remaining = find_cwasm_files(&cache_dir);
        assert_eq!(
            remaining.len(),
            1,
            "tight disk budget must prune oldest .cwasm entry, remaining: {remaining:?}"
        );

        let _ = fs::remove_dir_all(&root);
    }
}

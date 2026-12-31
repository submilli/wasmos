//! Compatibility key computation/verification and Node.js CLI restore planning
//! (`docs/arch.md` §13.8).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use wasmos_abi::{TARGET_ABI_MAJOR, TARGET_ABI_MINOR};
use wasmos_kernel::dylink::{
    PreloadedDsoCache, has_dylink_section, parent_dir_of, parse_dylink0, shared_library_candidates,
};
use wasmos_kernel::vfs::{BaseImage, normalize_lexical};

use super::codec::sha256_bytes;
use super::{
    NODE_GUEST_ARCH, RuntimeCompatKey, RuntimeKind, RuntimeRestoreMode, RuntimeRestoreStatus,
    RuntimeSnapshotConfig, RuntimeSnapshotError,
};
use crate::dylink::read_file_off_lock;
use crate::error::KernelError;
use crate::loader::extract_target_header;
use crate::os::Os;

type ArcHashId = (usize, usize);
type ArcHashEntry = (Weak<[u8]>, [u8; 32]);

/// Zero-hash cache mapping live `Arc<[u8]>` pointer identities to their SHA-256 digests so
/// repeated OS starts against a resident `BaseImage` verify 180+ MiB runtime binaries in O(1).
#[derive(Default)]
pub(crate) struct ArcSha256Cache {
    entries: Mutex<BTreeMap<ArcHashId, ArcHashEntry>>,
}

impl ArcSha256Cache {
    pub(crate) fn sha256(&self, bytes: &Arc<[u8]>) -> [u8; 32] {
        let id = (Arc::as_ptr(bytes).cast::<u8>().addr(), bytes.len());
        {
            let mut guard = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some((weak, digest)) = guard.get(&id) {
                if weak.upgrade().is_some_and(|live| Arc::ptr_eq(&live, bytes)) {
                    return *digest;
                }
                guard.remove(&id);
            }
        }
        let digest = sha256_bytes(bytes.as_ref());
        let mut guard = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.len() > 256 {
            guard.retain(|_, (weak, _)| weak.strong_count() > 0);
        }
        guard.insert(id, (Arc::downgrade(bytes), digest));
        digest
    }
}

/// Applies `cfg` to `os` during `Os::load_main` after resolving the main executable.
pub(crate) async fn apply_runtime_snapshot(
    os: &mut Os,
    pid: i32,
    resolved_exe: &str,
    resolved_bytes: &Arc<[u8]>,
    resolved_argv: &mut Vec<String>,
    env: &[String],
    cfg: RuntimeSnapshotConfig,
) -> Result<(), KernelError> {
    let key = cfg.snapshot.key();
    if let Err(reason) = verify_compat_at_boot(os, pid, key, resolved_exe, resolved_bytes).await {
        return match cfg.mode {
            RuntimeRestoreMode::Strict => Err(KernelError::invalid_config(
                RuntimeSnapshotError::Incompatible(reason).to_string(),
            )),
            RuntimeRestoreMode::FallbackToCold => {
                os.note_runtime_restore(RuntimeRestoreStatus::RejectedFallback { reason });
                Ok(())
            }
        };
    }

    match plan_node_restore(key, resolved_exe, resolved_argv, env) {
        NodeRestorePlan::Inject {
            blob_guest_path,
            argv,
        } => {
            os.kernel_mut().vfs.seed_readonly_file(
                blob_guest_path,
                0o444,
                cfg.snapshot.payload_arc(),
            );
            *resolved_argv = argv;
            os.note_runtime_restore(RuntimeRestoreStatus::Restored {
                kind: key.runtime_kind,
                payload_bytes: cfg.snapshot.payload_len(),
            });
        }
        NodeRestorePlan::Bypass { reason } => {
            os.note_runtime_restore(RuntimeRestoreStatus::Bypassed { reason });
        }
    }
    Ok(())
}

/// Reserved read-only guest path where WasmOS injects a verified runtime snapshot blob.
pub const NODE_SNAPSHOT_GUEST_PATH: &str = "/.wasmos/runtime-snapshot.blob";

/// Result of inspecting a guest invocation to decide whether to inject a Node.js snapshot blob.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeRestorePlan {
    /// Inject the snapshot blob at `blob_guest_path` and launch with `argv`.
    Inject {
        blob_guest_path: &'static str,
        argv: Vec<String>,
    },
    /// Leave `argv` and VFS untouched and run via the normal startup path.
    Bypass { reason: &'static str },
}

/// Computes the builder input digest for [`super::NodeSnapshotOptions`].
#[must_use]
pub(crate) fn compute_builder_sha256(without_code_cache: bool, builder_script: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"wasmos-node-builder-v1\0");
    hasher.update([u8::from(without_code_cache)]);
    hasher.update(u64::try_from(builder_script.len()).unwrap_or(u64::MAX).to_le_bytes());
    hasher.update(builder_script);
    let mut out = [0_u8; 32];
    out.copy_from_slice(&hasher.finalize());
    out
}

/// Computes a [`RuntimeCompatKey`] for a Node.js executable and its transitive `DT_NEEDED`
/// shared libraries inside `base`.
pub fn compute_node_compat_key(
    base: &BaseImage,
    exe_path: &str,
    runtime_version: String,
    builder_sha256: [u8; 32],
) -> Result<RuntimeCompatKey, RuntimeSnapshotError> {
    let norm_exe = normalize_lexical(exe_path);
    let exe_bytes = base.read_file(&norm_exe).ok_or_else(|| {
        RuntimeSnapshotError::Incompatible(format!(
            "runtime executable `{norm_exe}` not found in base image"
        ))
    })?;
    let header = extract_target_header(exe_bytes).map_err(|e| {
        RuntimeSnapshotError::Incompatible(format!(
            "runtime executable `{norm_exe}` is not a valid ABI v2 binary: {e}"
        ))
    })?;
    if header.major != TARGET_ABI_MAJOR || header.minor != TARGET_ABI_MINOR {
        return Err(RuntimeSnapshotError::Incompatible(format!(
            "runtime executable `{norm_exe}` ABI {}.{} does not match runtime ABI {TARGET_ABI_MAJOR}.{TARGET_ABI_MINOR}",
            header.major, header.minor
        )));
    }
    let exe_sha256 = sha256_bytes(exe_bytes);
    let dso_hashes = collect_base_dso_hashes(base, &norm_exe, exe_bytes)?;
    Ok(RuntimeCompatKey {
        runtime_kind: RuntimeKind::NodeV8StartupSnapshot,
        abi_major: header.major,
        abi_minor: header.minor,
        exe_path: norm_exe,
        exe_sha256,
        dso_hashes,
        guest_arch: NODE_GUEST_ARCH.to_string(),
        runtime_version,
        builder_sha256,
    })
}

/// Walks transitive `DT_NEEDED` libraries of `exe_path` inside `base` and hashes each library.
fn collect_base_dso_hashes(
    base: &BaseImage,
    exe_path: &str,
    exe_bytes: &[u8],
) -> Result<Vec<(String, [u8; 32])>, RuntimeSnapshotError> {
    if !has_dylink_section(exe_bytes) {
        return Ok(Vec::new());
    }
    let root_dylink = parse_dylink0(exe_bytes).map_err(|e| {
        RuntimeSnapshotError::Incompatible(format!(
            "invalid dylink.0 metadata in `{exe_path}`: {e:?}"
        ))
    })?;
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut hashes: BTreeMap<String, [u8; 32]> = BTreeMap::new();
    let mut queue: VecDeque<(String, Vec<String>, Vec<String>)> = VecDeque::new();
    queue.push_back((parent_dir_of(exe_path), root_dylink.rpaths, root_dylink.needed));

    while let Some((origin_dir, rpaths, needed)) = queue.pop_front() {
        for dep in needed {
            let candidates =
                shared_library_candidates("/", &origin_dir, &rpaths, "", &dep).map_err(|e| {
                    RuntimeSnapshotError::Incompatible(format!(
                        "failed to resolve shared library `{dep}`: {e}"
                    ))
                })?;
            let found = candidates.into_iter().find_map(|(_, raw)| {
                let norm = normalize_lexical(&raw);
                let bytes = base.read_file(&norm)?;
                bytes.starts_with(b"\0asm").then_some((norm, bytes))
            });
            let Some((dep_path, dep_bytes)) = found else {
                return Err(RuntimeSnapshotError::Incompatible(format!(
                    "required shared library `{dep}` not found in base image"
                )));
            };
            if !visited.insert(dep_path.clone()) {
                continue;
            }
            hashes.insert(dep_path.clone(), sha256_bytes(dep_bytes));
            if has_dylink_section(dep_bytes) {
                if let Ok(meta) = parse_dylink0(dep_bytes) {
                    queue.push_back((parent_dir_of(&dep_path), meta.rpaths, meta.needed));
                }
            }
        }
    }
    Ok(hashes.into_iter().collect())
}

/// Checks `key` against static ABI/architecture constants and `base`.
pub fn verify_compat_against_base(key: &RuntimeCompatKey, base: &BaseImage) -> Result<(), String> {
    verify_static_key(key)?;
    let exe_bytes = base.read_file(&key.exe_path).ok_or_else(|| {
        format!(
            "runtime executable `{}` is absent from the OS root filesystem",
            key.exe_path
        )
    })?;
    let actual_exe = sha256_bytes(exe_bytes);
    if actual_exe != key.exe_sha256 {
        return Err(format!(
            "executable `{}` SHA-256 mismatch (snapshot does not match this runtime binary)",
            key.exe_path
        ));
    }
    for (dso_path, expected_hash) in &key.dso_hashes {
        let dso_bytes = base.read_file(dso_path).ok_or_else(|| {
            format!("required shared library `{dso_path}` is absent from the OS root filesystem")
        })?;
        if sha256_bytes(dso_bytes) != *expected_hash {
            return Err(format!(
                "shared library `{dso_path}` SHA-256 mismatch (snapshot does not match this runtime)"
            ));
        }
    }
    Ok(())
}

/// Checks `key` against the live OS VFS (including bind mounts) and the resolved executable bytes,
/// using `Host`'s zero-hash `Arc<[u8]>` SHA-256 cache on warm runs.
pub(crate) async fn verify_compat_at_boot(
    os: &Os,
    pid: i32,
    key: &RuntimeCompatKey,
    resolved_exe: &str,
    resolved_bytes: &Arc<[u8]>,
) -> Result<(), String> {
    verify_static_key(key)?;
    let norm_resolved = normalize_lexical(resolved_exe);
    let exe_bytes = if norm_resolved == key.exe_path {
        Arc::clone(resolved_bytes)
    } else {
        read_vfs_bytes(os, pid, &key.exe_path).await.ok_or_else(|| {
            format!(
                "runtime executable `{}` is absent from the OS filesystem",
                key.exe_path
            )
        })?
    };
    let actual_exe = os.host.content_sha256_arc(&exe_bytes);
    if actual_exe != key.exe_sha256 {
        return Err(format!(
            "executable `{}` SHA-256 mismatch (snapshot does not match this runtime binary)",
            key.exe_path
        ));
    }
    for (dso_path, expected_hash) in &key.dso_hashes {
        let dso_bytes = read_vfs_bytes(os, pid, dso_path).await.ok_or_else(|| {
            format!("required shared library `{dso_path}` is absent from the OS filesystem")
        })?;
        if os.host.content_sha256_arc(&dso_bytes) != *expected_hash {
            return Err(format!(
                "shared library `{dso_path}` SHA-256 mismatch (snapshot does not match this runtime)"
            ));
        }
    }
    Ok(())
}

async fn read_vfs_bytes(os: &Os, pid: i32, path: &str) -> Option<Arc<[u8]>> {
    let empty = PreloadedDsoCache::new();
    match read_file_off_lock(os, pid, "/", path, &empty).await {
        Ok(Ok((_, bytes))) => Some(bytes),
        _ => None,
    }
}

fn verify_static_key(key: &RuntimeCompatKey) -> Result<(), String> {
    if key.abi_major != TARGET_ABI_MAJOR || key.abi_minor != TARGET_ABI_MINOR {
        return Err(format!(
            "snapshot ABI {}.{} does not match WasmOS ABI {TARGET_ABI_MAJOR}.{TARGET_ABI_MINOR}",
            key.abi_major, key.abi_minor
        ));
    }
    if key.guest_arch != NODE_GUEST_ARCH {
        return Err(format!(
            "snapshot guest architecture `{}` does not match `{NODE_GUEST_ARCH}`",
            key.guest_arch
        ));
    }
    Ok(())
}

/// Decides whether to inject `--snapshot-blob` for a Node.js invocation.
///
/// Inspects only leading Node CLI flags (stopping at `--`, `-`, or the first positional script
/// argument) and `NODE_OPTIONS` in `env`. Invocations that run another executable, already carry
/// snapshot flags, or exit before V8 initialization (`--version`, `--help`, `--v8-options`,
/// `--completion-bash`) bypass injection and run on the normal startup path.
#[must_use]
pub fn plan_node_restore(
    key: &RuntimeCompatKey,
    resolved_exe: &str,
    argv: &[String],
    env: &[String],
) -> NodeRestorePlan {
    if normalize_lexical(resolved_exe) != key.exe_path {
        return NodeRestorePlan::Bypass {
            reason: "different_executable",
        };
    }
    if env_has_snapshot_option(env) {
        return NodeRestorePlan::Bypass {
            reason: "user_node_options_snapshot",
        };
    }

    let mut idx = 1_usize;
    let mut has_eval_or_print = false;
    let mut has_no_v8_flag = false;
    while let Some(arg) = argv.get(idx) {
        if arg == "--" || arg == "-" || !arg.starts_with('-') {
            break;
        }
        if is_snapshot_flag(arg) {
            return NodeRestorePlan::Bypass {
                reason: "user_snapshot_flag",
            };
        }
        if is_no_v8_flag(arg) {
            has_no_v8_flag = true;
        }
        if matches!(arg.as_str(), "-e" | "--eval" | "-p" | "--print")
            || arg.starts_with("--eval=")
            || arg.starts_with("--print=")
        {
            has_eval_or_print = true;
        }
        if flag_takes_separate_value(arg) {
            idx = idx.saturating_add(2);
        } else {
            idx = idx.saturating_add(1);
        }
    }

    if has_no_v8_flag && !has_eval_or_print {
        return NodeRestorePlan::Bypass {
            reason: "no_v8_init_flag",
        };
    }

    let mut next_argv = Vec::with_capacity(argv.len().saturating_add(1));
    if let Some(first) = argv.first() {
        next_argv.push(first.clone());
    } else {
        next_argv.push(key.exe_path.clone());
    }
    next_argv.push(format!("--snapshot-blob={NODE_SNAPSHOT_GUEST_PATH}"));
    if let Some(rest) = argv.get(1..) {
        next_argv.extend_from_slice(rest);
    }
    NodeRestorePlan::Inject {
        blob_guest_path: NODE_SNAPSHOT_GUEST_PATH,
        argv: next_argv,
    }
}

fn is_snapshot_flag(arg: &str) -> bool {
    matches!(
        arg,
        "--snapshot-blob" | "--build-snapshot" | "--build-snapshot-config"
    ) || arg.starts_with("--snapshot-blob=")
        || arg.starts_with("--build-snapshot-config=")
}

fn is_no_v8_flag(arg: &str) -> bool {
    matches!(
        arg,
        "-v" | "--version" | "-h" | "--help" | "--v8-options" | "--completion-bash"
    )
}

/// Leading Node.js flags that consume the next argv token as their argument when not using `=`.
fn flag_takes_separate_value(arg: &str) -> bool {
    matches!(
        arg,
        "-e" | "--eval"
            | "-p"
            | "--print"
            | "-r"
            | "--require"
            | "--import"
            | "--loader"
            | "--experimental-loader"
            | "-C"
            | "--conditions"
            | "--input-type"
            | "--env-file"
            | "--env-file-if-exists"
            | "--redirect-warnings"
            | "--diagnostic-dir"
            | "--cpu-prof-dir"
            | "--cpu-prof-name"
            | "--cpu-prof-interval"
            | "--heap-prof-dir"
            | "--heap-prof-name"
            | "--heap-prof-interval"
            | "--heapsnapshot-signal"
            | "--report-dir"
            | "--report-directory"
            | "--report-filename"
            | "--report-signal"
            | "--title"
            | "--v8-pool-size"
            | "--max-http-header-size"
            | "--dns-result-order"
            | "--unhandled-rejections"
            | "--disable-warning"
            | "--watch-path"
            | "--watch-kill-signal"
            | "--test-name-pattern"
            | "--test-reporter"
            | "--test-reporter-destination"
            | "--test-shard"
            | "--config-file"
            | "--experimental-config-file"
    )
}

fn env_has_snapshot_option(env: &[String]) -> bool {
    env.iter().any(|entry| {
        entry.strip_prefix("NODE_OPTIONS=").is_some_and(|val| {
            val.split_whitespace().any(is_snapshot_flag)
        })
    })
}

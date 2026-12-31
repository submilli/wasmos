//! Rootfs resolution (`Empty`, `Image`, `Files`, `Prepared`) and bind-mount validation against
//! the daemon's trusted compilation cache directory (`docs/arch.md` §3.4, §12.5, §16).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use wasmos_kernel::vfs::BaseImage;
use wasmos_oci::ImageStore;
use wasmos_vm::Mount;

use crate::error::{DaemonError, ErrorCode};
use crate::image_cache::{
    PreparedImageCache, apply_seed_entries, load_or_prepare_rootfs_blocking,
};
use crate::protocol::{CreateSpec, MountSpec};

const DEFAULT_BASE_IMAGE: &str = "ghcr.io/wasmos-pkgs/wasmos:v2";
const DEFAULT_PYTHON_IMAGE: &str = "ghcr.io/wasmos-pkgs/wasmos-python:v2-3.13";

/// Prepared rootfs, command line, environment, working directory, and validated mounts.
pub(crate) struct PreparedRootfs {
    pub(crate) base_image: BaseImage,
    pub(crate) argv: Vec<String>,
    pub(crate) env: Vec<String>,
    pub(crate) cwd: String,
    pub(crate) mounts: Vec<Mount>,
}

pub(crate) fn resolve_image_alias(store: &ImageStore, requested: &str) -> String {
    if Path::new(requested).is_file() || store.has_reference(requested) {
        return requested.to_string();
    }
    if let Some(tag) = requested.strip_prefix("wasmos-python:") {
        return format!("ghcr.io/wasmos-pkgs/wasmos-python:{tag}");
    }
    if let Some(tag) = requested.strip_prefix("wasmos:") {
        return format!("ghcr.io/wasmos-pkgs/wasmos:{tag}");
    }
    match requested {
        "wasmos" | "wasmos-base" | "wasmos-base:latest" | "wasmos/base" | "base" => {
            DEFAULT_BASE_IMAGE.to_string()
        }
        "wasmos-python" => DEFAULT_PYTHON_IMAGE.to_string(),
        other => other.to_string(),
    }
}

fn merge_env(base_env: &[String], overrides: &[String]) -> Vec<String> {
    let mut map = BTreeMap::new();
    for (k, v) in base_env.iter().filter_map(|s| s.split_once('=')) {
        map.insert(k.to_string(), v.to_string());
    }
    for item in overrides {
        if let Some((k, v)) = item.split_once('=') {
            map.insert(k.to_string(), v.to_string());
        }
    }
    map.into_iter().map(|(k, v)| format!("{k}={v}")).collect()
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

fn canonicalize_best_effort(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let mut cur = path;
    let mut suffix = Vec::new();
    while let Some(parent) = cur.parent() {
        if let Some(name) = cur.file_name() {
            suffix.push(name.to_os_string());
        }
        if let Ok(mut base) = fs::canonicalize(parent) {
            for part in suffix.into_iter().rev() {
                base.push(part);
            }
            return base;
        }
        cur = parent;
    }
    path.to_path_buf()
}

/// Validates bind mounts, refusing nonexistent host paths and any mount that overlaps the daemon's
/// on-disk compilation cache, unpacked image cache, or runtime socket directory
/// (`docs/arch.md` §3.4, §12.5, §13.6, §16).
pub(crate) fn validate_mounts(
    specs: &[MountSpec],
    cache_dir: Option<&Path>,
    store_dir: &Path,
    runtime_dir: &Path,
) -> Result<Vec<Mount>, DaemonError> {
    let canon_cache = cache_dir.map(canonicalize_best_effort);
    let canon_unpacked = canonicalize_best_effort(&store_dir.join("unpacked"));
    let canon_runtime = canonicalize_best_effort(runtime_dir);

    let mut mounts = Vec::with_capacity(specs.len());
    for m in specs {
        if !m.host_path.exists() {
            return Err(DaemonError::remote(
                ErrorCode::InvalidConfig,
                format!(
                    "bind mount host path `{}` does not exist",
                    m.host_path.display()
                ),
            ));
        }
        let canon_mount = fs::canonicalize(&m.host_path).map_err(DaemonError::Io)?;
        if let Some(cache) = &canon_cache {
            if paths_overlap(&canon_mount, cache) {
                return Err(DaemonError::remote(
                    ErrorCode::InvalidConfig,
                    format!(
                        "bind mount `{}` overlaps the daemon compilation cache `{}`",
                        m.host_path.display(),
                        cache.display()
                    ),
                ));
            }
        }
        if paths_overlap(&canon_mount, &canon_unpacked) {
            return Err(DaemonError::remote(
                ErrorCode::InvalidConfig,
                format!(
                    "bind mount `{}` overlaps the unpacked image cache `{}`",
                    m.host_path.display(),
                    canon_unpacked.display()
                ),
            ));
        }
        if canon_mount == canon_runtime || canon_runtime.starts_with(&canon_mount) {
            let sock = canon_runtime.join("wasmosd.sock");
            let lock = canon_runtime.join("wasmosd.lock");
            if canon_mount == sock || canon_mount == lock || canon_runtime.starts_with(&canon_mount)
            {
                return Err(DaemonError::remote(
                    ErrorCode::InvalidConfig,
                    format!(
                        "bind mount `{}` exposes the daemon runtime directory `{}`",
                        m.host_path.display(),
                        canon_runtime.display()
                    ),
                ));
            }
        }
        mounts.push(Mount::host_path(&m.guest_path, m.host_path.clone(), m.read_only));
    }
    Ok(mounts)
}

/// Synchronously loads/pulls the rootfs, overlays any per-OS `files`/`symlinks`, and merges OCI
/// config defaults (run via `spawn_blocking`).
pub(crate) fn prepare_rootfs_blocking(
    image_cache: &PreparedImageCache,
    store_dir: PathBuf,
    cache_dir: Option<PathBuf>,
    runtime_dir: PathBuf,
    spec: CreateSpec,
) -> Result<PreparedRootfs, DaemonError> {
    let mounts = validate_mounts(&spec.mounts, cache_dir.as_deref(), &store_dir, &runtime_dir)?;
    let cached = load_or_prepare_rootfs_blocking(image_cache, &store_dir, &spec.rootfs, false)?;
    let mut base_image = cached.base_image.clone();
    if !spec.files.is_empty() || !spec.symlinks.is_empty() {
        apply_seed_entries(&mut base_image, &spec.files, &spec.symlinks)?;
    }
    let oci_cfg = &cached.oci_cfg;

    let mut argv = Vec::new();
    if let Some(ep) = &spec.entrypoint {
        if !ep.is_empty() {
            argv.push(ep.clone());
        }
    } else {
        argv.extend_from_slice(&oci_cfg.entrypoint);
    }
    if !spec.argv.is_empty() {
        argv.extend_from_slice(&spec.argv);
    } else if argv.is_empty() {
        argv.extend_from_slice(&oci_cfg.cmd);
    }
    if argv.is_empty() {
        argv.push("/bin/sh".to_string());
    }

    let env = merge_env(&oci_cfg.env, &spec.env);
    let cwd = spec.cwd.unwrap_or_else(|| {
        if oci_cfg.working_dir.is_empty() {
            "/".to_string()
        } else {
            oci_cfg.working_dir.clone()
        }
    });

    Ok(PreparedRootfs {
        base_image,
        argv,
        env,
        cwd,
        mounts,
    })
}

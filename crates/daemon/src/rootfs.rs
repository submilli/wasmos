//! Rootfs resolution (`Empty`, `Image`, `Files`) and bind-mount validation against the daemon's
//! trusted compilation cache directory (`docs/arch.md` §3.4, §12.5, §16).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use wasmos_kernel::vfs::{BaseEntry, BaseImage, normalize_lexical};
use wasmos_oci::{ImageStore, OciRuntimeConfig};
use wasmos_vm::Mount;

use crate::error::{DaemonError, ErrorCode};
use crate::protocol::{CreateSpec, MountSpec, PullPolicy, RootfsSpec};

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

fn resolve_image_alias(store: &ImageStore, requested: &str) -> String {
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

/// Validates bind mounts, refusing nonexistent host paths and any mount that overlaps the daemon's
/// on-disk compilation cache or runtime socket directory (`docs/arch.md` §3.4, §16).
pub(crate) fn validate_mounts(
    specs: &[MountSpec],
    cache_dir: Option<&Path>,
    runtime_dir: &Path,
) -> Result<Vec<Mount>, DaemonError> {
    let canon_cache = cache_dir.and_then(|p| fs::canonicalize(p).ok().or_else(|| Some(p.to_path_buf())));
    let canon_runtime = fs::canonicalize(runtime_dir)
        .ok()
        .unwrap_or_else(|| runtime_dir.to_path_buf());

    let mut mounts = Vec::with_capacity(specs.len());
    for m in specs {
        if !m.host_path.exists() {
            return Err(DaemonError::remote(
                ErrorCode::InvalidConfig,
                format!("bind mount host path `{}` does not exist", m.host_path.display()),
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
        if canon_mount == canon_runtime || canon_runtime.starts_with(&canon_mount) {
            // Also block mounting the directory holding `wasmosd.sock` / `wasmosd.lock`.
            let sock = canon_runtime.join("wasmosd.sock");
            let lock = canon_runtime.join("wasmosd.lock");
            if canon_mount == sock || canon_mount == lock || canon_runtime.starts_with(&canon_mount) {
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

/// Synchronously loads/pulls the rootfs and merges OCI config defaults (run via `spawn_blocking`).
pub(crate) fn prepare_rootfs_blocking(
    store_dir: PathBuf,
    cache_dir: Option<PathBuf>,
    runtime_dir: PathBuf,
    spec: CreateSpec,
) -> Result<PreparedRootfs, DaemonError> {
    let mounts = validate_mounts(&spec.mounts, cache_dir.as_deref(), &runtime_dir)?;
    let (base_image, oci_cfg) = match &spec.rootfs {
        RootfsSpec::Empty => {
            let mut img = BaseImage::new();
            img.ensure_default_skeleton();
            (img, OciRuntimeConfig::default())
        }
        RootfsSpec::Files { files, symlinks } => {
            let mut img = BaseImage::new();
            img.ensure_default_skeleton();
            for f in files {
                let bytes = BASE64.decode(&f.data_base64).map_err(|e| {
                    DaemonError::remote(
                        ErrorCode::InvalidConfig,
                        format!("invalid base64 for `{}`: {e}", f.guest_path),
                    )
                })?;
                let norm = normalize_lexical(&f.guest_path);
                if let Some((parent, _)) = wasmos_kernel::vfs::split_parent(&norm) {
                    if parent != "/" && img.entry(parent).is_none() {
                        img.put_entry(
                            parent,
                            BaseEntry::Dir {
                                mode: 0o755,
                                uid: 0,
                                gid: 0,
                                mtime: 1_700_000_000,
                            },
                        );
                    }
                }
                img.put_entry(
                    &norm,
                    BaseEntry::File {
                        mode: if f.mode == 0 { 0o755 } else { f.mode & 0o7777 },
                        uid: 0,
                        gid: 0,
                        mtime: 1_700_000_000,
                        data: Arc::from(bytes),
                    },
                );
            }
            for (link_path, target) in symlinks {
                let norm = normalize_lexical(link_path);
                img.put_entry(
                    &norm,
                    BaseEntry::Symlink {
                        target: target.clone(),
                        mtime: 1_700_000_000,
                    },
                );
            }
            (img, OciRuntimeConfig::default())
        }
        RootfsSpec::Image {
            reference,
            pull_policy,
        } => {
            let store = ImageStore::new(&store_dir);
            let resolved = resolve_image_alias(&store, reference);
            if !Path::new(&resolved).is_file() {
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
            }
            let (base, cfg, _) = store
                .load(&resolved)
                .map_err(|e| DaemonError::remote(ErrorCode::ImageOrBoot, e))?;
            (base, cfg)
        }
    };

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
            oci_cfg.working_dir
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

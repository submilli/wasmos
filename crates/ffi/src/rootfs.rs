//! Image loading, raw binary blob seeding, bind-mount cache-overlap protection, and OS command
//! resolution for `wasmos-ffi`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use wasmos_daemon::{MountSpec, PullPolicy};
use wasmos_kernel::vfs::{BaseEntry, BaseImage};
use wasmos_oci::{ImageStore, OciRuntimeConfig};
use wasmos_vm::{Host, Mount};

use crate::error::FfiError;
use crate::protocol::{FfiOsSpec, FfiRootfsRef, ImageSourceSpec};
use crate::registry::{EmbeddedHost, EmbeddedImage, FfiRegistry};

const DEFAULT_BASE_IMAGE: &str = "ghcr.io/wasmos-pkgs/wasmos:v2";
const DEFAULT_PYTHON_IMAGE: &str = "ghcr.io/wasmos-pkgs/wasmos-python:v2-3.13";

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

pub(crate) fn validate_mounts(
    specs: &[MountSpec],
    cache_dir: Option<&Path>,
    store_dir: &Path,
) -> Result<Vec<Mount>, FfiError> {
    let canon_cache = cache_dir.map(canonicalize_best_effort);
    let canon_unpacked = canonicalize_best_effort(&store_dir.join("unpacked"));
    let mut mounts = Vec::with_capacity(specs.len());
    for m in specs {
        if !m.host_path.exists() {
            return Err(FfiError::invalid_config(format!(
                "bind mount host path `{}` does not exist",
                m.host_path.display()
            )));
        }
        let canon_mount = fs::canonicalize(&m.host_path).map_err(|e| {
            FfiError::invalid_config(format!(
                "cannot canonicalize bind mount `{}`: {e}",
                m.host_path.display()
            ))
        })?;
        if let Some(cache) = &canon_cache {
            if paths_overlap(&canon_mount, cache) {
                return Err(FfiError::invalid_config(format!(
                    "bind mount `{}` overlaps the Host compilation cache `{}`",
                    m.host_path.display(),
                    cache.display()
                )));
            }
        }
        if paths_overlap(&canon_mount, &canon_unpacked) {
            return Err(FfiError::invalid_config(format!(
                "bind mount `{}` overlaps the unpacked image cache `{}`",
                m.host_path.display(),
                canon_unpacked.display()
            )));
        }
        mounts.push(Mount::host_path(
            &m.guest_path,
            m.host_path.clone(),
            m.read_only,
        ));
    }
    Ok(mounts)
}

fn load_image_from_store_or_path(
    store_dir: &Path,
    reference: &str,
    pull_policy: PullPolicy,
) -> Result<(BaseImage, OciRuntimeConfig, String), FfiError> {
    let store = ImageStore::new(store_dir);
    let resolved = resolve_image_alias(&store, reference);
    let path = Path::new(&resolved);
    if path.is_file() {
        let (base, cfg) = load_archive_file(&store, path)?;
        return Ok((base, cfg, resolved));
    }
    let should_pull = match pull_policy {
        PullPolicy::Always => true,
        PullPolicy::Never => false,
        PullPolicy::Missing => !store.has_reference(&resolved),
    };
    if should_pull {
        store
            .pull(&resolved, &mut |_| {})
            .map_err(FfiError::image_or_boot)?;
    }
    let (base, cfg, _) = store.load(&resolved).map_err(FfiError::image_or_boot)?;
    Ok((base, cfg, resolved))
}

fn load_archive_file(
    store: &ImageStore,
    path: &Path,
) -> Result<(BaseImage, OciRuntimeConfig), FfiError> {
    if let Ok(file) = fs::File::open(path) {
        if let Ok(refs) = store.load_oci_or_docker_archive(file) {
            if let Some(first_ref) = refs.first() {
                let (base, cfg, _) = store.load(first_ref).map_err(FfiError::image_or_boot)?;
                return Ok((base, cfg));
            }
        }
    }
    let path_str = path.to_string_lossy();
    let (base, cfg, _) = store.load(&path_str).map_err(FfiError::image_or_boot)?;
    Ok((base, cfg))
}

pub(crate) fn precompile_resolved_entrypoint(
    host: &Host,
    base: &BaseImage,
    cfg: &OciRuntimeConfig,
) {
    let candidate = cfg
        .entrypoint
        .first()
        .or_else(|| cfg.cmd.first())
        .map(String::as_str);
    let Some(prog) = candidate else { return };
    let paths: Vec<String> = if prog.contains('/') {
        vec![prog.to_string()]
    } else {
        vec![
            format!("/usr/local/bin/{prog}"),
            format!("/usr/bin/{prog}"),
            format!("/bin/{prog}"),
        ]
    };
    for p in paths {
        let mut target = p;
        for _ in 0..8 {
            match base.entry(&target) {
                Some(BaseEntry::File { data, .. }) => {
                    let _ = host.compile(data);
                    return;
                }
                Some(BaseEntry::Symlink { target: next, .. }) => {
                    target = if next.starts_with('/') {
                        next.clone()
                    } else {
                        format!("/bin/{next}")
                    };
                }
                _ => break,
            }
        }
    }
}

/// Builds an [`EmbeddedImage`] synchronously (run on a blocking thread for disk/network sources).
pub(crate) fn build_prepared_image_blocking(
    host_id: u64,
    host: &Arc<EmbeddedHost>,
    source: ImageSourceSpec,
    seed_blobs: Vec<(String, u32, Vec<u8>)>,
    precompile_entrypoint: bool,
) -> Result<EmbeddedImage, FfiError> {
    let (base_image, oci_cfg, reference) = match source {
        ImageSourceSpec::Empty => {
            let mut img = BaseImage::new();
            img.ensure_default_skeleton();
            (img, OciRuntimeConfig::default(), None)
        }
        ImageSourceSpec::Image {
            reference,
            pull_policy,
        } => {
            let (base, cfg, resolved) =
                load_image_from_store_or_path(&host.store_dir, &reference, pull_policy)?;
            (base, cfg, Some(resolved))
        }
        ImageSourceSpec::Archive { path } => {
            let store = ImageStore::new(&host.store_dir);
            let (base, cfg) = load_archive_file(&store, &path)?;
            (base, cfg, Some(path.display().to_string()))
        }
        ImageSourceSpec::Files {
            symlinks,
            entrypoint,
            cmd,
            env,
            working_dir,
            ..
        } => {
            let mut img = BaseImage::new();
            img.ensure_default_skeleton();
            for (guest_path, mode, bytes) in seed_blobs {
                let clean_mode = if mode == 0 { 0o755 } else { mode & 0o7777 };
                img.insert_file(&guest_path, clean_mode, bytes);
            }
            for (link_path, target) in symlinks {
                img.insert_symlink(&link_path, &target);
            }
            let cfg = OciRuntimeConfig {
                entrypoint,
                cmd,
                env,
                working_dir,
                ..OciRuntimeConfig::default()
            };
            (img, cfg, None)
        }
    };
    if precompile_entrypoint {
        precompile_resolved_entrypoint(&host.vm_host, &base_image, &oci_cfg);
    }
    Ok(EmbeddedImage {
        host_id,
        reference,
        base_image,
        oci_cfg,
    })
}

pub(crate) struct ResolvedOsBoot {
    pub(crate) base_image: BaseImage,
    pub(crate) mounts: Vec<Mount>,
    pub(crate) argv: Vec<String>,
    pub(crate) env: Vec<String>,
    pub(crate) cwd: String,
}

/// Resolves an OS rootfs from a `Prepared` image handle (in-memory, zero disk I/O), `Empty`, or an
/// inline `Image` reference, and overlays per-OS `files`, `symlinks`, `argv`, `env`, and `cwd`.
pub(crate) fn resolve_os_boot(
    reg: &FfiRegistry,
    host: &EmbeddedHost,
    spec: &FfiOsSpec,
    overlay_files: &[(String, u32, Vec<u8>)],
) -> Result<ResolvedOsBoot, FfiError> {
    let mounts = validate_mounts(&spec.mounts, host.cache_dir.as_deref(), &host.store_dir)?;
    let (mut base_image, oci_cfg) = match &spec.rootfs {
        FfiRootfsRef::Empty => {
            let mut img = BaseImage::new();
            img.ensure_default_skeleton();
            (img, OciRuntimeConfig::default())
        }
        FfiRootfsRef::Prepared { image_id } => {
            let img = reg.get_image(*image_id)?;
            if img.host_id != host.id {
                return Err(FfiError::invalid_config(format!(
                    "prepared image {} belongs to host {}, not host {}",
                    image_id, img.host_id, host.id
                )));
            }
            (img.base_image.clone(), img.oci_cfg.clone())
        }
        FfiRootfsRef::Image {
            reference,
            pull_policy,
        } => {
            let (base, cfg, _) =
                load_image_from_store_or_path(&host.store_dir, reference, *pull_policy)?;
            (base, cfg)
        }
    };

    for (guest_path, mode, bytes) in overlay_files {
        let clean_mode = if *mode == 0 { 0o644 } else { *mode & 0o7777 };
        base_image.insert_file(guest_path, clean_mode, bytes.clone());
    }
    for (link_path, target) in &spec.symlinks {
        base_image.insert_symlink(link_path, target);
    }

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
    let cwd = spec.cwd.clone().unwrap_or_else(|| {
        if oci_cfg.working_dir.is_empty() {
            "/".to_string()
        } else {
            oci_cfg.working_dir.clone()
        }
    });

    Ok(ResolvedOsBoot {
        base_image,
        mounts,
        argv,
        env,
        cwd,
    })
}

pub(crate) fn default_store_dir() -> PathBuf {
    if let Some(p) = std::env::var_os("WASMOS_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(p);
    }
    #[cfg(windows)]
    if let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
        return PathBuf::from(local).join("wasmos");
    }
    if let Some(home) = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|v| !v.is_empty())
    {
        return PathBuf::from(home).join(".wasmos");
    }
    PathBuf::from(".wasmos")
}

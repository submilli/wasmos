//! Safe `tar.gz` rootfs extraction and unowned file/directory pruning for `wpkg`.

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Cursor, Read};
use std::path::{Component, Path, PathBuf};

use flate2::read::GzDecoder;
use tar::{Archive, Entry, EntryType};

use crate::model::EmbeddedPkgMeta;

/// Standard system directories that `wpkg remove` must never delete even if empty.
fn is_protected_dir(dir: &str) -> bool {
    matches!(
        dir,
        "/" | "/bin"
            | "/sbin"
            | "/lib"
            | "/lib64"
            | "/etc"
            | "/usr"
            | "/usr/bin"
            | "/usr/sbin"
            | "/usr/lib"
            | "/usr/include"
            | "/usr/share"
            | "/usr/share/wasmos-pkg"
            | "/usr/local"
            | "/usr/local/bin"
            | "/usr/local/sbin"
            | "/var"
            | "/var/lib"
            | "/var/lib/wpkg"
            | "/var/lib/wpkg/installed"
            | "/tmp"
            | "/root"
            | "/dev"
            | "/proc"
            | "/sys"
            | "/work"
    )
}

/// Validates and normalizes a tar entry path so it cannot escape `<root>`.
pub(crate) fn sanitize_tar_path(raw: &Path) -> Result<Option<PathBuf>, String> {
    let mut clean = PathBuf::new();
    for comp in raw.components() {
        match comp {
            Component::Normal(seg) => clean.push(seg),
            Component::CurDir | Component::RootDir => {}
            Component::ParentDir | Component::Prefix(_) => {
                return Err(format!(
                    "unsafe path `{}` in package tarball",
                    raw.display()
                ));
            }
        }
    }
    Ok((!clean.as_os_str().is_empty()).then_some(clean))
}

/// Extracts a gzip-compressed tar package layer into `root`, returning the
/// sorted list of installed non-directory paths (as guest-absolute `"/..."`)
/// plus any embedded `/usr/share/wasmos-pkg/<name>.json` metadata found inside.
pub(crate) fn extract_tar_gz_into(
    root: &Path,
    tar_gz: &[u8],
) -> Result<(Vec<String>, Option<EmbeddedPkgMeta>), String> {
    let mut archive = Archive::new(GzDecoder::new(Cursor::new(tar_gz)));
    let entries = archive
        .entries()
        .map_err(|e| format!("failed to open package tarball: {e}"))?;

    let mut installed_files = BTreeSet::new();
    let mut embedded_meta: Option<EmbeddedPkgMeta> = None;

    for entry_res in entries {
        let mut entry = entry_res.map_err(|e| format!("corrupt tar entry in package: {e}"))?;
        let raw_path = entry
            .path()
            .map_err(|e| format!("invalid path in package tarball: {e}"))?
            .into_owned();
        let Some(rel_path) = sanitize_tar_path(&raw_path)? else {
            continue;
        };
        let guest_abs = format!("/{}", rel_path.to_string_lossy().replace('\\', "/"));
        let dst = root.join(&rel_path);
        let entry_type = entry.header().entry_type();
        let mode = entry.header().mode().ok();

        match entry_type {
            EntryType::Directory => ensure_dir(&dst)?,
            EntryType::Regular | EntryType::Continuous => {
                prepare_file_dst(&dst)?;
                let mut out = fs::File::create(&dst)
                    .map_err(|e| format!("failed creating {}: {e}", dst.display()))?;
                io::copy(&mut entry, &mut out)
                    .map_err(|e| format!("failed writing {}: {e}", dst.display()))?;
                drop(out);
                if let Some(m) = mode {
                    set_unix_mode(&dst, m);
                }
                if guest_abs.starts_with("/usr/share/wasmos-pkg/") && guest_abs.ends_with(".json") {
                    if let Ok(raw) = fs::read(&dst) {
                        if let Ok(meta) = serde_json::from_slice::<EmbeddedPkgMeta>(&raw) {
                            embedded_meta = Some(meta);
                        }
                    }
                }
                installed_files.insert(guest_abs);
            }
            EntryType::Symlink => {
                let link_target = read_link_target(&entry, &guest_abs, "symlink")?;
                prepare_file_dst(&dst)?;
                create_symlink(&link_target, &dst)?;
                installed_files.insert(guest_abs);
            }
            EntryType::Link => {
                let link_target = read_link_target(&entry, &guest_abs, "hardlink")?;
                let Some(rel_target) = sanitize_tar_path(&link_target)? else {
                    return Err(format!("invalid hardlink target for {guest_abs}"));
                };
                let src = root.join(&rel_target);
                prepare_file_dst(&dst)?;
                fs::hard_link(&src, &dst).map_err(|e| {
                    format!(
                        "failed creating hardlink {} -> {}: {e}",
                        dst.display(),
                        src.display()
                    )
                })?;
                installed_files.insert(guest_abs);
            }
            _ => {}
        }
    }

    Ok((installed_files.into_iter().collect(), embedded_meta))
}

/// Removes `files_to_remove` under `root` that are not owned by any other
/// installed package, and prunes newly empty non-protected parent directories.
pub(crate) fn remove_unowned_files_under(
    root: &Path,
    files_to_remove: &[String],
    owned_by_others: &BTreeSet<String>,
) -> usize {
    let mut removed_count: usize = 0;
    let mut candidate_dirs: BTreeSet<PathBuf> = BTreeSet::new();

    for guest_path in files_to_remove {
        if owned_by_others.contains(guest_path) {
            continue;
        }
        let Some(rel) = guest_path.strip_prefix('/').filter(|s| !s.is_empty()) else {
            continue;
        };
        let host_path = root.join(rel);
        if fs::symlink_metadata(&host_path).is_ok() && fs::remove_file(&host_path).is_ok() {
            removed_count = removed_count.saturating_add(1);
        }
        let mut cur = Path::new(guest_path).parent();
        while let Some(dir) = cur {
            let dir_str = dir.to_string_lossy();
            if dir_str.is_empty() || is_protected_dir(&dir_str) {
                break;
            }
            candidate_dirs.insert(dir.to_path_buf());
            cur = dir.parent();
        }
    }

    let mut dirs: Vec<PathBuf> = candidate_dirs.into_iter().collect();
    dirs.sort_by_key(|a| std::cmp::Reverse(a.as_os_str().len()));
    for guest_dir in dirs {
        let dir_str = guest_dir.to_string_lossy();
        if is_protected_dir(&dir_str) {
            continue;
        }
        if let Some(rel) = dir_str.strip_prefix('/') {
            let _ = fs::remove_dir(root.join(rel));
        }
    }

    removed_count
}

fn read_link_target<R: Read>(
    entry: &Entry<'_, R>,
    guest_abs: &str,
    kind: &str,
) -> Result<PathBuf, String> {
    entry
        .link_name()
        .map_err(|e| format!("invalid {kind} target for {guest_abs}: {e}"))?
        .ok_or_else(|| format!("{kind} {guest_abs} missing target"))
        .map(std::borrow::Cow::into_owned)
}

fn prepare_file_dst(dst: &Path) -> Result<(), String> {
    if let Some(parent) = dst.parent() {
        ensure_dir(parent)?;
    }
    remove_existing_non_dir(dst)
}

fn ensure_dir(path: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_dir() || (meta.file_type().is_symlink() && path.is_dir()) {
            return Ok(());
        }
    }
    fs::create_dir_all(path).map_err(|e| format!("failed creating dir {}: {e}", path.display()))
}

fn remove_existing_non_dir(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_dir() => Err(format!(
            "cannot overwrite directory `{}` with a file",
            path.display()
        )),
        Ok(_) => {
            fs::remove_file(path).map_err(|e| format!("failed replacing {}: {e}", path.display()))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("failed inspecting {}: {e}", path.display())),
    }
}

#[cfg(unix)]
fn set_unix_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode & 0o7777));
}

#[cfg(not(unix))]
fn set_unix_mode(_path: &Path, _mode: u32) {}

#[cfg(unix)]
fn create_symlink(target: &Path, link: &Path) -> Result<(), String> {
    std::os::unix::fs::symlink(target, link).map_err(|e| {
        format!(
            "failed creating symlink {} -> {}: {e}",
            link.display(),
            target.display()
        )
    })
}

#[cfg(not(unix))]
fn create_symlink(_target: &Path, link: &Path) -> Result<(), String> {
    Err(format!(
        "symlinks are not supported on this platform ({})",
        link.display()
    ))
}

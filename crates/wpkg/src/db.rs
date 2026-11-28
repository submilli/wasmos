//! Local package database (`<root>/var/lib/wpkg`) and safe tar.gz extractor / remover.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Cursor};
use std::path::{Component, Path, PathBuf};

use flate2::read::GzDecoder;
use tar::{Archive, EntryType};

use crate::model::{EmbeddedPkgMeta, InstalledPackage, PackageIndex};

/// Standard system directories that `wpkg remove` must never delete even if empty.
const PROTECTED_DIRS: &[&str] = &[
    "/",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/etc",
    "/usr",
    "/usr/bin",
    "/usr/sbin",
    "/usr/lib",
    "/usr/include",
    "/usr/share",
    "/usr/share/wasmos-pkg",
    "/usr/local",
    "/usr/local/bin",
    "/usr/local/sbin",
    "/var",
    "/var/lib",
    "/var/lib/wpkg",
    "/var/lib/wpkg/installed",
    "/tmp",
    "/root",
    "/dev",
    "/proc",
    "/sys",
    "/work",
];

/// Local package state stored under `<root>/var/lib/wpkg`.
pub struct PkgDb {
    root: PathBuf,
}

impl PkgDb {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    fn state_dir(&self) -> PathBuf {
        self.root.join("var/lib/wpkg")
    }

    fn index_path(&self) -> PathBuf {
        self.state_dir().join("index.json")
    }

    fn installed_dir(&self) -> PathBuf {
        self.state_dir().join("installed")
    }

    fn embedded_meta_dir(&self) -> PathBuf {
        self.root.join("usr/share/wasmos-pkg")
    }

    fn installed_record_path(&self, name: &str) -> PathBuf {
        self.installed_dir().join(format!("{name}.json"))
    }

    pub fn load_index(&self) -> Result<Option<PackageIndex>, String> {
        let p = self.index_path();
        if !p.is_file() {
            return Ok(None);
        }
        let bytes = fs::read(&p).map_err(|e| format!("failed reading {}: {e}", p.display()))?;
        let idx: PackageIndex = serde_json::from_slice(&bytes)
            .map_err(|e| format!("corrupt package index {}: {e}", p.display()))?;
        Ok(Some(idx))
    }

    pub fn save_index(&self, index: &PackageIndex) -> Result<(), String> {
        let dir = self.state_dir();
        fs::create_dir_all(&dir)
            .map_err(|e| format!("failed creating {}: {e}", dir.display()))?;
        let bytes = serde_json::to_vec_pretty(index)
            .map_err(|e| format!("failed serializing index: {e}"))?;
        let p = self.index_path();
        let tmp = dir.join("index.json.tmp");
        fs::write(&tmp, &bytes).map_err(|e| format!("failed writing {}: {e}", tmp.display()))?;
        fs::rename(&tmp, &p).map_err(|e| format!("failed replacing {}: {e}", p.display()))
    }

    /// Loads all installed packages, merging `<root>/var/lib/wpkg/installed/*.json`
    /// with any base-image metadata in `<root>/usr/share/wasmos-pkg/*.json`.
    pub fn load_installed_map(&self) -> Result<BTreeMap<String, InstalledPackage>, String> {
        let mut map = BTreeMap::new();

        // First load embedded `/usr/share/wasmos-pkg/*.json` metadata (e.g. from base image).
        let embedded_dir = self.embedded_meta_dir();
        if embedded_dir.is_dir() {
            if let Ok(rd) = fs::read_dir(&embedded_dir) {
                for entry in rd.flatten() {
                    let path = entry.path();
                    if path.extension().and_then(|e| e.to_str()) != Some("json") {
                        continue;
                    }
                    if let Ok(bytes) = fs::read(&path) {
                        if let Ok(meta) = serde_json::from_slice::<EmbeddedPkgMeta>(&bytes) {
                            let pkg = InstalledPackage::from(meta);
                            map.insert(pkg.name.clone(), pkg);
                        }
                    }
                }
            }
        }

        // Then overlay authoritative `wpkg` database records.
        let dir = self.installed_dir();
        if dir.is_dir() {
            let rd = fs::read_dir(&dir)
                .map_err(|e| format!("failed reading {}: {e}", dir.display()))?;
            for entry in rd {
                let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("json") {
                    continue;
                }
                let bytes = fs::read(&path)
                    .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
                let pkg: InstalledPackage = serde_json::from_slice(&bytes)
                    .map_err(|e| format!("corrupt package record {}: {e}", path.display()))?;
                map.insert(pkg.name.clone(), pkg);
            }
        }

        Ok(map)
    }

    pub fn save_installed(&self, pkg: &InstalledPackage) -> Result<(), String> {
        let dir = self.installed_dir();
        fs::create_dir_all(&dir)
            .map_err(|e| format!("failed creating {}: {e}", dir.display()))?;
        let bytes = serde_json::to_vec_pretty(pkg)
            .map_err(|e| format!("failed serializing package record: {e}"))?;
        let dst = self.installed_record_path(&pkg.name);
        let tmp = dir.join(format!("{}.json.tmp", pkg.name));
        fs::write(&tmp, &bytes).map_err(|e| format!("failed writing {}: {e}", tmp.display()))?;
        fs::rename(&tmp, &dst).map_err(|e| format!("failed replacing {}: {e}", dst.display()))
    }

    pub fn delete_installed_record(&self, name: &str) -> Result<(), String> {
        let p = self.installed_record_path(name);
        if p.exists() {
            fs::remove_file(&p).map_err(|e| format!("failed removing {}: {e}", p.display()))?;
        }
        let embedded = self.embedded_meta_dir().join(format!("{name}.json"));
        if embedded.exists() {
            let _ = fs::remove_file(&embedded);
        }
        Ok(())
    }

    /// Extracts a gzip-compressed tar package layer into `<root>`, returning the
    /// sorted list of installed non-directory paths (as guest-absolute `"/..."`)
    /// plus any embedded `/usr/share/wasmos-pkg/<name>.json` metadata found inside.
    pub fn extract_tar_gz(
        &self,
        tar_gz: &[u8],
    ) -> Result<(Vec<String>, Option<EmbeddedPkgMeta>), String> {
        let gz = GzDecoder::new(Cursor::new(tar_gz));
        let mut archive = Archive::new(gz);
        let entries = archive
            .entries()
            .map_err(|e| format!("failed to open package tarball: {e}"))?;

        let mut installed_files = BTreeSet::new();
        let mut embedded_meta: Option<EmbeddedPkgMeta> = None;

        for entry_res in entries {
            let mut entry =
                entry_res.map_err(|e| format!("corrupt tar entry in package: {e}"))?;
            let raw_path = entry
                .path()
                .map_err(|e| format!("invalid path in package tarball: {e}"))?
                .into_owned();
            let Some(rel_path) = sanitize_tar_path(&raw_path)? else {
                continue;
            };
            let guest_abs = format!("/{}", rel_path.to_string_lossy().replace('\\', "/"));
            let dst = self.root.join(&rel_path);
            let entry_type = entry.header().entry_type();
            let mode = entry.header().mode().ok();

            match entry_type {
                EntryType::Directory => {
                    ensure_dir(&dst)?;
                }
                EntryType::Regular | EntryType::Continuous => {
                    if let Some(parent) = dst.parent() {
                        ensure_dir(parent)?;
                    }
                    remove_existing_non_dir(&dst)?;
                    let mut out = fs::File::create(&dst)
                        .map_err(|e| format!("failed creating {}: {e}", dst.display()))?;
                    io::copy(&mut entry, &mut out)
                        .map_err(|e| format!("failed writing {}: {e}", dst.display()))?;
                    drop(out);
                    if let Some(m) = mode {
                        set_unix_mode(&dst, m);
                    }
                    if guest_abs.starts_with("/usr/share/wasmos-pkg/")
                        && guest_abs.ends_with(".json")
                    {
                        if let Ok(raw) = fs::read(&dst) {
                            if let Ok(meta) = serde_json::from_slice::<EmbeddedPkgMeta>(&raw) {
                                embedded_meta = Some(meta);
                            }
                        }
                    }
                    installed_files.insert(guest_abs);
                }
                EntryType::Symlink => {
                    let link_target = entry
                        .link_name()
                        .map_err(|e| format!("invalid symlink target for {guest_abs}: {e}"))?
                        .ok_or_else(|| format!("symlink {guest_abs} missing link target"))?
                        .into_owned();
                    if let Some(parent) = dst.parent() {
                        ensure_dir(parent)?;
                    }
                    remove_existing_non_dir(&dst)?;
                    create_symlink(&link_target, &dst)?;
                    installed_files.insert(guest_abs);
                }
                EntryType::Link => {
                    let link_target = entry
                        .link_name()
                        .map_err(|e| format!("invalid hardlink target for {guest_abs}: {e}"))?
                        .ok_or_else(|| format!("hardlink {guest_abs} missing target"))?
                        .into_owned();
                    let Some(rel_target) = sanitize_tar_path(&link_target)? else {
                        return Err(format!("invalid hardlink target for {guest_abs}"));
                    };
                    let src = self.root.join(&rel_target);
                    if let Some(parent) = dst.parent() {
                        ensure_dir(parent)?;
                    }
                    remove_existing_non_dir(&dst)?;
                    fs::hard_link(&src, &dst).map_err(|e| {
                        format!(
                            "failed creating hardlink {} -> {}: {e}",
                            dst.display(),
                            src.display()
                        )
                    })?;
                    installed_files.insert(guest_abs);
                }
                _ => {
                    // Ignore PAX headers and special device nodes.
                }
            }
        }

        Ok((installed_files.into_iter().collect(), embedded_meta))
    }

    /// Removes `files_to_remove` that are not owned by any other installed package,
    /// and prunes newly empty non-protected parent directories.
    pub fn remove_unowned_files(
        &self,
        files_to_remove: &[String],
        owned_by_others: &BTreeSet<String>,
    ) -> usize {
        let mut removed_count: usize = 0;
        let mut candidate_dirs: BTreeSet<PathBuf> = BTreeSet::new();

        for guest_path in files_to_remove {
            if owned_by_others.contains(guest_path) {
                continue;
            }
            let Some(rel) = guest_path.strip_prefix('/') else {
                continue;
            };
            if rel.is_empty() {
                continue;
            }
            let host_path = self.root.join(rel);
            if fs::symlink_metadata(&host_path).is_ok() && fs::remove_file(&host_path).is_ok() {
                removed_count = removed_count.saturating_add(1);
            }
            let mut cur = Path::new(guest_path).parent();
            while let Some(dir) = cur {
                let dir_str = dir.to_string_lossy();
                if dir_str.is_empty() || PROTECTED_DIRS.contains(&dir_str.as_ref()) {
                    break;
                }
                candidate_dirs.insert(dir.to_path_buf());
                cur = dir.parent();
            }
        }

        // Remove deepest empty directories first.
        let mut dirs: Vec<PathBuf> = candidate_dirs.into_iter().collect();
        dirs.sort_by_key(|a| std::cmp::Reverse(a.as_os_str().len()));
        for guest_dir in dirs {
            let dir_str = guest_dir.to_string_lossy();
            if PROTECTED_DIRS.contains(&dir_str.as_ref()) {
                continue;
            }
            if let Some(rel) = dir_str.strip_prefix('/') {
                let host_dir = self.root.join(rel);
                let _ = fs::remove_dir(&host_dir);
            }
        }

        removed_count
    }
}

/// Validates and normalizes a tar entry path so it cannot escape `<root>`.
fn sanitize_tar_path(raw: &Path) -> Result<Option<PathBuf>, String> {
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
    if clean.as_os_str().is_empty() {
        Ok(None)
    } else {
        Ok(Some(clean))
    }
}

fn ensure_dir(path: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_dir() {
            return Ok(());
        }
        if meta.file_type().is_symlink() && path.is_dir() {
            return Ok(());
        }
    }
    fs::create_dir_all(path).map_err(|e| format!("failed creating dir {}: {e}", path.display()))
}

fn remove_existing_non_dir(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_dir() {
                return Err(format!(
                    "cannot overwrite directory `{}` with a file",
                    path.display()
                ));
            }
            fs::remove_file(path)
                .map_err(|e| format!("failed replacing {}: {e}", path.display()))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("failed inspecting {}: {e}", path.display())),
    }
}

#[cfg(unix)]
fn set_unix_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let perm = fs::Permissions::from_mode(mode & 0o7777);
    let _ = fs::set_permissions(path, perm);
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

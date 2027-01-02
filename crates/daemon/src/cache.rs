//! Daemon on-disk compilation cache ownership and permission enforcement
//! (`docs/arch.md` §3.4, §13.5, §16; `docs/arch-plan.md` M8-11).
//!
//! Compiled `.cwasm` files hold native machine code, which the engine maps and runs unchecked
//! (`docs/wasm-engine.md` §5.4), so the cache directory is part of the trusted computing base. At daemon start-up:
//! - The directory must be a real directory (never a symbolic link).
//! - On Unix it must be owned by the daemon's effective UID and never group- or world-writable
//!   (`mode & 0o022 == 0`); if it is owner-writable only (e.g. `0755`), it is tightened to `0700`.
//! - Any existing tree of compiled modules under it (`wasmos_vm::DISK_CACHE_FORMAT_SUBDIR`) is checked against the same rules (no symlinks,
//!   owner-only UID, no group/other write bits; tightened to `0700`/`0600`).

#![forbid(unsafe_code)]

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::error::{DaemonError, ErrorCode};

/// The tree the VM keeps compiled modules in: the one that is checked, whatever its name.
use wasmos_vm::DISK_CACHE_FORMAT_SUBDIR as CACHE_FORMAT_SUBDIR;

/// Prepares and validates the daemon's on-disk compilation cache directory, returning its
/// canonical path so mount validation (`rootfs::validate_mounts`) can reject any overlapping
/// guest bind mount.
pub(crate) fn prepare_and_verify_daemon_cache_dir(dir: &Path) -> Result<PathBuf, DaemonError> {
    let abs_dir = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(dir))
            .unwrap_or_else(|_| dir.to_path_buf())
    };

    match fs::symlink_metadata(&abs_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(&abs_dir).map_err(|err| {
                DaemonError::remote(
                    ErrorCode::InvalidConfig,
                    format!(
                        "failed to create daemon compilation cache directory `{}`: {err}",
                        abs_dir.display()
                    ),
                )
            })?;
            set_mode_unix(&abs_dir, 0o700)?;
            let meta = fs::symlink_metadata(&abs_dir)?;
            verify_entry(&abs_dir, &meta, true)?;
        }
        Err(e) => return Err(DaemonError::Io(e)),
        Ok(meta) => {
            verify_entry(&abs_dir, &meta, true)?;
        }
    }

    let cwasm_root = abs_dir.join(CACHE_FORMAT_SUBDIR);
    match fs::symlink_metadata(&cwasm_root) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(DaemonError::Io(e)),
        Ok(meta) => {
            verify_entry(&cwasm_root, &meta, true)?;
            verify_tree(&cwasm_root)?;
        }
    }

    fs::canonicalize(&abs_dir).map_err(DaemonError::Io)
}

fn verify_tree(dir: &Path) -> Result<(), DaemonError> {
    let entries = fs::read_dir(dir)?;
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(DaemonError::remote(
                ErrorCode::InvalidConfig,
                format!(
                    "daemon compilation cache entry `{}` must not be a symbolic link",
                    path.display()
                ),
            ));
        }
        let is_dir = meta.file_type().is_dir();
        verify_entry(&path, &meta, is_dir)?;
        if is_dir {
            verify_tree(&path)?;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn verify_entry(path: &Path, meta: &fs::Metadata, expect_dir: bool) -> Result<(), DaemonError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    if meta.file_type().is_symlink() {
        return Err(DaemonError::remote(
            ErrorCode::InvalidConfig,
            format!(
                "daemon compilation cache `{}` must not be a symbolic link",
                path.display()
            ),
        ));
    }
    if expect_dir && !meta.file_type().is_dir() {
        return Err(DaemonError::remote(
            ErrorCode::InvalidConfig,
            format!(
                "daemon compilation cache `{}` is not a directory",
                path.display()
            ),
        ));
    }
    if !expect_dir && !meta.file_type().is_file() {
        return Err(DaemonError::remote(
            ErrorCode::InvalidConfig,
            format!(
                "daemon compilation cache entry `{}` must be a regular file or directory",
                path.display()
            ),
        ));
    }

    let expected_uid = rustix::process::geteuid().as_raw();
    let actual_uid = meta.uid();
    if actual_uid != expected_uid {
        return Err(DaemonError::remote(
            ErrorCode::InvalidConfig,
            format!(
                "daemon compilation cache `{}` is owned by uid {actual_uid}, expected uid {expected_uid}",
                path.display()
            ),
        ));
    }

    let mode = meta.permissions().mode() & 0o7777;
    if (mode & 0o022) != 0 {
        return Err(DaemonError::remote(
            ErrorCode::InvalidConfig,
            format!(
                "daemon compilation cache `{}` has unsafe mode {mode:#o} (writable by group or others); fix permissions or choose a private directory",
                path.display()
            ),
        ));
    }

    if (mode & 0o077) != 0 {
        let target = if expect_dir { 0o700 } else { 0o600 };
        set_mode_unix(path, target)?;
    }

    Ok(())
}

#[cfg(not(unix))]
fn verify_entry(path: &Path, meta: &fs::Metadata, expect_dir: bool) -> Result<(), DaemonError> {
    if meta.file_type().is_symlink() {
        return Err(DaemonError::remote(
            ErrorCode::InvalidConfig,
            format!(
                "daemon compilation cache `{}` must not be a symbolic link",
                path.display()
            ),
        ));
    }
    if expect_dir && !meta.file_type().is_dir() {
        return Err(DaemonError::remote(
            ErrorCode::InvalidConfig,
            format!(
                "daemon compilation cache `{}` is not a directory",
                path.display()
            ),
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn set_mode_unix(path: &Path, mode: u32) -> Result<(), DaemonError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(DaemonError::Io)
}

#[cfg(not(unix))]
fn set_mode_unix(_path: &Path, _mode: u32) -> Result<(), DaemonError> {
    Ok(())
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "wasmos-daemon-cache-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn creates_missing_cache_dir_with_owner_only_permissions() {
        let dir = temp_dir("create");
        let cache = dir.join("cache");
        let canon = prepare_and_verify_daemon_cache_dir(&cache)
            .unwrap_or_else(|e| panic!("prepare failed: {e}"));
        assert!(canon.is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&canon)
                .unwrap_or_else(|e| panic!("meta: {e}"))
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn tightens_0755_and_rejects_group_or_world_writable_and_symlinks() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("perms");
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

        // 1. 0755 (not group/world-writable) is accepted and tightened to 0700.
        let ok_cache = dir.join("ok-cache");
        fs::create_dir_all(&ok_cache).unwrap_or_else(|e| panic!("mkdir: {e}"));
        fs::set_permissions(&ok_cache, fs::Permissions::from_mode(0o755))
            .unwrap_or_else(|e| panic!("chmod 755: {e}"));
        let canon = prepare_and_verify_daemon_cache_dir(&ok_cache)
            .unwrap_or_else(|e| panic!("0755 should succeed: {e}"));
        let mode = fs::metadata(&canon)
            .unwrap_or_else(|e| panic!("meta: {e}"))
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);

        // 2. Group-writable (0770) and world-writable (0777) directories are refused.
        for bad_mode in [0o770_u32, 0o775, 0o777, 0o702] {
            let bad = dir.join(format!("bad-{bad_mode:o}"));
            fs::create_dir_all(&bad).unwrap_or_else(|e| panic!("mkdir: {e}"));
            fs::set_permissions(&bad, fs::Permissions::from_mode(bad_mode))
                .unwrap_or_else(|e| panic!("chmod: {e}"));
            let err = match prepare_and_verify_daemon_cache_dir(&bad) {
                Err(e) => e,
                Ok(_) => panic!("group/world-writable cache dir must be refused"),
            };
            assert_eq!(err.code(), Some(ErrorCode::InvalidConfig));
        }

        // 3. Symlink at cache dir path is refused.
        let link = dir.join("cache-link");
        std::os::unix::fs::symlink(&ok_cache, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
        let err = match prepare_and_verify_daemon_cache_dir(&link) {
            Err(e) => e,
            Ok(_) => panic!("symlink cache dir must be refused"),
        };
        assert_eq!(err.code(), Some(ErrorCode::InvalidConfig));

        // 4. Regular file at cache dir path is refused.
        let file = dir.join("not-a-dir");
        fs::write(&file, b"nope").unwrap_or_else(|e| panic!("write: {e}"));
        let err = match prepare_and_verify_daemon_cache_dir(&file) {
            Err(e) => e,
            Ok(_) => panic!("non-directory cache path must be refused"),
        };
        assert_eq!(err.code(), Some(ErrorCode::InvalidConfig));

        // 5. Group-writable `.cwasm` file or symlink inside the tree of compiled modules is refused.
        let nested = ok_cache.join(CACHE_FORMAT_SUBDIR).join("ns").join("aa");
        fs::create_dir_all(&nested).unwrap_or_else(|e| panic!("mkdir nested: {e}"));
        let cwasm = nested.join("deadbeef.cwasm");
        fs::write(&cwasm, b"fake").unwrap_or_else(|e| panic!("write cwasm: {e}"));
        fs::set_permissions(&cwasm, fs::Permissions::from_mode(0o664))
            .unwrap_or_else(|e| panic!("chmod 664: {e}"));
        let err = match prepare_and_verify_daemon_cache_dir(&ok_cache) {
            Err(e) => e,
            Ok(_) => panic!("group-writable .cwasm file must be refused"),
        };
        assert_eq!(err.code(), Some(ErrorCode::InvalidConfig));

        fs::set_permissions(&cwasm, fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|e| panic!("chmod 600: {e}"));
        let bad_link = nested.join("evil.cwasm");
        std::os::unix::fs::symlink(&file, &bad_link).unwrap_or_else(|e| panic!("symlink: {e}"));
        let err = match prepare_and_verify_daemon_cache_dir(&ok_cache) {
            Err(e) => e,
            Ok(_) => panic!("symlink inside the tree of compiled modules must be refused"),
        };
        assert_eq!(err.code(), Some(ErrorCode::InvalidConfig));

        let _ = fs::remove_dir_all(&dir);
    }
}

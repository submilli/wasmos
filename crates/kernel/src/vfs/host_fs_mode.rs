//! Permission bits on the host behind [`StdHostFs`](super::StdHostFs): reading them, setting
//! them exactly whatever the host's umask, and opening what the host user owns when its own
//! mode refuses the host user, which it would not refuse the guest (root).
//!
//! A guest that is root reads and writes a file whatever its mode, as root in a Linux
//! container reads a bind-mounted file its user namespace owns: git writes an object it
//! created `0444` through the descriptor it created it with. A bind-mounted descriptor opens
//! the host path again for each read or write, so an open the host refuses with `EACCES` is
//! retried once with the missing owner bits added for the open, then the mode is put back.
//! The host refuses the `chmod` for a file the host user does not own, and the original
//! `EACCES` stands. One lock orders these windows so two of them never restore each other's
//! temporary mode.

#![forbid(unsafe_code)]

use std::io;

use wasmos_abi::Errno;

use super::io::io_to_errno;

/// `chmod`'s errors: `EPERM` (not the owner) stays `EPERM`, which `std` folds into `EACCES`.
#[cfg(unix)]
fn chmod_errno(err: io::Error) -> Errno {
    if err.raw_os_error() == Some(1) { Errno::Eperm } else { io_to_errno(err) }
}

#[cfg(unix)]
mod imp {
    use std::fs;
    use std::io;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::path::Path;
    use std::sync::{Mutex, PoisonError};

    use wasmos_abi::Errno;

    use super::{chmod_errno, io_to_errno};

    static OVERRIDE: Mutex<()> = Mutex::new(());

    fn perms(mode: u32) -> fs::Permissions {
        fs::Permissions::from_mode(mode)
    }

    pub(in super::super) fn perm_bits(meta: &fs::Metadata) -> u32 {
        meta.mode() & 0o7777
    }

    /// Waits for any [`overriding`] window, so a guest `chmod` is never undone by the mode
    /// such a window puts back.
    pub(in super::super) fn set_mode(path: &Path, mode: u32) -> Result<(), Errno> {
        let _order = OVERRIDE.lock().unwrap_or_else(PoisonError::into_inner);
        fs::set_permissions(path, perms(mode)).map_err(chmod_errno)
    }

    pub(in super::super) fn mkdir(path: &Path, mode: u32) -> Result<(), Errno> {
        fs::DirBuilder::new().mode(mode).create(path).map_err(io_to_errno)?;
        fs::set_permissions(path, perms(mode)).map_err(|e| {
            let _ = fs::remove_dir(path);
            chmod_errno(e)
        })
    }

    pub(in super::super) fn create_file(path: &Path, mode: u32) -> Result<(), Errno> {
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(path)
            .map_err(io_to_errno)?;
        file.set_permissions(perms(mode)).map_err(|e| {
            let _ = fs::remove_file(path);
            chmod_errno(e)
        })
    }

    pub(in super::super) fn overriding<T>(
        path: &Path,
        need: u32,
        op: impl Fn() -> io::Result<T>,
    ) -> Result<T, Errno> {
        let refused = match op() {
            Ok(v) => return Ok(v),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => e,
            Err(e) => return Err(io_to_errno(e)),
        };
        let _order = OVERRIDE.lock().unwrap_or_else(PoisonError::into_inner);
        let mode = match fs::symlink_metadata(path) {
            Ok(m) if m.is_file() || m.is_dir() => perm_bits(&m),
            _ => return Err(io_to_errno(refused)),
        };
        if mode & need == need {
            return op().map_err(io_to_errno);
        }
        if fs::set_permissions(path, perms(mode | need)).is_err() {
            return Err(io_to_errno(refused));
        }
        let out = op();
        let _ = fs::set_permissions(path, perms(mode));
        out.map_err(io_to_errno)
    }
}

#[cfg(not(unix))]
mod imp {
    use std::fs;
    use std::io;
    use std::path::Path;

    use wasmos_abi::Errno;

    use super::io_to_errno;

    pub(in super::super) fn perm_bits(meta: &fs::Metadata) -> u32 {
        match (meta.is_dir(), meta.permissions().readonly()) {
            (true, _) => 0o755,
            (false, true) => 0o444,
            (false, false) => 0o644,
        }
    }

    pub(in super::super) fn set_mode(_path: &Path, _mode: u32) -> Result<(), Errno> {
        Err(Errno::Eperm)
    }

    pub(in super::super) fn mkdir(path: &Path, _mode: u32) -> Result<(), Errno> {
        fs::create_dir(path).map_err(io_to_errno)
    }

    pub(in super::super) fn create_file(path: &Path, _mode: u32) -> Result<(), Errno> {
        fs::OpenOptions::new().write(true).create_new(true).open(path).map(drop).map_err(io_to_errno)
    }

    pub(in super::super) fn overriding<T>(
        _path: &Path,
        _need: u32,
        op: impl Fn() -> io::Result<T>,
    ) -> Result<T, Errno> {
        op().map_err(io_to_errno)
    }
}

pub(super) use imp::{create_file, mkdir, overriding, perm_bits, set_mode};

#[cfg(test)]
#[path = "host_fs_mode_tests.rs"]
mod tests;

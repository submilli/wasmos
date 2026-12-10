//! The host's filesystem as capabilities: what a host mount of an OS is made of
//! (`docs/arch.md` §12.5).
//!
//! `wasmos-kernel` never names a host file. A mount is an open directory
//! ([`HostDir`](wasmos_kernel::vfs::HostDir)), every name under it is looked up in a directory
//! that is already open, one component at a time and without following a symbolic link, and a
//! descriptor of a bind-mounted file holds the open host file
//! ([`HostFile`](wasmos_kernel::vfs::HostFile)). This module is the host's implementation of
//! those two traits:
//!
//! - On Unix a directory is a file descriptor and every operation is the `*at` system call on
//!   it with `O_NOFOLLOW` (`unix.rs`). Nothing a guest or a host process does to the tree,
//!   swapping a directory for a symbolic link included, makes an operation land outside the
//!   directory the mount was opened on: there is no path to resolve again.
//! - Elsewhere a directory is a path and each operation checks, then acts (`portable.rs`).
//!   Files are still open handles.
//!
//! The only host paths are the ones the embedder gives: [`Mount::host_path`] and
//! [`open_mount`], which open them once.

#![forbid(unsafe_code)]

mod file;
mod map;
#[cfg(any(not(unix), test))]
mod portable;
#[cfg(unix)]
mod unix;
#[cfg(unix)]
mod unix_mode;

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_kernel::vfs::{BindRoot, HostDir};

use crate::error::KernelError;

/// One host mount of an OS: what is bound, where the guest sees it, and whether it is
/// read-only there.
#[derive(Debug)]
pub struct Mount {
    /// Where the guest sees it.
    pub guest_path: String,
    pub source: MountSource,
    pub read_only: bool,
}

/// What a [`Mount`] binds.
pub enum MountSource {
    /// A directory or a file of the host, opened when the OS starts.
    HostPath(PathBuf),
    /// A directory or file that is already open: from [`open_mount`], or any other
    /// implementation of [`HostDir`] (`wasmos_kernel::vfs::MemHostFs` in tests).
    Root(BindRoot),
}

impl fmt::Debug for MountSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HostPath(path) => write!(f, "HostPath({})", path.display()),
            Self::Root(_) => f.write_str("Root(..)"),
        }
    }
}

impl Mount {
    /// Binds the host directory or file at `host_path`.
    pub fn host_path(
        guest_path: impl Into<String>,
        host_path: impl Into<PathBuf>,
        read_only: bool,
    ) -> Self {
        let source = MountSource::HostPath(host_path.into());
        Self { guest_path: guest_path.into(), source, read_only }
    }

    /// Binds a directory that is already open.
    pub fn dir(guest_path: impl Into<String>, dir: Arc<dyn HostDir>, read_only: bool) -> Self {
        let source = MountSource::Root(BindRoot::Dir(dir));
        Self { guest_path: guest_path.into(), source, read_only }
    }

    /// Opens the source. Host filesystem access: call it on the blocking pool.
    pub(crate) fn open(self) -> Result<(String, BindRoot, bool), KernelError> {
        let root = match self.source {
            MountSource::Root(root) => root,
            MountSource::HostPath(path) => open_mount(&path).map_err(|errno| {
                KernelError::invalid_config(format!(
                    "mount `{}`: cannot open host path `{}` ({errno:?})",
                    self.guest_path,
                    path.display()
                ))
            })?,
        };
        Ok((self.guest_path, root, self.read_only))
    }
}

/// Opens the host directory or file at `path` to be mounted. A symbolic link in `path` is
/// followed here, once: the embedder chose the path.
///
/// A file is mounted as its name in its directory, so the mount is the file of that name
/// even after an editor replaced it.
pub fn open_mount(path: &Path) -> Result<BindRoot, Errno> {
    let meta = std::fs::metadata(path).map_err(io_errno)?;
    if meta.is_dir() {
        return open_dir(path).map(BindRoot::Dir);
    }
    let real = std::fs::canonicalize(path).map_err(io_errno)?;
    let name = real.file_name().and_then(|n| n.to_str()).ok_or(Errno::Einval)?;
    let dir = open_dir(real.parent().ok_or(Errno::Einval)?)?;
    Ok(BindRoot::File { dir, name: name.to_string() })
}

#[cfg(unix)]
fn open_dir(path: &Path) -> Result<Arc<dyn HostDir>, Errno> {
    unix::OsDir::open(path)
}

#[cfg(not(unix))]
fn open_dir(path: &Path) -> Result<Arc<dyn HostDir>, Errno> {
    portable::PathDir::open(path)
}

fn io_errno(err: std::io::Error) -> Errno {
    use std::io::ErrorKind;
    match err.kind() {
        ErrorKind::NotFound => Errno::Enoent,
        ErrorKind::PermissionDenied => Errno::Eacces,
        ErrorKind::AlreadyExists => Errno::Eexist,
        ErrorKind::InvalidInput => Errno::Einval,
        ErrorKind::DirectoryNotEmpty => Errno::Enotempty,
        ErrorKind::IsADirectory => Errno::Eisdir,
        ErrorKind::NotADirectory => Errno::Enotdir,
        _ => Errno::Eio,
    }
}

#[cfg(all(test, unix))]
mod tests;

//! [`HostDir`] where the host has no directory descriptors to work through: a directory is
//! its path, and each operation looks at what a name is before acting on it.
//!
//! The kernel still gives one component at a time and resolves symbolic links itself, so a
//! link is never followed by an operation that saw it. Between the look and the act there is
//! a window, which the Unix implementation (`unix.rs`) does not have.

#![forbid(unsafe_code)]

use std::any::Any;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_kernel::vfs::{
    HostAccess, HostDir, HostEntryKind, HostFile, HostMetadata, RenameMode, is_entry_name,
};

use super::file::OsFile;
use super::io_errno;

fn classify(file_type: fs::FileType) -> HostEntryKind {
    if file_type.is_dir() {
        HostEntryKind::Dir
    } else if file_type.is_symlink() {
        HostEntryKind::Symlink
    } else if file_type.is_file() {
        HostEntryKind::File
    } else {
        HostEntryKind::Other
    }
}

#[cfg_attr(unix, allow(dead_code, reason = "a Unix host reads metadata from the descriptor"))]
pub(super) fn metadata_to_host(meta: &fs::Metadata) -> HostMetadata {
    let (mtime_sec, mtime_nsec) = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or((1_700_000_000, 0), |d| {
            (i64::try_from(d.as_secs()).unwrap_or(i64::MAX), i64::from(d.subsec_nanos()))
        });
    let mode = match (meta.is_dir(), meta.permissions().readonly()) {
        (true, _) => 0o755,
        (false, true) => 0o444,
        (false, false) => 0o644,
    };
    HostMetadata {
        kind: classify(meta.file_type()),
        len: meta.len(),
        mtime_sec,
        mtime_nsec,
        dev: 0,
        ino: 0,
        nlink: 1,
        mode,
    }
}

/// A directory of the host, by its path.
#[derive(Debug)]
pub(super) struct PathDir {
    path: PathBuf,
}

impl PathDir {
    pub(super) fn open(path: &Path) -> Result<Arc<dyn HostDir>, Errno> {
        let path = fs::canonicalize(path).map_err(io_errno)?;
        if !fs::metadata(&path).map_err(io_errno)?.is_dir() {
            return Err(Errno::Enotdir);
        }
        Ok(Arc::new(Self { path }))
    }

    fn at(&self, name: &str) -> Result<PathBuf, Errno> {
        if is_entry_name(name) { Ok(self.path.join(name)) } else { Err(Errno::Einval) }
    }

    /// The path of `name` and what it is, itself and not what a link leads to.
    fn seen(&self, name: &str) -> Result<(PathBuf, fs::Metadata), Errno> {
        let path = self.at(name)?;
        let meta = fs::symlink_metadata(&path).map_err(io_errno)?;
        Ok((path, meta))
    }
}

impl HostDir for PathDir {
    fn metadata(&self) -> Result<HostMetadata, Errno> {
        fs::metadata(&self.path).map(|m| metadata_to_host(&m)).map_err(io_errno)
    }

    fn set_mode(&self, _mode: u32) -> Result<(), Errno> {
        Err(Errno::Eperm)
    }

    fn lookup(&self, name: &str) -> Result<HostMetadata, Errno> {
        self.seen(name).map(|(_, meta)| metadata_to_host(&meta))
    }

    fn open_dir(&self, name: &str) -> Result<Arc<dyn HostDir>, Errno> {
        let (path, meta) = self.seen(name)?;
        if !meta.is_dir() {
            return Err(Errno::Enotdir);
        }
        Ok(Arc::new(Self { path }))
    }

    fn open_file(&self, name: &str, access: HostAccess) -> Result<Arc<dyn HostFile>, Errno> {
        let (path, meta) = self.seen(name)?;
        if meta.file_type().is_symlink() {
            return Err(Errno::Eloop);
        }
        if meta.is_dir() {
            return Err(Errno::Eisdir);
        }
        let mut opts = fs::OpenOptions::new();
        opts.read(access.read || !access.write).write(access.write);
        Ok(OsFile::open(opts.open(path).map_err(io_errno)?, access))
    }

    fn create_file(
        &self,
        name: &str,
        _mode: u32,
        access: HostAccess,
    ) -> Result<Arc<dyn HostFile>, Errno> {
        let mut opts = fs::OpenOptions::new();
        opts.read(access.read).write(true).create_new(true);
        Ok(OsFile::open(opts.open(self.at(name)?).map_err(io_errno)?, access))
    }

    fn mkdir(&self, name: &str, _mode: u32) -> Result<(), Errno> {
        fs::create_dir(self.at(name)?).map_err(io_errno)
    }

    fn set_mode_of(&self, name: &str, _mode: u32) -> Result<(), Errno> {
        self.seen(name).and(Err(Errno::Eperm))
    }

    fn unlink(&self, name: &str, remove_dir: bool) -> Result<(), Errno> {
        let path = self.at(name)?;
        if remove_dir { fs::remove_dir(path) } else { fs::remove_file(path) }.map_err(io_errno)
    }

    fn rename(
        &self,
        name: &str,
        to: &dyn HostDir,
        to_name: &str,
        mode: RenameMode,
    ) -> Result<(), Errno> {
        let to = to.as_any().downcast_ref::<Self>().ok_or(Errno::Exdev)?;
        match mode {
            RenameMode::Replace => fs::rename(self.at(name)?, to.at(to_name)?).map_err(io_errno),
            // No atomic `RENAME_NOREPLACE` / `RENAME_EXCHANGE` by path.
            RenameMode::NoReplace | RenameMode::Exchange => Err(Errno::Einval),
        }
    }

    fn hard_link(&self, name: &str, to: &dyn HostDir, to_name: &str) -> Result<(), Errno> {
        let to = to.as_any().downcast_ref::<Self>().ok_or(Errno::Exdev)?;
        fs::hard_link(self.at(name)?, to.at(to_name)?).map_err(io_errno)
    }

    fn symlink(&self, target: &str, name: &str) -> Result<(), Errno> {
        let path = self.at(name)?;
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, path).map_err(io_errno)
        }
        #[cfg(not(unix))]
        {
            let _ = (target, path);
            Err(Errno::Eopnotsupp)
        }
    }

    fn readlink(&self, name: &str) -> Result<String, Errno> {
        let target = fs::read_link(self.at(name)?).map_err(io_errno)?;
        Ok(target.to_string_lossy().into_owned())
    }

    fn read_dir(&self, visit: &mut dyn FnMut(&str, HostEntryKind) -> bool) -> Result<(), Errno> {
        for item in fs::read_dir(&self.path).map_err(io_errno)?.flatten() {
            let name = item.file_name().to_string_lossy().into_owned();
            let kind = item.file_type().map_or(HostEntryKind::Other, classify);
            if !visit(&name, kind) {
                break;
            }
        }
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

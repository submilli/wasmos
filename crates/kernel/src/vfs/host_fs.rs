//! Host filesystem Dependency Inversion trait (`HostFs`) and default `std::fs` backend (`StdHostFs`).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use wasmos_abi::Errno;

pub use self::map::{HostFileId, HostFileMapping, MappedFile};
pub use super::bind::{BindMount, ResolvedBind, resolve_in_bind};

#[path = "host_fs_io.rs"]
mod io;
#[path = "host_fs_map.rs"]
mod map;
#[path = "host_fs_mode.rs"]
mod mode;
use super::overlay::RenameMode;
use io::{
    classify_file_type, io_to_errno, metadata_to_host, read_all_file, read_at_file, write_at_file,
};

/// Host filesystem entry kind returned by [`HostFs`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostEntryKind {
    File,
    Dir,
    Symlink,
    Other,
}

/// Host filesystem metadata without following the final symlink component.
///
/// `dev`, `ino` and `nlink` are the host's identity of the entry; a backend that cannot tell
/// leaves `ino` at 0, and the bind table then makes up an inode number from the guest path.
/// `mode` is the host's permission bits (`st_mode & 0o7777`); the file type is `kind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostMetadata {
    pub kind: HostEntryKind,
    pub len: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
    pub dev: u64,
    pub ino: u64,
    pub nlink: u64,
    pub mode: u32,
}

impl HostMetadata {
    #[must_use]
    pub const fn is_dir(self) -> bool {
        matches!(self.kind, HostEntryKind::Dir)
    }

    #[must_use]
    pub const fn is_symlink(self) -> bool {
        matches!(self.kind, HostEntryKind::Symlink)
    }

    /// Whether `self` and `other` name the same host file (both identities known and equal).
    #[must_use]
    pub const fn same_file(self, other: Self) -> bool {
        self.ino != 0 && self.ino == other.ino && self.dev == other.dev
    }
}

/// Open host file handle detached from path resolution so `BindTable` can drop `ns_locks`
/// before performing blocking reads or writes.
pub trait HostFile: Send {
    fn metadata(&self) -> Result<HostMetadata, Errno>;
    fn read_all(&mut self, max_bytes: u64) -> Result<Vec<u8>, Errno>;
    fn read_at(&mut self, offset: u64, max_len: usize) -> Result<Vec<u8>, Errno>;
    fn write_at(
        &mut self,
        offset: u64,
        data: &[u8],
        append: bool,
        max_end: u64,
    ) -> Result<(usize, u64), Errno>;
}

/// Host filesystem abstraction enabling Dependency Inversion for sandboxed bind mounts.
pub trait HostFs: Send + Sync {
    fn canonicalize(&self, path: &Path) -> Result<PathBuf, Errno>;
    fn symlink_metadata(&self, path: &Path) -> Result<HostMetadata, Errno>;
    fn read_all(&self, path: &Path, max_bytes: u64) -> Result<Vec<u8>, Errno>;
    fn read_at(&self, path: &Path, offset: u64, max_len: usize) -> Result<Vec<u8>, Errno>;
    fn create_empty(&self, path: &Path) -> Result<(), Errno>;
    fn write_at(
        &self,
        path: &Path,
        offset: u64,
        data: &[u8],
        append: bool,
        max_end: u64,
    ) -> Result<(usize, u64), Errno>;
    fn truncate(&self, path: &Path, length: u64) -> Result<(), Errno>;
    /// Creates the directory `path` with exactly `mode`, whatever the host's umask.
    fn mkdir(&self, path: &Path, mode: u32) -> Result<(), Errno>;
    /// Creates `path` as a new empty file with exactly `mode`, whatever the host's umask;
    /// `EEXIST` if anything is there. The default, for backends that keep no modes, ignores
    /// `mode`.
    fn create_file(&self, path: &Path, _mode: u32) -> Result<(), Errno> {
        if self.symlink_metadata(path).is_ok() {
            return Err(Errno::Eexist);
        }
        self.create_empty(path)
    }
    /// Sets the permission bits of `path` to `mode` (`chmod`), refusing a final symlink
    /// (`ELOOP`). The kernel has already cleared what the host must not get. The default, for
    /// backends that keep no modes, refuses with `EPERM`.
    fn set_mode(&self, _path: &Path, _mode: u32) -> Result<(), Errno> {
        Err(Errno::Eperm)
    }
    fn unlink(&self, path: &Path, remove_dir: bool) -> Result<(), Errno>;
    fn rename(&self, from: &Path, to: &Path) -> Result<(), Errno>;
    /// `rename` with `renameat2` semantics: [`RenameMode::NoReplace`] fails with `EEXIST` if
    /// `to` exists and [`RenameMode::Exchange`] swaps the two, each in one host operation. A
    /// backend that cannot do that atomically gives `EINVAL`, as Linux does for a filesystem
    /// without the flag; it must not emulate it with separate steps.
    fn rename_with(&self, from: &Path, to: &Path, mode: RenameMode) -> Result<(), Errno> {
        match mode {
            RenameMode::Replace => self.rename(from, to),
            RenameMode::NoReplace | RenameMode::Exchange => Err(Errno::Einval),
        }
    }
    fn hard_link(&self, src: &Path, dst: &Path) -> Result<(), Errno>;
    fn symlink(&self, target: &str, link_path: &Path) -> Result<(), Errno>;
    fn readlink(&self, path: &Path) -> Result<PathBuf, Errno>;
    fn readdir(&self, path: &Path) -> Result<Vec<(String, HostEntryKind)>, Errno>;
    /// Opens `path` for reading so callers may drop namespace locks before blocking I/O.
    fn open_read(&self, _path: &Path) -> Result<Option<Box<dyn HostFile>>, Errno> {
        Ok(None)
    }
    /// Opens the regular file at `path` so that a shared mapping can map the file itself,
    /// for writing too if `writable`. From then until the returned
    /// [`HostFileMapping::pin`] is dropped, [`Self::truncate`] and [`Self::create_empty`]
    /// refuse to make the file shorter (`ETXTBSY`; `docs/arch.md` I10, §11.5). `None` where
    /// that cannot be done (not a regular file, or a backend without host files), and the
    /// mapping is then a copy of the file.
    fn open_mapping(&self, _path: &Path, _writable: bool) -> Result<Option<HostFileMapping>, Errno> {
        Ok(None)
    }
    /// Opens `path` for writing so callers may drop namespace locks before blocking I/O.
    fn open_write(&self, _path: &Path, _append: bool) -> Result<Option<Box<dyn HostFile>>, Errno> {
        Ok(None)
    }
    /// Reads up to `max_entries` entries (bounded by `max_budget_bytes` using `overhead` bytes per
    /// entry), returning `(entries, budget_truncated)`.
    fn readdir_page(
        &self,
        path: &Path,
        exclude: &BTreeSet<String>,
        skip: usize,
        max_entries: usize,
        max_budget_bytes: u64,
        entry_overhead: u64,
    ) -> Result<(Vec<(String, HostEntryKind)>, bool), Errno> {
        let all = self.readdir(path)?;
        let mut out = Vec::new();
        let mut used = 0_u64;
        let mut truncated = false;
        for (name, kind) in all.into_iter().filter(|(n, _)| !exclude.contains(n)).skip(skip) {
            if out.len() >= max_entries {
                break;
            }
            let cost = u64::try_from(name.len())
                .unwrap_or(u64::MAX)
                .saturating_add(entry_overhead);
            if used.saturating_add(cost) > max_budget_bytes {
                truncated = true;
                break;
            }
            used = used.saturating_add(cost);
            out.push((name, kind));
        }
        Ok((out, truncated))
    }
}

/// Default [`HostFs`] backed by `std::fs`.
#[derive(Clone, Copy, Debug, Default)]
pub struct StdHostFs;

fn reject_final_symlink(path: &Path) -> Result<(), Errno> {
    if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(Errno::Eloop);
    }
    Ok(())
}

struct StdHostFile(fs::File);

impl HostFile for StdHostFile {
    fn metadata(&self) -> Result<HostMetadata, Errno> {
        self.0.metadata().map(|m| metadata_to_host(&m)).map_err(io_to_errno)
    }

    fn read_all(&mut self, max_bytes: u64) -> Result<Vec<u8>, Errno> {
        read_all_file(&mut self.0, max_bytes)
    }

    fn read_at(&mut self, offset: u64, max_len: usize) -> Result<Vec<u8>, Errno> {
        read_at_file(&mut self.0, offset, max_len)
    }

    fn write_at(
        &mut self,
        offset: u64,
        data: &[u8],
        append: bool,
        max_end: u64,
    ) -> Result<(usize, u64), Errno> {
        write_at_file(&mut self.0, offset, data, append, max_end)
    }
}

impl HostFs for StdHostFs {
    fn canonicalize(&self, path: &Path) -> Result<PathBuf, Errno> {
        fs::canonicalize(path).map_err(io_to_errno)
    }

    fn create_empty(&self, path: &Path) -> Result<(), Errno> {
        reject_final_symlink(path)?;
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(false);
        map::set_len(&mode::overriding(path, 0o200, || opts.open(path))?, 0)
    }

    fn mkdir(&self, path: &Path, mode: u32) -> Result<(), Errno> {
        mode::mkdir(path, mode)
    }

    fn create_file(&self, path: &Path, mode: u32) -> Result<(), Errno> {
        mode::create_file(path, mode)
    }

    fn set_mode(&self, path: &Path, mode: u32) -> Result<(), Errno> {
        reject_final_symlink(path)?;
        mode::set_mode(path, mode)
    }

    fn rename(&self, from: &Path, to: &Path) -> Result<(), Errno> {
        fs::rename(from, to).map_err(io_to_errno)
    }

    fn rename_with(&self, from: &Path, to: &Path, mode: RenameMode) -> Result<(), Errno> {
        match mode {
            RenameMode::Replace => self.rename(from, to),
            RenameMode::NoReplace | RenameMode::Exchange => io::rename_flags(from, to, mode),
        }
    }

    fn hard_link(&self, src: &Path, dst: &Path) -> Result<(), Errno> {
        fs::hard_link(src, dst).map_err(io_to_errno)
    }

    fn readlink(&self, path: &Path) -> Result<PathBuf, Errno> {
        fs::read_link(path).map_err(io_to_errno)
    }

    fn symlink_metadata(&self, path: &Path) -> Result<HostMetadata, Errno> {
        fs::symlink_metadata(path)
            .map(|m| metadata_to_host(&m))
            .map_err(io_to_errno)
    }

    fn open_read(&self, path: &Path) -> Result<Option<Box<dyn HostFile>>, Errno> {
        reject_final_symlink(path)?;
        let f = mode::overriding(path, 0o400, || fs::File::open(path))?;
        Ok(Some(Box::new(StdHostFile(f))))
    }

    fn open_write(&self, path: &Path, append: bool) -> Result<Option<Box<dyn HostFile>>, Errno> {
        reject_final_symlink(path)?;
        let mut opts = fs::OpenOptions::new();
        opts.create(true).truncate(false);
        if append {
            opts.append(true);
        } else {
            opts.write(true);
        }
        let f = mode::overriding(path, 0o200, || opts.open(path))?;
        Ok(Some(Box::new(StdHostFile(f))))
    }

    fn read_all(&self, path: &Path, max_bytes: u64) -> Result<Vec<u8>, Errno> {
        reject_final_symlink(path)?;
        let mut f = mode::overriding(path, 0o400, || fs::File::open(path))?;
        read_all_file(&mut f, max_bytes)
    }

    fn read_at(&self, path: &Path, offset: u64, max_len: usize) -> Result<Vec<u8>, Errno> {
        reject_final_symlink(path)?;
        let mut f = mode::overriding(path, 0o400, || fs::File::open(path))?;
        read_at_file(&mut f, offset, max_len)
    }

    fn write_at(
        &self,
        path: &Path,
        offset: u64,
        data: &[u8],
        append: bool,
        max_end: u64,
    ) -> Result<(usize, u64), Errno> {
        reject_final_symlink(path)?;
        let mut opts = fs::OpenOptions::new();
        opts.create(true).truncate(false);
        if append {
            opts.append(true);
        } else {
            opts.write(true);
        }
        let mut f = mode::overriding(path, 0o200, || opts.open(path))?;
        write_at_file(&mut f, offset, data, append, max_end)
    }

    fn truncate(&self, path: &Path, length: u64) -> Result<(), Errno> {
        reject_final_symlink(path)?;
        let mut opts = fs::OpenOptions::new();
        opts.write(true);
        map::set_len(&mode::overriding(path, 0o200, || opts.open(path))?, length)
    }

    fn open_mapping(&self, path: &Path, writable: bool) -> Result<Option<HostFileMapping>, Errno> {
        map::open(path, writable)
    }

    fn unlink(&self, path: &Path, remove_dir: bool) -> Result<(), Errno> {
        if remove_dir {
            fs::remove_dir(path)
        } else {
            fs::remove_file(path)
        }
        .map_err(io_to_errno)
    }

    fn symlink(&self, target: &str, link_path: &Path) -> Result<(), Errno> {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, link_path).map_err(io_to_errno)
        }
        #[cfg(not(unix))]
        {
            let _ = (target, link_path);
            Err(Errno::Eopnotsupp)
        }
    }

    fn readdir(&self, path: &Path) -> Result<Vec<(String, HostEntryKind)>, Errno> {
        reject_final_symlink(path)?;
        let mut out = Vec::new();
        for item in mode::overriding(path, 0o500, || fs::read_dir(path))?.flatten() {
            let name = item.file_name().to_string_lossy().into_owned();
            out.push((name, item.file_type().map_or(HostEntryKind::Other, classify_file_type)));
        }
        Ok(out)
    }

    fn readdir_page(
        &self,
        path: &Path,
        exclude: &BTreeSet<String>,
        skip: usize,
        max_entries: usize,
        max_budget_bytes: u64,
        entry_overhead: u64,
    ) -> Result<(Vec<(String, HostEntryKind)>, bool), Errno> {
        reject_final_symlink(path)?;
        let rd = mode::overriding(path, 0o500, || fs::read_dir(path))?;
        if max_entries == 0 {
            return Ok((Vec::new(), false));
        }
        let mut out = Vec::new();
        let mut seen = 0_usize;
        let mut used = 0_u64;
        let mut truncated = false;
        for item in rd.flatten() {
            let name = item.file_name().to_string_lossy().into_owned();
            if exclude.contains(&name) {
                continue;
            }
            if seen < skip {
                seen = seen.saturating_add(1);
                continue;
            }
            let cost = u64::try_from(name.len())
                .unwrap_or(u64::MAX)
                .saturating_add(entry_overhead);
            if used.saturating_add(cost) > max_budget_bytes {
                truncated = true;
                break;
            }
            used = used.saturating_add(cost);
            let kind = item.file_type().map_or(HostEntryKind::Other, classify_file_type);
            out.push((name, kind));
            if out.len() >= max_entries {
                break;
            }
        }
        Ok((out, truncated))
    }
}

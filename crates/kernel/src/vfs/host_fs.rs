//! Host filesystem Dependency Inversion trait (`HostFs`) and default `std::fs` backend (`StdHostFs`).

#![forbid(unsafe_code)]

use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use wasmos_abi::Errno;

pub use super::bind::{BindMount, ResolvedBind, resolve_in_bind};

/// Host filesystem entry kind returned by [`HostFs`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostEntryKind {
    File,
    Dir,
    Symlink,
    Other,
}

/// Host filesystem metadata without following the final symlink component.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostMetadata {
    pub kind: HostEntryKind,
    pub len: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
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
    fn mkdir(&self, path: &Path, mode: u32) -> Result<(), Errno>;
    fn unlink(&self, path: &Path, remove_dir: bool) -> Result<(), Errno>;
    fn rename(&self, from: &Path, to: &Path) -> Result<(), Errno>;
    fn hard_link(&self, src: &Path, dst: &Path) -> Result<(), Errno>;
    fn symlink(&self, target: &str, link_path: &Path) -> Result<(), Errno>;
    fn readlink(&self, path: &Path) -> Result<PathBuf, Errno>;
    fn readdir(&self, path: &Path) -> Result<Vec<(String, HostEntryKind)>, Errno>;
}

/// Default [`HostFs`] backed by `std::fs`.
#[derive(Clone, Copy, Debug, Default)]
pub struct StdHostFs;

fn classify_file_type(ft: fs::FileType) -> HostEntryKind {
    if ft.is_dir() {
        HostEntryKind::Dir
    } else if ft.is_symlink() {
        HostEntryKind::Symlink
    } else if ft.is_file() {
        HostEntryKind::File
    } else {
        HostEntryKind::Other
    }
}

fn file_read_at_once(file: &fs::File, buf: &mut [u8], offset: u64) -> std::io::Result<usize> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.read_at(buf, offset)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        file.seek_read(buf, offset)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let mut f = file;
        f.seek(SeekFrom::Start(offset))?;
        f.read(buf)
    }
}

impl HostFs for StdHostFs {
    fn canonicalize(&self, path: &Path) -> Result<PathBuf, Errno> {
        fs::canonicalize(path).map_err(io_to_errno)
    }

    fn create_empty(&self, path: &Path) -> Result<(), Errno> {
        fs::write(path, b"").map_err(io_to_errno)
    }

    fn mkdir(&self, path: &Path, _mode: u32) -> Result<(), Errno> {
        fs::create_dir(path).map_err(io_to_errno)
    }

    fn rename(&self, from: &Path, to: &Path) -> Result<(), Errno> {
        fs::rename(from, to).map_err(io_to_errno)
    }

    fn hard_link(&self, src: &Path, dst: &Path) -> Result<(), Errno> {
        fs::hard_link(src, dst).map_err(io_to_errno)
    }

    fn readlink(&self, path: &Path) -> Result<PathBuf, Errno> {
        fs::read_link(path).map_err(io_to_errno)
    }

    fn symlink_metadata(&self, path: &Path) -> Result<HostMetadata, Errno> {
        let meta = fs::symlink_metadata(path).map_err(io_to_errno)?;
        let (mtime_sec, mtime_nsec) = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or((1_700_000_000, 0), |d| {
                (i64::try_from(d.as_secs()).unwrap_or(i64::MAX), i64::from(d.subsec_nanos()))
            });
        Ok(HostMetadata { kind: classify_file_type(meta.file_type()), len: meta.len(), mtime_sec, mtime_nsec })
    }

    fn read_all(&self, path: &Path, max_bytes: u64) -> Result<Vec<u8>, Errno> {
        let f = fs::File::open(path).map_err(io_to_errno)?;
        let meta = f.metadata().map_err(io_to_errno)?;
        if meta.is_dir() {
            return Err(Errno::Eisdir);
        }
        if meta.len() > max_bytes {
            return Err(Errno::Enomem);
        }
        let mut out = Vec::new();
        if meta.is_file() {
            let init = usize::try_from(meta.len()).map_err(|_| Errno::Enomem)?;
            out.try_reserve_exact(init).map_err(|_| Errno::Enomem)?;
        }
        f.take(max_bytes.saturating_add(1))
            .read_to_end(&mut out)
            .map_err(io_to_errno)?;
        if u64::try_from(out.len()).unwrap_or(u64::MAX) > max_bytes {
            return Err(Errno::Enomem);
        }
        Ok(out)
    }

    fn read_at(&self, path: &Path, offset: u64, max_len: usize) -> Result<Vec<u8>, Errno> {
        let f = fs::File::open(path).map_err(io_to_errno)?;
        let meta = f.metadata().map_err(io_to_errno)?;
        if meta.is_dir() {
            return Err(Errno::Eisdir);
        }
        if max_len == 0 {
            return Ok(Vec::new());
        }
        if meta.is_file() {
            let rem = meta.len().saturating_sub(offset);
            let to_read = usize::try_from(rem).unwrap_or(usize::MAX).min(max_len);
            if to_read == 0 {
                return Ok(Vec::new());
            }
            let mut out = Vec::new();
            out.try_reserve_exact(to_read).map_err(|_| Errno::Enomem)?;
            out.resize(to_read, 0);
            let mut done = 0_usize;
            while done < to_read {
                let Some(dst) = out.get_mut(done..to_read) else {
                    break;
                };
                let pos = offset
                    .checked_add(u64::try_from(done).unwrap_or(u64::MAX))
                    .ok_or(Errno::Eio)?;
                match file_read_at_once(&f, dst, pos) {
                    Ok(0) => break,
                    Ok(n) => done = done.saturating_add(n),
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(io_to_errno(e)),
                }
            }
            out.truncate(done);
            return Ok(out);
        }
        let mut f = f;
        let _ = f.seek(SeekFrom::Start(offset));
        let mut out = Vec::new();
        f.take(u64::try_from(max_len).unwrap_or(u64::MAX))
            .read_to_end(&mut out)
            .map_err(io_to_errno)?;
        Ok(out)
    }

    fn write_at(
        &self,
        path: &Path,
        offset: u64,
        data: &[u8],
        append: bool,
        max_end: u64,
    ) -> Result<(usize, u64), Errno> {
        let data_len = u64::try_from(data.len()).map_err(|_| Errno::Efbig)?;
        let mut f = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(path)
            .map_err(io_to_errno)?;
        let actual_pos = f
            .seek(if append { SeekFrom::End(0) } else { SeekFrom::Start(offset) })
            .map_err(io_to_errno)?;
        let actual_end = actual_pos.checked_add(data_len).ok_or(Errno::Efbig)?;
        if actual_end > max_end {
            return Err(Errno::Enospc);
        }
        f.write_all(data).map_err(io_to_errno)?;
        Ok((data.len(), actual_end))
    }

    fn truncate(&self, path: &Path, length: u64) -> Result<(), Errno> {
        fs::OpenOptions::new()
            .write(true)
            .open(path)
            .and_then(|f| f.set_len(length))
            .map_err(io_to_errno)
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
        let mut out = Vec::new();
        for item in fs::read_dir(path).map_err(io_to_errno)?.flatten() {
            let name = item.file_name().to_string_lossy().into_owned();
            out.push((name, item.file_type().map_or(HostEntryKind::Other, classify_file_type)));
        }
        Ok(out)
    }
}

fn io_to_errno(err: std::io::Error) -> Errno {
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

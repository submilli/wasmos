//! [`HostFile`] over an open file of the host: what a descriptor of a bind-mounted file
//! holds. Reads and writes are positioned, so descriptions that share nothing but the file
//! never disturb each other, and the file is the one that was opened whatever its name does.

#![forbid(unsafe_code)]

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::sync::{Arc, Mutex, PoisonError};

use wasmos_abi::Errno;
use wasmos_kernel::vfs::{HostAccess, HostEntryKind, HostFile, HostFileMapping, HostMetadata};

use super::{io_errno, map};

/// How much more of a file that grew while it was read is asked for at a time.
const GROWTH_STEP: usize = 64 << 10;

#[derive(Debug)]
pub(super) struct OsFile {
    file: File,
    access: HostAccess,
    /// Whether the descriptor is in append mode now. Held across each write: a write at an
    /// offset and an append never run on the descriptor at once.
    appending: Mutex<bool>,
}

impl OsFile {
    pub(super) fn open(file: File, access: HostAccess) -> Arc<dyn HostFile> {
        Arc::new(Self { file, access, appending: Mutex::new(false) })
    }
}

#[cfg(unix)]
fn metadata_of(file: &File) -> Result<HostMetadata, Errno> {
    super::unix::fd_metadata(file)
}

#[cfg(not(unix))]
fn metadata_of(file: &File) -> Result<HostMetadata, Errno> {
    file.metadata().map(|m| super::portable::metadata_to_host(&m)).map_err(io_errno)
}

fn read_at_once(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    #[cfg(unix)]
    {
        std::os::unix::fs::FileExt::read_at(file, buf, offset)
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::FileExt::seek_read(file, buf, offset)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let mut f = file;
        f.seek(SeekFrom::Start(offset))?;
        f.read(buf)
    }
}

fn write_at_once(file: &File, buf: &[u8], offset: u64) -> io::Result<usize> {
    #[cfg(unix)]
    {
        std::os::unix::fs::FileExt::write_at(file, buf, offset)
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::FileExt::seek_write(file, buf, offset)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let mut f = file;
        f.seek(SeekFrom::Start(offset))?;
        f.write(buf)
    }
}

/// Fills `buf` from `offset`, stopping early only at the end of the file.
fn read_full_at(file: &File, buf: &mut [u8], offset: u64) -> Result<usize, Errno> {
    let mut done = 0_usize;
    while let Some(dst) = buf.get_mut(done..).filter(|d| !d.is_empty()) {
        let pos = offset.checked_add(u64::try_from(done).unwrap_or(u64::MAX)).ok_or(Errno::Eio)?;
        match read_at_once(file, dst, pos) {
            Ok(0) => break,
            Ok(n) => done = done.saturating_add(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(io_errno(e)),
        }
    }
    Ok(done)
}

fn write_full_at(file: &File, data: &[u8], offset: u64) -> Result<(), Errno> {
    let mut done = 0_usize;
    while let Some(src) = data.get(done..).filter(|d| !d.is_empty()) {
        let pos = offset.checked_add(u64::try_from(done).unwrap_or(u64::MAX)).ok_or(Errno::Efbig)?;
        match write_at_once(file, src, pos) {
            Ok(0) => return Err(Errno::Eio),
            Ok(n) => done = done.saturating_add(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(io_errno(e)),
        }
    }
    Ok(())
}

/// Appends `data`: with `O_APPEND` where the host has it, so the write lands at the end of
/// the file even when another process of the host appends to it too.
fn append(file: &File, appending: &mut bool, data: &[u8]) -> Result<Option<u64>, Errno> {
    #[cfg(unix)]
    super::unix::set_append(file, appending, true)?;
    #[cfg(not(unix))]
    {
        *appending = false;
        let mut f = file;
        f.seek(SeekFrom::End(0)).map_err(io_errno)?;
    }
    let mut f = file;
    f.write_all(data).map_err(io_errno)?;
    Ok(f.stream_position().ok())
}

/// A buffer of `len` zero bytes appended to `out`, or `ENOMEM`.
fn grow(out: &mut Vec<u8>, len: usize) -> Result<&mut [u8], Errno> {
    let have = out.len();
    out.try_reserve_exact(len).map_err(|_| Errno::Enomem)?;
    out.resize(have.saturating_add(len), 0);
    out.get_mut(have..).ok_or(Errno::Eio)
}

impl HostFile for OsFile {
    fn metadata(&self) -> Result<HostMetadata, Errno> {
        metadata_of(&self.file)
    }

    fn read_at(&self, offset: u64, max_len: usize) -> Result<Vec<u8>, Errno> {
        let meta = self.metadata()?;
        if meta.is_dir() {
            return Err(Errno::Eisdir);
        }
        let mut out = Vec::new();
        if max_len == 0 {
            return Ok(out);
        }
        if meta.kind != HostEntryKind::File {
            // A pipe or a device: it has no positions.
            let mut f = &self.file;
            let _ = f.seek(SeekFrom::Start(offset));
            let limit = u64::try_from(max_len).unwrap_or(u64::MAX);
            f.take(limit).read_to_end(&mut out).map_err(io_errno)?;
            return Ok(out);
        }
        let rest = meta.len.saturating_sub(offset);
        let want = usize::try_from(rest).unwrap_or(usize::MAX).min(max_len);
        let done = read_full_at(&self.file, grow(&mut out, want)?, offset)?;
        out.truncate(done);
        Ok(out)
    }

    fn read_all(&self, max_bytes: u64) -> Result<Vec<u8>, Errno> {
        let meta = self.metadata()?;
        if meta.is_dir() {
            return Err(Errno::Eisdir);
        }
        if meta.len > max_bytes {
            return Err(Errno::Enomem);
        }
        let mut out = Vec::new();
        if meta.kind == HostEntryKind::File {
            // One byte past the limit is read, to tell a file that grew beyond it.
            let cap = usize::try_from(max_bytes).unwrap_or(usize::MAX).saturating_add(1);
            let mut step = usize::try_from(meta.len).map_err(|_| Errno::Enomem)?.saturating_add(1);
            loop {
                let have = out.len();
                let want = step.min(cap.saturating_sub(have));
                let pos = u64::try_from(have).map_err(|_| Errno::Enomem)?;
                let done = read_full_at(&self.file, grow(&mut out, want)?, pos)?;
                out.truncate(have.saturating_add(done));
                if done < want || want == 0 {
                    break;
                }
                step = GROWTH_STEP;
            }
        } else {
            let stream = (&self.file).take(max_bytes.saturating_add(1));
            { stream }.read_to_end(&mut out).map_err(io_errno)?;
        }
        if u64::try_from(out.len()).unwrap_or(u64::MAX) > max_bytes {
            return Err(Errno::Enomem);
        }
        Ok(out)
    }

    fn write_at(
        &self,
        offset: u64,
        data: &[u8],
        append_mode: bool,
        max_end: u64,
    ) -> Result<(usize, u64), Errno> {
        let len = u64::try_from(data.len()).map_err(|_| Errno::Efbig)?;
        let mut appending = self.appending.lock().unwrap_or_else(PoisonError::into_inner);
        let start = if append_mode { self.metadata()?.len } else { offset };
        let end = start.checked_add(len).ok_or(Errno::Efbig)?;
        if end > max_end {
            return Err(Errno::Enospc);
        }
        if append_mode {
            let at = append(&self.file, &mut appending, data)?;
            return Ok((data.len(), at.filter(|_| !data.is_empty()).unwrap_or(end)));
        }
        #[cfg(unix)]
        super::unix::set_append(&self.file, &mut appending, false)?;
        write_full_at(&self.file, data, offset)?;
        Ok((data.len(), end))
    }

    fn set_len(&self, length: u64) -> Result<(), Errno> {
        map::set_len(&self.file, || self.metadata(), length)
    }

    fn set_mode(&self, mode: u32) -> Result<(), Errno> {
        #[cfg(unix)]
        {
            super::unix_mode::set_mode_fd(&self.file, mode)
        }
        #[cfg(not(unix))]
        {
            let _ = mode;
            Err(Errno::Eperm)
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    fn mapping(&self, writable: bool) -> Result<Option<HostFileMapping>, Errno> {
        let meta = self.metadata()?;
        if meta.kind != HostEntryKind::File {
            return Ok(None);
        }
        let id = (meta.dev, meta.ino);
        // Another handle of this very file: the mapping is of what the descriptor holds.
        let file = self.file.try_clone().map_err(io_errno)?;
        let writable = writable && self.access.write;
        Ok(Some(HostFileMapping { file, writable, id, pin: Box::new(map::MappedFile::new(id)) }))
    }

    /// This host has no identity for a file to tell two mappings of it by.
    #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
    fn mapping(&self, _writable: bool) -> Result<Option<HostFileMapping>, Errno> {
        let _ = self.access;
        Ok(None)
    }
}

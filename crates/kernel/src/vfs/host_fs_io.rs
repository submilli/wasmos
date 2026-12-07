//! `std::fs` helpers behind [`StdHostFs`](super::StdHostFs): positioned reads and writes on open
//! files, host metadata (identity included) and `io::Error` to `Errno` mapping.

#![forbid(unsafe_code)]

use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};

use wasmos_abi::Errno;

use super::{HostEntryKind, HostMetadata, RenameMode};

pub(super) fn classify_file_type(ft: fs::FileType) -> HostEntryKind {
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

pub(super) fn metadata_to_host(meta: &fs::Metadata) -> HostMetadata {
    let (mtime_sec, mtime_nsec) = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or((1_700_000_000, 0), |d| {
            (i64::try_from(d.as_secs()).unwrap_or(i64::MAX), i64::from(d.subsec_nanos()))
        });
    let (dev, ino, nlink) = host_identity(meta);
    HostMetadata {
        kind: classify_file_type(meta.file_type()),
        len: meta.len(),
        mtime_sec,
        mtime_nsec,
        dev,
        ino,
        nlink,
        mode: super::mode::perm_bits(meta),
    }
}

#[cfg(unix)]
fn host_identity(meta: &fs::Metadata) -> (u64, u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (meta.dev(), meta.ino(), meta.nlink())
}

#[cfg(not(unix))]
fn host_identity(_meta: &fs::Metadata) -> (u64, u64, u64) {
    (0, 0, 1)
}

pub(super) fn read_all_file(f: &mut fs::File, max_bytes: u64) -> Result<Vec<u8>, Errno> {
    let meta = f.metadata().map_err(io_to_errno)?;
    if meta.is_dir() {
        return Err(Errno::Eisdir);
    }
    if meta.len() > max_bytes {
        return Err(Errno::Enomem);
    }
    let _ = f.seek(SeekFrom::Start(0));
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

pub(super) fn read_at_file(f: &mut fs::File, offset: u64, max_len: usize) -> Result<Vec<u8>, Errno> {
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
            match file_read_at_once(f, dst, pos) {
                Ok(0) => break,
                Ok(n) => done = done.saturating_add(n),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(io_to_errno(e)),
            }
        }
        out.truncate(done);
        return Ok(out);
    }
    let _ = f.seek(SeekFrom::Start(offset));
    let mut out = Vec::new();
    f.take(u64::try_from(max_len).unwrap_or(u64::MAX))
        .read_to_end(&mut out)
        .map_err(io_to_errno)?;
    Ok(out)
}

pub(super) fn write_at_file(
    f: &mut fs::File,
    offset: u64,
    data: &[u8],
    append: bool,
    max_end: u64,
) -> Result<(usize, u64), Errno> {
    let data_len = u64::try_from(data.len()).map_err(|_| Errno::Efbig)?;
    let est_pos = if append {
        f.metadata().map_err(io_to_errno)?.len()
    } else {
        f.seek(SeekFrom::Start(offset)).map_err(io_to_errno)?
    };
    let est_end = est_pos.checked_add(data_len).ok_or(Errno::Efbig)?;
    if est_end > max_end {
        return Err(Errno::Enospc);
    }
    f.write_all(data).map_err(io_to_errno)?;
    let actual_end = if append && !data.is_empty() {
        f.stream_position().unwrap_or(est_end)
    } else {
        est_end
    };
    Ok((data.len(), actual_end))
}

pub(super) fn io_to_errno(err: std::io::Error) -> Errno {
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

/// `renameat2(from, to, RENAME_NOREPLACE | RENAME_EXCHANGE)` on the host: Linux `renameat2`,
/// or `renameatx_np` with `RENAME_EXCL` / `RENAME_SWAP` on Apple systems. A host filesystem
/// that does not support the flag answers `EINVAL`, as Linux does.
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
pub(super) fn rename_flags(
    from: &std::path::Path,
    to: &std::path::Path,
    mode: RenameMode,
) -> Result<(), Errno> {
    use rustix::fs::{CWD, RenameFlags, renameat_with};
    let flags = match mode {
        RenameMode::Replace => RenameFlags::empty(),
        RenameMode::NoReplace => RenameFlags::NOREPLACE,
        RenameMode::Exchange => RenameFlags::EXCHANGE,
    };
    renameat_with(CWD, from, CWD, to, flags).map_err(|e| {
        let err = std::io::Error::from(e);
        if err.kind() == std::io::ErrorKind::Unsupported {
            Errno::Einval
        } else {
            io_to_errno(err)
        }
    })
}

/// No atomic `RENAME_NOREPLACE` / `RENAME_EXCHANGE` on this host: `EINVAL`.
#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
pub(super) fn rename_flags(
    _from: &std::path::Path,
    _to: &std::path::Path,
    _mode: RenameMode,
) -> Result<(), Errno> {
    Err(Errno::Einval)
}

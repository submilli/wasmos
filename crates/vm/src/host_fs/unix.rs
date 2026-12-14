//! [`HostDir`] on Unix: a directory is a file descriptor, and every operation is the `*at`
//! system call on it for one name, which is never followed if it is a symbolic link.
//!
//! The kernel's path walker opens each directory of a path from the one before
//! ([`HostDir::open_dir`]) and resolves `..` and symbolic links itself, so the host is never
//! given more than one component and has nothing to resolve: whatever is done to the tree
//! meanwhile, an operation acts inside the directory the descriptor is of.

#![forbid(unsafe_code)]

use std::any::Any;
use std::fs::File;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use std::sync::Arc;

use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, Stat};
use rustix::io::Errno as HostErrno;
use wasmos_abi::Errno;
use wasmos_kernel::vfs::{
    HostAccess, HostDir, HostEntryKind, HostFile, HostMetadata, RenameMode, is_entry_name,
};

use super::file::OsFile;
use super::unix_mode as mode;

/// Never through a symbolic link, never inherited by a child of the host process, never the
/// controlling terminal of it.
const HANDLE: OFlags = OFlags::NOFOLLOW.union(OFlags::CLOEXEC).union(OFlags::NOCTTY);
const DIRECTORY: OFlags = OFlags::RDONLY.union(OFlags::DIRECTORY);

pub(super) fn errno(err: HostErrno) -> Errno {
    match err {
        HostErrno::NOENT => Errno::Enoent,
        // As `std` reads them: what the host user may not do is `EACCES` to the guest.
        HostErrno::ACCESS | HostErrno::PERM => Errno::Eacces,
        HostErrno::EXIST => Errno::Eexist,
        HostErrno::INVAL => Errno::Einval,
        HostErrno::NOTEMPTY => Errno::Enotempty,
        HostErrno::ISDIR => Errno::Eisdir,
        HostErrno::NOTDIR => Errno::Enotdir,
        HostErrno::LOOP => Errno::Eloop,
        HostErrno::XDEV => Errno::Exdev,
        HostErrno::NOSPC | HostErrno::DQUOT => Errno::Enospc,
        HostErrno::ROFS => Errno::Erofs,
        HostErrno::NAMETOOLONG => Errno::Enametoolong,
        HostErrno::MLINK => Errno::Emlink,
        HostErrno::BUSY => Errno::Ebusy,
        HostErrno::TXTBSY => Errno::Etxtbsy,
        HostErrno::FBIG => Errno::Efbig,
        HostErrno::NXIO => Errno::Enxio,
        HostErrno::NOMEM => Errno::Enomem,
        // The host process is out of descriptors, not the guest.
        HostErrno::MFILE | HostErrno::NFILE => Errno::Enfile,
        _ => Errno::Eio,
    }
}

/// A field of `stat` as 64 bits, whatever width and sign the host gives it.
fn wide<T: TryInto<i128>>(value: T) -> u64 {
    let bits = value.try_into().unwrap_or(0) & i128::from(u64::MAX);
    u64::try_from(bits).unwrap_or(0)
}

fn signed<T: TryInto<i64>>(value: T) -> i64 {
    value.try_into().unwrap_or(0)
}

fn kind_of(file_type: FileType) -> HostEntryKind {
    match file_type {
        FileType::RegularFile => HostEntryKind::File,
        FileType::Directory => HostEntryKind::Dir,
        FileType::Symlink => HostEntryKind::Symlink,
        _ => HostEntryKind::Other,
    }
}

pub(super) fn perm_bits(st: &Stat) -> u32 {
    u32::try_from(wide(st.st_mode) & 0o7777).unwrap_or(0)
}

fn metadata_of(st: &Stat) -> HostMetadata {
    HostMetadata {
        kind: kind_of(FileType::from_raw_mode(st.st_mode)),
        len: wide(st.st_size),
        mtime_sec: signed(st.st_mtime),
        mtime_nsec: signed(st.st_mtime_nsec),
        dev: wide(st.st_dev),
        ino: wide(st.st_ino),
        nlink: wide(st.st_nlink),
        mode: perm_bits(st),
    }
}

pub(super) fn fd_metadata(fd: impl AsFd) -> Result<HostMetadata, Errno> {
    rustix::fs::fstat(fd).map(|st| metadata_of(&st)).map_err(errno)
}

/// Puts the descriptor in or out of append mode; `appending` is what it is in now.
pub(super) fn set_append(file: &File, appending: &mut bool, on: bool) -> Result<(), Errno> {
    if *appending == on {
        return Ok(());
    }
    let flags = rustix::fs::fcntl_getfl(file).map_err(errno)?;
    let flags = if on { flags.union(OFlags::APPEND) } else { flags.difference(OFlags::APPEND) };
    rustix::fs::fcntl_setfl(file, flags).map_err(errno)?;
    *appending = on;
    Ok(())
}

fn entry(name: &str) -> Result<&str, Errno> {
    if is_entry_name(name) { Ok(name) } else { Err(Errno::Einval) }
}

const fn access_flags(access: HostAccess) -> OFlags {
    match (access.read, access.write) {
        (_, false) => OFlags::RDONLY,
        (false, true) => OFlags::WRONLY,
        (true, true) => OFlags::RDWR,
    }
}

/// The owner bits an open with `access` needs of the file.
const fn access_bits(access: HostAccess) -> u32 {
    match (access.read, access.write) {
        (_, false) => 0o400,
        (false, true) => 0o200,
        (true, true) => 0o600,
    }
}

/// An open directory of the host.
#[derive(Debug)]
pub(super) struct OsDir {
    fd: OwnedFd,
}

impl OsDir {
    /// Opens the directory at `path`, following symbolic links: the path is the embedder's.
    pub(super) fn open(path: &Path) -> Result<Arc<dyn HostDir>, Errno> {
        let flags = DIRECTORY.union(OFlags::CLOEXEC);
        let fd = rustix::fs::open(path, flags, Mode::empty()).map_err(errno)?;
        Ok(Arc::new(Self { fd }))
    }

    fn open_at(&self, name: &str, flags: OFlags, need: u32) -> Result<OwnedFd, HostErrno> {
        let flags = flags.union(HANDLE);
        mode::overriding(self.fd.as_fd(), name, need, || {
            rustix::fs::openat(&self.fd, name, flags, Mode::empty())
        })
    }

    /// A directory the host user may search but not read is still a place to look names up
    /// in, where the host can open one without reading it.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn open_search_only(&self, name: &str) -> Result<OwnedFd, HostErrno> {
        let flags = OFlags::PATH.union(OFlags::DIRECTORY).union(HANDLE);
        rustix::fs::openat(&self.fd, name, flags, Mode::empty())
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn open_search_only(&self, _name: &str) -> Result<OwnedFd, HostErrno> {
        Err(HostErrno::ACCESS)
    }

    fn kind_at(&self, name: &str) -> HostEntryKind {
        rustix::fs::statat(&self.fd, name, AtFlags::SYMLINK_NOFOLLOW)
            .map_or(HostEntryKind::Other, |st| kind_of(FileType::from_raw_mode(st.st_mode)))
    }
}

/// `renameat2(RENAME_NOREPLACE | RENAME_EXCHANGE)`: Linux `renameat2`, or `renameatx_np`
/// with `RENAME_EXCL` / `RENAME_SWAP` on Apple systems. A host filesystem that does not
/// support the flag answers `EINVAL`, as Linux does.
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
fn rename_flags(from: (&OsDir, &str), to: (&OsDir, &str), how: RenameMode) -> Result<(), Errno> {
    use rustix::fs::RenameFlags;
    let flags = match how {
        RenameMode::Replace => RenameFlags::empty(),
        RenameMode::NoReplace => RenameFlags::NOREPLACE,
        RenameMode::Exchange => RenameFlags::EXCHANGE,
    };
    rustix::fs::renameat_with(&from.0.fd, from.1, &to.0.fd, to.1, flags).map_err(|e| {
        // `ENOTSUP` and `EOPNOTSUPP` are one number on some hosts and two on others.
        let unsupported = [HostErrno::NOSYS, HostErrno::NOTSUP, HostErrno::OPNOTSUPP];
        if unsupported.contains(&e) { Errno::Einval } else { errno(e) }
    })
}

/// No atomic `RENAME_NOREPLACE` / `RENAME_EXCHANGE` on this host: `EINVAL`.
#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
fn rename_flags(_: (&OsDir, &str), _: (&OsDir, &str), _: RenameMode) -> Result<(), Errno> {
    Err(Errno::Einval)
}

impl HostDir for OsDir {
    fn metadata(&self) -> Result<HostMetadata, Errno> {
        fd_metadata(&self.fd)
    }

    fn set_mode(&self, bits: u32) -> Result<(), Errno> {
        mode::set_mode_fd(&self.fd, bits)
    }

    fn lookup(&self, name: &str) -> Result<HostMetadata, Errno> {
        rustix::fs::statat(&self.fd, entry(name)?, AtFlags::SYMLINK_NOFOLLOW)
            .map(|st| metadata_of(&st))
            .map_err(errno)
    }

    fn open_dir(&self, name: &str) -> Result<Arc<dyn HostDir>, Errno> {
        let name = entry(name)?;
        let fd = match self.open_at(name, DIRECTORY, 0o500) {
            Err(HostErrno::ACCESS) => self.open_search_only(name),
            other => other,
        };
        // A symbolic link is `ELOOP` to some hosts and `ENOTDIR` to others.
        let fd = fd.map_err(|e| if e == HostErrno::LOOP { Errno::Enotdir } else { errno(e) })?;
        Ok(Arc::new(Self { fd }))
    }

    fn open_file(&self, name: &str, access: HostAccess) -> Result<Arc<dyn HostFile>, Errno> {
        let name = entry(name)?;
        let fd = self.open_at(name, access_flags(access), access_bits(access)).map_err(errno)?;
        if fd_metadata(&fd)?.is_dir() {
            return Err(Errno::Eisdir);
        }
        Ok(OsFile::open(File::from(fd), access))
    }

    fn create_file(
        &self,
        name: &str,
        bits: u32,
        access: HostAccess,
    ) -> Result<Arc<dyn HostFile>, Errno> {
        let name = entry(name)?;
        let flags = access_flags(access).union(OFlags::CREATE).union(OFlags::EXCL).union(HANDLE);
        let fd = rustix::fs::openat(&self.fd, name, flags, mode::mode_of(bits)).map_err(errno)?;
        // Exactly `bits`, whatever the host's umask.
        if let Err(e) = mode::set_mode_fd(&fd, bits) {
            let _ = rustix::fs::unlinkat(&self.fd, name, AtFlags::empty());
            return Err(e);
        }
        Ok(OsFile::open(File::from(fd), access))
    }

    fn mkdir(&self, name: &str, bits: u32) -> Result<(), Errno> {
        let name = entry(name)?;
        rustix::fs::mkdirat(&self.fd, name, mode::mode_of(bits)).map_err(errno)?;
        mode::set_mode_at(self.fd.as_fd(), name, bits).inspect_err(|_| {
            let _ = rustix::fs::unlinkat(&self.fd, name, AtFlags::REMOVEDIR);
        })
    }

    fn set_mode_of(&self, name: &str, bits: u32) -> Result<(), Errno> {
        mode::set_mode_at(self.fd.as_fd(), entry(name)?, bits)
    }

    fn unlink(&self, name: &str, remove_dir: bool) -> Result<(), Errno> {
        let name = entry(name)?;
        let flags = if remove_dir { AtFlags::REMOVEDIR } else { AtFlags::empty() };
        match rustix::fs::unlinkat(&self.fd, name, flags) {
            Ok(()) => Ok(()),
            // On BSD/macOS, `unlinkat` without `AT_REMOVEDIR` returns `EPERM` on a directory;
            // Linux returns `EISDIR` (which callers like Bun's recursive `fs.rm` rely on).
            Err(HostErrno::PERM)
                if !remove_dir
                    && rustix::fs::statat(&self.fd, name, AtFlags::SYMLINK_NOFOLLOW)
                        .is_ok_and(|st| FileType::from_raw_mode(st.st_mode) == FileType::Directory) =>
            {
                Err(Errno::Eisdir)
            }
            Err(err) => Err(errno(err)),
        }
    }

    fn rename(
        &self,
        name: &str,
        to: &dyn HostDir,
        to_name: &str,
        how: RenameMode,
    ) -> Result<(), Errno> {
        let to = to.as_any().downcast_ref::<Self>().ok_or(Errno::Exdev)?;
        let (name, to_name) = (entry(name)?, entry(to_name)?);
        match how {
            RenameMode::Replace => {
                rustix::fs::renameat(&self.fd, name, &to.fd, to_name).map_err(errno)
            }
            RenameMode::NoReplace | RenameMode::Exchange => {
                rename_flags((self, name), (to, to_name), how)
            }
        }
    }

    fn hard_link(&self, name: &str, to: &dyn HostDir, to_name: &str) -> Result<(), Errno> {
        let to = to.as_any().downcast_ref::<Self>().ok_or(Errno::Exdev)?;
        let (name, to_name) = (entry(name)?, entry(to_name)?);
        rustix::fs::linkat(&self.fd, name, &to.fd, to_name, AtFlags::empty()).map_err(errno)
    }

    fn symlink(&self, target: &str, name: &str) -> Result<(), Errno> {
        rustix::fs::symlinkat(target, &self.fd, entry(name)?).map_err(errno)
    }

    fn readlink(&self, name: &str) -> Result<String, Errno> {
        let target = rustix::fs::readlinkat(&self.fd, entry(name)?, Vec::new()).map_err(errno)?;
        Ok(target.to_string_lossy().into_owned())
    }

    fn read_dir(&self, visit: &mut dyn FnMut(&str, HostEntryKind) -> bool) -> Result<(), Errno> {
        let list = || Dir::read_from(&self.fd);
        let entries = mode::overriding_fd(self.fd.as_fd(), 0o500, list).map_err(errno)?;
        for item in entries {
            let Ok(item) = item else { break };
            let name = item.file_name().to_string_lossy();
            if name == "." || name == ".." {
                continue;
            }
            // Some filesystems do not say what an entry is.
            let kind = match item.file_type() {
                FileType::Unknown => self.kind_at(&name),
                known => kind_of(known),
            };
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

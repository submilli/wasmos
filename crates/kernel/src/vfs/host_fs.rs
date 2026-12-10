//! The host filesystem capability (`docs/arch.md` §5.4, §12.5): what a host mount is made of.
//!
//! The kernel never names a host file by a path. A mount is rooted at a directory the embedder
//! opened ([`HostDir`]), and everything under it is reached one name at a time from a
//! directory already held: [`HostDir::lookup`], [`HostDir::open_dir`], [`HostDir::open_file`].
//! A name is one path component and is never followed if it is a symlink, so no sequence of
//! calls leaves the tree under the root: the kernel walks symlinks and `..` itself
//! (`bind_walk.rs`), with the directories it has open. An open description of a host file
//! holds its [`HostFile`], which stays the same file whatever happens to its name.
//!
//! The kernel has no implementation that touches the host. The host's is `HostDirectory` in
//! `wasmos-vm`; [`MemHostFs`](super::MemHostFs) is an in-memory one for tests.

#![forbid(unsafe_code)]

use std::any::Any;
use std::fmt;
use std::sync::Arc;

use wasmos_abi::Errno;

pub use super::bind::{BindMount, BindRoot, ResolvedBind};
use super::overlay::RenameMode;

/// Host filesystem entry kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostEntryKind {
    File,
    Dir,
    Symlink,
    Other,
}

/// Metadata of a host entry itself: a symlink's, not its target's.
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

/// What an open file is opened for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostAccess {
    pub read: bool,
    pub write: bool,
}

impl HostAccess {
    pub const READ: Self = Self { read: true, write: false };
    pub const WRITE: Self = Self { read: false, write: true };
    pub const READ_WRITE: Self = Self { read: true, write: true };
}

/// The host's identity of a file: `(st_dev, st_ino)`.
pub type HostFileId = (u64, u64);

/// Held by whatever maps a host file; the file does not get shorter through its
/// implementation until the last one is dropped (`docs/arch.md` I10, §11.5).
pub trait HostFilePin: Send + Sync + fmt::Debug {}

/// A host file opened to be mapped shared ([`HostFile::mapping`]).
#[derive(Debug)]
pub struct HostFileMapping {
    /// An open handle of the file, which the mapping takes; `writable` says whether it is
    /// open for writing too.
    pub file: std::fs::File,
    pub writable: bool,
    /// Which host file this is: two handles of one file have the same identity.
    pub id: HostFileId,
    /// Keeps the file from shrinking for as long as it is mapped.
    pub pin: Box<dyn HostFilePin>,
}

/// An open host file that is not a directory. It is the file it was opened as for as long as
/// it lives: renaming or unlinking the name it was opened by changes nothing here.
pub trait HostFile: Send + Sync + fmt::Debug {
    fn metadata(&self) -> Result<HostMetadata, Errno>;
    /// Up to `max_len` bytes from `offset`; fewer only at the end of the file.
    fn read_at(&self, offset: u64, max_len: usize) -> Result<Vec<u8>, Errno>;
    /// The whole file, or `ENOMEM` if it is longer than `max_bytes`.
    fn read_all(&self, max_bytes: u64) -> Result<Vec<u8>, Errno>;
    /// Writes `data` at `offset`, or at the end of the file if `append`, as one atomic append
    /// where the host has one. `ENOSPC` if the write would end past `max_end`. Returns the
    /// bytes written and the offset just past them.
    fn write_at(
        &self,
        offset: u64,
        data: &[u8],
        append: bool,
        max_end: u64,
    ) -> Result<(usize, u64), Errno>;
    /// `ftruncate`. `ETXTBSY` if that would make a mapped file shorter (`docs/arch.md` I10).
    fn set_len(&self, length: u64) -> Result<(), Errno>;
    /// `fchmod`: sets the permission bits to exactly `mode`. A backend that keeps no modes
    /// refuses with `EPERM`.
    fn set_mode(&self, mode: u32) -> Result<(), Errno>;
    /// Another handle of this file for a shared mapping to map, open for writing too if
    /// `writable` and this one is. `None` where the file cannot be mapped (not a regular
    /// file, a backend without host files); the mapping is then a copy.
    fn mapping(&self, _writable: bool) -> Result<Option<HostFileMapping>, Errno> {
        Ok(None)
    }
}

/// An open host directory: the capability to reach what is in it, by name.
///
/// Every `name` is one path component. An implementation refuses anything else (`""`, `"."`,
/// `".."`, a name with `/` or NUL) with `EINVAL`, and never follows a symlink a name refers
/// to: the operations act on the entry itself or fail.
pub trait HostDir: Send + Sync + fmt::Debug {
    /// Metadata of this directory.
    fn metadata(&self) -> Result<HostMetadata, Errno>;
    /// `fchmod` on this directory.
    fn set_mode(&self, mode: u32) -> Result<(), Errno>;
    /// Metadata of the entry `name` (`lstat`).
    fn lookup(&self, name: &str) -> Result<HostMetadata, Errno>;
    /// Opens the directory `name`. `ENOTDIR` for anything else, a symlink included.
    fn open_dir(&self, name: &str) -> Result<Arc<dyn HostDir>, Errno>;
    /// Opens the existing file `name`. `ELOOP` for a symlink, `EISDIR` for a directory. The
    /// guest is root: a file whose mode refuses the host user is opened all the same where
    /// the host user owns it (`docs/arch.md` §12.5).
    fn open_file(&self, name: &str, access: HostAccess) -> Result<Arc<dyn HostFile>, Errno>;
    /// Creates `name` as a new empty file with exactly `mode`, whatever the host's umask, and
    /// opens it. `EEXIST` if anything has the name.
    fn create_file(
        &self,
        name: &str,
        mode: u32,
        access: HostAccess,
    ) -> Result<Arc<dyn HostFile>, Errno>;
    /// Creates the directory `name` with exactly `mode`, whatever the host's umask.
    fn mkdir(&self, name: &str, mode: u32) -> Result<(), Errno>;
    /// `chmod` of the entry `name`, which the caller has found not to be a symlink. The
    /// kernel has already cleared what the host must not get. `EPERM` from a backend that
    /// keeps no modes.
    fn set_mode_of(&self, name: &str, mode: u32) -> Result<(), Errno>;
    fn unlink(&self, name: &str, remove_dir: bool) -> Result<(), Errno>;
    /// Renames `name` to `to_name` in `to`, a directory of the same filesystem
    /// implementation (`EXDEV` otherwise). [`RenameMode::NoReplace`] fails with `EEXIST` if
    /// the destination exists and [`RenameMode::Exchange`] swaps the two, each in one host
    /// operation; a backend that cannot do that atomically gives `EINVAL`, as Linux does for
    /// a filesystem without the flag, and must not emulate it with separate steps.
    fn rename(
        &self,
        name: &str,
        to: &dyn HostDir,
        to_name: &str,
        mode: RenameMode,
    ) -> Result<(), Errno>;
    /// Makes `to_name` in `to` another name of the file `name`.
    fn hard_link(&self, name: &str, to: &dyn HostDir, to_name: &str) -> Result<(), Errno>;
    fn symlink(&self, target: &str, name: &str) -> Result<(), Errno>;
    fn readlink(&self, name: &str) -> Result<String, Errno>;
    /// Calls `visit` with each entry but `.` and `..`, in the host's order, until it returns
    /// `false`.
    fn read_dir(&self, visit: &mut dyn FnMut(&str, HostEntryKind) -> bool) -> Result<(), Errno>;
    /// For an implementation to recognize its own directories in [`Self::rename`] and
    /// [`Self::hard_link`].
    fn as_any(&self) -> &dyn Any;
}

/// What an open description of a host object holds.
#[derive(Clone, Debug)]
pub enum HostNode {
    File(Arc<dyn HostFile>),
    Dir(Arc<dyn HostDir>),
}

impl HostNode {
    #[must_use]
    pub fn file(&self) -> Option<Arc<dyn HostFile>> {
        match self {
            Self::File(f) => Some(Arc::clone(f)),
            Self::Dir(_) => None,
        }
    }

    #[must_use]
    pub fn dir(&self) -> Option<Arc<dyn HostDir>> {
        match self {
            Self::Dir(d) => Some(Arc::clone(d)),
            Self::File(_) => None,
        }
    }

    pub fn metadata(&self) -> Result<HostMetadata, Errno> {
        match self {
            Self::File(f) => f.metadata(),
            Self::Dir(d) => d.metadata(),
        }
    }

    pub fn set_mode(&self, mode: u32) -> Result<(), Errno> {
        match self {
            Self::File(f) => f.set_mode(mode),
            Self::Dir(d) => d.set_mode(mode),
        }
    }
}

/// Whether `name` is one path component an implementation may act on.
#[must_use]
pub fn is_entry_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\0'])
}

/// A host file as a field of a value that is compared: two are equal when they are the same
/// open file, not when their content is.
#[derive(Clone, Debug)]
pub struct HostFileRef(pub Arc<dyn HostFile>);

impl PartialEq for HostFileRef {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::addr_eq(Arc::as_ptr(&self.0), Arc::as_ptr(&other.0))
    }
}

impl Eq for HostFileRef {}

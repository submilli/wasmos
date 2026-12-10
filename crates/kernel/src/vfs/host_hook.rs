//! [`hooked`]: a [`HostDir`] that tells a hook about every operation before passing it on, for
//! tests that count host calls, hold one up, or make one fail.
//!
//! The hook sees the operation and the path of the entry it is on, relative to the directory
//! that was wrapped (`""` for that directory itself). Every directory and file opened through
//! a hooked directory is hooked too.

#![forbid(unsafe_code)]

use std::any::Any;
use std::fmt;
use std::sync::Arc;

use wasmos_abi::Errno;

use super::host_fs::{
    HostAccess, HostDir, HostEntryKind, HostFile, HostFileMapping, HostMetadata,
};
use super::overlay::RenameMode;

/// One call on a hooked [`HostDir`] or [`HostFile`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostOp {
    /// `metadata` of a directory or file handle.
    Metadata,
    /// `set_mode` of a handle, or `set_mode_of` a name.
    SetMode,
    Lookup,
    OpenDir,
    OpenFile(HostAccess),
    CreateFile,
    Mkdir,
    Unlink,
    /// A rename; the hook sees the source.
    Rename,
    /// A hard link; the hook sees the existing name.
    HardLink,
    Symlink,
    Readlink,
    ReadDir,
    ReadAt { offset: u64, len: usize },
    ReadAll { max: u64 },
    WriteAt { offset: u64, len: usize, append: bool },
    SetLen(u64),
    Mapping,
}

impl HostOp {
    /// A read of a file's content.
    #[must_use]
    pub const fn is_read(self) -> bool {
        matches!(self, Self::ReadAt { .. } | Self::ReadAll { .. })
    }

    /// A write of a file's content.
    #[must_use]
    pub const fn is_write(self) -> bool {
        matches!(self, Self::WriteAt { .. })
    }
}

/// Called before each operation; an error is returned in place of carrying it out.
pub type HostHook = Arc<dyn Fn(HostOp, &str) -> Result<(), Errno> + Send + Sync>;

/// Wraps `dir` so that `hook` sees every operation made through it.
#[must_use]
pub fn hooked(dir: Arc<dyn HostDir>, hook: HostHook) -> Arc<dyn HostDir> {
    hooked_at(dir, "", hook)
}

/// [`hooked`], for a directory the hook is to see as `path` and not as `""`.
#[must_use]
pub fn hooked_at(dir: Arc<dyn HostDir>, path: &str, hook: HostHook) -> Arc<dyn HostDir> {
    Arc::new(HookedDir { inner: dir, path: path.to_string(), hook })
}

struct HookedDir {
    inner: Arc<dyn HostDir>,
    path: String,
    hook: HostHook,
}

impl fmt::Debug for HookedDir {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HookedDir({:?} at {:?})", self.inner, self.path)
    }
}

impl HookedDir {
    fn child(&self, name: &str) -> String {
        if self.path.is_empty() { name.to_string() } else { format!("{}/{name}", self.path) }
    }

    fn on(&self, op: HostOp, name: &str) -> Result<(), Errno> {
        (self.hook)(op, &self.child(name))
    }

    fn file(&self, name: &str, inner: Arc<dyn HostFile>) -> Arc<dyn HostFile> {
        Arc::new(HookedFile { inner, path: self.child(name), hook: Arc::clone(&self.hook) })
    }
}

/// What a wrapped directory wraps, for the implementation under it to recognize its own.
fn unwrap_dir(dir: &dyn HostDir) -> &dyn HostDir {
    dir.as_any().downcast_ref::<HookedDir>().map_or(dir, |h| &*h.inner)
}

impl HostDir for HookedDir {
    fn metadata(&self) -> Result<HostMetadata, Errno> {
        (self.hook)(HostOp::Metadata, &self.path)?;
        self.inner.metadata()
    }

    fn set_mode(&self, mode: u32) -> Result<(), Errno> {
        (self.hook)(HostOp::SetMode, &self.path)?;
        self.inner.set_mode(mode)
    }

    fn lookup(&self, name: &str) -> Result<HostMetadata, Errno> {
        self.on(HostOp::Lookup, name)?;
        self.inner.lookup(name)
    }

    fn open_dir(&self, name: &str) -> Result<Arc<dyn HostDir>, Errno> {
        self.on(HostOp::OpenDir, name)?;
        let inner = self.inner.open_dir(name)?;
        Ok(Arc::new(Self { inner, path: self.child(name), hook: Arc::clone(&self.hook) }))
    }

    fn open_file(&self, name: &str, access: HostAccess) -> Result<Arc<dyn HostFile>, Errno> {
        self.on(HostOp::OpenFile(access), name)?;
        Ok(self.file(name, self.inner.open_file(name, access)?))
    }

    fn create_file(
        &self,
        name: &str,
        mode: u32,
        access: HostAccess,
    ) -> Result<Arc<dyn HostFile>, Errno> {
        self.on(HostOp::CreateFile, name)?;
        Ok(self.file(name, self.inner.create_file(name, mode, access)?))
    }

    fn mkdir(&self, name: &str, mode: u32) -> Result<(), Errno> {
        self.on(HostOp::Mkdir, name)?;
        self.inner.mkdir(name, mode)
    }

    fn set_mode_of(&self, name: &str, mode: u32) -> Result<(), Errno> {
        self.on(HostOp::SetMode, name)?;
        self.inner.set_mode_of(name, mode)
    }

    fn unlink(&self, name: &str, remove_dir: bool) -> Result<(), Errno> {
        self.on(HostOp::Unlink, name)?;
        self.inner.unlink(name, remove_dir)
    }

    fn rename(
        &self,
        name: &str,
        to: &dyn HostDir,
        to_name: &str,
        mode: RenameMode,
    ) -> Result<(), Errno> {
        self.on(HostOp::Rename, name)?;
        self.inner.rename(name, unwrap_dir(to), to_name, mode)
    }

    fn hard_link(&self, name: &str, to: &dyn HostDir, to_name: &str) -> Result<(), Errno> {
        self.on(HostOp::HardLink, name)?;
        self.inner.hard_link(name, unwrap_dir(to), to_name)
    }

    fn symlink(&self, target: &str, name: &str) -> Result<(), Errno> {
        self.on(HostOp::Symlink, name)?;
        self.inner.symlink(target, name)
    }

    fn readlink(&self, name: &str) -> Result<String, Errno> {
        self.on(HostOp::Readlink, name)?;
        self.inner.readlink(name)
    }

    fn read_dir(&self, visit: &mut dyn FnMut(&str, HostEntryKind) -> bool) -> Result<(), Errno> {
        (self.hook)(HostOp::ReadDir, &self.path)?;
        self.inner.read_dir(visit)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct HookedFile {
    inner: Arc<dyn HostFile>,
    path: String,
    hook: HostHook,
}

impl fmt::Debug for HookedFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HookedFile({:?} at {:?})", self.inner, self.path)
    }
}

impl HostFile for HookedFile {
    fn metadata(&self) -> Result<HostMetadata, Errno> {
        (self.hook)(HostOp::Metadata, &self.path)?;
        self.inner.metadata()
    }

    fn read_at(&self, offset: u64, max_len: usize) -> Result<Vec<u8>, Errno> {
        (self.hook)(HostOp::ReadAt { offset, len: max_len }, &self.path)?;
        self.inner.read_at(offset, max_len)
    }

    fn read_all(&self, max_bytes: u64) -> Result<Vec<u8>, Errno> {
        (self.hook)(HostOp::ReadAll { max: max_bytes }, &self.path)?;
        self.inner.read_all(max_bytes)
    }

    fn write_at(
        &self,
        offset: u64,
        data: &[u8],
        append: bool,
        max_end: u64,
    ) -> Result<(usize, u64), Errno> {
        (self.hook)(HostOp::WriteAt { offset, len: data.len(), append }, &self.path)?;
        self.inner.write_at(offset, data, append, max_end)
    }

    fn set_len(&self, length: u64) -> Result<(), Errno> {
        (self.hook)(HostOp::SetLen(length), &self.path)?;
        self.inner.set_len(length)
    }

    fn set_mode(&self, mode: u32) -> Result<(), Errno> {
        (self.hook)(HostOp::SetMode, &self.path)?;
        self.inner.set_mode(mode)
    }

    fn mapping(&self, writable: bool) -> Result<Option<HostFileMapping>, Errno> {
        (self.hook)(HostOp::Mapping, &self.path)?;
        self.inner.mapping(writable)
    }
}

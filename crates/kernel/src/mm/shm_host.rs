//! Host files as shared objects (`docs/arch.md` I10, §6.3, §11.5; `docs/arch-plan.md` M6-09).
//!
//! A shared mapping of a bind-mounted file maps the host file itself. The kernel records it as
//! a [`SharedMemObject`] like any other, so `fork`, `mremap`, `mprotect`, `munmap` and futexes
//! treat it as they treat a mapped tmpfs file. Three things differ:
//!
//! - It is one object per host file, not per mapping: every process of this OS that maps the
//!   file gets the same object, whichever path or descriptor it came by, since futexes are
//!   keyed by the object.
//! - It is charged nothing. Its pages are the host's page cache of a file the host owns.
//! - It holds a [`HostFilePin`], which keeps the file from getting shorter through this
//!   process for as long as the object lives.

#![forbid(unsafe_code)]

use std::any::Any;
use std::collections::BTreeMap;
use std::fs::File;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use wasmos_abi::Errno;

use super::{SharedMemObject, SharedObjectBacking, SharedObjectRef, SharedObjectTable};
use crate::vfs::host_fs::{HostFileId, HostFileMapping, HostFilePin};

struct Entry {
    object: Weak<SharedMemObject>,
    /// The host file is open for writing, so a mapping of it may be writable.
    writable: bool,
}

/// The host files this OS maps. It holds no object alive: an entry whose object is gone is
/// dropped the next time the table is used.
#[derive(Default)]
pub(super) struct HostFiles(Mutex<BTreeMap<HostFileId, Entry>>);

/// The backing of a host file together with what keeps the file from shrinking.
#[derive(Debug)]
struct HostFileBacking {
    inner: Arc<dyn SharedObjectBacking>,
    _pin: Box<dyn HostFilePin>,
}

impl SharedObjectBacking for HostFileBacking {
    fn size(&self) -> u64 {
        self.inner.size()
    }

    fn grow(&self, new_size: u64) -> Result<(), Errno> {
        self.inner.grow(new_size)
    }

    fn read_at(&self, offset: u64, dst: &mut [u8]) -> Result<(), Errno> {
        self.inner.read_at(offset, dst)
    }

    fn write_at(&self, offset: u64, src: &[u8]) -> Result<(), Errno> {
        self.inner.write_at(offset, src)
    }

    fn zero_range(&self, offset: u64, len: u64) -> Result<(), Errno> {
        self.inner.zero_range(offset, len)
    }

    fn replace_file(&self, file: File) -> Result<(), Errno> {
        self.inner.replace_file(file)
    }

    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self.inner.as_any()
    }
}

impl SharedObjectTable {
    /// The shared object of the host file `mapping` holds open, and whether a mapping of it
    /// may be writable: the object this OS already maps that file with, or a new one.
    ///
    /// A file first mapped through a read-only descriptor and now through a writable one gets
    /// the writable handle, in the same object. `ENOSYS` if the host cannot map host files;
    /// the caller then maps a copy.
    pub fn host_file_object(&self, mapping: HostFileMapping) -> Result<(SharedObjectRef, bool), Errno> {
        let id = mapping.id;
        let mut files = self.host_files.0.lock().unwrap_or_else(PoisonError::into_inner);
        files.retain(|_, entry| entry.object.strong_count() > 0);
        if let Some(entry) = files.get_mut(&id) {
            if let Some(object) = entry.object.upgrade() {
                if mapping.writable && !entry.writable {
                    object.backing.replace_file(mapping.file)?;
                    entry.writable = true;
                }
                return Ok((SharedObjectRef(object), entry.writable));
            }
        }
        let HostFileMapping { file, writable, pin, .. } = mapping;
        let inner = self.provider.adopt_host_file(file)?;
        let object = self.wrap_backing(0, Arc::new(HostFileBacking { inner, _pin: pin }), None);
        files.insert(id, Entry { object: Arc::downgrade(&object.0), writable });
        Ok((object, writable))
    }

    /// How many host files this OS maps.
    #[must_use]
    pub fn host_files_mapped(&self) -> usize {
        let files = self.host_files.0.lock().unwrap_or_else(PoisonError::into_inner);
        files.values().filter(|entry| entry.object.strong_count() > 0).count()
    }
}

#[cfg(test)]
#[path = "shm_host_tests.rs"]
mod tests;

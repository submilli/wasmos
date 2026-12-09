//! [`HostSharedMemProvider`] & [`HostSharedBacking`]: bridges `wasmos-kernel`'s engine-free
//! [`SharedMemProvider`] / [`SharedObjectBacking`] traits onto [`wasmos_hostmem::SharedObject`]
//! (`docs/arch.md` §11.1, §11.2, §11.6; `docs/arch-plan.md` M6-03).

#![forbid(unsafe_code)]

use std::any::Any;
use std::fs::File;
use std::io::ErrorKind;
use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_hostmem::{HostMemError, SharedObject};
use wasmos_kernel::mm::{SharedMemProvider, SharedObjectBacking, SharedObjectRef};

/// Maps a [`HostMemError`] from [`SharedObject::new`] / [`SharedObject::grow`] into a guest
/// `Errno`.
pub(crate) fn shm_errno(err: &HostMemError) -> Errno {
    match err {
        HostMemError::Host { source, .. } if source.kind() == ErrorKind::Unsupported => {
            Errno::Enosys
        }
        HostMemError::Host { .. } => Errno::Enomem,
        HostMemError::Unaligned { .. }
        | HostMemError::InvalidSpec(_)
        | HostMemError::CannotShrink { .. } => Errno::Einval,
        _ => Errno::Efault,
    }
}

/// [`SharedObjectBacking`] backed by a host [`wasmos_hostmem::SharedObject`].
#[derive(Debug)]
pub(crate) struct HostSharedBacking(SharedObject);

impl HostSharedBacking {
    #[must_use]
    pub(crate) const fn host_object(&self) -> &SharedObject {
        &self.0
    }
}

impl SharedObjectBacking for HostSharedBacking {
    fn size(&self) -> u64 {
        u64::try_from(self.0.size()).unwrap_or(u64::MAX)
    }

    fn grow(&self, new_size: u64) -> Result<(), Errno> {
        let len = usize::try_from(new_size).map_err(|_| Errno::Enomem)?;
        self.0.grow(len).map_err(|e| shm_errno(&e))
    }

    fn read_at(&self, offset: u64, dst: &mut [u8]) -> Result<(), Errno> {
        let off = usize::try_from(offset).map_err(|_| Errno::Efault)?;
        self.0.read_at(off, dst).map_err(|e| shm_errno(&e))
    }

    fn write_at(&self, offset: u64, src: &[u8]) -> Result<(), Errno> {
        let off = usize::try_from(offset).map_err(|_| Errno::Efault)?;
        self.0.write_at(off, src).map_err(|e| shm_errno(&e))
    }

    fn zero_range(&self, offset: u64, len: u64) -> Result<(), Errno> {
        let off = usize::try_from(offset).map_err(|_| Errno::Efault)?;
        let count = usize::try_from(len).map_err(|_| Errno::Efault)?;
        self.0.zero_range(off, count).map_err(|e| shm_errno(&e))
    }

    fn replace_file(&self, file: File) -> Result<(), Errno> {
        self.0.replace_file(file).map_err(|e| shm_errno(&e))
    }

    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }
}

/// [`SharedMemProvider`] creating host-backed [`SharedObject`]s (`memfd` on Linux, unlinked
/// private-directory file on macOS).
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct HostSharedMemProvider;

impl SharedMemProvider for HostSharedMemProvider {
    fn create(&self, size: u64) -> Result<Arc<dyn SharedObjectBacking>, Errno> {
        let len = usize::try_from(size).map_err(|_| Errno::Enomem)?;
        let obj = SharedObject::new(len).map_err(|e| shm_errno(&e))?;
        Ok(Arc::new(HostSharedBacking(obj)))
    }

    /// A host file is a [`SharedObject`] too: mapping it maps the file's own pages, and
    /// `wasmos-hostmem` lets no data access of ours fault on a page past the file's end
    /// (`docs/arch.md` §11.5). `ENOSYS` on a host where that cannot be done.
    fn adopt_host_file(&self, file: File) -> Result<Arc<dyn SharedObjectBacking>, Errno> {
        let obj = SharedObject::from_file(file).map_err(|e| shm_errno(&e))?;
        Ok(Arc::new(HostSharedBacking(obj)))
    }
}

/// Recovers the underlying [`wasmos_hostmem::SharedObject`] from a kernel [`SharedObjectRef`].
pub(crate) fn host_shared_object(obj: &SharedObjectRef) -> Result<&SharedObject, Errno> {
    obj.backing()
        .as_any()
        .downcast_ref::<HostSharedBacking>()
        .map(HostSharedBacking::host_object)
        .ok_or(Errno::Enosys)
}

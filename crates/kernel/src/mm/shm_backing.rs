//! The capability traits a host implements to back shared memory objects
//! ([`SharedObjectBacking`], [`SharedMemProvider`]; `docs/arch.md` I4, I10, §11.1, §11.5).

#![forbid(unsafe_code)]

use std::any::Any;
use std::fmt;
use std::fs::File;
use std::sync::Arc;

use wasmos_abi::Errno;

/// Opaque host-backed shared memory object created by a [`SharedMemProvider`]
/// (`docs/arch.md` §11.1, §11.2, §11.4, §11.5).
///
/// Implementations must enforce Invariant I10: [`Self::grow`] must never shrink the backing.
pub trait SharedObjectBacking: Send + Sync + fmt::Debug {
    /// Current backing length in bytes (always a multiple of the guest/host page size).
    fn size(&self) -> u64;

    /// Monotonically grows the backing to `new_size` bytes (zero-filled). Refuses shrinking.
    fn grow(&self, new_size: u64) -> Result<(), Errno>;

    /// Reads `[offset, offset + dst.len())` directly from the backing pages (coherent with aliases).
    fn read_at(&self, offset: u64, dst: &mut [u8]) -> Result<(), Errno>;

    /// Writes `src` directly into `[offset, offset + src.len())` of the backing pages.
    fn write_at(&self, offset: u64, src: &[u8]) -> Result<(), Errno>;

    /// Zeroes `[offset, offset + len)` in the backing pages without shrinking it.
    fn zero_range(&self, offset: u64, len: u64) -> Result<(), Errno>;

    /// Gives the backing of a host file ([`SharedMemProvider::adopt_host_file`]) another open
    /// handle of the same file, one opened for writing when the first was not. `ENOSYS` for
    /// any other backing.
    fn replace_file(&self, _file: File) -> Result<(), Errno> {
        Err(Errno::Enosys)
    }

    /// Downcast hook allowing the VM layer (`ProcMem`) to recover `wasmos_hostmem::SharedObject`
    /// without `wasmos-kernel` depending on `wasmos-hostmem`.
    fn as_any(&self) -> &(dyn Any + Send + Sync);
}

/// Capability trait creating host-backed [`SharedObjectBacking`]s (`docs/arch.md` I4, §11.1).
pub trait SharedMemProvider: Send + Sync {
    /// Creates a zero-filled shared backing object of `size` bytes.
    fn create(&self, size: u64) -> Result<Arc<dyn SharedObjectBacking>, Errno>;

    /// Makes a backing of a host file, so that mapping it maps the file's own pages
    /// (`docs/arch.md` §11.5). Its [`SharedObjectBacking::size`] is not the file's length but
    /// the highest offset a mapping may reach; it does not grow, and it is read and written
    /// only through mappings. `ENOSYS` where host files cannot be mapped, which is the default.
    fn adopt_host_file(&self, _file: File) -> Result<Arc<dyn SharedObjectBacking>, Errno> {
        Err(Errno::Enosys)
    }
}

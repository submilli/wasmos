//! The host virtual-memory primitives behind [`Mapping`] and [`SharedFile`]: reserve, commit,
//! protect, decommit, shared-object aliasing, and release. This module and its platform backends
//! hold every host call the crate makes.
//!
//! The backends expose `unsafe fn`s over raw pointers. [`Mapping`] and [`SharedFile`] are the
//! safe wrappers: each owns its host resource and re-checks alignment, bounds, and the
//! never-shrink rule before reaching a backend.

use std::io;
use std::ptr::NonNull;
use std::sync::OnceLock;

use crate::access::Access;
use crate::layout::is_aligned;

#[cfg(unix)]
#[path = "unix.rs"]
mod imp;

#[cfg(windows)]
#[path = "windows.rs"]
mod imp;

#[cfg(not(any(unix, windows)))]
compile_error!("wasmos-hostmem supports Unix and Windows hosts only");

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
#[path = "fault.rs"]
mod fault;

#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
#[path = "fault_none.rs"]
mod fault;

#[cfg(test)]
pub(crate) mod probe;

pub(crate) use fault::{AccessScope, FaultSlot};

/// The host page size in bytes.
pub(crate) fn host_page_size() -> usize {
    static PAGE_SIZE: OnceLock<usize> = OnceLock::new();
    *PAGE_SIZE.get_or_init(imp::page_size)
}

/// Current resident set size of this host process in bytes, where supported.
pub(crate) fn rss_bytes() -> Option<u64> {
    imp::rss_bytes()
}

/// Detailed resident memory breakdown of this host process, where supported.
pub(crate) fn memory_stats() -> Option<crate::HostMemoryStats> {
    imp::memory_stats()
}

/// Cumulative user and system CPU time of this host process, where supported.
pub(crate) fn cpu_time() -> Option<crate::HostCpuTime> {
    imp::cpu_time()
}

/// The host's physical memory in bytes, where the host reports it.
pub(crate) fn physical_memory() -> Option<u64> {
    imp::physical_memory()
}

/// The process's virtual address-space limit (`RLIMIT_AS` on Unix when finite, or
/// `MEMORYSTATUSEX::ullTotalVirtual` on Windows).
pub(crate) fn address_space_rlimit() -> Option<u64> {
    imp::address_space_rlimit()
}

/// One reserved region of host address space, released on drop.
#[derive(Debug)]
pub(crate) struct Mapping {
    base: NonNull<u8>,
    len: usize,
    /// Set once the region holds pages of a host file ([`Self::watch_faults`]).
    faults: OnceLock<FaultSlot>,
}

// SAFETY: `Mapping` owns its region outright and holds no thread-affine state; the host calls it
// makes are thread-safe. Callers serialise operations that must not interleave.
unsafe impl Send for Mapping {}
// SAFETY: every method takes `&self` and only issues thread-safe host calls on the owned region.
unsafe impl Sync for Mapping {}

impl Mapping {
    /// Reserves `len` bytes of address space with nothing accessible. `len` must be a non-zero
    /// multiple of the host page size.
    pub(crate) fn reserve(len: usize) -> io::Result<Self> {
        if len == 0 || !is_aligned(len, host_page_size()) {
            return Err(invalid("reservation length is not a non-zero host-page multiple"));
        }
        let base = imp::reserve(len)?;
        Ok(Self { base, len, faults: OnceLock::new() })
    }

    /// Has faults on pages of host files in `[data_offset, data_offset + table_len * page_size)`
    /// repaired while a data access of this crate takes them (`fault.rs`). The first
    /// `table_len` bytes of the region are the permission table of those pages.
    ///
    /// # Safety
    ///
    /// The first `table_len` bytes of the region must stay readable, and only ever be accessed
    /// as atomics, for as long as `self` lives.
    pub(crate) unsafe fn watch_faults(
        &self,
        table_len: usize,
        data_offset: usize,
        page_size: usize,
    ) -> io::Result<&FaultSlot> {
        if let Some(slot) = self.faults.get() {
            return Ok(slot);
        }
        let data_len = table_len.checked_mul(page_size);
        let fits = data_len
            .and_then(|len| data_offset.checked_add(len))
            .is_some_and(|end| end <= self.len && table_len <= data_offset);
        if !fits || !page_size.is_power_of_two() || !is_aligned(page_size, host_page_size()) {
            return Err(invalid("fault range is outside the mapping"));
        }
        let shift = usize::try_from(page_size.trailing_zeros()).map_err(|_| invalid("page size"))?;
        // SAFETY: the caller keeps the table readable while `self` lives, and `drop` removes
        // the slot before it releases the region, which this `Mapping` owns until then.
        let slot = unsafe { FaultSlot::register(self.ptr_at(data_offset), self.base, table_len, shift) }?;
        Ok(self.faults.get_or_init(|| slot))
    }

    /// The registration [`Self::watch_faults`] made, if any.
    pub(crate) fn faults(&self) -> Option<&FaultSlot> {
        self.faults.get()
    }

    /// First byte of the region.
    pub(crate) const fn base(&self) -> NonNull<u8> {
        self.base
    }

    /// Pointer to `offset` bytes into the region. `offset` must not exceed the region length;
    /// larger values are clamped to one past the end.
    pub(crate) fn ptr_at(&self, offset: usize) -> NonNull<u8> {
        let clamped = offset.min(self.len);
        // SAFETY: `clamped <= self.len`, so the result is inside the owned region or one past
        // its end, and the region does not wrap the address space.
        unsafe { self.base.add(clamped) }
    }

    /// Makes fresh pages in `[offset, offset + len)` usable with `access`. The pages must be
    /// reserved and not committed; they read as zeros.
    pub(crate) fn commit(&self, offset: usize, len: usize, access: Access) -> io::Result<()> {
        let Some(ptr) = self.sub_range(offset, len)? else {
            return Ok(());
        };
        // SAFETY: `sub_range` proved `[ptr, ptr + len)` is a host-page-aligned range inside the
        // region this `Mapping` reserved and still owns.
        unsafe { imp::commit(ptr, len, access) }
    }

    /// Changes the access of committed pages in `[offset, offset + len)`, keeping their content.
    pub(crate) fn protect(&self, offset: usize, len: usize, access: Access) -> io::Result<()> {
        let Some(ptr) = self.sub_range(offset, len)? else {
            return Ok(());
        };
        // SAFETY: as in `commit`; `sub_range` validated the range against the owned region.
        unsafe { imp::protect(ptr, len, access) }
    }

    /// Discards the content of `[offset, offset + len)` and removes all access. The pages go
    /// back to the host and read as zeros when committed again.
    pub(crate) fn decommit(&self, offset: usize, len: usize) -> io::Result<()> {
        let Some(ptr) = self.sub_range(offset, len)? else {
            return Ok(());
        };
        // SAFETY: as in `commit`; `sub_range` validated the range against the owned region.
        unsafe { imp::decommit(ptr, len) }
    }

    /// Maps `[file_offset, file_offset + len)` of `file` shared over `[offset, offset + len)` of
    /// this region with `access`.
    pub(crate) fn map_shared(
        &self,
        offset: usize,
        len: usize,
        file: &SharedFile,
        file_offset: usize,
        access: Access,
    ) -> io::Result<()> {
        let sub = self.sub_range(offset, len)?;
        if !is_aligned(file_offset, host_page_size()) {
            return Err(invalid("shared object offset is not host-page aligned"));
        }
        match file_offset.checked_add(len) {
            Some(end) if end <= file.len() => {}
            _ => return Err(invalid("range is outside the shared object")),
        }
        let Some(ptr) = sub else {
            return Ok(());
        };
        // SAFETY: `sub_range` proved `[ptr, ptr + len)` is a non-empty, host-page-aligned range
        // inside the region this `Mapping` reserved and owns; `file_offset` is host-page-aligned
        // with `file_offset + len <= file.len()`; and `SharedFile` never shrinks.
        unsafe { imp::map_shared(ptr, len, &file.handle, file_offset, access) }
    }

    /// Validates an arbitrary byte range `[offset, offset + len)` inside this mapping and returns
    /// its first byte, or `None` when `len == 0`.
    pub(crate) fn byte_range(&self, offset: usize, len: usize) -> io::Result<Option<NonNull<u8>>> {
        match offset.checked_add(len) {
            Some(end) if end <= self.len => {}
            _ => return Err(invalid("range is outside the mapping")),
        }
        Ok((len != 0).then(|| self.ptr_at(offset)))
    }

    /// Validates a range and returns its first byte, or `None` when it is empty.
    fn sub_range(&self, offset: usize, len: usize) -> io::Result<Option<NonNull<u8>>> {
        let page = host_page_size();
        if !is_aligned(offset, page) || !is_aligned(len, page) {
            return Err(invalid("range is not host-page aligned"));
        }
        match offset.checked_add(len) {
            Some(end) if end <= self.len => {}
            _ => return Err(invalid("range is outside the mapping")),
        }
        Ok((len != 0).then(|| self.ptr_at(offset)))
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // The handler must forget the region before its addresses can be anyone else's.
        let _ = self.faults.take();
        // SAFETY: `base`/`len` are exactly the region `imp::reserve` returned, released once.
        // Nothing can still point into it: every pointer handed out is tied to an owner that
        // keeps this `Mapping` alive.
        unsafe { imp::release(self.base, self.len) }
    }
}

/// One host shared-memory backing object (`memfd` on Linux, unlinked file in a private directory
/// on macOS), closed on drop. Its byte length never decreases (`docs/arch.md` I10).
#[derive(Debug)]
pub(crate) struct SharedFile {
    handle: imp::SharedHandle,
    len: usize,
    external: bool,
}

impl SharedFile {
    /// Creates a zero-filled shared backing object of `len` bytes (`len` must be a multiple of
    /// [`host_page_size`] that fits in `isize` and `i64`).
    pub(crate) fn new(len: usize) -> io::Result<Self> {
        check_shm_size(len)?;
        let handle = imp::create_shm()?;
        if len > 0 {
            imp::grow_shm(&handle, len)?;
        }
        Ok(Self { handle, len, external: false })
    }

    /// Wraps a host file this crate does not own. Its length is the host's business and can
    /// shrink, so [`Self::len`] is not a bound on it: it is the largest offset a mapping can
    /// have, and a touch past the file's real end is a fault the mapping answers
    /// ([`Mapping::watch_faults`]).
    pub(crate) fn external(file: std::fs::File) -> io::Result<Self> {
        let handle = imp::adopt_file(file)?;
        let len = (usize::MAX >> 1) & !host_page_size().saturating_sub(1);
        Ok(Self { handle, len, external: true })
    }

    /// Whether this is a host file ([`Self::external`]) and not an object of our own.
    pub(crate) const fn is_external(&self) -> bool {
        self.external
    }

    /// Current backing size in bytes.
    pub(crate) const fn len(&self) -> usize {
        self.len
    }

    /// Grows the backing object to `new_len` bytes, zero-filling `[self.len, new_len)`.
    /// Refuses any `new_len < self.len` (`docs/arch.md` I10).
    pub(crate) fn grow(&mut self, new_len: usize) -> io::Result<()> {
        if new_len < self.len {
            return Err(invalid("shared object backing must never shrink"));
        }
        check_shm_size(new_len)?;
        if new_len > self.len {
            imp::grow_shm(&self.handle, new_len)?;
            self.len = new_len;
        }
        Ok(())
    }

    /// Reads `[offset, offset + dst.len())` directly from the backing object's page cache.
    pub(crate) fn read_at(&self, offset: usize, dst: &mut [u8]) -> io::Result<()> {
        match offset.checked_add(dst.len()) {
            Some(end) if end <= self.len => {}
            _ => return Err(invalid("read range is outside the shared object")),
        }
        if dst.is_empty() {
            return Ok(());
        }
        imp::read_shm(&self.handle, offset, dst)
    }

    /// Writes `src` directly into `[offset, offset + src.len())` of the backing object's page cache.
    pub(crate) fn write_at(&self, offset: usize, src: &[u8]) -> io::Result<()> {
        match offset.checked_add(src.len()) {
            Some(end) if end <= self.len => {}
            _ => return Err(invalid("write range is outside the shared object")),
        }
        if src.is_empty() {
            return Ok(());
        }
        imp::write_shm(&self.handle, offset, src)
    }

    #[cfg(all(test, unix))]
    pub(crate) fn raw_fd(&self) -> libc::c_int {
        imp::raw_shm_fd(&self.handle)
    }
}

fn check_shm_size(len: usize) -> io::Result<()> {
    if !is_aligned(len, host_page_size()) {
        return Err(invalid("shared object size is not a host-page multiple"));
    }
    if isize::try_from(len).is_err() || i64::try_from(len).is_err() {
        return Err(invalid("shared object size overflows off_t"));
    }
    Ok(())
}

fn invalid(why: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, why)
}

#[cfg(test)]
#[path = "mod_tests.rs"]
mod tests;

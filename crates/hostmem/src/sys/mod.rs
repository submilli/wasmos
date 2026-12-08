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

#[cfg(test)]
pub(crate) mod probe;

/// The host page size in bytes.
pub(crate) fn host_page_size() -> usize {
    static PAGE_SIZE: OnceLock<usize> = OnceLock::new();
    *PAGE_SIZE.get_or_init(imp::page_size)
}

/// Current resident set size of this host process in bytes, where supported.
pub(crate) fn rss_bytes() -> Option<u64> {
    imp::rss_bytes()
}

/// One reserved region of host address space, released on drop.
#[derive(Debug)]
pub(crate) struct Mapping {
    base: NonNull<u8>,
    len: usize,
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
        Ok(Self { base, len })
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
        Ok(Self { handle, len })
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
#[allow(clippy::panic, clippy::arithmetic_side_effects)]
mod tests {
    use super::probe::{host_access, peek, poke};
    use super::*;

    fn reserve(pages: usize) -> Mapping {
        Mapping::reserve(pages * host_page_size()).unwrap_or_else(|e| panic!("reserve: {e}"))
    }

    fn is_invalid_input(res: io::Result<()>) -> bool {
        res.is_err_and(|e| e.kind() == io::ErrorKind::InvalidInput)
    }

    #[test]
    fn host_page_size_is_a_power_of_two() {
        assert!(host_page_size().is_power_of_two());
        assert!(host_page_size() >= 4096);
    }

    #[test]
    fn host_rss_bytes_reports_positive_value_on_linux_and_macos() {
        let rss = rss_bytes();
        if cfg!(any(target_os = "linux", target_os = "macos")) {
            assert!(rss.is_some_and(|bytes| bytes > 0), "expected positive RSS, got {rss:?}");
        } else {
            assert_eq!(rss, None);
        }
    }

    #[cfg(unix)]
    #[test]
    fn proc_status_rss_parser_reads_kib_to_bytes() {
        let sample = "Name:\twasmos\nVmSize:\t  102400 kB\nVmRSS:\t   12345 kB\nThreads:\t2\n";
        assert_eq!(imp::parse_proc_status_rss(sample), Some(12_345 * 1024));
        assert_eq!(imp::parse_proc_status_rss("Name:\twasmos\n"), None);
        assert_eq!(imp::parse_proc_status_rss("VmRSS:\tnotanumber kB\n"), None);
    }

    #[test]
    fn reserve_rejects_zero_and_unaligned_lengths() {
        for len in [0, 1, host_page_size() + 1] {
            let err = Mapping::reserve(len).err().map(|e| e.kind());
            assert_eq!(err, Some(io::ErrorKind::InvalidInput), "len {len}");
        }
    }

    #[test]
    fn a_fresh_mapping_has_nothing_accessible() {
        let page = host_page_size();
        let m = reserve(4);
        for i in 0..4 {
            assert_eq!(host_access(m.ptr_at(i * page)), Access::None);
        }
    }

    #[test]
    fn every_operation_rejects_unaligned_and_out_of_bounds_ranges() {
        let page = host_page_size();
        let m = reserve(4);
        let top = usize::MAX & !(page - 1);
        let bad = [
            (1, page),
            (page, 1),
            (page / 2, page),
            (0, 5 * page),
            (4 * page, page),
            (5 * page, 0),
            (3 * page, 2 * page),
            (page, top),
            (top, page),
            (top, top),
        ];
        for (offset, len) in bad {
            assert!(is_invalid_input(m.commit(offset, len, Access::ReadWrite)), "commit {offset:#x}+{len:#x}");
            assert!(is_invalid_input(m.protect(offset, len, Access::Read)), "protect {offset:#x}+{len:#x}");
            assert!(is_invalid_input(m.decommit(offset, len)), "decommit {offset:#x}+{len:#x}");
        }
        // Nothing above reached the host.
        for i in 0..4 {
            assert_eq!(host_access(m.ptr_at(i * page)), Access::None);
        }
        // Empty ranges are valid anywhere up to and including the end.
        assert!(m.commit(4 * page, 0, Access::ReadWrite).is_ok());
        assert!(m.protect(0, 0, Access::None).is_ok());
        assert!(m.decommit(2 * page, 0).is_ok());
    }

    #[test]
    fn commit_protect_and_decommit_change_exactly_the_requested_pages() {
        let page = host_page_size();
        let m = reserve(4);
        m.commit(page, 2 * page, Access::ReadWrite)
            .unwrap_or_else(|e| panic!("commit: {e}"));
        let levels = |m: &Mapping| -> Vec<Access> {
            (0..4).map(|i| host_access(m.ptr_at(i * page))).collect()
        };
        assert_eq!(levels(&m), [Access::None, Access::ReadWrite, Access::ReadWrite, Access::None]);

        let p = m.ptr_at(page);
        assert!(poke(p, 0xAB));
        m.protect(page, page, Access::Read).unwrap_or_else(|e| panic!("protect: {e}"));
        assert_eq!(levels(&m), [Access::None, Access::Read, Access::ReadWrite, Access::None]);
        assert_eq!(peek(p), Some(0xAB), "protect keeps content");
        assert!(!poke(p, 0xCD), "a read-only page refuses writes");

        m.protect(page, page, Access::None).unwrap_or_else(|e| panic!("protect: {e}"));
        assert_eq!(levels(&m), [Access::None, Access::None, Access::ReadWrite, Access::None]);
        assert_eq!(peek(p), None);
        m.protect(page, page, Access::ReadWrite).unwrap_or_else(|e| panic!("protect: {e}"));
        assert_eq!(peek(p), Some(0xAB), "no-access pages keep content");

        m.decommit(page, page).unwrap_or_else(|e| panic!("decommit: {e}"));
        assert_eq!(levels(&m), [Access::None, Access::None, Access::ReadWrite, Access::None]);
        m.commit(page, page, Access::ReadWrite).unwrap_or_else(|e| panic!("commit: {e}"));
        assert_eq!(peek(p), Some(0), "decommit discards content");
    }

    #[test]
    fn commit_with_read_or_no_access_is_honoured() {
        let page = host_page_size();
        let m = reserve(2);
        m.commit(0, page, Access::Read).unwrap_or_else(|e| panic!("commit: {e}"));
        m.commit(page, page, Access::None).unwrap_or_else(|e| panic!("commit: {e}"));
        assert_eq!(host_access(m.ptr_at(0)), Access::Read);
        assert_eq!(host_access(m.ptr_at(page)), Access::None);
        assert_eq!(peek(m.ptr_at(0)), Some(0));
        assert_eq!(peek(m.ptr_at(page)), None);
    }

    #[test]
    fn shared_file_checks_alignment_overflow_and_never_shrink() {
        let page = host_page_size();
        let over_isize = (usize::MAX / 2 + 1) & !(page - 1);
        for bad in [1, page - 1, page + 1, over_isize, usize::MAX & !(page - 1)] {
            assert_eq!(
                SharedFile::new(bad).err().map(|e| e.kind()),
                Some(io::ErrorKind::InvalidInput),
                "size {bad:#x}"
            );
        }
        #[cfg(windows)]
        assert_eq!(
            SharedFile::new(page).err().map(|e| e.kind()),
            Some(io::ErrorKind::Unsupported)
        );
        #[cfg(unix)]
        {
            let mut shm = SharedFile::new(2 * page).unwrap_or_else(|e| panic!("shm: {e}"));
            assert_eq!(shm.len(), 2 * page);
            assert!(is_invalid_input(shm.grow(page)), "sys::SharedFile must refuse shrink");
            assert!(is_invalid_input(shm.grow(0)), "sys::SharedFile must refuse shrink to 0");
            assert!(is_invalid_input(shm.grow(2 * page + 1)));
            assert!(is_invalid_input(shm.grow(over_isize)));
            assert_eq!(shm.len(), 2 * page);
            shm.grow(2 * page).unwrap_or_else(|e| panic!("grow same: {e}"));
            shm.grow(3 * page).unwrap_or_else(|e| panic!("grow larger: {e}"));
            assert_eq!(shm.len(), 3 * page);
        }
    }

    #[cfg(unix)]
    #[test]
    fn unlinked_shm_helper_leaves_no_entries_in_its_temp_root() {
        let base = std::env::temp_dir().join(format!("wasmos-shm-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let fd = imp::create_unlinked_shm_file_in(&base).unwrap_or_else(|e| panic!("shm: {e}"));
        let remaining = std::fs::read_dir(&base)
            .unwrap_or_else(|e| panic!("read_dir: {e}"))
            .count();
        let _ = std::fs::remove_dir_all(&base);
        assert_eq!(remaining, 0, "private directory and file must be unlinked before return");
        drop(fd);
    }

    #[cfg(unix)]
    #[test]
    fn map_shared_checks_both_mapping_and_object_ranges() {
        let page = host_page_size();
        let m = reserve(4);
        let shm = SharedFile::new(2 * page).unwrap_or_else(|e| panic!("shm: {e}"));
        for (off, len, file_off) in [
            (1, page, 0),
            (0, page + 1, 0),
            (4 * page, page, 0),
            (0, page, 1),
            (0, 3 * page, 0),
            (0, 2 * page, page),
            (0, page, usize::MAX & !(page - 1)),
        ] {
            assert!(
                is_invalid_input(m.map_shared(off, len, &shm, file_off, Access::ReadWrite)),
                "({off:#x}, {len:#x}, {file_off:#x})"
            );
        }
        assert!(m.map_shared(0, 0, &shm, 2 * page, Access::ReadWrite).is_ok());
    }
}

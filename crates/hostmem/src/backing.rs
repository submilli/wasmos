//! [`Backing`]: one host mapping together with the permission table stored at its start.
//!
//! The table is one byte per page, encoded as in [`crate::access`]. Entries are [`AtomicU8`] so
//! a reader on one thread and the single writer on another never form a data race.
//!
//! `Backing` owns the [`Mapping`] and refuses every commit, protect and decommit that would
//! overlap the table, so the table stays readable and writable for as long as the value lives.
//! That is what makes the one `unsafe` block here sound without any obligation on callers.

use std::io;
use std::ops::Range;
use std::ptr::NonNull;
use std::slice;
use std::sync::atomic::{AtomicU8, Ordering};

use crate::access::Access;
use crate::sys::{Mapping, SharedFile};

/// A reserved mapping whose first `table_bytes` bytes hold `table_len` permission entries.
#[derive(Debug)]
pub(crate) struct Backing {
    mapping: Mapping,
    table_len: usize,
    table_bytes: usize,
}

impl Backing {
    /// Reserves `total` bytes and commits the first `table_bytes` of them, zero-filled, for a
    /// table of `table_len` entries. Nothing else is accessible.
    pub(crate) fn new(total: usize, table_len: usize, table_bytes: usize) -> io::Result<Self> {
        if table_len > table_bytes || table_bytes > total {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "permission table does not fit its mapping",
            ));
        }
        let mapping = Mapping::reserve(total)?;
        mapping.commit(0, table_bytes, Access::ReadWrite)?;
        Ok(Self {
            mapping,
            table_len,
            table_bytes,
        })
    }

    fn entries(&self) -> &[AtomicU8] {
        let first = self.mapping.base().cast::<AtomicU8>();
        // SAFETY: `new` committed `[base, base + table_bytes)` read-write and zero-filled, and
        // `table_len <= table_bytes`. The range stays that way while `self` lives: `self` owns
        // the mapping, and `data_range` rejects every operation that reaches below
        // `table_bytes`. `AtomicU8` has the size, alignment and bit validity of `u8`, and the
        // memory is only ever accessed through these atomics.
        unsafe { slice::from_raw_parts(first.as_ptr(), self.table_len) }
    }

    fn slice(&self, pages: Range<usize>) -> &[AtomicU8] {
        self.entries().get(pages).unwrap_or(&[])
    }

    /// The entry of `page`, or `None` when `page` is past the end of the table.
    pub(crate) fn entry(&self, page: usize) -> Option<u8> {
        self.entries().get(page).map(|e| e.load(Ordering::Relaxed))
    }

    /// Index of the first page in `pages` whose entry satisfies `pred`.
    pub(crate) fn find(&self, pages: Range<usize>, pred: impl Fn(u8) -> bool) -> Option<usize> {
        let start = pages.start;
        self.slice(pages)
            .iter()
            .position(|e| pred(e.load(Ordering::Relaxed)))
            .map(|i| start.saturating_add(i))
    }

    /// Number of pages in `pages` whose entry satisfies `pred`.
    pub(crate) fn count(&self, pages: Range<usize>, pred: impl Fn(u8) -> bool) -> usize {
        self.slice(pages)
            .iter()
            .filter(|e| pred(e.load(Ordering::Relaxed)))
            .count()
    }

    /// Replaces the entry of every page in `pages` with `f(entry)`. Callers hold the
    /// reservation's writer lock, so the load and store do not race another writer.
    pub(crate) fn update(&self, pages: Range<usize>, f: impl Fn(u8) -> u8) {
        for e in self.slice(pages) {
            e.store(f(e.load(Ordering::Relaxed)), Ordering::Relaxed);
        }
    }

    /// Pointer to `offset` bytes into the mapping (clamped to its end).
    pub(crate) fn ptr_at(&self, offset: usize) -> NonNull<u8> {
        self.mapping.ptr_at(offset)
    }

    /// [`Mapping::commit`] for a range above the table.
    pub(crate) fn commit(&self, offset: usize, len: usize, access: Access) -> io::Result<()> {
        self.data_range(offset)?;
        self.mapping.commit(offset, len, access)
    }

    /// [`Mapping::protect`] for a range above the table.
    pub(crate) fn protect(&self, offset: usize, len: usize, access: Access) -> io::Result<()> {
        self.data_range(offset)?;
        self.mapping.protect(offset, len, access)
    }

    /// [`Mapping::decommit`] for a range above the table.
    pub(crate) fn decommit(&self, offset: usize, len: usize) -> io::Result<()> {
        self.data_range(offset)?;
        self.mapping.decommit(offset, len)
    }

    /// [`Mapping::map_shared`] for a range above the table.
    pub(crate) fn map_shared(
        &self,
        offset: usize,
        len: usize,
        file: &SharedFile,
        file_offset: usize,
        access: Access,
    ) -> io::Result<()> {
        self.data_range(offset)?;
        self.mapping.map_shared(offset, len, file, file_offset, access)
    }

    /// Rejects a range that starts inside the permission table.
    fn data_range(&self, offset: usize) -> io::Result<()> {
        if offset < self.table_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "range overlaps the permission table",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::panic, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;
    use crate::sys::host_page_size;
    use crate::sys::probe::host_access;

    fn backing(table_len: usize) -> Backing {
        let page = host_page_size();
        Backing::new(4 * page, table_len, page).unwrap_or_else(|e| panic!("backing: {e}"))
    }

    #[test]
    fn new_rejects_a_table_that_does_not_fit() {
        let page = host_page_size();
        for (total, len, bytes) in [(4 * page, page + 1, page), (page, 1, 2 * page)] {
            let kind = Backing::new(total, len, bytes).err().map(|e| e.kind());
            assert_eq!(kind, Some(io::ErrorKind::InvalidInput));
        }
    }

    #[test]
    fn only_the_table_is_accessible_and_it_starts_zeroed() {
        let page = host_page_size();
        let b = backing(8);
        assert_eq!(host_access(b.ptr_at(0)), Access::ReadWrite);
        for i in 1..4 {
            assert_eq!(host_access(b.ptr_at(i * page)), Access::None);
        }
        assert_eq!(b.entry(0), Some(0));
        assert_eq!(b.entry(7), Some(0));
        assert_eq!(b.entry(8), None);
        assert_eq!(b.entry(usize::MAX), None);
        assert_eq!(b.find(0..8, |e| e != 0), None);
        assert_eq!(b.count(0..8, |e| e == 0), 8);
    }

    #[test]
    fn table_ranges_past_the_end_select_nothing() {
        let b = backing(8);
        assert_eq!(b.count(4..9, |_| true), 0);
        assert_eq!(b.find(8..9, |_| true), None);
        b.update(6..10, |_| 0xFF);
        assert_eq!(b.count(0..8, |e| e == 0), 8);
    }

    #[test]
    fn update_find_and_count_address_exactly_the_given_pages() {
        let b = backing(8);
        b.update(2..5, |e| e | 0x81);
        assert_eq!(b.entry(1), Some(0));
        assert_eq!(b.entry(2), Some(0x81));
        assert_eq!(b.entry(4), Some(0x81));
        assert_eq!(b.entry(5), Some(0));
        assert_eq!(b.find(0..8, |e| e != 0), Some(2));
        assert_eq!(b.find(3..8, |e| e == 0), Some(5));
        assert_eq!(b.count(0..8, |e| e == 0x81), 3);
        b.update(3..4, |e| e & 0x80);
        assert_eq!(b.entry(3), Some(0x80));
        b.update(4..4, |_| 0xFF);
        assert_eq!(b.entry(4), Some(0x81));
    }

    #[test]
    fn host_operations_never_reach_the_table() {
        let page = host_page_size();
        let b = Backing::new(4 * page, 8, 2 * page).unwrap_or_else(|e| panic!("backing: {e}"));
        b.update(0..8, |_| 0x83);
        #[cfg(unix)]
        let shm = SharedFile::new(page).unwrap_or_else(|e| panic!("shm: {e}"));
        for offset in [0, page] {
            let kinds = [
                b.commit(offset, page, Access::ReadWrite).err().map(|e| e.kind()),
                b.protect(offset, page, Access::None).err().map(|e| e.kind()),
                b.decommit(offset, page).err().map(|e| e.kind()),
                b.decommit(offset, 4 * page).err().map(|e| e.kind()),
            ];
            assert_eq!(kinds, [Some(io::ErrorKind::InvalidInput); 4]);
            #[cfg(unix)]
            assert_eq!(
                b.map_shared(offset, page, &shm, 0, Access::ReadWrite).err().map(|e| e.kind()),
                Some(io::ErrorKind::InvalidInput)
            );
        }
        assert_eq!(host_access(b.ptr_at(0)), Access::ReadWrite);
        assert_eq!(host_access(b.ptr_at(page)), Access::ReadWrite);
        assert_eq!(b.count(0..8, |e| e == 0x83), 8);
        // Ranges above the table go through.
        let data = 2 * page;
        b.commit(data, page, Access::ReadWrite).unwrap_or_else(|e| panic!("commit: {e}"));
        assert_eq!(host_access(b.ptr_at(data)), Access::ReadWrite);
        b.protect(data, page, Access::Read).unwrap_or_else(|e| panic!("protect: {e}"));
        assert_eq!(host_access(b.ptr_at(data)), Access::Read);
        b.decommit(data, page).unwrap_or_else(|e| panic!("decommit: {e}"));
        assert_eq!(host_access(b.ptr_at(data)), Access::None);
    }
}

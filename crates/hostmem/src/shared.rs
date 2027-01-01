//! [`SharedObject`]: host-backed shared memory objects that never shrink (`docs/arch.md` I10,
//! §11.1, §11.4, §11.6; `docs/arch-plan.md` M6-01).
//!
//! This module contains no `unsafe`: it validates sizes and monotonic growth, tracks how many
//! reservation bytes currently alias each object, and delegates host descriptor operations to
//! [`crate::sys::SharedFile`].

use std::collections::BTreeMap;
use std::fmt;
use std::ops::Range;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::error::HostMemError;
use crate::layout::is_aligned;
use crate::sys::{SharedFile, host_page_size};

pub(crate) struct SharedObjectInner {
    pub(crate) file: Mutex<SharedFile>,
    size: AtomicUsize,
    mapped_bytes: AtomicUsize,
}

impl SharedObjectInner {
    pub(crate) fn add_mapped_bytes(&self, bytes: usize) {
        self.mapped_bytes.fetch_add(bytes, Ordering::Release);
    }

    pub(crate) fn sub_mapped_bytes(&self, bytes: usize) {
        self.mapped_bytes.fetch_sub(bytes, Ordering::Release);
    }
}

/// A host memory object (`memfd` on Linux, unlinked file in a private directory on macOS) whose
/// pages may be aliased across one or more [`crate::Reservation`]s.
///
/// # Never-shrink rule (`docs/arch.md` I10, §11.4)
///
/// A `SharedObject`'s backing length is monotonically non-decreasing for its entire life:
/// [`SharedObject::grow`] refuses any size below [`SharedObject::size`] with
/// [`HostMemError::CannotShrink`] before making a host call. Combined with the range check in
/// [`crate::Reservation::map_shared`], no mapped page can ever lie past the end of the host
/// backing object, making `SIGBUS` from object truncation unreachable.
pub struct SharedObject {
    inner: Arc<SharedObjectInner>,
}

impl fmt::Debug for SharedObject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedObject")
            .field("size", &self.size())
            .field("mapped_bytes", &self.mapped_bytes())
            .finish()
    }
}

fn validate_object_size(size: usize) -> Result<(), HostMemError> {
    let page_size = host_page_size();
    if !is_aligned(size, page_size) {
        return Err(HostMemError::Unaligned {
            offset: 0,
            len: size,
            page_size,
        });
    }
    if isize::try_from(size).is_err() || i64::try_from(size).is_err() {
        return Err(HostMemError::InvalidSpec(
            "shared object size does not fit the address space",
        ));
    }
    Ok(())
}

impl SharedObject {
    /// Creates a zero-filled shared object of `size` bytes.
    ///
    /// `size` must be a multiple of [`crate::host_page_size`] (`0` is allowed for an initially
    /// empty object that will be grown later with [`Self::grow`]).
    pub fn new(size: usize) -> Result<Self, HostMemError> {
        validate_object_size(size)?;
        let file = SharedFile::new(size).map_err(|source| HostMemError::Host {
            op: "shm_create",
            source,
        })?;
        Ok(Self {
            inner: Arc::new(SharedObjectInner {
                file: Mutex::new(file),
                size: AtomicUsize::new(size),
                mapped_bytes: AtomicUsize::new(0),
            }),
        })
    }

    /// Makes a shared object of a host file the caller opened: mapping it aliases the file's
    /// own pages, so every mapping of the file, in this process or another, sees the same bytes
    /// (`docs/arch.md` §11.5).
    ///
    /// The never-shrink rule cannot hold for it, since the host can truncate the file. So
    /// [`Self::size`] is not the file's length but the largest offset a mapping may have, any
    /// range below it can be mapped, and a page past the file's end is one whose touch faults:
    /// a data access of this crate reads zeros there and its writes are lost, and anything
    /// else (guest code) takes the fault. [`Self::grow`], [`Self::read_at`], [`Self::write_at`]
    /// and [`Self::zero_range`] are for objects of our own and refuse this one.
    ///
    /// Fails with an [`std::io::ErrorKind::Unsupported`] host error where host files cannot be
    /// mapped.
    pub fn from_file(file: std::fs::File) -> Result<Self, HostMemError> {
        let file = SharedFile::external(file).map_err(|source| HostMemError::Host {
            op: "shm_adopt",
            source,
        })?;
        let size = file.len();
        Ok(Self {
            inner: Arc::new(SharedObjectInner {
                file: Mutex::new(file),
                size: AtomicUsize::new(size),
                mapped_bytes: AtomicUsize::new(0),
            }),
        })
    }

    /// Gives a host-file object another open handle of the same file, one opened for writing
    /// when the first was not. Mappings made so far keep the handle they were made with.
    pub fn replace_file(&self, file: std::fs::File) -> Result<(), HostMemError> {
        let mut current = self.inner.file.lock().unwrap_or_else(PoisonError::into_inner);
        if !current.is_external() {
            return Err(HostMemError::InvalidSpec("only a host file's handle is replaced"));
        }
        *current = SharedFile::external(file).map_err(|source| HostMemError::Host {
            op: "shm_adopt",
            source,
        })?;
        Ok(())
    }

    /// Whether this object is a host file ([`Self::from_file`]).
    #[must_use]
    pub fn is_host_file(&self) -> bool {
        self.lock_file().is_external()
    }

    fn own(&self) -> Result<MutexGuard<'_, SharedFile>, HostMemError> {
        let file = self.lock_file();
        if file.is_external() {
            return Err(HostMemError::InvalidSpec("a host file is read and resized through the host"));
        }
        Ok(file)
    }

    /// Current backing size in bytes (always a multiple of [`crate::host_page_size`]).
    #[must_use]
    pub fn size(&self) -> usize {
        self.inner.size.load(Ordering::Acquire)
    }

    /// Whether the object currently has a backing size of zero bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.size() == 0
    }

    /// Total bytes of reservation address space currently aliasing this object across all live
    /// [`crate::Reservation`]s.
    #[must_use]
    pub fn mapped_bytes(&self) -> usize {
        self.inner.mapped_bytes.load(Ordering::Acquire)
    }

    /// Whether at least one page of any live [`crate::Reservation`] currently maps this object.
    #[must_use]
    pub fn is_mapped(&self) -> bool {
        self.mapped_bytes() > 0
    }

    /// Grows this shared object to `new_size` bytes; newly added bytes read as zeros.
    ///
    /// Fails with [`HostMemError::CannotShrink`], changing nothing, if `new_size` is smaller than
    /// [`Self::size`] (`docs/arch.md` I10). `new_size` must be a multiple of
    /// [`crate::host_page_size`]. Growing to the current size is a no-op.
    pub fn grow(&self, new_size: usize) -> Result<(), HostMemError> {
        let mut file = self.own()?;
        let current = file.len();
        if new_size < current {
            return Err(HostMemError::CannotShrink {
                current,
                requested: new_size,
            });
        }
        validate_object_size(new_size)?;
        if new_size == current {
            return Ok(());
        }
        file.grow(new_size).map_err(|source| HostMemError::Host {
            op: "shm_grow",
            source,
        })?;
        self.inner.size.store(new_size, Ordering::Release);
        Ok(())
    }

    /// Reads `[offset, offset + dst.len())` directly from this shared object's backing pages,
    /// staying coherent with every live [`crate::Reservation::map_shared`] alias.
    pub fn read_at(&self, offset: usize, dst: &mut [u8]) -> Result<(), HostMemError> {
        let file = self.own()?;
        let size = file.len();
        if offset.checked_add(dst.len()).is_none_or(|end| end > size) {
            return Err(HostMemError::ObjectOutOfRange {
                offset,
                len: dst.len(),
                size,
            });
        }
        if dst.is_empty() {
            return Ok(());
        }
        file.read_at(offset, dst).map_err(|source| HostMemError::Host {
            op: "shm_read",
            source,
        })
    }

    /// Writes `src` directly into `[offset, offset + src.len())` of this shared object's backing
    /// pages, staying coherent with every live [`crate::Reservation::map_shared`] alias.
    pub fn write_at(&self, offset: usize, src: &[u8]) -> Result<(), HostMemError> {
        let file = self.own()?;
        let size = file.len();
        if offset.checked_add(src.len()).is_none_or(|end| end > size) {
            return Err(HostMemError::ObjectOutOfRange {
                offset,
                len: src.len(),
                size,
            });
        }
        if src.is_empty() {
            return Ok(());
        }
        file.write_at(offset, src).map_err(|source| HostMemError::Host {
            op: "shm_write",
            source,
        })
    }

    /// Zeroes `[offset, offset + len)` in this shared object's backing pages without shrinking it
    /// (used for logical truncation and sparse holes; `docs/arch.md` I10, §11.4).
    pub fn zero_range(&self, offset: usize, len: usize) -> Result<(), HostMemError> {
        const ZEROS: [u8; 16_384] = [0_u8; 16_384];
        let file = self.own()?;
        let size = file.len();
        if offset.checked_add(len).is_none_or(|end| end > size) {
            return Err(HostMemError::ObjectOutOfRange { offset, len, size });
        }
        let mut cur = offset;
        let mut rem = len;
        while rem > 0 {
            let step = rem.min(ZEROS.len());
            let chunk = ZEROS.get(..step).unwrap_or(&[]);
            file.write_at(cur, chunk).map_err(|source| HostMemError::Host {
                op: "shm_zero",
                source,
            })?;
            cur = cur.saturating_add(step);
            rem = rem.saturating_sub(step);
        }
        Ok(())
    }

    pub(crate) fn lock_file(&self) -> MutexGuard<'_, SharedFile> {
        self.inner.file.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn clone_inner(&self) -> Arc<SharedObjectInner> {
        Arc::clone(&self.inner)
    }

    #[cfg(all(test, unix))]
    pub(crate) fn raw_fd_for_test(&self) -> libc::c_int {
        self.lock_file().raw_fd()
    }
}

/// Disjoint page-index intervals `[start_page, end_page)` of one [`crate::Reservation`] that
/// currently map a [`SharedObject`], each with the object and the object offset of its first
/// page, together with a compact sorted list of page intervals touched by `commit`/`map_shared`
/// so pooled reuse resets only touched pages instead of scanning up to `committed_high_water`.
/// Held under the reservation's writer lock.
#[derive(Default)]
pub(crate) struct SharedMap {
    ranges: BTreeMap<usize, (usize, Arc<SharedObjectInner>, usize)>,
    touched: Vec<Range<usize>>,
}

impl SharedMap {
    /// Records `pages` as touched (committed or shared-mapped), maintaining sorted disjoint
    /// intervals so pooled reset stays O(touched pages).
    pub(crate) fn record_touched(&mut self, pages: Range<usize>) {
        if pages.is_empty() {
            return;
        }
        // Fast path: extends or follows the last interval (common for linear/stack growth).
        if let Some(last) = self.touched.last_mut() {
            if pages.start >= last.start {
                if pages.start <= last.end {
                    last.end = last.end.max(pages.end);
                } else {
                    self.touched.push(pages);
                }
                return;
            }
        }
        let pos = self.touched.partition_point(|r| r.start < pages.start);
        self.touched.insert(pos, pages);
        // Merge overlapping/adjacent entries around `pos`.
        let mut i = pos.saturating_sub(1);
        while i.saturating_add(1) < self.touched.len() {
            let next_idx = i.saturating_add(1);
            let can_merge = match (self.touched.get(i), self.touched.get(next_idx)) {
                (Some(cur), Some(next)) => next.start <= cur.end,
                _ => false,
            };
            if can_merge {
                let next_end = self.touched.remove(next_idx).end;
                if let Some(cur) = self.touched.get_mut(i) {
                    cur.end = cur.end.max(next_end);
                }
            } else if i > pos {
                break;
            } else {
                i = next_idx;
            }
        }
    }

    #[cfg(any(test, feature = "wasmtime"))]
    pub(crate) fn take_touched(&mut self) -> Vec<Range<usize>> {
        std::mem::take(&mut self.touched)
    }

    /// Records `pages` (known to be non-empty and disjoint from existing entries) as mapping
    /// `obj` from `object_offset` on.
    pub(crate) fn insert(
        &mut self,
        pages: Range<usize>,
        obj: Arc<SharedObjectInner>,
        object_offset: usize,
        page_size: usize,
    ) {
        if pages.is_empty() {
            return;
        }
        obj.add_mapped_bytes(pages.len().saturating_mul(page_size));
        self.ranges.insert(pages.start, (pages.end, obj, object_offset));
    }

    /// Every recorded interval: its pages, its object and the object offset of its first page.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (Range<usize>, &Arc<SharedObjectInner>, usize)> {
        self.ranges.iter().map(|(&s, (e, obj, off))| (s..*e, obj, *off))
    }

    /// Removes any sub-ranges overlapping `pages`, splitting partially unmapped intervals and
    /// subtracting the unmapped bytes from each affected object.
    pub(crate) fn remove(&mut self, pages: Range<usize>, page_size: usize) {
        if pages.is_empty() {
            return;
        }
        let mut keys = Vec::new();
        if let Some((&s, &(e, _, _))) = self.ranges.range(..=pages.start).next_back() {
            if e > pages.start {
                keys.push(s);
            }
        }
        for (&s, _) in self.ranges.range(pages.start..pages.end) {
            if keys.last().copied() != Some(s) {
                keys.push(s);
            }
        }
        for s in keys {
            let Some((e, obj, off)) = self.ranges.remove(&s) else {
                continue;
            };
            let overlap_start = s.max(pages.start);
            let overlap_end = e.min(pages.end);
            let removed_pages = overlap_end.saturating_sub(overlap_start);
            obj.sub_mapped_bytes(removed_pages.saturating_mul(page_size));
            if s < pages.start {
                self.ranges.insert(s, (pages.start, Arc::clone(&obj), off));
            }
            if e > pages.end {
                let skipped = pages.end.saturating_sub(s).saturating_mul(page_size);
                self.ranges.insert(pages.end, (e, obj, off.saturating_add(skipped)));
            }
        }
    }

    /// Releases every recorded mapping when the owning [`crate::Reservation`] is dropped.
    pub(crate) fn clear_all(&mut self, page_size: usize) {
        for (s, (e, obj, _)) in std::mem::take(&mut self.ranges) {
            let count = e.saturating_sub(s);
            obj.sub_mapped_bytes(count.saturating_mul(page_size));
        }
    }
}

#[cfg(test)]
#[path = "shared_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "shared_alias_tests.rs"]
mod alias_tests;

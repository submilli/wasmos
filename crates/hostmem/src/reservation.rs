//! [`Reservation`]: one address space the kernel owns, with nothing accessible until committed.
//!
//! This module contains no `unsafe`. It turns validated page ranges into [`Backing`] calls and
//! keeps the permission table in step with them.

use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::access::{Access, PERM_COMMITTED, PERM_EXEC, PERM_READ, PERM_WRITE, PageState};
use crate::error::HostMemError;
use crate::layout::{Layout, ReservationSpec};
use crate::backing::Backing;
use crate::sys::host_page_size;

const ACCESS_BITS: u8 = PERM_READ | PERM_WRITE | PERM_EXEC;

/// A reserved range of host address space with per-page commit state and protection.
///
/// Offsets are in bytes from the start of the data range ([`Reservation::as_ptr`]). `commit`,
/// `protect` and `decommit` take ranges aligned to [`Reservation::page_size`]; every range is
/// checked against the reservation before the host is asked for anything.
///
/// # Invariant
///
/// At every instant, the access the permission table records for a page is no more than the
/// access the host grants to it. Access is granted on the host before it is recorded, and
/// removed from the table before it is removed on the host. A reader that checks the table and
/// then touches the page therefore never takes a host fault, as long as no writer runs in
/// between.
///
/// # Contract for callers
///
/// Removing access (`protect` to a lower level, `decommit`) is memory-safe in itself, but any
/// host code that still touches the range afterwards takes a fatal host fault. Callers must
/// consult [`Reservation::check_access`] before copying, and must not hold a reference or
/// slice into the range across a call that removes access.
pub struct Reservation {
    layout: Layout,
    backing: Backing,
    /// Serialises `commit`, `protect` and `decommit`, so a table update and its host call are
    /// atomic with respect to other writers.
    writer: Mutex<()>,
    committed_pages: AtomicUsize,
    committed_high_water_pages: AtomicUsize,
}

impl fmt::Debug for Reservation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Reservation")
            .field("base", &self.as_ptr())
            .field("size", &self.layout.size)
            .field("page_size", &self.layout.page_size)
            .field("committed_bytes", &self.committed_bytes())
            .finish()
    }
}

fn host_err(op: &'static str) -> impl FnOnce(std::io::Error) -> HostMemError {
    move |source| HostMemError::Host { op, source }
}

impl Reservation {
    /// Reserves `spec.size` bytes of address space, plus guards and the permission table, with
    /// no page of the data range or the guards accessible.
    pub fn new(spec: ReservationSpec) -> Result<Self, HostMemError> {
        let layout = Layout::new(&spec, host_page_size())?;
        let backing = Backing::new(layout.total, layout.page_count, layout.table_bytes)
            .map_err(host_err("reserve"))?;
        Ok(Self {
            layout,
            backing,
            writer: Mutex::new(()),
            committed_pages: AtomicUsize::new(0),
            committed_high_water_pages: AtomicUsize::new(0),
        })
    }

    /// First byte of the data range. Stable for the life of the reservation.
    #[must_use]
    pub fn as_ptr(&self) -> *mut u8 {
        self.backing.ptr_at(self.layout.data_offset).as_ptr()
    }

    /// Address of the first byte of the data range.
    #[must_use]
    pub fn base_addr(&self) -> usize {
        self.as_ptr().addr()
    }

    /// Bytes of address space in the data range.
    #[must_use]
    pub const fn size(&self) -> usize {
        self.layout.size
    }

    /// Granule of commit, protect, decommit and the permission table, in bytes.
    #[must_use]
    pub const fn page_size(&self) -> usize {
        self.layout.page_size
    }

    /// Number of pages in the data range.
    #[must_use]
    pub const fn page_count(&self) -> usize {
        self.layout.page_count
    }

    /// Bytes kept inaccessible below the data range.
    #[must_use]
    pub const fn guard_before(&self) -> usize {
        self.layout.guard_before
    }

    /// Bytes kept inaccessible above the data range.
    #[must_use]
    pub const fn guard_after(&self) -> usize {
        self.layout.guard_after
    }

    /// Bytes currently committed, whatever their access.
    #[must_use]
    pub fn committed_bytes(&self) -> usize {
        self.layout
            .offset_of(self.committed_pages.load(Ordering::Relaxed))
    }

    /// Upper bound (in bytes) past the highest page ever committed in this reservation.
    ///
    /// Every page at or above this offset is guaranteed to be [`PageState::Reserved`], allowing
    /// scans over sparse `TASK_SIZE` reservations to stop early in O(1) when nothing above is
    /// committed.
    #[must_use]
    pub fn committed_high_water(&self) -> usize {
        if self.committed_pages.load(Ordering::Acquire) == 0 {
            return 0;
        }
        self.layout
            .offset_of(self.committed_high_water_pages.load(Ordering::Acquire))
    }

    /// Commits the reserved pages of `[offset, offset + len)` with `access`. They read as zeros.
    ///
    /// Fails with [`HostMemError::AlreadyCommitted`], changing nothing, if any page in the
    /// range is committed.
    pub fn commit(&self, offset: usize, len: usize, access: Access) -> Result<(), HostMemError> {
        let pages = self.layout.page_range(offset, len)?;
        let _writer = self.lock_writer();
        if let Some(page) = self.backing.find(pages.clone(), |e| e & PERM_COMMITTED != 0) {
            return Err(HostMemError::AlreadyCommitted {
                offset: self.layout.offset_of(page),
            });
        }
        let at = self.layout.mapping_offset(offset);
        if let Err(source) = self.backing.commit(at, len, access) {
            // A host that granted part of the range before failing must not leave it open.
            let _ = self.backing.decommit(at, len);
            return Err(HostMemError::Host {
                op: "commit",
                source,
            });
        }
        let entry = PageState::Committed(access).to_entry();
        self.backing.update(pages.clone(), |_| entry);
        self.committed_high_water_pages
            .fetch_max(pages.end, Ordering::Release);
        self.committed_pages.fetch_add(pages.len(), Ordering::Release);
        Ok(())
    }

    /// Changes the access of the committed pages of `[offset, offset + len)`, keeping content.
    ///
    /// The execute bit ([`Self::set_exec`]) is kept on pages that stay readable and cleared on
    /// pages that lose all access.
    ///
    /// Fails with [`HostMemError::NotCommitted`], changing nothing, if any page in the range is
    /// not committed. If the host refuses the change, the table is left recording, per page,
    /// the lower of the old and the requested access.
    pub fn protect(&self, offset: usize, len: usize, access: Access) -> Result<(), HostMemError> {
        let pages = self.layout.page_range(offset, len)?;
        let _writer = self.lock_writer();
        if let Some(page) = self.backing.find(pages.clone(), |e| e & PERM_COMMITTED == 0) {
            return Err(HostMemError::NotCommitted {
                offset: self.layout.offset_of(page),
            });
        }
        // Drop what the new level removes before the host does, then record what it adds once
        // the host has granted it.
        let keep = PERM_COMMITTED | access.bits();
        let keep_exec = if access == Access::None { 0 } else { PERM_EXEC };
        self.backing.update(pages.clone(), |e| e & (keep | keep_exec));
        self.backing
            .protect(self.layout.mapping_offset(offset), len, access)
            .map_err(host_err("protect"))?;
        self.backing.update(pages, |e| keep | (e & keep_exec));
        Ok(())
    }

    /// Records whether the guest may execute the pages of `[offset, offset + len)`. Only the
    /// table changes: the host never maps guest memory executable, and execution means an
    /// interpreter reading the bytes, which [`Self::check_exec`] permits.
    ///
    /// Making pages executable fails with [`HostMemError::NotExecutable`], changing nothing, if
    /// any of them is not committed readable. Clearing the bit accepts any page in range.
    pub fn set_exec(&self, offset: usize, len: usize, exec: bool) -> Result<(), HostMemError> {
        let pages = self.layout.page_range(offset, len)?;
        let _writer = self.lock_writer();
        if !exec {
            self.backing.update(pages, |e| e & !PERM_EXEC);
            return Ok(());
        }
        let readable = PERM_COMMITTED | PERM_READ;
        if let Some(page) = self.backing.find(pages.clone(), |e| e & readable != readable) {
            return Err(HostMemError::NotExecutable {
                offset: self.layout.offset_of(page),
            });
        }
        self.backing.update(pages, |e| e | PERM_EXEC);
        Ok(())
    }

    /// Checks that every byte of `[offset, offset + len)` lies inside the reservation on a page
    /// the guest may execute, which also makes it readable. The range need not be page aligned.
    ///
    /// On [`HostMemError::NotExecutable`], `offset` is the first byte of the range that is not.
    pub fn check_exec(&self, offset: usize, len: usize) -> Result<(), HostMemError> {
        let pages = self.layout.touched_pages(offset, len)?;
        let need = PERM_COMMITTED | PERM_READ | PERM_EXEC;
        match self.backing.find(pages, |e| e & need != need) {
            None => Ok(()),
            Some(page) => Err(HostMemError::NotExecutable {
                offset: offset.max(self.layout.offset_of(page)),
            }),
        }
    }

    /// Discards the content of `[offset, offset + len)`, removes all access and returns the
    /// pages to the host. Pages that are already reserved are left as they are.
    ///
    /// If the host refuses, the pages stay committed with no access, so a retry is possible and
    /// stale content can never be seen through a later `commit`.
    pub fn decommit(&self, offset: usize, len: usize) -> Result<(), HostMemError> {
        let pages = self.layout.page_range(offset, len)?;
        let _writer = self.lock_writer();
        let was_committed = self.backing.count(pages.clone(), |e| e & PERM_COMMITTED != 0);
        self.backing.update(pages.clone(), |e| e & !ACCESS_BITS);
        self.backing
            .decommit(self.layout.mapping_offset(offset), len)
            .map_err(host_err("decommit"))?;
        self.backing.update(pages, |_| 0);
        self.committed_pages.fetch_sub(was_committed, Ordering::Release);
        Ok(())
    }

    /// The state the permission table records for the page containing `offset`.
    pub fn page_state(&self, offset: usize) -> Result<PageState, HostMemError> {
        let out_of_range = HostMemError::OutOfRange {
            offset,
            len: 1,
            size: self.layout.size,
        };
        if offset >= self.layout.size {
            return Err(out_of_range);
        }
        self.backing
            .entry(self.layout.page_of(offset))
            .map(PageState::from_entry)
            .ok_or(out_of_range)
    }

    /// Checks that every byte of `[offset, offset + len)` lies inside the reservation on a page
    /// with at least `required` access. The range need not be page aligned.
    ///
    /// On [`HostMemError::AccessDenied`], `offset` is the first byte of the range that lacks
    /// the access. An empty range needs no access but must still lie inside the reservation.
    pub fn check_access(
        &self,
        offset: usize,
        len: usize,
        required: Access,
    ) -> Result<(), HostMemError> {
        let pages = self.layout.touched_pages(offset, len)?;
        let need = required.bits();
        let Some(page) = self.backing.find(pages, |e| e & need != need) else {
            return Ok(());
        };
        Err(HostMemError::AccessDenied {
            offset: offset.max(self.layout.offset_of(page)),
            required,
            actual: self
                .backing
                .entry(page)
                .map_or(PageState::Reserved, PageState::from_entry),
        })
    }

    fn lock_writer(&self) -> MutexGuard<'_, ()> {
        self.writer.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
#[path = "reservation_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "reservation_exec_tests.rs"]
mod exec_tests;

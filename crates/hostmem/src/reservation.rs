//! [`Reservation`]: one address space the kernel owns, with nothing accessible until committed
//! or mapped (`docs/arch.md` §6.2, §11.1, §11.2).
//!
//! This module contains no `unsafe`. It turns validated page ranges into [`Backing`] calls and
//! keeps the permission table in step with them.

use std::fmt;
use std::ops::Range;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use crate::access::{
    Access, PERM_COMMITTED, PERM_EXEC, PERM_FILE, PERM_READ, PERM_SHARED, PERM_WRITE, PageState,
};
use crate::backing::Backing;
use crate::error::HostMemError;
use crate::layout::{Layout, ReservationSpec, is_aligned};
use crate::shared::{SharedMap, SharedObject};
use crate::sys::host_page_size;

const ACCESS_BITS: u8 = PERM_READ | PERM_WRITE | PERM_EXEC;
const OCCUPIED_BITS: u8 = PERM_COMMITTED | PERM_SHARED;
/// What a page is, which a change of its access keeps.
const KIND_BITS: u8 = OCCUPIED_BITS | PERM_FILE;

#[derive(Clone, Copy, Debug)]
pub(crate) struct SafepointPage {
    pub(crate) committed: bool,
    pub(crate) armed: bool,
}

/// A reserved range of host address space with per-page commit/shared state and protection.
///
/// Offsets are in bytes from the start of the data range ([`Reservation::as_ptr`]). `commit`,
/// `protect`, `decommit`, `map_shared` and `unmap_shared` take ranges aligned to
/// [`Reservation::page_size`]; every range is checked against the reservation before the host is
/// asked for anything.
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
/// Removing access (`protect` to a lower level, `decommit`, `unmap_shared`) is memory-safe in
/// itself, but any host code that still touches the range afterwards takes a fatal host fault.
/// Callers must consult [`Reservation::check_access`] before copying, and must not hold a
/// reference or slice into the range across a call that removes access.
pub struct Reservation {
    layout: Layout,
    backing: Backing,
    /// Serialises `commit`, `protect`, `decommit`, `map_shared`, `unmap_shared` and `set_exec`
    /// (write lock) against each other and against race-tolerant data copies and atomic word
    /// operations (read lock), so page access cannot be removed between a table check and a copy,
    /// while concurrent copies and atomic operations proceed in parallel. Also records live
    /// shared-object intervals mapped inside this reservation.
    writer: RwLock<SharedMap>,
    committed_pages: AtomicUsize,
    shared_pages: AtomicUsize,
    committed_high_water_pages: AtomicUsize,
    safepoint: Mutex<SafepointPage>,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.writer
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .clear_all(self.layout.page_size);
    }
}

impl fmt::Debug for Reservation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Reservation")
            .field("base", &self.as_ptr())
            .field("size", &self.layout.size)
            .field("page_size", &self.layout.page_size)
            .field("committed_bytes", &self.committed_bytes())
            .field("shared_bytes", &self.shared_bytes())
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
            writer: RwLock::new(SharedMap::default()),
            committed_pages: AtomicUsize::new(0),
            shared_pages: AtomicUsize::new(0),
            committed_high_water_pages: AtomicUsize::new(0),
            safepoint: Mutex::new(SafepointPage { committed: false, armed: true }),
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

    /// Granule of commit, protect, decommit, shared mapping and the permission table, in bytes.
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

    /// Bytes of private pages currently committed, whatever their access (excludes
    /// [`Self::shared_bytes`], which are owned by their [`SharedObject`]; `docs/arch.md` §6.3).
    #[must_use]
    pub fn committed_bytes(&self) -> usize {
        self.layout
            .offset_of(self.committed_pages.load(Ordering::Relaxed))
    }

    /// Bytes currently aliasing a [`SharedObject`], whatever their access.
    #[must_use]
    pub fn shared_bytes(&self) -> usize {
        self.layout
            .offset_of(self.shared_pages.load(Ordering::Relaxed))
    }

    /// Upper bound (in bytes) past the highest page ever committed or mapped in this reservation.
    ///
    /// Every page at or above this offset is guaranteed to be [`PageState::Reserved`], allowing
    /// scans over sparse `TASK_SIZE` reservations to stop early in O(1) when nothing above is
    /// backed.
    #[must_use]
    pub fn committed_high_water(&self) -> usize {
        if self.committed_pages.load(Ordering::Acquire) == 0
            && self.shared_pages.load(Ordering::Acquire) == 0
        {
            return 0;
        }
        self.layout
            .offset_of(self.committed_high_water_pages.load(Ordering::Acquire))
    }

    /// Commits the reserved pages of `[offset, offset + len)` with `access`. They read as zeros.
    ///
    /// Fails with [`HostMemError::AlreadyCommitted`], changing nothing, if any page in the
    /// range is already committed or maps a [`SharedObject`].
    pub fn commit(&self, offset: usize, len: usize, access: Access) -> Result<(), HostMemError> {
        let pages = self.layout.page_range(offset, len)?;
        let mut writer = self.lock_writer();
        if let Some(page) = self.backing.find(pages.clone(), |e| e & OCCUPIED_BITS != 0) {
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
        writer.record_touched(pages.clone());
        self.committed_high_water_pages
            .fetch_max(pages.end, Ordering::Release);
        self.committed_pages.fetch_add(pages.len(), Ordering::Release);
        Ok(())
    }

    /// Maps `[object_offset, object_offset + len)` of `object` shared over `[offset, offset + len)`
    /// of this reservation with `access` (`docs/arch.md` §11.1, §11.2, §11.4).
    ///
    /// `offset` and `len` must be multiples of [`Self::page_size`], `object_offset` must be a
    /// multiple of [`crate::host_page_size`], `[object_offset, object_offset + len)` must lie
    /// within [`SharedObject::size`], and every page in `[offset, offset + len)` must currently
    /// be [`PageState::Reserved`].
    ///
    /// For a host file ([`SharedObject::from_file`]) the range may reach past the file's end,
    /// now or later. From its first such mapping on, this reservation has the faults its own
    /// data accesses take there repaired; the call fails with a host error where that is not
    /// possible.
    pub fn map_shared(
        &self,
        offset: usize,
        len: usize,
        object: &SharedObject,
        object_offset: usize,
        access: Access,
    ) -> Result<(), HostMemError> {
        let pages = self.layout.page_range(offset, len)?;
        let host_page = host_page_size();
        if !is_aligned(object_offset, host_page) {
            return Err(HostMemError::Unaligned {
                offset: object_offset,
                len,
                page_size: host_page,
            });
        }
        let mut shared_map = self.lock_writer();
        let file = object.lock_file();
        let obj_size = file.len();
        match object_offset.checked_add(len) {
            Some(end) if end <= obj_size => {}
            _ => {
                return Err(HostMemError::ObjectOutOfRange {
                    offset: object_offset,
                    len,
                    size: obj_size,
                });
            }
        }
        if let Some(page) = self.backing.find(pages.clone(), |e| e & OCCUPIED_BITS != 0) {
            return Err(HostMemError::AlreadyCommitted {
                offset: self.layout.offset_of(page),
            });
        }
        if pages.is_empty() {
            return Ok(());
        }
        let kind = if file.is_external() {
            self.backing
                .watch_faults(self.layout.data_offset, self.layout.page_size)
                .map_err(host_err("watch_faults"))?;
            PERM_FILE
        } else {
            0
        };
        let at = self.layout.mapping_offset(offset);
        if let Err(source) = self.backing.map_shared(at, len, &file, object_offset, access) {
            let _ = self.backing.decommit(at, len);
            return Err(HostMemError::Host {
                op: "map_shared",
                source,
            });
        }
        drop(file);
        let entry = PageState::Shared(access).to_entry() | kind;
        self.backing.update(pages.clone(), |_| entry);
        shared_map.record_touched(pages.clone());
        shared_map.insert(pages.clone(), object.clone_inner(), object_offset, self.layout.page_size);
        self.committed_high_water_pages
            .fetch_max(pages.end, Ordering::Release);
        self.shared_pages.fetch_add(pages.len(), Ordering::Release);
        Ok(())
    }

    /// Unmaps the shared-object pages of `[offset, offset + len)`, removing all access in this
    /// reservation and returning those virtual pages to [`PageState::Reserved`] without altering
    /// the underlying [`SharedObject`] or any other reservation's mapping of it.
    ///
    /// Fails with [`HostMemError::NotMapped`], changing nothing, if any page in the range does
    /// not currently map a [`SharedObject`].
    pub fn unmap_shared(&self, offset: usize, len: usize) -> Result<(), HostMemError> {
        let pages = self.layout.page_range(offset, len)?;
        let mut shared_map = self.lock_writer();
        if let Some(page) = self.backing.find(pages.clone(), |e| e & PERM_SHARED == 0) {
            return Err(HostMemError::NotMapped {
                offset: self.layout.offset_of(page),
            });
        }
        self.reset_pages(&mut shared_map, offset, len, pages, "unmap_shared")
    }

    /// Changes the access of the backed (private committed or shared) pages of
    /// `[offset, offset + len)`, keeping content and shared aliases.
    ///
    /// The execute bit ([`Self::set_exec`]) is kept on pages that stay readable and cleared on
    /// pages that lose all access.
    ///
    /// Fails with [`HostMemError::NotCommitted`], changing nothing, if any page in the range is
    /// [`PageState::Reserved`]. If the host refuses the change, the table is left recording, per
    /// page, the lower of the old and the requested access.
    pub fn protect(&self, offset: usize, len: usize, access: Access) -> Result<(), HostMemError> {
        let pages = self.layout.page_range(offset, len)?;
        let _writer = self.lock_writer();
        if let Some(page) = self.backing.find(pages.clone(), |e| e & OCCUPIED_BITS == 0) {
            return Err(HostMemError::NotCommitted {
                offset: self.layout.offset_of(page),
            });
        }
        // Drop what the new level removes before the host does, then record what it adds once
        // the host has granted it, preserving each page's private-vs-shared kind.
        let keep_exec = if access == Access::None { 0 } else { PERM_EXEC };
        let keep = KIND_BITS | access.bits() | keep_exec;
        self.backing.update(pages.clone(), |e| e & keep);
        self.backing
            .protect(self.layout.mapping_offset(offset), len, access)
            .map_err(host_err("protect"))?;
        self.backing
            .update(pages, |e| (e & (KIND_BITS | keep_exec)) | access.bits());
        Ok(())
    }

    /// Records whether the guest may execute the pages of `[offset, offset + len)`. Only the
    /// table changes: the host never maps guest memory executable, and execution means an
    /// interpreter reading the bytes, which [`Self::check_exec`] permits.
    ///
    /// Making pages executable fails with [`HostMemError::NotExecutable`], changing nothing, if
    /// any of them is not backed readable. Clearing the bit accepts any page in range.
    pub fn set_exec(&self, offset: usize, len: usize, exec: bool) -> Result<(), HostMemError> {
        let pages = self.layout.page_range(offset, len)?;
        let _writer = self.lock_writer();
        if !exec {
            self.backing.update(pages, |e| e & !PERM_EXEC);
            return Ok(());
        }
        if let Some(page) = self
            .backing
            .find(pages.clone(), |e| (e & OCCUPIED_BITS == 0) || (e & PERM_READ == 0))
        {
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
        let need = PERM_READ | PERM_EXEC;
        match self
            .backing
            .find(pages, |e| (e & OCCUPIED_BITS == 0) || (e & need != need))
        {
            None => Ok(()),
            Some(page) => Err(HostMemError::NotExecutable {
                offset: offset.max(self.layout.offset_of(page)),
            }),
        }
    }

    /// Discards private content and detaches any shared mappings in `[offset, offset + len)`,
    /// removing all access and returning the virtual pages to [`PageState::Reserved`]. Pages that
    /// are already reserved are left as they are.
    ///
    /// If the host refuses, the pages stay backed with no access, so a retry is possible and
    /// stale content can never be seen through a later `commit`.
    pub fn decommit(&self, offset: usize, len: usize) -> Result<(), HostMemError> {
        let pages = self.layout.page_range(offset, len)?;
        let mut shared_map = self.lock_writer();
        self.reset_pages(&mut shared_map, offset, len, pages, "decommit")
    }

    fn reset_pages(
        &self,
        shared_map: &mut SharedMap,
        offset: usize,
        len: usize,
        pages: Range<usize>,
        op: &'static str,
    ) -> Result<(), HostMemError> {
        let (was_committed, was_shared) = self.backing.count_and_clear(
            pages.clone(),
            PERM_COMMITTED,
            PERM_SHARED,
            ACCESS_BITS,
        );
        if was_committed == 0 && was_shared == 0 {
            return Ok(());
        }
        self.backing
            .decommit(self.layout.mapping_offset(offset), len)
            .map_err(host_err(op))?;
        self.backing.update(pages.clone(), |_| 0);
        if was_shared > 0 {
            shared_map.remove(pages, self.layout.page_size);
            self.shared_pages.fetch_sub(was_shared, Ordering::Release);
        }
        if was_committed > 0 {
            self.committed_pages.fetch_sub(was_committed, Ordering::Release);
        }
        Ok(())
    }

    /// Calls `f(offset, len, state)` for each maximal contiguous run of pages in
    /// `[offset, offset + len)` that share one [`PageState`].
    pub fn for_each_run<E>(
        &self,
        offset: usize,
        len: usize,
        mut f: impl FnMut(usize, usize, PageState) -> Result<(), E>,
    ) -> Result<Result<(), E>, HostMemError> {
        let pages = self.layout.page_range(offset, len)?;
        Ok(self.backing.for_each_run(pages, |start, end, state| {
            let run_off = self.layout.offset_of(start);
            let run_len = self.layout.offset_of(end.saturating_sub(start));
            f(run_off, run_len, state)
        }))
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

    /// Arms (`PROT_NONE`) or disarms (`PROT_READ`) the single host page immediately before the
    /// data range (`[base - host_page, base)`), used for hardware safepoint polls.
    ///
    /// No-op without a syscall when the page is already in the requested state.
    pub fn set_safepoint(&self, armed: bool) -> Result<(), HostMemError> {
        let host_page = host_page_size();
        if self.layout.guard_before < host_page {
            return Err(HostMemError::InvalidSpec("reservation has no pre-guard page for safepoint"));
        }
        let mut state = self.safepoint.lock().unwrap_or_else(PoisonError::into_inner);
        if state.armed == armed {
            return Ok(());
        }
        let offset = self.layout.data_offset.saturating_sub(host_page);
        if armed {
            self.backing.protect(offset, host_page, Access::None).map_err(host_err("safepoint"))?;
        } else if !state.committed {
            self.backing.commit(offset, host_page, Access::Read).map_err(host_err("safepoint"))?;
            state.committed = true;
        } else {
            self.backing.protect(offset, host_page, Access::Read).map_err(host_err("safepoint"))?;
        }
        state.armed = armed;
        Ok(())
    }

    #[cfg(any(test, feature = "wasmtime"))]
    pub(crate) fn clear_accounting(&self) {
        self.committed_pages.store(0, Ordering::Release);
        self.shared_pages.store(0, Ordering::Release);
        self.committed_high_water_pages.store(0, Ordering::Release);
    }

    #[cfg(any(test, feature = "wasmtime"))]
    pub(crate) const fn safepoint_lock(&self) -> &Mutex<SafepointPage> {
        &self.safepoint
    }

    pub(crate) const fn layout(&self) -> &Layout {
        &self.layout
    }

    pub(crate) const fn backing(&self) -> &Backing {
        &self.backing
    }

    pub(crate) fn lock_reader(&self) -> RwLockReadGuard<'_, SharedMap> {
        self.writer.read().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn lock_writer(&self) -> RwLockWriteGuard<'_, SharedMap> {
        self.writer.write().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
#[path = "reservation_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "reservation_exec_tests.rs"]
mod exec_tests;

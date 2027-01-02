//! Data accesses to a reservation that maps host files (`docs/arch.md` §11.5).
//!
//! This module contains no `unsafe`. A page of a host file can end under an access, when the
//! file is truncated; `sys::fault` then puts a page of zeros there so the access can go on.
//! [`DataGuard`] is what tells the handler that the fault is one of ours, and what maps the
//! file again once the access is over, so a repair is never left in place: a later access
//! finds the file's pages, and whatever of them is still past its end faults anew.

use std::ops::Range;
use std::sync::RwLockReadGuard;

use crate::access::{Access, PERM_FILE};
use crate::reservation::Reservation;
use crate::shared::SharedMap;
use crate::sys::{AccessScope, FaultSlot};

/// Held across one data access to a [`Reservation`]: the reader lock, and for a reservation
/// that maps host files the mark that lets a fault of the access be repaired.
pub(crate) struct DataGuard<'a> {
    reservation: &'a Reservation,
    reader: Option<RwLockReadGuard<'a, SharedMap>>,
    scope: Option<AccessScope>,
}

impl Drop for DataGuard<'_> {
    fn drop(&mut self) {
        // The reader lock goes first: healing takes the writer lock.
        self.reader = None;
        if self.scope.take().is_some() {
            self.reservation.heal();
        }
    }
}

impl Reservation {
    /// The lock every data access holds: page access cannot be lowered while it is held.
    pub(crate) fn lock_data(&self) -> DataGuard<'_> {
        let scope = self.backing().faults().map(|_| AccessScope::enter());
        DataGuard {
            reservation: self,
            reader: Some(self.lock_reader()),
            scope,
        }
    }

    /// Maps every host file of this reservation again if a fault was repaired in it since the
    /// last call. A failure leaves the page of zeros, which is as safe as it was.
    pub(crate) fn heal(&self) {
        if !self.backing().faults().is_some_and(FaultSlot::has_repairs) {
            return;
        }
        let shared_map = self.lock_writer();
        if self.backing().faults().map_or(0, FaultSlot::take_repairs) == 0 {
            return;
        }
        for (pages, object, object_offset) in shared_map.iter() {
            let file = object
                .file
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !file.is_external() {
                continue;
            }
            for (run, access) in self.access_runs(pages.clone()) {
                let skipped = self
                    .layout()
                    .offset_of(run.start.saturating_sub(pages.start));
                let at = self.layout().mapping_offset(self.layout().offset_of(run.start));
                let len = self.layout().offset_of(run.len());
                let from = object_offset.saturating_add(skipped);
                let _ = self.backing().map_shared(at, len, &file, from, access);
            }
        }
    }

    /// Whether host code outside this crate may touch every byte of `[offset, offset + len)`
    /// with `required` access, right after this returns and without asking again.
    ///
    /// That is [`Self::check_access`], and for a page of a host file also that the file still
    /// reaches it: such a page is touched here, one byte for each host page of the range, and
    /// a touch that had to be repaired means the caller's would fault. Nothing protects the
    /// caller from a file that is cut after the answer; the kernel cuts no file it has mapped
    /// (`docs/arch.md` §11.5).
    #[must_use]
    pub fn host_may_touch(&self, offset: usize, len: usize, required: Access) -> bool {
        let Ok(pages) = self.layout().touched_pages(offset, len) else {
            return false;
        };
        let is_file = |page: usize| self.backing().entry(page).is_some_and(|e| e & PERM_FILE != 0);
        if self.check_access(offset, len, required).is_err() {
            return false;
        }
        // The common case takes no lock: a reservation that maps no host file.
        if self.backing().faults().is_none() || !pages.clone().any(is_file) {
            return true;
        }
        let _data = self.lock_data();
        if self.check_access(offset, len, required).is_err() {
            return false;
        }
        let (repaired, end) = (AccessScope::repaired(), offset.saturating_add(len));
        let step = crate::host_page_size().max(1);
        let mut at = offset;
        while at < end {
            if is_file(self.layout().page_of(at)) {
                let _ = self.backing().copy_in(self.layout().mapping_offset(at), &mut [0_u8]);
            }
            // On to the first byte of the next host page.
            at = (at | step.saturating_sub(1)).saturating_add(1);
        }
        AccessScope::repaired() == repaired
    }

    /// [`Self::move_within`] for host code outside this crate: false, with nothing moved,
    /// unless [`Self::host_may_touch`] says yes for both ranges.
    #[must_use]
    pub fn host_move(&self, dst: usize, src: usize, len: usize) -> bool {
        // With no host file mapped that answer is the table's, which the move asks itself.
        let asked = self.backing().faults().is_none()
            || (self.host_may_touch(src, len, Access::Read) && self.host_may_touch(dst, len, Access::ReadWrite));
        asked && self.move_within(dst, src, len).is_ok()
    }

    /// [`Self::fill_with`] for host code outside this crate: false, with nothing written,
    /// unless [`Self::host_may_touch`] says yes for the range.
    #[must_use]
    pub fn host_fill(&self, offset: usize, byte: u8, len: usize) -> bool {
        let asked = self.backing().faults().is_none() || self.host_may_touch(offset, len, Access::ReadWrite);
        asked && self.fill_with(offset, byte, len).is_ok()
    }

    /// The maximal runs of `pages` whose table entries record one access.
    fn access_runs(&self, pages: Range<usize>) -> Vec<(Range<usize>, Access)> {
        let mut runs: Vec<(Range<usize>, Access)> = Vec::new();
        for page in pages {
            let access = self.backing().entry(page).map_or(Access::None, Access::from_bits);
            match runs.last_mut() {
                Some((run, last)) if *last == access => run.end = page.saturating_add(1),
                _ => runs.push((page..page.saturating_add(1), access)),
            }
        }
        runs
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
#[path = "host_file_tests.rs"]
mod tests;

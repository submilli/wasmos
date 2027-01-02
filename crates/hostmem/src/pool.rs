//! Bounded pool of clean, uncommitted [`Reservation`]s for fast process reuse (`SUB-2946`).
//!
//! Creating and tearing down `TASK_SIZE` (32 GiB) host mappings via `mmap` + `munmap` on every
//! short-lived guest process (`fork` / `execve` / exit) serializes on the host kernel's
//! per-process address-space lock (`vm_map_lock` on macOS) and triggers cross-core TLB
//! shootdowns. Recycling a clean reservation decommits only the few megabytes actually committed
//! (`[0, committed_high_water)`) and reuses both the `PROT_NONE` virtual reservation and its
//! zeroed permission table.
//!
//! This module contains no `unsafe`. The pool is drained whenever the last [`crate::Reservation`]
//! user drains it (e.g. when a `Host` has zero live OSes) or when the host refuses a new
//! reservation (`ENOMEM`), so pooled reservations never leak memory or cause premature VA
//! exhaustion.
//!
//! One pool serves every [`crate::HostMemoryProvider`] it is given to
//! ([`crate::HostMemoryProvider::with_pool`]): an embedder whose stores each have a provider
//! of their own shares the reservations through it.
//!
//! A reservation that is reused is a new `Arc`: whoever still holds a `Weak` to it from its
//! former life cannot reach the memory it has become ([`ReservationPool::take`]).

use std::sync::{Arc, Mutex, PoisonError};

use crate::access::PageState;
use crate::reservation::Reservation;

/// Maximum gap (in reservation pages) merged when coalescing adjacent committed runs during
/// [`Reservation::reset_for_reuse`]: `16` pages = `1 MiB` at `64 KiB` guest pages.
const COALESCE_GAP_PAGES: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PoolKey {
    size: usize,
    page_size: usize,
    guard_before: usize,
    guard_after: usize,
}

impl PoolKey {
    const fn of(res: &Reservation) -> Self {
        let l = res.layout();
        Self {
            size: l.size,
            page_size: l.page_size,
            guard_before: l.guard_before,
            guard_after: l.guard_after,
        }
    }
}

/// Bounded LIFO pool of clean [`Reservation`]s ready to be handed back to the engine.
#[derive(Debug)]
pub struct ReservationPool {
    max_idle: usize,
    idle: Mutex<Vec<(PoolKey, Arc<Reservation>)>>,
}

impl ReservationPool {
    /// A pool that keeps at most `max_idle` reservations; none with `0`.
    #[must_use]
    pub fn new(max_idle: usize) -> Arc<Self> {
        Arc::new(Self {
            max_idle,
            idle: Mutex::new(Vec::with_capacity(max_idle.min(64))),
        })
    }

    /// How many clean reservations the pool holds now.
    #[must_use]
    pub fn len(&self) -> usize {
        self.idle.lock().unwrap_or_else(PoisonError::into_inner).len()
    }

    #[must_use]
    pub(crate) fn has_room(&self) -> bool {
        self.max_idle > 0
            && self.idle.lock().unwrap_or_else(PoisonError::into_inner).len() < self.max_idle
    }

    /// Whether the pool holds none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Takes a clean reservation matching `(size, page_size, guard_before, guard_after)`, if one
    /// is available in the pool.
    ///
    /// What is returned is a new `Arc` of the reservation. A `Weak` that was made while it
    /// was a memory of its former owner's is dead from here on, so a stale handle can never
    /// be upgraded into the memory of whoever has the reservation next; and one that was
    /// upgraded while the reservation lay in the pool keeps it out of reuse (it is dropped
    /// with that handle, and the caller makes a new one).
    #[must_use]
    pub(crate) fn take(
        &self,
        size: usize,
        page_size: usize,
        guard_before: usize,
        guard_after: usize,
    ) -> Option<Arc<Reservation>> {
        let want = PoolKey {
            size,
            page_size,
            guard_before,
            guard_after,
        };
        loop {
            let pooled = {
                let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
                let idx = idle.iter().rposition(|(k, _)| *k == want)?;
                idle.swap_remove(idx).1
            };
            // Outside the lock: a reservation that is not ours alone is released here.
            if let Ok(reservation) = Arc::try_unwrap(pooled) {
                return Some(Arc::new(reservation));
            }
        }
    }

    /// Attempts to reset `reservation` to a completely uncommitted, zeroed state and store it in
    /// the pool. Drops the reservation outside the lock if the pool is full or reset fails.
    pub(crate) fn recycle(&self, reservation: Arc<Reservation>) {
        if !self.has_room() {
            return;
        }
        if !reservation.reset_for_reuse() {
            return;
        }
        let key = PoolKey::of(&reservation);
        let overflow = {
            let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
            if idle.len() < self.max_idle {
                idle.push((key, reservation));
                None
            } else {
                Some(reservation)
            }
        };
        drop(overflow);
    }

    /// Releases every pooled reservation back to the host (`munmap`) outside the pool lock.
    pub fn drain(&self) {
        let drained = {
            let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
            std::mem::take(&mut *idle)
        };
        drop(drained);
    }
}

impl Reservation {
    /// Resets every committed/shared page and any committed safepoint page back to
    /// [`PageState::Reserved`] (`PROT_NONE`) and clears the permission table so this reservation
    /// is indistinguishable from a freshly created one.
    ///
    /// Returns `false` (leaving the reservation untouched for normal drop) if a host-file fault
    /// watcher was attached or if any host decommit call fails.
    pub(crate) fn reset_for_reuse(&self) -> bool {
        if self.backing().faults().is_some() {
            return false;
        }
        let mut shared_map = self.lock_writer();
        {
            let mut state = self
                .safepoint_lock()
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if state.committed {
                let host_page = crate::sys::host_page_size();
                let offset = self.layout().data_offset.saturating_sub(host_page);
                if self.backing().decommit(offset, host_page).is_err() {
                    return false;
                }
                state.committed = false;
                state.armed = true;
            }
        }
        let touched = shared_map.take_touched();
        let mut runs: Vec<(usize, usize)> = Vec::new();
        for span in &touched {
            let _ = self
                .backing()
                .for_each_run(span.clone(), |start, end, state| -> Result<(), ()> {
                    if !matches!(state, PageState::Reserved) {
                        if let Some(last) = runs.last_mut() {
                            if start.saturating_sub(last.1) <= COALESCE_GAP_PAGES {
                                last.1 = end;
                                return Ok(());
                            }
                        }
                        runs.push((start, end));
                    }
                    Ok(())
                });
        }
        for (start, end) in runs {
            let off = self.layout().offset_of(start);
            let len = self.layout().offset_of(end.saturating_sub(start));
            if self
                .backing()
                .decommit(self.layout().mapping_offset(off), len)
                .is_err()
            {
                return false;
            }
        }
        for span in touched {
            self.backing().update(span, |_| 0);
        }
        shared_map.clear_all(self.layout().page_size);
        self.clear_accounting();
        true
    }
}

#[cfg(test)]
#[allow(clippy::panic, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;
    use crate::access::Access;
    use crate::layout::ReservationSpec;

    const PAGE: usize = 65_536;

    #[test]
    fn recycled_reservation_is_clean_zeroed_and_reused() {
        let pool = ReservationPool::new(4);
        let spec = ReservationSpec {
            size: 16 * PAGE,
            page_size: PAGE,
            guard_before: PAGE,
            guard_after: PAGE,
        };
        let res = Arc::new(Reservation::new(spec).unwrap_or_else(|e| panic!("new: {e}")));
        let base = res.base_addr();
        res.commit(PAGE, 2 * PAGE, Access::ReadWrite)
            .unwrap_or_else(|e| panic!("commit: {e}"));
        res.write_from(PAGE, b"hello").unwrap_or_else(|e| panic!("write: {e}"));
        res.set_safepoint(false).unwrap_or_else(|e| panic!("safepoint: {e}"));

        pool.recycle(res);
        assert_eq!(pool.len(), 1);

        let reused = pool
            .take(16 * PAGE, PAGE, PAGE, PAGE)
            .unwrap_or_else(|| panic!("expected pooled reservation"));
        assert_eq!(reused.base_addr(), base);
        assert_eq!(reused.committed_bytes(), 0);
        assert_eq!(reused.shared_bytes(), 0);
        assert_eq!(reused.committed_high_water(), 0);
        assert_eq!(reused.page_state(PAGE).ok(), Some(PageState::Reserved));

        reused
            .commit(PAGE, PAGE, Access::ReadWrite)
            .unwrap_or_else(|e| panic!("recommit: {e}"));
        let mut buf = [1_u8; 5];
        reused.read_into(PAGE, &mut buf).unwrap_or_else(|e| panic!("read: {e}"));
        assert_eq!(&buf, &[0_u8; 5]);

        pool.recycle(reused);
        assert_eq!(pool.len(), 1);
        pool.drain();
        assert_eq!(pool.len(), 0);
    }
}

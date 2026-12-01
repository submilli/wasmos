//! [`ReservationRegistry`]: the live reservations one creator has handed to the engine, keyed
//! by base address.
//!
//! The engine only ever shows the VM a memory's base pointer. The registry is how that pointer
//! is turned back into the [`Reservation`] behind it, and how a leak of address spaces would be
//! noticed: an entry exists exactly as long as the engine holds the memory.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::reservation::Reservation;

/// Live reservations by the address of their first data byte.
#[derive(Debug, Default)]
pub struct ReservationRegistry {
    live: Mutex<BTreeMap<usize, Arc<Reservation>>>,
}

impl ReservationRegistry {
    /// An empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The live reservation whose data range starts exactly at `base`, if this registry holds
    /// one. `base` is only compared, never dereferenced.
    #[must_use]
    pub fn lookup(&self, base: *const u8) -> Option<Arc<Reservation>> {
        self.lock().get(&base.addr()).cloned()
    }

    /// Number of live reservations.
    #[must_use]
    pub fn live_count(&self) -> usize {
        self.lock().len()
    }

    /// Total bytes of address space reserved by the live reservations (data ranges only).
    #[must_use]
    pub fn reserved_bytes(&self) -> u64 {
        self.sum(Reservation::size)
    }

    /// Total bytes committed across the live reservations.
    #[must_use]
    pub fn committed_bytes(&self) -> u64 {
        self.sum(Reservation::committed_bytes)
    }

    /// Records `reservation` as live. Returns `false`, recording nothing, if another live
    /// reservation already has the same base address (which the host never produces).
    #[cfg(any(test, feature = "wasmtime"))]
    pub(crate) fn insert(&self, reservation: &Arc<Reservation>) -> bool {
        let mut live = self.lock();
        let key = reservation.base_addr();
        if live.contains_key(&key) {
            return false;
        }
        live.insert(key, Arc::clone(reservation));
        true
    }

    /// Forgets `reservation`. A different reservation that has since reused the base address
    /// is left alone.
    #[cfg(any(test, feature = "wasmtime"))]
    pub(crate) fn remove(&self, reservation: &Arc<Reservation>) {
        let mut live = self.lock();
        let key = reservation.base_addr();
        if live.get(&key).is_some_and(|r| Arc::ptr_eq(r, reservation)) {
            live.remove(&key);
        }
    }

    fn sum(&self, f: impl Fn(&Reservation) -> usize) -> u64 {
        self.lock()
            .values()
            .map(|r| u64::try_from(f(r)).unwrap_or(u64::MAX))
            .fold(0, u64::saturating_add)
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<usize, Arc<Reservation>>> {
        self.live.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
#[allow(clippy::panic, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;
    use crate::access::Access;
    use crate::layout::ReservationSpec;

    const PAGE: usize = 65_536;

    fn reservation(pages: usize) -> Arc<Reservation> {
        let spec = ReservationSpec {
            size: pages * PAGE,
            page_size: PAGE,
            guard_before: 0,
            guard_after: 0,
        };
        Arc::new(Reservation::new(spec).unwrap_or_else(|e| panic!("reserve: {e}")))
    }

    #[test]
    fn lookup_matches_only_the_exact_base_of_a_live_reservation() {
        let reg = ReservationRegistry::new();
        let r = reservation(2);
        assert!(reg.lookup(r.as_ptr()).is_none());
        assert!(reg.insert(&r));
        assert!(reg.lookup(r.as_ptr()).is_some_and(|got| Arc::ptr_eq(&got, &r)));
        assert!(reg.lookup(r.as_ptr().wrapping_add(1)).is_none());
        assert!(reg.lookup(r.as_ptr().wrapping_add(PAGE)).is_none());
        assert!(reg.lookup(r.as_ptr().wrapping_sub(1)).is_none());
        assert!(reg.lookup(std::ptr::null()).is_none());
        reg.remove(&r);
        assert!(reg.lookup(r.as_ptr()).is_none());
        assert_eq!(reg.live_count(), 0);
    }

    #[test]
    fn totals_follow_inserts_commits_and_removes() {
        let reg = ReservationRegistry::new();
        let (a, b) = (reservation(2), reservation(3));
        assert!(reg.insert(&a));
        assert!(reg.insert(&b));
        assert_eq!(reg.live_count(), 2);
        assert_eq!(reg.reserved_bytes(), 5 * PAGE as u64);
        assert_eq!(reg.committed_bytes(), 0);
        a.commit(0, PAGE, Access::ReadWrite).unwrap_or_else(|e| panic!("commit: {e}"));
        b.commit(PAGE, 2 * PAGE, Access::Read).unwrap_or_else(|e| panic!("commit: {e}"));
        assert_eq!(reg.committed_bytes(), 3 * PAGE as u64);
        reg.remove(&a);
        assert_eq!(reg.live_count(), 1);
        assert_eq!(reg.reserved_bytes(), 3 * PAGE as u64);
        assert_eq!(reg.committed_bytes(), 2 * PAGE as u64);
    }

    #[test]
    fn a_duplicate_base_is_refused_and_a_stale_remove_is_ignored() {
        let reg = ReservationRegistry::new();
        let (a, b) = (reservation(1), reservation(1));
        assert!(reg.insert(&a));
        assert!(!reg.insert(&a), "the same base cannot be registered twice");
        reg.remove(&b);
        assert_eq!(reg.live_count(), 1, "removing an unregistered reservation changes nothing");
        reg.remove(&a);
        reg.remove(&a);
        assert_eq!(reg.live_count(), 0);
    }
}

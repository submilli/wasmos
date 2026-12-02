//! [`HostMemoryCreator`]: reservations behind the engine's memory-creator hook.
//!
//! Every linear memory the engine allocates through the hook is a [`Reservation`] of the
//! engine's configured reservation size, with a guard on both sides. The memory runs in **flat
//! mode** (`docs/arch.md` §6.2): the accessible range is contiguous from zero, and growing it
//! commits the pages in between. Nothing here ever removes access.
//!
//! Whoever holds the reservation through the registry may remove access, and the engine has to
//! survive that. Its compiled code does, because a fault there is a trap. Its host code asks
//! first, through `LinearMemory::is_accessible`, which is answered from the permission table.

use std::sync::Arc;

use wasmtime::{LinearMemory, MemoryCreator, MemoryType};

use crate::access::Access;
use crate::error::HostMemError;
use crate::layout::{ReservationSpec, round_up};
use crate::registry::ReservationRegistry;
use crate::reservation::Reservation;
use crate::sys::host_page_size;

/// Creates engine linear memories as [`Reservation`]s and records each one while it is live.
///
/// Install it with `wasmtime::Config::with_host_memory`. The engine must be configured with
/// memories that do not move (`memory_may_move(false)`): a reservation never relocates.
#[derive(Debug, Default)]
pub struct HostMemoryCreator {
    registry: Arc<ReservationRegistry>,
}

impl HostMemoryCreator {
    /// A creator with an empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The reservations this creator has handed to the engine and that the engine still holds.
    #[must_use]
    pub fn registry(&self) -> &Arc<ReservationRegistry> {
        &self.registry
    }

    fn create(
        &self,
        wasm_page: u64,
        minimum: usize,
        reserved: Option<usize>,
        guard: usize,
    ) -> Result<FlatMemory, HostMemError> {
        let wasm_page = usize::try_from(wasm_page)
            .ok()
            .filter(|p| p.is_power_of_two())
            .ok_or(HostMemError::InvalidSpec("Wasm page size is not a power of two"))?;
        // Both are powers of two, so the larger is a multiple of the smaller.
        let page_size = wasm_page.max(host_page_size());
        let wanted = reserved.unwrap_or(0).max(minimum).max(page_size);
        let too_big = HostMemError::InvalidSpec("memory size overflows the address space");
        let Some(size) = round_up(wanted, page_size) else {
            return Err(too_big);
        };
        let Some(initial) = round_up(minimum, page_size) else {
            return Err(too_big);
        };
        let reservation = Arc::new(Reservation::new(ReservationSpec {
            size,
            page_size,
            guard_before: guard,
            guard_after: guard,
        })?);
        reservation.commit(0, initial, Access::ReadWrite)?;
        if !self.registry.insert(&reservation) {
            return Err(HostMemError::InvalidSpec("host returned a base address that is still live"));
        }
        Ok(FlatMemory {
            reservation,
            registry: Arc::clone(&self.registry),
            len: minimum,
        })
    }
}

// SAFETY: `new_memory` meets the hook's contract: the memory is zero-filled, its base is
// host-page aligned and never moves, `reserved_size_in_bytes` (at least) is reserved, and
// `guard_size_in_bytes` (rounded up to host pages) is left inaccessible after it. See the
// `LinearMemory` impl below for the per-memory guarantees.
unsafe impl MemoryCreator for HostMemoryCreator {
    fn new_memory(
        &self,
        ty: MemoryType,
        minimum: usize,
        _maximum: Option<usize>,
        reserved_size_in_bytes: Option<usize>,
        guard_size_in_bytes: usize,
    ) -> Result<Box<dyn LinearMemory>, String> {
        self.create(ty.page_size(), minimum, reserved_size_in_bytes, guard_size_in_bytes)
            .map(|mem| Box::new(mem) as Box<dyn LinearMemory>)
            .map_err(|e| e.to_string())
    }
}

/// One engine linear memory in flat mode: `[0, len)` is accessible, the rest of the reservation
/// and both guards are not.
struct FlatMemory {
    reservation: Arc<Reservation>,
    registry: Arc<ReservationRegistry>,
    /// Bytes the engine may access. The committed extent is `len` rounded up to a page.
    len: usize,
}

impl FlatMemory {
    fn committed_end(&self, len: usize) -> Result<usize, HostMemError> {
        round_up(len, self.reservation.page_size()).ok_or(HostMemError::OutOfRange {
            offset: 0,
            len,
            size: self.reservation.size(),
        })
    }

    fn grow(&mut self, new_size: usize) -> Result<(), HostMemError> {
        let size = self.reservation.size();
        if new_size < self.len || new_size > size {
            return Err(HostMemError::OutOfRange {
                offset: self.len,
                len: new_size.saturating_sub(self.len),
                size,
            });
        }
        let old_end = self.committed_end(self.len)?;
        let new_end = self.committed_end(new_size)?;
        self.reservation
            .commit(old_end, new_end.saturating_sub(old_end), Access::ReadWrite)?;
        self.len = new_size;
        Ok(())
    }
}

// SAFETY: the guarantees the engine relies on, and why they hold:
//
// - `as_ptr` is host-page aligned and stable: it is the data base of a `Reservation`, which is
//   never moved, and the `Arc` held here keeps the mapping alive as long as this value.
// - `[as_ptr, as_ptr + byte_size)` is readable, writable and initially zero: `create` commits
//   `minimum` rounded up, `grow` commits up to the new size before raising `len`, and commit
//   yields zero-filled pages. This type never removes access.
// - `[byte_size rounded up, byte_capacity + guard)` is inaccessible, so an access the engine
//   left to the guard faults: uncommitted pages and the guard after the data range have no host
//   access, and `byte_capacity` is exactly the data range.
// - `grow_to` never relocates and refuses a size above `byte_capacity`.
//
// - `is_accessible` never says yes for a byte the host would fault on: it is the permission
//   table's answer, and the table records no more access than the host grants.
//
// One obligation lies outside this module. The same `Reservation` is reachable through the
// registry, and whoever takes it from there can remove access from `[0, byte_size)`. The engine
// itself stays safe when they do: compiled code faults into a trap, and its host-side bulk
// memory operations ask `is_accessible` first (`docs/arch.md` §6.2, §15). What is left to the
// caller is the contract on `Reservation`: no engine slice accessor (`Memory::data`,
// `Memory::read`, `Memory::write`) may be used on a range whose access was removed.
unsafe impl LinearMemory for FlatMemory {
    fn byte_size(&self) -> usize {
        self.len
    }

    fn byte_capacity(&self) -> usize {
        self.reservation.size()
    }

    fn grow_to(&mut self, new_size: usize) -> wasmtime::Result<()> {
        Ok(self.grow(new_size)?)
    }

    fn as_ptr(&self) -> *mut u8 {
        self.reservation.as_ptr()
    }

    fn is_accessible(&self, offset: usize, len: usize, write: bool) -> bool {
        let required = if write { Access::ReadWrite } else { Access::Read };
        self.reservation.check_access(offset, len, required).is_ok()
    }
}

impl Drop for FlatMemory {
    fn drop(&mut self) {
        self.registry.remove(&self.reservation);
    }
}

#[cfg(test)]
#[allow(clippy::panic, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;
    use crate::access::PageState;
    use crate::sys::probe::host_access;
    use std::ptr::NonNull;

    const WASM_PAGE: u64 = 65_536;
    const PAGE: usize = 65_536;

    fn create(c: &HostMemoryCreator, page: u64, min: usize, reserved: Option<usize>, guard: usize) -> FlatMemory {
        c.create(page, min, reserved, guard)
            .unwrap_or_else(|e| panic!("create: {e}"))
    }

    fn host_at(mem: &FlatMemory, offset: isize) -> Access {
        let ptr = NonNull::new(mem.as_ptr().wrapping_offset(offset))
            .unwrap_or_else(|| panic!("null memory pointer"));
        host_access(ptr)
    }

    #[test]
    fn a_new_memory_commits_its_minimum_and_reserves_the_rest_with_guards() {
        let c = HostMemoryCreator::new();
        let mem = create(&c, WASM_PAGE, 2 * PAGE, Some(8 * PAGE), PAGE);
        assert_eq!(mem.byte_size(), 2 * PAGE);
        assert_eq!(mem.byte_capacity(), 8 * PAGE);
        let r = &mem.reservation;
        assert_eq!((r.page_size(), r.guard_before(), r.guard_after()), (PAGE, PAGE, PAGE));
        assert_eq!(r.committed_bytes(), 2 * PAGE);
        assert_eq!(host_at(&mem, 0), Access::ReadWrite);
        assert_eq!(host_at(&mem, 2 * PAGE as isize - 1), Access::ReadWrite);
        assert_eq!(host_at(&mem, 2 * PAGE as isize), Access::None);
        assert_eq!(host_at(&mem, 8 * PAGE as isize), Access::None);
        assert_eq!(host_at(&mem, -1), Access::None);
        assert!(c.registry().lookup(mem.as_ptr()).is_some_and(|got| Arc::ptr_eq(&got, r)));
        assert_eq!(c.registry().live_count(), 1);
        drop(mem);
        assert_eq!(c.registry().live_count(), 0);
    }

    #[test]
    fn an_empty_memory_commits_nothing() {
        let c = HostMemoryCreator::new();
        let mut mem = create(&c, WASM_PAGE, 0, Some(4 * PAGE), 0);
        assert_eq!(mem.byte_size(), 0);
        assert_eq!(mem.reservation.committed_bytes(), 0);
        assert_eq!(host_at(&mem, 0), Access::None);
        mem.grow(PAGE).unwrap_or_else(|e| panic!("grow: {e}"));
        assert_eq!(host_at(&mem, 0), Access::ReadWrite);
    }

    #[test]
    fn the_reservation_covers_a_minimum_larger_than_the_requested_size() {
        let c = HostMemoryCreator::new();
        for reserved in [None, Some(0), Some(PAGE)] {
            let mem = create(&c, WASM_PAGE, 3 * PAGE, reserved, 0);
            assert_eq!(mem.byte_capacity(), 3 * PAGE);
            assert_eq!(mem.reservation.committed_bytes(), 3 * PAGE);
        }
        // Even an empty request reserves one page, so the base pointer is always valid.
        let mem = create(&c, WASM_PAGE, 0, None, 0);
        assert_eq!(mem.byte_capacity(), PAGE);
    }

    #[test]
    fn create_rejects_page_sizes_and_sizes_it_cannot_represent() {
        let c = HostMemoryCreator::new();
        for page in [0, 3, WASM_PAGE + 1] {
            assert!(matches!(
                c.create(page, 0, Some(PAGE), 0),
                Err(HostMemError::InvalidSpec(_))
            ));
        }
        for (min, reserved) in [(usize::MAX, None), (0, Some(usize::MAX)), (usize::MAX - 1, Some(PAGE))] {
            assert!(matches!(
                c.create(WASM_PAGE, min, reserved, 0),
                Err(HostMemError::InvalidSpec(_))
            ));
        }
        assert!(matches!(
            c.create(WASM_PAGE, 0, Some(PAGE), usize::MAX),
            Err(HostMemError::InvalidSpec(_))
        ));
        assert_eq!(c.registry().live_count(), 0);
    }

    #[test]
    fn grow_commits_up_to_the_new_size_and_checks_both_bounds() {
        let c = HostMemoryCreator::new();
        let mut mem = create(&c, WASM_PAGE, PAGE, Some(4 * PAGE), PAGE);
        mem.grow(3 * PAGE).unwrap_or_else(|e| panic!("grow: {e}"));
        assert_eq!(mem.byte_size(), 3 * PAGE);
        assert_eq!(mem.reservation.committed_bytes(), 3 * PAGE);
        assert_eq!(host_at(&mem, 3 * PAGE as isize - 1), Access::ReadWrite);
        assert_eq!(host_at(&mem, 3 * PAGE as isize), Access::None);
        // Growing to the current size is a no-op.
        mem.grow(3 * PAGE).unwrap_or_else(|e| panic!("grow: {e}"));
        for bad in [0, PAGE, 3 * PAGE - 1, 4 * PAGE + 1, 5 * PAGE, usize::MAX] {
            assert!(
                matches!(mem.grow(bad), Err(HostMemError::OutOfRange { .. })),
                "grow to {bad:#x} must be refused"
            );
            assert_eq!(mem.byte_size(), 3 * PAGE);
            assert_eq!(mem.reservation.committed_bytes(), 3 * PAGE);
        }
        mem.grow(4 * PAGE).unwrap_or_else(|e| panic!("grow: {e}"));
        assert_eq!(host_at(&mem, 4 * PAGE as isize - 1), Access::ReadWrite);
        assert_eq!(host_at(&mem, 4 * PAGE as isize), Access::None);
    }

    #[test]
    fn is_accessible_is_the_permission_tables_answer() {
        let c = HostMemoryCreator::new();
        let mem = create(&c, WASM_PAGE, 4 * PAGE, Some(8 * PAGE), PAGE);
        assert!(mem.is_accessible(0, 4 * PAGE, true));
        let r = &mem.reservation;
        // Page 0 read-write, 1 read-only, 2 no access, 3 read-write, 4 and up reserved.
        r.protect(PAGE, PAGE, Access::Read).unwrap_or_else(|e| panic!("protect: {e}"));
        r.protect(2 * PAGE, PAGE, Access::None).unwrap_or_else(|e| panic!("protect: {e}"));
        for (offset, len, read, write) in [
            (0, PAGE, true, true),
            (PAGE - 1, 1, true, true),
            (PAGE, 1, true, false),
            (PAGE - 1, 2, true, false),
            (0, 2 * PAGE, true, false),
            (2 * PAGE - 1, 1, true, false),
            (2 * PAGE - 1, 2, false, false),
            (2 * PAGE, 1, false, false),
            (3 * PAGE - 1, 1, false, false),
            (3 * PAGE - 1, 2, false, false),
            (3 * PAGE, PAGE, true, true),
            (0, 4 * PAGE, false, false),
            // Above the committed extent, at the end of the reservation, and past it.
            (4 * PAGE - 1, 2, false, false),
            (4 * PAGE, 1, false, false),
            (8 * PAGE - 1, 1, false, false),
            (8 * PAGE, 1, false, false),
            (3 * PAGE, usize::MAX, false, false),
            (usize::MAX, 2, false, false),
        ] {
            assert_eq!(mem.is_accessible(offset, len, false), read, "read ({offset:#x}, {len:#x})");
            assert_eq!(mem.is_accessible(offset, len, true), write, "write ({offset:#x}, {len:#x})");
        }
        // Restoring access is seen at once, and so is committing above the extent by growing.
        r.protect(PAGE, 2 * PAGE, Access::ReadWrite).unwrap_or_else(|e| panic!("protect: {e}"));
        assert!(mem.is_accessible(0, 4 * PAGE, true));
    }

    #[test]
    fn a_byte_granular_memory_commits_whole_host_pages() {
        let host_page = host_page_size();
        let c = HostMemoryCreator::new();
        let mut mem = create(&c, 1, 10, Some(4 * host_page), host_page);
        assert_eq!(mem.reservation.page_size(), host_page);
        assert_eq!(mem.byte_size(), 10);
        assert_eq!(mem.reservation.committed_bytes(), host_page);
        mem.grow(host_page - 1).unwrap_or_else(|e| panic!("grow: {e}"));
        assert_eq!(mem.reservation.committed_bytes(), host_page, "same host page");
        mem.grow(host_page + 1).unwrap_or_else(|e| panic!("grow: {e}"));
        assert_eq!(mem.reservation.committed_bytes(), 2 * host_page);
        assert_eq!(mem.byte_size(), host_page + 1);
        mem.grow(4 * host_page).unwrap_or_else(|e| panic!("grow: {e}"));
        assert_eq!(mem.reservation.committed_bytes(), 4 * host_page);
        assert!(mem.grow(4 * host_page + 1).is_err());
        assert_eq!(
            mem.reservation.page_state(4 * host_page - 1).ok(),
            Some(PageState::Committed(Access::ReadWrite))
        );
    }
}

//! [`HostMemoryCreator`]: reservations behind the engine's memory-creator hook.
//!
//! Every linear memory the engine allocates through the hook is a [`Reservation`] of the
//! engine's configured reservation size, with a guard on both sides. Who commits its pages is
//! the creator's [`CommitPolicy`]:
//!
//! - [`HostMemoryCreator::new`] commits for the engine: the accessible range is contiguous from
//!   zero, and growing the memory commits the pages in between. This is what an engine expects
//!   of a linear memory, and nothing here ever removes access.
//! - [`HostMemoryCreator::kernel_managed`] commits nothing in a `memory64`. The memory's size
//!   is only the bound compiled code checks an address against; whoever holds the reservation
//!   through the registry decides, page by page, what is accessible below it
//!   (`docs/arch.md` §6.2). A 32-bit memory is still committed for the engine: that is the
//!   engine's own storage (its GC heap), which it reads and writes from host code.
//!
//! Under either policy the holder of the reservation may remove access, and the engine has to
//! survive pages inside the memory's size that it cannot touch. Its compiled code does, because
//! a fault there is a trap. Its host code asks first, through `LinearMemory::is_accessible`,
//! which is answered from the permission table.

use std::sync::Arc;

use wasmtime::{LinearMemory, MemoryCreator, MemoryType};

use crate::access::Access;
use crate::error::HostMemError;
use crate::layout::{ReservationSpec, round_up};
use crate::pool::ReservationPool;
use crate::registry::ReservationRegistry;
use crate::reservation::Reservation;
use crate::sys::host_page_size;

/// Who commits the pages of a memory the creator hands to the engine.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum CommitPolicy {
    /// The creator commits `[0, size)` read-write, at creation and on every growth.
    #[default]
    Engine,
    /// The creator commits nothing. The holder of the reservation commits what it maps.
    Owner,
}

/// Creates engine linear memories as [`Reservation`]s and records each one while it is live.
///
/// Install it with `wasmtime::Config::with_host_memory`. The engine must be configured with
/// memories that do not move (`memory_may_move(false)`): a reservation never relocates.
#[derive(Debug, Default)]
pub struct HostMemoryCreator {
    registry: Arc<ReservationRegistry>,
    policy: CommitPolicy,
    pool: Option<Arc<ReservationPool>>,
}

impl HostMemoryCreator {
    /// A creator with an empty registry whose memories are committed up to their size, as an
    /// engine expects.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A creator with an empty registry whose `memory64` memories start with **no** page
    /// committed and stay that way when they grow. The memory's size is then only the bound
    /// compiled code checks against; the caller takes each reservation from [`Self::registry`]
    /// and commits, protects and decommits the pages itself.
    ///
    /// The index type is what tells a guest address space from the engine's own storage. The
    /// engine keeps its GC heap in a 32-bit memory from the same hook and touches it from host
    /// code without asking, so 32-bit memories are committed as under [`Self::new`]. An embedder
    /// that uses this creator must give guests `memory64` memories only.
    ///
    /// The engine must be one whose host code asks `LinearMemory::is_accessible` before it
    /// touches a linear memory (`docs/arch.md` §6.2, §15). An engine without that change takes
    /// a fatal host fault on the first bulk memory operation over an uncommitted page.
    #[must_use]
    pub fn kernel_managed() -> Self {
        Self {
            registry: Arc::default(),
            policy: CommitPolicy::Owner,
            pool: None,
        }
    }

    /// Attaches a bounded reuse pool of up to `max_idle` clean `memory64` reservations so rapid
    /// `fork`/`exec`/exit cycles avoid repeated `TASK_SIZE` `mmap`/`munmap` calls. Call
    /// [`Self::drain_pool`] when no OSes remain live.
    #[must_use]
    pub fn with_pool(mut self, max_idle: usize) -> Self {
        self.pool = (max_idle > 0).then(|| ReservationPool::new(max_idle));
        self
    }

    /// Releases every currently idle pooled reservation back to the host.
    pub fn drain_pool(&self) {
        if let Some(pool) = &self.pool {
            pool.drain();
        }
    }

    /// Number of clean reservations currently held in the reuse pool.
    #[must_use]
    pub fn pooled_count(&self) -> usize {
        self.pool.as_ref().map_or(0, |p| p.len())
    }

    /// Who commits the pages of a memory with the given index width.
    fn policy_for(&self, is_memory64: bool) -> CommitPolicy {
        if is_memory64 {
            self.policy
        } else {
            CommitPolicy::Engine
        }
    }

    /// The reservations this creator has handed to the engine and that the engine still holds.
    #[must_use]
    pub fn registry(&self) -> &Arc<ReservationRegistry> {
        &self.registry
    }

    fn create(
        &self,
        policy: CommitPolicy,
        wasm_page: u64,
        minimum: usize,
        reserved: Option<usize>,
        guard: usize,
    ) -> Result<ReservedMemory, HostMemError> {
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
        let pooled = if policy == CommitPolicy::Owner {
            self.pool
                .as_ref()
                .and_then(|p| p.take(size, page_size, guard, guard))
        } else {
            None
        };
        let reservation = match pooled {
            Some(res) => res,
            None => {
                let spec = ReservationSpec {
                    size,
                    page_size,
                    guard_before: guard,
                    guard_after: guard,
                };
                match Reservation::new(spec) {
                    Ok(res) => Arc::new(res),
                    Err(_err) if self.pool.as_ref().is_some_and(|p| p.len() > 0) => {
                        self.drain_pool();
                        Arc::new(Reservation::new(spec)?)
                    }
                    Err(err) => return Err(err),
                }
            }
        };
        if policy == CommitPolicy::Engine {
            reservation.commit(0, initial, Access::ReadWrite)?;
        }
        if !self.registry.insert(&reservation) {
            return Err(HostMemError::InvalidSpec("host returned a base address that is still live"));
        }
        Ok(ReservedMemory {
            reservation,
            registry: Arc::clone(&self.registry),
            pool: (policy == CommitPolicy::Owner)
                .then(|| self.pool.clone())
                .flatten(),
            policy,
            len: minimum,
        })
    }
}

// SAFETY: `new_memory` meets the hook's contract: the memory reads as zeros wherever it can be
// read, its base is host-page aligned and never moves, `reserved_size_in_bytes` (at least) is
// reserved, and `guard_size_in_bytes` (rounded up to host pages) is left inaccessible after it.
// See the `LinearMemory` impl below for the per-memory guarantees, and for what a
// kernel-managed creator asks of the engine.
unsafe impl MemoryCreator for HostMemoryCreator {
    fn new_memory(
        &self,
        ty: MemoryType,
        minimum: usize,
        _maximum: Option<usize>,
        reserved_size_in_bytes: Option<usize>,
        guard_size_in_bytes: usize,
    ) -> Result<Box<dyn LinearMemory>, String> {
        let policy = self.policy_for(ty.is_64());
        self.create(policy, ty.page_size(), minimum, reserved_size_in_bytes, guard_size_in_bytes)
            .map(|mem| Box::new(mem) as Box<dyn LinearMemory>)
            .map_err(|e| e.to_string())
    }
}

/// One engine linear memory: `[0, len)` is in bounds for compiled code, the rest of the
/// reservation and both guards are never accessible. Under [`CommitPolicy::Engine`] all of
/// `[0, len)` is committed read-write; under [`CommitPolicy::Owner`] none of it is until the
/// holder of the reservation commits it.
struct ReservedMemory {
    reservation: Arc<Reservation>,
    registry: Arc<ReservationRegistry>,
    pool: Option<Arc<ReservationPool>>,
    policy: CommitPolicy,
    /// Bytes compiled code may address. Under [`CommitPolicy::Engine`] the committed extent is
    /// `len` rounded up to a page.
    len: usize,
}

impl ReservedMemory {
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
        if self.policy == CommitPolicy::Engine {
            let old_end = self.committed_end(self.len)?;
            let new_end = self.committed_end(new_size)?;
            self.reservation
                .commit(old_end, new_end.saturating_sub(old_end), Access::ReadWrite)?;
        }
        self.len = new_size;
        Ok(())
    }
}

// SAFETY: the guarantees the engine relies on, and why they hold:
//
// - `as_ptr` is host-page aligned and stable: it is the data base of a `Reservation`, which is
//   never moved, and the `Arc` held here keeps the mapping alive as long as this value.
// - Under `CommitPolicy::Engine`, `[as_ptr, as_ptr + byte_size)` is readable, writable and
//   initially zero: `create` commits `minimum` rounded up, `grow` commits up to the new size
//   before raising `len`, and commit yields zero-filled pages. This type never removes access.
// - `[byte_size rounded up, byte_capacity + guard)` is inaccessible, so an access the engine
//   left to the guard faults: this type commits nothing there, the guard after the data range
//   has no host access, and `byte_capacity` is exactly the data range.
// - `grow_to` never relocates and refuses a size above `byte_capacity`.
// - A page that becomes accessible reads as zeros until something is written to it, because
//   `Reservation::commit` yields zero-filled pages.
// - `is_accessible` never says yes for a byte the host would fault on: it is the permission
//   table's answer, and the table records no more access than the host grants. A page of a
//   host file is touched first, so that one past the end of its file gets a no.
//
// Under `CommitPolicy::Owner`, and under either policy once the holder of the reservation has
// removed access through the registry, pages inside `[0, byte_size)` may be inaccessible. That
// is outside what an unmodified engine tolerates, and it is why `kernel_managed` names the
// engine it needs: one whose compiled code turns a fault on a linear memory into a trap, and
// whose host-side bulk memory operations ask `is_accessible` first (`docs/arch.md` §6.2, §15).
// What is left to the caller is the contract on `Reservation`: no engine slice accessor
// (`Memory::data`, `Memory::read`, `Memory::write`) may be used to touch a range the
// permission table does not grant.
unsafe impl LinearMemory for ReservedMemory {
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
        self.reservation.host_may_touch(offset, len, required)
    }
}

impl Drop for ReservedMemory {
    fn drop(&mut self) {
        self.registry.remove(&self.reservation);
        if let Some(pool) = &self.pool {
            if Arc::strong_count(&self.reservation) == 1 && pool.has_room() {
                pool.recycle(Arc::clone(&self.reservation));
            }
        }
    }
}

#[cfg(test)]
#[path = "creator_tests.rs"]
mod tests;

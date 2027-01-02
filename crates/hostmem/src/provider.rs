//! [`HostMemoryProvider`]: reservations as the memories of the engine's stores.
//!
//! Every linear memory a store asks its provider for is a [`Reservation`] of the size the
//! engine plans for a memory of that type, with the engine's guard after it. Who commits its
//! pages is the provider's [`CommitPolicy`]:
//!
//! - [`HostMemoryProvider::new`] commits for the engine: the accessible range is contiguous
//!   from zero, and growing the memory commits the pages in between. Nothing here ever removes
//!   access.
//! - [`HostMemoryProvider::kernel_managed`] commits nothing. The memory's size is only the
//!   bound compiled code checks an address against; whoever holds the reservation decides,
//!   page by page, what is accessible below it (`docs/arch.md` §6.2).
//!
//! Under either policy the holder of the reservation may remove access, and the engine has to
//! survive pages inside the memory's size that it cannot touch. Its compiled code does, because
//! a fault there is a trap. Its own code reaches a memory only through the methods of
//! `LinearMemory` here, each of which asks the permission table first
//! ([`Reservation::host_may_touch`]), so this module has no `unsafe`.

use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::sync::atomic::{AtomicUsize, Ordering};

use wasmos_wasm_engine::{Error, LinearMemory, MemoryLayout, MemoryProvider, MemoryType, PAGE_SIZE};

use crate::access::Access;
use crate::error::HostMemError;
use crate::layout::{ReservationSpec, round_up};
use crate::pool::ReservationPool;
use crate::registry::ReservationRegistry;
use crate::reservation::Reservation;
use crate::sys::host_page_size;

/// Who commits the pages of a memory the provider hands to the engine.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum CommitPolicy {
    /// The provider commits `[0, size)` read-write, at creation and on every growth.
    #[default]
    Engine,
    /// The provider commits nothing. The holder of the reservation commits what it maps.
    Owner,
}

/// Makes the memories of a store as [`Reservation`]s and records each one while it is live.
///
/// Give it to a store as `StoreOptions::memory`, or call [`Self::create`] from a provider of
/// the embedder's own.
#[derive(Debug, Default)]
pub struct HostMemoryProvider {
    registry: Arc<ReservationRegistry>,
    policy: CommitPolicy,
    /// Inaccessible bytes reserved before each memory, which the engine asks none of.
    guard_before: usize,
    /// What this provider made, in the order it made them.
    made: Mutex<Vec<Weak<Reservation>>>,
    /// Where a memory nobody else holds goes when it is dropped, and where the next one is
    /// looked for first.
    pool: Option<Arc<ReservationPool>>,
}

impl HostMemoryProvider {
    /// A provider with an empty registry whose memories are committed up to their size.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A provider whose memories start with **no** page committed and stay that way when
    /// they grow, recorded in `registry`. The memory's size is then only the bound compiled
    /// code checks against; the caller takes each reservation from [`ReservedMemory::reservation`]
    /// or the registry and commits, protects and decommits the pages itself.
    #[must_use]
    pub fn kernel_managed_in(registry: Arc<ReservationRegistry>) -> Self {
        Self { registry, policy: CommitPolicy::Owner, ..Self::default() }
    }

    /// The same provider, whose memories each have `bytes` of address space before them
    /// that nothing can touch. The engine asks for a guard after a memory only; the page
    /// before one is what [`Reservation::set_safepoint`] arms.
    #[must_use]
    pub fn with_guard_before(mut self, bytes: usize) -> Self {
        self.guard_before = bytes;
        self
    }

    /// The same provider, which takes its memories from `pool` when that has one of the
    /// right shape and gives each back when it is dropped and nothing else holds its
    /// reservation, so that making and ending processes quickly does not reserve and
    /// release the address space of each (`pool.rs`). Only a provider that commits nothing
    /// itself ([`Self::kernel_managed_in`]) uses the pool. Whoever made the pool drains it
    /// ([`ReservationPool::drain`]) when it has no more use for the memories.
    #[must_use]
    pub fn with_pool(mut self, pool: Arc<ReservationPool>) -> Self {
        self.pool = Some(pool);
        self
    }

    /// The pool, under the policy that uses one.
    fn pool(&self) -> Option<&Arc<ReservationPool>> {
        self.pool.as_ref().filter(|_| self.policy == CommitPolicy::Owner)
    }

    /// A reservation of `spec`: a clean one of the pool's, or a new one. If the host has no
    /// room for a new one, what the pool holds is released first, once.
    fn reserve(&self, spec: ReservationSpec) -> Result<Arc<Reservation>, HostMemError> {
        let Some(pool) = self.pool() else {
            return Ok(Arc::new(Reservation::new(spec)?));
        };
        if let Some(pooled) = pool.take(spec.size, spec.page_size, spec.guard_before, spec.guard_after) {
            return Ok(pooled);
        }
        match Reservation::new(spec) {
            Ok(reservation) => Ok(Arc::new(reservation)),
            Err(_) if !pool.is_empty() => {
                pool.drain();
                Ok(Arc::new(Reservation::new(spec)?))
            }
            Err(err) => Err(err),
        }
    }

    /// [`Self::kernel_managed_in`] a registry of its own.
    #[must_use]
    pub fn kernel_managed() -> Self {
        Self::kernel_managed_in(Arc::default())
    }

    /// The reservations this provider has handed out and that are still held.
    #[must_use]
    pub fn registry(&self) -> &Arc<ReservationRegistry> {
        &self.registry
    }

    /// The memories this provider made that are still held, oldest first. The engine gives
    /// its embedder no address of a memory, so this is how the owner of a store's provider
    /// finds the reservation of a memory it asked the store for.
    #[must_use]
    pub fn reservations(&self) -> Vec<Arc<Reservation>> {
        let mut made = self.made.lock().unwrap_or_else(PoisonError::into_inner);
        made.retain(|reservation| reservation.strong_count() > 0);
        made.iter().filter_map(Weak::upgrade).collect()
    }

    /// A memory of `minimum` bytes in a reservation of `layout.reservation` bytes, followed
    /// by a guard of at least `layout.guard` bytes and preceded by the provider's own.
    pub fn create(&self, minimum: u64, layout: MemoryLayout) -> Result<ReservedMemory, HostMemError> {
        let too_big = HostMemError::InvalidSpec("memory size overflows the address space");
        let (Ok(minimum), Ok(size), Ok(guard)) =
            (usize::try_from(minimum), usize::try_from(layout.reservation), usize::try_from(layout.guard))
        else {
            return Err(too_big);
        };
        let wasm_page = usize::try_from(PAGE_SIZE).map_err(|_| HostMemError::InvalidSpec("page size"))?;
        // Both are powers of two, so the larger is a multiple of the smaller.
        let page_size = wasm_page.max(host_page_size());
        if minimum > size || round_up(size, page_size) != Some(size) {
            return Err(HostMemError::InvalidSpec("a memory that is not whole pages of its reservation"));
        }
        let (Some(initial), Some(guard)) = (round_up(minimum, page_size), round_up(guard, host_page_size()))
        else {
            return Err(too_big);
        };
        let reservation =
            self.reserve(ReservationSpec { size, page_size, guard_before: self.guard_before, guard_after: guard })?;
        if self.policy == CommitPolicy::Engine {
            reservation.commit(0, initial, Access::ReadWrite)?;
        }
        if !self.registry.insert(&reservation) {
            return Err(HostMemError::InvalidSpec("host returned a base address that is still live"));
        }
        let mut made = self.made.lock().unwrap_or_else(PoisonError::into_inner);
        made.retain(|reservation| reservation.strong_count() > 0);
        made.push(Arc::downgrade(&reservation));
        drop(made);
        Ok(ReservedMemory {
            reservation,
            registry: Arc::clone(&self.registry),
            pool: self.pool().cloned(),
            policy: self.policy,
            len: AtomicUsize::new(minimum),
        })
    }
}

impl MemoryProvider for HostMemoryProvider {
    fn new_memory(&self, ty: &MemoryType, layout: MemoryLayout) -> Result<Box<dyn LinearMemory>, Error> {
        let minimum = ty.limits.min.saturating_mul(PAGE_SIZE);
        match self.create(minimum, layout) {
            Ok(memory) => Ok(Box::new(memory)),
            // The error itself, so that whoever asked can tell a refusal of the host's from
            // a description the reservation does not fit.
            Err(err) => Err(Error::Resource(std::io::Error::other(err))),
        }
    }
}

/// One linear memory: `[0, len)` is in bounds for compiled code, the rest of the reservation
/// and the guard are never accessible. Under [`HostMemoryProvider::new`] all of `[0, len)` is
/// committed read-write; under [`HostMemoryProvider::kernel_managed`] none of it is until the
/// holder of the reservation commits it.
#[derive(Debug)]
pub struct ReservedMemory {
    reservation: Arc<Reservation>,
    registry: Arc<ReservationRegistry>,
    pool: Option<Arc<ReservationPool>>,
    policy: CommitPolicy,
    /// Bytes compiled code may address. Under [`CommitPolicy::Engine`] the committed extent is
    /// `len` rounded up to a page.
    len: AtomicUsize,
}

impl ReservedMemory {
    /// The reservation the memory is.
    #[must_use]
    pub fn reservation(&self) -> &Arc<Reservation> {
        &self.reservation
    }

    fn committed_end(&self, len: usize) -> Result<usize, HostMemError> {
        round_up(len, self.reservation.page_size()).ok_or(HostMemError::OutOfRange {
            offset: 0,
            len,
            size: self.reservation.size(),
        })
    }

    fn grow(&self, new_size: usize) -> Result<(), HostMemError> {
        let (len, size) = (self.len.load(Ordering::Acquire), self.reservation.size());
        if new_size < len || new_size > size {
            return Err(HostMemError::OutOfRange {
                offset: len,
                len: new_size.saturating_sub(len),
                size,
            });
        }
        if self.policy == CommitPolicy::Engine {
            let old_end = self.committed_end(len)?;
            let new_end = self.committed_end(new_size)?;
            self.reservation
                .commit(old_end, new_end.saturating_sub(old_end), Access::ReadWrite)?;
        }
        self.len.store(new_size, Ordering::Release);
        Ok(())
    }

    /// Whether host code may touch every byte of the range: the permission table's answer.
    fn may_touch(&self, offset: u64, len: u64, required: Access) -> Option<(usize, usize)> {
        let (offset, len) = (usize::try_from(offset).ok()?, usize::try_from(len).ok()?);
        self.reservation.host_may_touch(offset, len, required).then_some((offset, len))
    }
}

impl LinearMemory for ReservedMemory {
    fn base(&self) -> usize {
        self.reservation.base_addr()
    }

    fn reservation(&self) -> u64 {
        self.reservation.size() as u64
    }

    fn guard(&self) -> u64 {
        self.reservation.guard_after() as u64
    }

    fn byte_size(&self) -> u64 {
        self.len.load(Ordering::Acquire) as u64
    }

    fn grow_to(&self, bytes: u64) -> bool {
        usize::try_from(bytes).is_ok_and(|bytes| self.grow(bytes).is_ok())
    }

    fn read(&self, offset: u64, bytes: &mut [u8]) -> bool {
        let Some((offset, _)) = self.may_touch(offset, bytes.len() as u64, Access::Read) else {
            return false;
        };
        self.reservation.read_into(offset, bytes).is_ok()
    }

    fn write(&self, offset: u64, bytes: &[u8]) -> bool {
        let Some((offset, _)) = self.may_touch(offset, bytes.len() as u64, Access::ReadWrite) else {
            return false;
        };
        self.reservation.write_from(offset, bytes).is_ok()
    }

    fn fill(&self, offset: u64, byte: u8, len: u64) -> bool {
        let (Ok(offset), Ok(len)) = (usize::try_from(offset), usize::try_from(len)) else {
            return false;
        };
        self.reservation.host_fill(offset, byte, len)
    }

    fn copy_within(&self, dst: u64, src: u64, len: u64) -> bool {
        let [Ok(dst), Ok(src), Ok(len)] = [dst, src, len].map(usize::try_from) else {
            return false;
        };
        self.reservation.host_move(dst, src, len)
    }
}

impl Drop for ReservedMemory {
    fn drop(&mut self) {
        self.registry.remove(&self.reservation);
        // Only a reservation that nothing else holds: whoever holds one may still be
        // reading it. A `Weak` does not count, and cannot reach the reservation once the
        // pool has given it to someone else (`ReservationPool::take`).
        if let Some(pool) = &self.pool {
            if Arc::strong_count(&self.reservation) == 1 {
                pool.recycle(Arc::clone(&self.reservation));
            }
        }
    }
}

#[cfg(test)]
#[path = "provider_tests.rs"]
mod tests;

//! Engine-free shared memory object model (`SharedMemObject`, `SharedObjectRef`,
//! `SharedObjectTable`) and capability traits (`SharedObjectBacking`, `SharedMemProvider`)
//! (`docs/arch.md` I7, I10, §6.3, §11.1, §11.4, §11.5; `docs/arch-plan.md` M6-03, M6-05).
//!
//! Each [`SharedMemObject`] owns one host backing object (created via [`SharedMemProvider`]) and
//! one RAII [`BudgetGuard`] charged once at creation and extended monotonically on growth — never
//! per mapping. VMAs and mapped tmpfs inodes hold [`SharedObjectRef`] (`Arc<SharedMemObject>`), so
//! `fork`, VMA splitting, `munmap`, `unlink`, `execve`, and process exit maintain reference counts
//! automatically and release the budget charge and host object as soon as the last reference drops.

#![forbid(unsafe_code)]

#[path = "shm_mem.rs"]
mod shm_mem;

use std::any::Any;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use wasmos_abi::Errno;

pub use self::shm_mem::{InMemorySharedBacking, InMemorySharedProvider};
use super::{MmChargeError, is_page_aligned};
use crate::budget::{BudgetGuard, MemoryBudget};

/// Opaque host-backed shared memory object created by a [`SharedMemProvider`]
/// (`docs/arch.md` §11.1, §11.2, §11.4, §11.5).
///
/// Implementations must enforce Invariant I10: [`Self::grow`] must never shrink the backing.
pub trait SharedObjectBacking: Send + Sync + fmt::Debug {
    /// Current backing length in bytes (always a multiple of the guest/host page size).
    fn size(&self) -> u64;

    /// Monotonically grows the backing to `new_size` bytes (zero-filled). Refuses shrinking.
    fn grow(&self, new_size: u64) -> Result<(), Errno>;

    /// Reads `[offset, offset + dst.len())` directly from the backing pages (coherent with aliases).
    fn read_at(&self, offset: u64, dst: &mut [u8]) -> Result<(), Errno>;

    /// Writes `src` directly into `[offset, offset + src.len())` of the backing pages.
    fn write_at(&self, offset: u64, src: &[u8]) -> Result<(), Errno>;

    /// Zeroes `[offset, offset + len)` in the backing pages without shrinking it.
    fn zero_range(&self, offset: u64, len: u64) -> Result<(), Errno>;

    /// Downcast hook allowing the VM layer (`ProcMem`) to recover `wasmos_hostmem::SharedObject`
    /// without `wasmos-kernel` depending on `wasmos-hostmem`.
    fn as_any(&self) -> &(dyn Any + Send + Sync);
}

/// Capability trait creating host-backed [`SharedObjectBacking`]s (`docs/arch.md` I4, §11.1).
pub trait SharedMemProvider: Send + Sync {
    /// Creates a zero-filled shared backing object of `size` bytes.
    fn create(&self, size: u64) -> Result<Arc<dyn SharedObjectBacking>, Errno>;
}

/// Failure returned when creating or growing a [`SharedMemObject`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SharedObjectError {
    /// OS memory budget refused the charge (including `KillOs` under `OomPolicy::KillOs`).
    Charge(MmChargeError),
    /// Validation error or host refusal (e.g. `ENOSYS` on unsupported host, `ENOMEM`, `EINVAL`).
    Host(Errno),
}

struct SharedObjectAccounting {
    charged_size: u64,
    guard: Option<BudgetGuard>,
    live_counter: Option<Arc<AtomicU64>>,
}

/// Kernel-owned shared memory object (`docs/arch.md` §11.1, §11.4, §11.5).
///
/// Charged once to [`MemoryBudget`] at creation (and on monotonic growth), never per mapping.
pub struct SharedMemObject {
    id: u64,
    backing: Arc<dyn SharedObjectBacking>,
    accounting: Mutex<SharedObjectAccounting>,
}

impl fmt::Debug for SharedMemObject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedMemObject")
            .field("id", &self.id)
            .field("size", &self.size())
            .finish()
    }
}

impl Drop for SharedMemObject {
    fn drop(&mut self) {
        let acc = self.accounting.get_mut().unwrap_or_else(PoisonError::into_inner);
        if let Some(counter) = &acc.live_counter {
            if acc.charged_size > 0 {
                counter.fetch_sub(acc.charged_size, Ordering::Release);
            }
        }
        acc.charged_size = 0;
        // `acc.guard` drops here, releasing charged bytes back to `MemoryBudget`.
    }
}

impl SharedMemObject {
    /// Unique per-OS identifier for this shared object.
    #[must_use]
    pub const fn id(&self) -> u64 {
        self.id
    }

    /// Current backing size in bytes (always page-aligned and monotonically non-decreasing).
    #[must_use]
    pub fn size(&self) -> u64 {
        self.backing.size()
    }

    /// Underlying host or in-memory backing object.
    #[must_use]
    pub fn backing(&self) -> &dyn SharedObjectBacking {
        self.backing.as_ref()
    }

    /// Cloned `Arc` to the underlying backing object (without retaining the kernel's budget lease).
    #[must_use]
    pub fn backing_arc(&self) -> Arc<dyn SharedObjectBacking> {
        Arc::clone(&self.backing)
    }

    /// Bytes currently charged to [`MemoryBudget`] by this object (`0` if created uncharged).
    #[must_use]
    pub fn charged_bytes(&self) -> u64 {
        self.accounting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .charged_size
    }

    /// Reads `[offset, offset + dst.len())` directly from the underlying backing pages.
    pub fn read_at(&self, offset: u64, dst: &mut [u8]) -> Result<(), Errno> {
        self.backing.read_at(offset, dst)
    }

    /// Writes `src` directly into `[offset, offset + src.len())` of the underlying backing pages.
    pub fn write_at(&self, offset: u64, src: &[u8]) -> Result<(), Errno> {
        self.backing.write_at(offset, src)
    }

    /// Zeroes `[offset, offset + len)` in the underlying backing pages without shrinking it.
    pub fn zero_range(&self, offset: u64, len: u64) -> Result<(), Errno> {
        self.backing.zero_range(offset, len)
    }

    /// Monotonically grows this object to at least `new_size` bytes under the commit-accounting
    /// `OomPolicy` (`mmap`/`mremap`; `docs/arch.md` I7, I10, §6.3, §6.4, §11.4).
    pub fn grow(
        &self,
        new_size: u64,
        budget: Option<&Arc<MemoryBudget>>,
        request_total_bytes: u64,
    ) -> Result<(), SharedObjectError> {
        if !is_page_aligned(new_size) {
            return Err(SharedObjectError::Host(Errno::Einval));
        }
        let mut acc = self.accounting.lock().unwrap_or_else(PoisonError::into_inner);
        let current = self.backing.size();
        if new_size <= current {
            return Ok(());
        }
        let delta = new_size.saturating_sub(current);
        let delta_guard = match (&acc.guard, budget) {
            (Some(_), Some(b)) => Some(
                b.try_charge_commit(delta, request_total_bytes.max(delta))
                    .map_err(|ce| SharedObjectError::Charge(MmChargeError::Budget(ce)))?,
            ),
            _ => None,
        };
        if let Err(e) = self.backing.grow(new_size) {
            drop(delta_guard);
            return Err(SharedObjectError::Host(e));
        }
        if let (Some(existing), Some(added)) = (&mut acc.guard, delta_guard) {
            existing.absorb(added);
            acc.charged_size = acc.charged_size.saturating_add(delta);
            if let Some(counter) = &acc.live_counter {
                counter.fetch_add(delta, Ordering::Release);
            }
        }
        Ok(())
    }

    /// Monotonically grows this object to at least `new_size` bytes using stored-data reservation
    /// (`MemoryBudget::try_reserve`, which never triggers `OomPolicy::KillOs`; `docs/arch.md` §6.4).
    pub fn grow_stored(
        &self,
        new_size: u64,
        budget: Option<&Arc<MemoryBudget>>,
    ) -> Result<(), Errno> {
        if !is_page_aligned(new_size) {
            return Err(Errno::Einval);
        }
        let mut acc = self.accounting.lock().unwrap_or_else(PoisonError::into_inner);
        let current = self.backing.size();
        if new_size <= current {
            return Ok(());
        }
        let delta = new_size.saturating_sub(current);
        let delta_guard = match (&acc.guard, budget) {
            (Some(_), Some(b)) => Some(b.try_reserve(delta)?),
            _ => None,
        };
        if let Err(e) = self.backing.grow(new_size) {
            drop(delta_guard);
            return Err(e);
        }
        if let (Some(existing), Some(added)) = (&mut acc.guard, delta_guard) {
            existing.absorb(added);
            acc.charged_size = acc.charged_size.saturating_add(delta);
            if let Some(counter) = &acc.live_counter {
                counter.fetch_add(delta, Ordering::Release);
            }
        }
        Ok(())
    }
}

/// Reference-counted handle to a [`SharedMemObject`] stored in [`super::VmaBacking::SharedObject`]
/// and [`crate::vfs::inode::FileContent::Mapped`].
///
/// Cloning is O(1); dropping the last handle automatically frees both the [`BudgetGuard`] and the
/// host backing object.
#[derive(Clone)]
pub struct SharedObjectRef(Arc<SharedMemObject>);

impl fmt::Debug for SharedObjectRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedObjectRef")
            .field("id", &self.id())
            .field("size", &self.size())
            .finish()
    }
}

impl PartialEq for SharedObjectRef {
    fn eq(&self, other: &Self) -> bool {
        self.id() == other.id()
    }
}

impl Eq for SharedObjectRef {}

impl SharedObjectRef {
    /// Unique per-OS identifier of the underlying [`SharedMemObject`].
    #[must_use]
    pub fn id(&self) -> u64 {
        self.0.id()
    }

    /// Current backing length in bytes.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.0.size()
    }

    /// Underlying [`SharedObjectBacking`].
    #[must_use]
    pub fn backing(&self) -> &dyn SharedObjectBacking {
        self.0.backing()
    }

    /// Cloned `Arc` to the underlying backing object (without retaining the kernel's budget lease).
    #[must_use]
    pub fn backing_arc(&self) -> Arc<dyn SharedObjectBacking> {
        self.0.backing_arc()
    }

    /// Bytes currently charged to [`MemoryBudget`] by this object.
    #[must_use]
    pub fn charged_bytes(&self) -> u64 {
        self.0.charged_bytes()
    }

    /// Current strong reference count (number of live VMAs / inodes referencing this object).
    #[must_use]
    pub fn ref_count(&self) -> usize {
        Arc::strong_count(&self.0)
    }

    /// Reads `[offset, offset + dst.len())` directly from the underlying backing pages.
    pub fn read_at(&self, offset: u64, dst: &mut [u8]) -> Result<(), Errno> {
        self.0.read_at(offset, dst)
    }

    /// Writes `src` directly into `[offset, offset + src.len())` of the underlying backing pages.
    pub fn write_at(&self, offset: u64, src: &[u8]) -> Result<(), Errno> {
        self.0.write_at(offset, src)
    }

    /// Zeroes `[offset, offset + len)` in the underlying backing pages without shrinking it.
    pub fn zero_range(&self, offset: u64, len: u64) -> Result<(), Errno> {
        self.0.zero_range(offset, len)
    }

    /// Monotonically grows the underlying shared object under commit accounting (`mmap`/`mremap`).
    pub fn grow(
        &self,
        new_size: u64,
        budget: Option<&Arc<MemoryBudget>>,
        request_total_bytes: u64,
    ) -> Result<(), SharedObjectError> {
        self.0.grow(new_size, budget, request_total_bytes)
    }

    /// Monotonically grows the underlying shared object under stored-data reservation (`write`/`truncate`).
    pub fn grow_stored(
        &self,
        new_size: u64,
        budget: Option<&Arc<MemoryBudget>>,
    ) -> Result<(), Errno> {
        self.0.grow_stored(new_size, budget)
    }

    /// Builds an uncharged in-memory [`SharedObjectRef`] for unit tests of [`super::AddressSpace`].
    #[cfg(test)]
    pub(crate) fn for_test(id: u64, size: u64) -> Self {
        let backing = Arc::new(
            InMemorySharedBacking::new(size).unwrap_or_else(|_| InMemorySharedBacking::empty()),
        );
        Self(Arc::new(SharedMemObject {
            id,
            backing,
            accounting: Mutex::new(SharedObjectAccounting {
                charged_size: 0,
                guard: None,
                live_counter: None,
            }),
        }))
    }
}

/// Per-OS shared-object factory and live-byte counter owned by [`crate::state::KernelState`].
///
/// Holds no strong references to created objects so objects reclaim immediately when their last
/// VMA or inode drops.
pub struct SharedObjectTable {
    provider: Arc<dyn SharedMemProvider>,
    next_id: AtomicU64,
    live_bytes: Arc<AtomicU64>,
}

impl Default for SharedObjectTable {
    fn default() -> Self {
        Self::in_memory()
    }
}

/// Prepared host backing and delta budget lease for promoting a tmpfs file into a
/// [`SharedMemObject`] without double-charging its existing [`crate::budget::BudgetedVec`]
/// (`docs/arch.md` I7, §6.3, §11.5). Dropping without calling
/// [`SharedObjectTable::finish_file_promotion`] releases the delta charge cleanly.
pub struct PendingFilePromotion {
    size: u64,
    backing: Arc<dyn SharedObjectBacking>,
    guard: BudgetGuard,
}

impl SharedObjectTable {
    /// Creates a table backed by `provider` (`HostSharedMemProvider` in `wasmos-vm`).
    #[must_use]
    pub fn new(provider: Arc<dyn SharedMemProvider>) -> Self {
        Self {
            provider,
            next_id: AtomicU64::new(1),
            live_bytes: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Creates a table backed by [`InMemorySharedProvider`] for engine-free unit tests.
    #[must_use]
    pub fn in_memory() -> Self {
        Self::new(Arc::new(InMemorySharedProvider))
    }

    /// Total bytes currently charged across all live [`SharedMemObject`]s in this OS.
    #[must_use]
    pub fn live_bytes(&self) -> u64 {
        self.live_bytes.load(Ordering::Acquire)
    }

    /// Creates a zero-filled [`SharedMemObject`] of `size` bytes, charging `budget` (when `Some`)
    /// **before** creating the host object (`docs/arch.md` I7, §6.3, §11.4).
    pub fn create(
        &self,
        size: u64,
        budget: Option<&Arc<MemoryBudget>>,
        request_total_bytes: u64,
    ) -> Result<SharedObjectRef, SharedObjectError> {
        if size == 0 || !is_page_aligned(size) {
            return Err(SharedObjectError::Host(Errno::Einval));
        }
        let guard = match budget {
            Some(b) => Some(
                b.try_charge_commit(size, request_total_bytes.max(size))
                    .map_err(|ce| SharedObjectError::Charge(MmChargeError::Budget(ce)))?,
            ),
            None => None,
        };
        let backing = match self.provider.create(size) {
            Ok(b) => b,
            Err(e) => {
                drop(guard);
                return Err(SharedObjectError::Host(e));
            }
        };
        Ok(self.wrap_backing(size, backing, guard))
    }

    /// Phase 1 of tmpfs file promotion: charges only `size - existing_charged`, allocates the host
    /// backing object, and copies `initial_bytes` into offset `0`. Any failure leaves the caller's
    /// existing file content untouched.
    pub fn prepare_file_promotion(
        &self,
        size: u64,
        initial_bytes: &[u8],
        existing_charged: u64,
        budget: &Arc<MemoryBudget>,
        commit_policy: bool,
        request_total_bytes: u64,
    ) -> Result<PendingFilePromotion, SharedObjectError> {
        let init_len =
            u64::try_from(initial_bytes.len()).map_err(|_| SharedObjectError::Host(Errno::Enomem))?;
        if size == 0 || !is_page_aligned(size) || init_len > size {
            return Err(SharedObjectError::Host(Errno::Einval));
        }
        let delta = size.saturating_sub(existing_charged);
        let guard = if commit_policy {
            budget
                .try_charge_commit(delta, request_total_bytes.max(size))
                .map_err(|ce| SharedObjectError::Charge(MmChargeError::Budget(ce)))?
        } else {
            budget
                .try_reserve(delta)
                .map_err(SharedObjectError::Host)?
        };
        let backing = match self.provider.create(size) {
            Ok(b) => b,
            Err(e) => {
                drop(guard);
                return Err(SharedObjectError::Host(e));
            }
        };
        if !initial_bytes.is_empty() {
            if let Err(e) = backing.write_at(0, initial_bytes) {
                drop(guard);
                return Err(SharedObjectError::Host(e));
            }
        }
        Ok(PendingFilePromotion { size, backing, guard })
    }

    /// Phase 2 (infallible) of tmpfs file promotion: absorbs the file's previous [`BudgetGuard`]
    /// (if any) into `pending` and wraps the backing into a [`SharedObjectRef`].
    #[must_use]
    pub fn finish_file_promotion(
        &self,
        mut pending: PendingFilePromotion,
        prev_guard: Option<BudgetGuard>,
    ) -> SharedObjectRef {
        if let Some(prev) = prev_guard {
            pending.guard.absorb(prev);
        }
        self.wrap_backing(pending.size, pending.backing, Some(pending.guard))
    }

    fn wrap_backing(
        &self,
        size: u64,
        backing: Arc<dyn SharedObjectBacking>,
        guard: Option<BudgetGuard>,
    ) -> SharedObjectRef {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (charged_size, live_counter) = if let Some(g) = &guard {
            let charged = g.bytes();
            self.live_bytes.fetch_add(charged, Ordering::Release);
            (charged, Some(Arc::clone(&self.live_bytes)))
        } else {
            let _ = size;
            (0, None)
        };
        SharedObjectRef(Arc::new(SharedMemObject {
            id,
            backing,
            accounting: Mutex::new(SharedObjectAccounting {
                charged_size,
                guard,
                live_counter,
            }),
        }))
    }
}

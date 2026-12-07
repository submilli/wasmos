//! Engine-free shared memory object model (`SharedMemObject`, `SharedObjectRef`,
//! `SharedObjectTable`) and capability traits (`SharedObjectBacking`, `SharedMemProvider`)
//! (`docs/arch.md` I7, I10, §6.3, §11.1, §11.4; `docs/arch-plan.md` M6-03).
//!
//! Each [`SharedMemObject`] owns one host backing object (created via [`SharedMemProvider`]) and
//! one RAII [`BudgetGuard`] charged once at creation and extended monotonically on growth — never
//! per mapping. VMAs hold [`SharedObjectRef`] (`Arc<SharedMemObject>`), so `fork`, VMA splitting,
//! `munmap`, `execve`, and process exit maintain reference counts automatically and release the
//! budget charge and host object as soon as the last reference drops.

#![forbid(unsafe_code)]

use std::any::Any;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use wasmos_abi::Errno;

use super::{MmChargeError, is_page_aligned};
use crate::budget::{BudgetGuard, MemoryBudget};

/// Opaque host-backed shared memory object created by a [`SharedMemProvider`]
/// (`docs/arch.md` §11.1, §11.2, §11.4).
///
/// Implementations must enforce Invariant I10: [`Self::grow`] must never shrink the backing.
pub trait SharedObjectBacking: Send + Sync + fmt::Debug {
    /// Current backing length in bytes (always a multiple of the guest/host page size).
    fn size(&self) -> u64;

    /// Monotonically grows the backing to `new_size` bytes (zero-filled). Refuses shrinking.
    fn grow(&self, new_size: u64) -> Result<(), Errno>;

    /// Downcast hook allowing the VM layer (`ProcMem`) to recover `wasmos_hostmem::SharedObject`
    /// without `wasmos-kernel` depending on `wasmos-hostmem`.
    fn as_any(&self) -> &(dyn Any + Send + Sync);
}

/// Capability trait creating host-backed [`SharedObjectBacking`]s (`docs/arch.md` I4, §11.1).
pub trait SharedMemProvider: Send + Sync {
    /// Creates a zero-filled shared backing object of `size` bytes.
    fn create(&self, size: u64) -> Result<Arc<dyn SharedObjectBacking>, Errno>;
}

/// Pure-Rust in-memory [`SharedObjectBacking`] for Wasmtime-free `wasmos-kernel` unit tests.
#[derive(Debug)]
pub struct InMemorySharedBacking {
    data: Mutex<Vec<u8>>,
}

impl InMemorySharedBacking {
    /// Creates a zero-filled in-memory backing of `size` bytes.
    pub fn new(size: u64) -> Result<Self, Errno> {
        if !is_page_aligned(size) {
            return Err(Errno::Einval);
        }
        let len = usize::try_from(size).map_err(|_| Errno::Enomem)?;
        let mut buf = Vec::new();
        buf.try_reserve_exact(len).map_err(|_| Errno::Enomem)?;
        buf.resize(len, 0);
        Ok(Self { data: Mutex::new(buf) })
    }

    /// Reads `[offset, offset + dst.len())` into `dst`, or returns `Errno::Efault` if out of range.
    pub fn read_at(&self, offset: u64, dst: &mut [u8]) -> Result<(), Errno> {
        let guard = self.data.lock().unwrap_or_else(PoisonError::into_inner);
        let start = usize::try_from(offset).map_err(|_| Errno::Efault)?;
        let end = start.checked_add(dst.len()).ok_or(Errno::Efault)?;
        let src = guard.get(start..end).ok_or(Errno::Efault)?;
        dst.copy_from_slice(src);
        Ok(())
    }

    /// Writes `src` into `[offset, offset + src.len())`, or returns `Errno::Efault` if out of range.
    pub fn write_at(&self, offset: u64, src: &[u8]) -> Result<(), Errno> {
        let mut guard = self.data.lock().unwrap_or_else(PoisonError::into_inner);
        let start = usize::try_from(offset).map_err(|_| Errno::Efault)?;
        let end = start.checked_add(src.len()).ok_or(Errno::Efault)?;
        let dst = guard.get_mut(start..end).ok_or(Errno::Efault)?;
        dst.copy_from_slice(src);
        Ok(())
    }

    /// Atomically (under the backing mutex) compares and exchanges a 4-byte little-endian word.
    pub fn cmpxchg_u32(
        &self,
        offset: u64,
        expected: u32,
        desired: u32,
    ) -> Result<Result<u32, u32>, Errno> {
        let mut guard = self.data.lock().unwrap_or_else(PoisonError::into_inner);
        let start = usize::try_from(offset).map_err(|_| Errno::Efault)?;
        let end = start.checked_add(4).ok_or(Errno::Efault)?;
        let slot = guard.get_mut(start..end).ok_or(Errno::Efault)?;
        let mut bytes = [0_u8; 4];
        bytes.copy_from_slice(slot);
        let actual = u32::from_le_bytes(bytes);
        if actual == expected {
            slot.copy_from_slice(&desired.to_le_bytes());
            Ok(Ok(actual))
        } else {
            Ok(Err(actual))
        }
    }
}

impl SharedObjectBacking for InMemorySharedBacking {
    fn size(&self) -> u64 {
        let guard = self.data.lock().unwrap_or_else(PoisonError::into_inner);
        u64::try_from(guard.len()).unwrap_or(u64::MAX)
    }

    fn grow(&self, new_size: u64) -> Result<(), Errno> {
        if !is_page_aligned(new_size) {
            return Err(Errno::Einval);
        }
        let target = usize::try_from(new_size).map_err(|_| Errno::Enomem)?;
        let mut guard = self.data.lock().unwrap_or_else(PoisonError::into_inner);
        if target < guard.len() {
            return Err(Errno::Einval);
        }
        if target > guard.len() {
            let add = target.saturating_sub(guard.len());
            guard.try_reserve_exact(add).map_err(|_| Errno::Enomem)?;
            guard.resize(target, 0);
        }
        Ok(())
    }

    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }
}

/// Pure-Rust [`SharedMemProvider`] backed by [`InMemorySharedBacking`], used in engine-free tests.
#[derive(Clone, Copy, Debug, Default)]
pub struct InMemorySharedProvider;

impl SharedMemProvider for InMemorySharedProvider {
    fn create(&self, size: u64) -> Result<Arc<dyn SharedObjectBacking>, Errno> {
        Ok(Arc::new(InMemorySharedBacking::new(size)?))
    }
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

/// Kernel-owned shared memory object (`docs/arch.md` §11.1, §11.4).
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

    /// Monotonically grows this object to at least `new_size` bytes, charging the delta to
    /// `budget` before asking the backing to grow (`docs/arch.md` I7, I10, §6.3, §11.4).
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
}

/// Reference-counted handle to a [`SharedMemObject`] stored in [`super::VmaBacking::SharedObject`].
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

    /// Current strong reference count (number of live VMAs / handles referencing this object).
    #[must_use]
    pub fn ref_count(&self) -> usize {
        Arc::strong_count(&self.0)
    }

    /// Monotonically grows the underlying shared object to at least `new_size` bytes.
    pub fn grow(
        &self,
        new_size: u64,
        budget: Option<&Arc<MemoryBudget>>,
        request_total_bytes: u64,
    ) -> Result<(), SharedObjectError> {
        self.0.grow(new_size, budget, request_total_bytes)
    }

    /// Builds an uncharged in-memory [`SharedObjectRef`] for unit tests of [`super::AddressSpace`].
    #[cfg(test)]
    pub(crate) fn for_test(id: u64, size: u64) -> Self {
        let backing = Arc::new(
            InMemorySharedBacking::new(size).unwrap_or_else(|_| InMemorySharedBacking {
                data: Mutex::new(Vec::new()),
            }),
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
/// VMA or descriptor drops.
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
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (charged_size, live_counter) = if guard.is_some() {
            self.live_bytes.fetch_add(size, Ordering::Release);
            (size, Some(Arc::clone(&self.live_bytes)))
        } else {
            (0, None)
        };
        Ok(SharedObjectRef(Arc::new(SharedMemObject {
            id,
            backing,
            accounting: Mutex::new(SharedObjectAccounting {
                charged_size,
                guard,
                live_counter,
            }),
        })))
    }
}

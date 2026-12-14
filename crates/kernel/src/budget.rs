//! Unified per-OS memory accounting shared by Wasmtime's `Store` limiter, `AddressSpace`
//! commit/VMA accounting, and kernel allocations (`docs/arch.md` §6.3, §6.4; `docs/arch-plan.md`
//! M3-05).

#![forbid(unsafe_code)]

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use wasmos_abi::Errno;

pub use crate::oom::{
    ChargeError, DEFAULT_MAX_VMAS_PER_OS, OomConsumer, OomDiagnosis, OomPolicy, VMA_METADATA_BYTES,
};

/// Tracks total bytes and VMAs committed by one OS instance (guest private mappings, Wasm tables
/// and GC heaps, `tmpfs` pages, pipe and socket buffers, VMA metadata, and process metadata).
#[derive(Debug)]
pub struct MemoryBudget {
    used: AtomicU64,
    peak_used: AtomicU64,
    limit: u64,
    oom_policy: OomPolicy,
    oom_count: AtomicU64,
    oom_kill_count: AtomicU64,
    vma_count: AtomicU64,
    max_vmas: u64,
}

impl MemoryBudget {
    /// Creates a per-OS budget with `limit` bytes, the default [`OomPolicy::KillOs`], and
    /// [`DEFAULT_MAX_VMAS_PER_OS`].
    #[must_use]
    pub fn new(limit: u64) -> Arc<Self> {
        Self::with_config(limit, OomPolicy::default(), DEFAULT_MAX_VMAS_PER_OS)
    }

    /// Creates a per-OS budget with explicit `limit`, [`OomPolicy`], and per-OS VMA cap.
    #[must_use]
    pub fn with_config(limit: u64, oom_policy: OomPolicy, max_vmas: u64) -> Arc<Self> {
        Arc::new(Self {
            used: AtomicU64::new(0),
            peak_used: AtomicU64::new(0),
            limit,
            oom_policy,
            oom_count: AtomicU64::new(0),
            oom_kill_count: AtomicU64::new(0),
            vma_count: AtomicU64::new(0),
            max_vmas,
        })
    }

    #[must_use]
    pub const fn limit(&self) -> u64 {
        self.limit
    }

    #[must_use]
    pub fn used(&self) -> u64 {
        self.used.load(Ordering::Acquire)
    }

    /// Peak (high-water mark) bytes charged against this OS's memory budget.
    #[must_use]
    pub fn peak_used(&self) -> u64 {
        self.peak_used.load(Ordering::Acquire)
    }

    #[must_use]
    pub const fn oom_policy(&self) -> OomPolicy {
        self.oom_policy
    }

    /// Number of times a commit charge hit this OS's memory limit (`docs/arch.md` §6.4).
    #[must_use]
    pub fn oom_count(&self) -> u64 {
        self.oom_count.load(Ordering::Acquire)
    }

    /// Number of times [`OomPolicy::KillOs`] was triggered on this OS.
    #[must_use]
    pub fn oom_kill_count(&self) -> u64 {
        self.oom_kill_count.load(Ordering::Acquire)
    }

    /// Number of live VMAs currently charged across all processes in this OS.
    #[must_use]
    pub fn vma_count(&self) -> u64 {
        self.vma_count.load(Ordering::Acquire)
    }

    /// Maximum number of live VMAs allowed across all processes in this OS (`docs/arch.md` §6.2).
    #[must_use]
    pub const fn max_vmas(&self) -> u64 {
        self.max_vmas
    }

    pub fn release_raw(&self, bytes: u64) {
        self.used.fetch_sub(bytes, Ordering::Release);
    }

    pub fn release_vmas_raw(&self, count: u64) {
        self.vma_count.fetch_sub(count, Ordering::Release);
    }

    /// Adds `bytes` to what is used, unless that would pass the limit.
    fn try_add(&self, bytes: u64) -> Result<(), Errno> {
        let mut current = self.used.load(Ordering::Relaxed);
        loop {
            let Some(next) = current.checked_add(bytes) else {
                return Err(Errno::Enomem);
            };
            if next > self.limit {
                return Err(Errno::Enomem);
            }
            match self.used.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    self.peak_used.fetch_max(next, Ordering::AcqRel);
                    return Ok(());
                }
                Err(actual) => current = actual,
            }
        }
    }

    /// Reserve `bytes` for stored data, a bounded buffer or a kernel object (`tmpfs`, pipes,
    /// socket buffers, bind-mount I/O chunks, descriptors, inodes). Never triggers
    /// [`OomPolicy::KillOs`] (`docs/arch.md` §6.4): the caller has an error to return.
    pub fn try_reserve(self: &Arc<Self>, bytes: u64) -> Result<BudgetGuard, Errno> {
        self.try_add(bytes)?;
        Ok(BudgetGuard {
            budget: Arc::clone(self),
            bytes,
        })
    }

    /// A reservation that holds nothing yet, to grow with [`BudgetGuard::try_grow`] as what it
    /// stands for grows.
    #[must_use]
    pub fn reservation(self: &Arc<Self>) -> BudgetGuard {
        BudgetGuard::zero(Arc::clone(self))
    }

    /// Reserve `bytes` for a commit-accounted memory allocation (`mmap`, `brk`, `mprotect`,
    /// `mremap`, `fork`, `execve`, `spawn`, thread/dylink/Store memory) under this OS's
    /// [`OomPolicy`] (`docs/arch.md` §6.3, §6.4).
    ///
    /// - If `request_total_bytes > limit` or `bytes > limit` (a single request that cannot fit
    ///   even in an empty OS), returns [`ChargeError::ExceedsLimit`] without ending the OS.
    /// - Otherwise, if `used + bytes > limit`, increments [`Self::oom_count`] and returns
    ///   [`ChargeError::FailedLimit`] (under [`OomPolicy::Fail`]) or [`ChargeError::KillOs`]
    ///   (under [`OomPolicy::KillOs`], also incrementing [`Self::oom_kill_count`]).
    pub fn try_charge_commit(
        self: &Arc<Self>,
        bytes: u64,
        request_total_bytes: u64,
    ) -> Result<BudgetGuard, ChargeError> {
        if request_total_bytes > self.limit || bytes > self.limit {
            return Err(ChargeError::ExceedsLimit);
        }
        if bytes == 0 {
            return Ok(BudgetGuard::zero(Arc::clone(self)));
        }
        let mut current = self.used.load(Ordering::Relaxed);
        loop {
            let overflows = current.checked_add(bytes).is_none_or(|n| n > self.limit);
            if overflows {
                self.oom_count.fetch_add(1, Ordering::AcqRel);
                return match self.oom_policy {
                    OomPolicy::Fail => Err(ChargeError::FailedLimit),
                    OomPolicy::KillOs => {
                        self.oom_kill_count.fetch_add(1, Ordering::AcqRel);
                        Err(ChargeError::KillOs {
                            requested: request_total_bytes,
                            used: current,
                            limit: self.limit,
                        })
                    }
                };
            }
            let next = current.saturating_add(bytes);
            match self.used.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    self.peak_used.fetch_max(next, Ordering::AcqRel);
                    return Ok(BudgetGuard {
                        budget: Arc::clone(self),
                        bytes,
                    });
                }
                Err(actual) => current = actual,
            }
        }
    }

    /// Reserve `count` VMA slots against this OS's [`Self::max_vmas`] cap (`docs/arch.md` §6.2,
    /// risk 8). Exceeding the cap always fails with `ENOMEM` and never kills the OS.
    pub fn try_reserve_vmas(self: &Arc<Self>, count: u64) -> Result<VmaCountGuard, Errno> {
        if count == 0 {
            return Ok(VmaCountGuard::zero(Arc::clone(self)));
        }
        let mut current = self.vma_count.load(Ordering::Relaxed);
        loop {
            let Some(next) = current.checked_add(count) else {
                return Err(Errno::Enomem);
            };
            if next > self.max_vmas {
                return Err(Errno::Enomem);
            }
            match self.vma_count.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    return Ok(VmaCountGuard {
                        budget: Arc::clone(self),
                        count,
                    });
                }
                Err(actual) => current = actual,
            }
        }
    }
}

/// A reservation of part of a [`MemoryBudget`], given back when dropped.
///
/// It can be resized: what stands behind it (a buffer, a table, the descriptors that refer to
/// one open file) grows with [`Self::try_grow`] before it takes more memory and shrinks with
/// [`Self::shrink`] after it gave some back, so one object holds one reservation for its whole
/// life, however often it changes size (`docs/arch.md` §6.3).
#[derive(Debug)]
pub struct BudgetGuard {
    budget: Arc<MemoryBudget>,
    bytes: u64,
}

impl BudgetGuard {
    #[must_use]
    pub const fn zero(budget: Arc<MemoryBudget>) -> Self {
        Self { budget, bytes: 0 }
    }

    #[must_use]
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }

    /// The budget this is a part of.
    #[must_use]
    pub const fn budget(&self) -> &Arc<MemoryBudget> {
        &self.budget
    }

    /// Reserves `bytes` more. On `ENOMEM` nothing changed. Like [`MemoryBudget::try_reserve`]
    /// this never ends the OS.
    pub fn try_grow(&mut self, bytes: u64) -> Result<(), Errno> {
        let total = self.bytes.checked_add(bytes).ok_or(Errno::Enomem)?;
        self.budget.try_add(bytes)?;
        self.bytes = total;
        Ok(())
    }

    /// Gives `bytes` back, or all of it if it holds less.
    pub fn shrink(&mut self, bytes: u64) {
        let actual = bytes.min(self.bytes);
        if actual > 0 {
            self.bytes = self.bytes.saturating_sub(actual);
            self.budget.release_raw(actual);
        }
    }

    /// Makes the reservation exactly `bytes`. On `ENOMEM` nothing changed.
    pub fn try_resize(&mut self, bytes: u64) -> Result<(), Errno> {
        if bytes > self.bytes {
            self.try_grow(bytes.saturating_sub(self.bytes))
        } else {
            self.shrink(self.bytes.saturating_sub(bytes));
            Ok(())
        }
    }

    pub(crate) fn absorb(&mut self, mut other: Self) {
        self.bytes = self.bytes.saturating_add(other.bytes);
        other.bytes = 0;
    }
}

impl Drop for BudgetGuard {
    fn drop(&mut self) {
        if self.bytes > 0 {
            self.budget.used.fetch_sub(self.bytes, Ordering::Release);
        }
    }
}

/// RAII lease returning reserved VMA slots to [`MemoryBudget`] on drop.
#[derive(Debug)]
pub struct VmaCountGuard {
    budget: Arc<MemoryBudget>,
    count: u64,
}

impl VmaCountGuard {
    #[must_use]
    pub const fn zero(budget: Arc<MemoryBudget>) -> Self {
        Self { budget, count: 0 }
    }

    #[must_use]
    pub const fn count(&self) -> u64 {
        self.count
    }

    pub(crate) fn absorb(&mut self, mut other: Self) {
        self.count = self.count.saturating_add(other.count);
        other.count = 0;
    }

    pub(crate) fn shrink(&mut self, count: u64) {
        let actual = count.min(self.count);
        if actual > 0 {
            self.count = self.count.saturating_sub(actual);
            self.budget.release_vmas_raw(actual);
        }
    }
}

impl Drop for VmaCountGuard {
    fn drop(&mut self) {
        if self.count > 0 {
            self.budget.release_vmas_raw(self.count);
        }
    }
}

/// Cloneable shared [`BudgetGuard`] wrapper implementing `PartialEq`/`Eq` for request structs.
#[derive(Clone, Debug)]
pub struct SharedBudgetGuard(pub Arc<BudgetGuard>);

impl PartialEq for SharedBudgetGuard {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for SharedBudgetGuard {}

pub use crate::budgeted_vec::BudgetedVec;

#[cfg(test)]
#[path = "budget_tests.rs"]
mod tests;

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

    /// Reserve `bytes` for stored-data or bounded transient buffers (`tmpfs`, pipes, socket
    /// buffers, bind-mount I/O chunks). Never triggers [`OomPolicy::KillOs`] (`docs/arch.md` §6.4).
    pub fn try_reserve(self: &Arc<Self>, bytes: u64) -> Result<BudgetGuard, Errno> {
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
                    return Ok(BudgetGuard {
                        budget: Arc::clone(self),
                        bytes,
                    });
                }
                Err(actual) => current = actual,
            }
        }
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

    /// Fallibly allocate a zeroed `Vec<u8>` charged against this OS's `MemoryBudget`.
    pub fn alloc_zeroed_vec(self: &Arc<Self>, len: usize) -> Result<BudgetedVec, Errno> {
        let bytes = u64::try_from(len).map_err(|_| Errno::Enomem)?;
        let guard = self.try_reserve(bytes)?;
        let mut buf = Vec::new();
        buf.try_reserve_exact(len).map_err(|_| Errno::Enomem)?;
        buf.resize(len, 0);
        Ok(BudgetedVec {
            budget: Arc::clone(self),
            buf,
            guard,
        })
    }
}

/// RAII lease returning reserved bytes to [`MemoryBudget`] on drop.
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

    pub(crate) fn absorb(&mut self, mut other: Self) {
        self.bytes = self.bytes.saturating_add(other.bytes);
        other.bytes = 0;
    }

    pub(crate) fn release_partial(&mut self, bytes: u64) {
        let actual = bytes.min(self.bytes);
        if actual > 0 {
            self.bytes = self.bytes.saturating_sub(actual);
            self.budget.release_raw(actual);
        }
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

    pub(crate) fn release_partial(&mut self, count: u64) {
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

/// A heap byte buffer whose capacity is accounted against [`MemoryBudget`].
#[derive(Debug)]
pub struct BudgetedVec {
    budget: Arc<MemoryBudget>,
    buf: Vec<u8>,
    guard: BudgetGuard,
}

impl BudgetedVec {
    #[must_use]
    pub fn new(budget: Arc<MemoryBudget>) -> Self {
        let guard = BudgetGuard::zero(Arc::clone(&budget));
        Self {
            budget,
            buf: Vec::new(),
            guard,
        }
    }

    pub fn try_extend_from_slice(&mut self, data: &[u8]) -> Result<(), Errno> {
        if data.is_empty() {
            return Ok(());
        }
        let add_bytes = u64::try_from(data.len()).map_err(|_| Errno::Enomem)?;
        let add_guard = self.budget.try_reserve(add_bytes)?;
        self.buf.try_reserve(data.len()).map_err(|_| Errno::Enomem)?;
        self.buf.extend_from_slice(data);
        self.guard.absorb(add_guard);
        Ok(())
    }

    /// Resize the buffer to `new_len`, reserving budget before growing and
    /// releasing budget immediately when shrinking.
    pub fn try_resize_zeroed(&mut self, new_len: usize) -> Result<(), Errno> {
        let cur_len = self.buf.len();
        if new_len == cur_len {
            return Ok(());
        }
        if new_len > cur_len {
            let new_u64 = u64::try_from(new_len).map_err(|_| Errno::Enomem)?;
            if new_u64 > self.budget.limit() {
                return Err(Errno::Enomem);
            }
            let delta = new_len.saturating_sub(cur_len);
            let delta_u64 = u64::try_from(delta).map_err(|_| Errno::Enomem)?;
            let add_guard = self.budget.try_reserve(delta_u64)?;
            self.buf.try_reserve_exact(delta).map_err(|_| Errno::Enomem)?;
            self.buf.resize(new_len, 0);
            self.guard.absorb(add_guard);
        } else {
            let shrink = cur_len.saturating_sub(new_len);
            self.buf.truncate(new_len);
            self.buf.shrink_to_fit();
            let shrink_u64 = u64::try_from(shrink).unwrap_or(0);
            self.guard.release_partial(shrink_u64);
        }
        Ok(())
    }

    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    #[must_use]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.buf
    }

    /// Bytes currently charged against [`MemoryBudget`] by this vector.
    #[must_use]
    pub const fn charged_bytes(&self) -> u64 {
        self.guard.bytes()
    }

    /// Drops the backing `Vec<u8>` while transferring its [`BudgetGuard`] lease intact.
    #[must_use]
    pub fn into_guard(self) -> BudgetGuard {
        drop(self.buf);
        self.guard
    }
}

#[cfg(test)]
mod tests {
    use super::{ChargeError, MemoryBudget, OomPolicy};
    use wasmos_abi::Errno;

    #[test]
    fn budget_enforces_limit_and_releases_on_drop() {
        let budget = MemoryBudget::new(4096);
        let first = budget.try_reserve(3072);
        assert!(first.is_ok());
        assert_eq!(budget.used(), 3072);

        assert_eq!(budget.try_reserve(2048).err(), Some(Errno::Enomem));
        assert_eq!(budget.try_reserve(u64::MAX).err(), Some(Errno::Enomem));

        drop(first);
        assert_eq!(budget.used(), 0);
        assert!(budget.alloc_zeroed_vec(4096).is_ok());
    }

    #[test]
    fn commit_charge_applies_oom_policy_counters_and_vma_cap() {
        let kill_budget = MemoryBudget::with_config(4096, OomPolicy::KillOs, 3);
        assert_eq!(
            kill_budget.try_charge_commit(8192, 8192).err(),
            Some(ChargeError::ExceedsLimit)
        );
        assert_eq!(kill_budget.oom_count(), 0);
        assert_eq!(kill_budget.oom_kill_count(), 0);

        let g1 = kill_budget.try_charge_commit(3072, 3072);
        assert!(g1.is_ok());
        assert_eq!(
            kill_budget.try_charge_commit(2048, 2048).err(),
            Some(ChargeError::KillOs {
                requested: 2048,
                used: 3072,
                limit: 4096,
            })
        );
        assert_eq!(kill_budget.oom_count(), 1);
        assert_eq!(kill_budget.oom_kill_count(), 1);
        drop(g1);
        assert_eq!(kill_budget.used(), 0);

        let fail_budget = MemoryBudget::with_config(4096, OomPolicy::Fail, 2);
        let g2 = fail_budget.try_charge_commit(3072, 3072);
        assert!(g2.is_ok());
        assert_eq!(
            fail_budget.try_charge_commit(2048, 2048).err(),
            Some(ChargeError::FailedLimit)
        );
        assert_eq!(fail_budget.oom_count(), 1);
        assert_eq!(fail_budget.oom_kill_count(), 0);

        let v1 = fail_budget.try_reserve_vmas(2);
        assert!(v1.is_ok());
        assert_eq!(fail_budget.vma_count(), 2);
        assert_eq!(fail_budget.try_reserve_vmas(1).err(), Some(Errno::Enomem));
        drop(v1);
        assert_eq!(fail_budget.vma_count(), 0);
        drop(g2);
        assert_eq!(fail_budget.used(), 0);
    }
}

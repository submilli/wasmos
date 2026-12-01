//! Unified per-OS memory accounting shared by Wasmtime's `Store` limiter and kernel allocations.

use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
use wasmos_abi::Errno;

/// Tracks total bytes committed by one OS instance (guest linear memories, tables,
/// `tmpfs` pages, pipe buffers, signal queues, and process metadata).
#[derive(Debug)]
pub struct MemoryBudget {
    used: AtomicU64,
    limit: u64,
}

impl MemoryBudget {
    #[must_use]
    pub fn new(limit: u64) -> Arc<Self> {
        Arc::new(Self {
            used: AtomicU64::new(0),
            limit,
        })
    }

    #[must_use]
    pub fn limit(&self) -> u64 {
        self.limit
    }

    #[must_use]
    pub fn used(&self) -> u64 {
        self.used.load(Ordering::Acquire)
    }

    pub fn release_raw(&self, bytes: u64) {
        self.used.fetch_sub(bytes, Ordering::Release);
    }

    /// Reserve `bytes` against this OS's memory limit, failing with `Errno::Enomem`
    /// before any host allocation occurs.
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
        let guard = BudgetGuard {
            budget: Arc::clone(&budget),
            bytes: 0,
        };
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
}

#[cfg(test)]
mod tests {
    use super::MemoryBudget;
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
}

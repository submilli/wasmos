//! [`BudgetedVec`]: a byte buffer whose length is reserved in the OS's [`MemoryBudget`].

#![forbid(unsafe_code)]

use std::sync::Arc;

use wasmos_abi::Errno;

use crate::budget::{BudgetGuard, MemoryBudget};

impl MemoryBudget {
    /// Fallibly allocate a zeroed `Vec<u8>` charged against this OS's `MemoryBudget`.
    pub fn alloc_zeroed_vec(self: &Arc<Self>, len: usize) -> Result<BudgetedVec, Errno> {
        let bytes = u64::try_from(len).map_err(|_| Errno::Enomem)?;
        let guard = self.try_reserve(bytes)?;
        let mut buf = Vec::new();
        buf.try_reserve_exact(len).map_err(|_| Errno::Enomem)?;
        buf.resize(len, 0);
        Ok(BudgetedVec { buf, guard })
    }
}

/// A heap byte buffer whose length is reserved in a [`MemoryBudget`]: one reservation, which
/// grows before the buffer does and shrinks when it does.
#[derive(Debug)]
pub struct BudgetedVec {
    buf: Vec<u8>,
    guard: BudgetGuard,
}

impl BudgetedVec {
    #[must_use]
    pub fn new(budget: Arc<MemoryBudget>) -> Self {
        Self { buf: Vec::new(), guard: budget.reservation() }
    }

    pub fn try_extend_from_slice(&mut self, data: &[u8]) -> Result<(), Errno> {
        if data.is_empty() {
            return Ok(());
        }
        let add_bytes = u64::try_from(data.len()).map_err(|_| Errno::Enomem)?;
        self.guard.try_grow(add_bytes)?;
        if self.buf.try_reserve(data.len()).is_err() {
            self.guard.shrink(add_bytes);
            return Err(Errno::Enomem);
        }
        self.buf.extend_from_slice(data);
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
            if new_u64 > self.guard.budget().limit() {
                return Err(Errno::Enomem);
            }
            let delta = new_len.saturating_sub(cur_len);
            let delta_u64 = u64::try_from(delta).map_err(|_| Errno::Enomem)?;
            self.guard.try_grow(delta_u64)?;
            if self.buf.try_reserve_exact(delta).is_err() {
                self.guard.shrink(delta_u64);
                return Err(Errno::Enomem);
            }
            self.buf.resize(new_len, 0);
        } else {
            let shrink = cur_len.saturating_sub(new_len);
            self.buf.truncate(new_len);
            self.buf.shrink_to_fit();
            let shrink_u64 = u64::try_from(shrink).unwrap_or(0);
            self.guard.shrink(shrink_u64);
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

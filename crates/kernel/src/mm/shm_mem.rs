//! Pure-Rust in-memory [`SharedObjectBacking`] and [`SharedMemProvider`] for Wasmtime-free
//! `wasmos-kernel` unit tests (`docs/arch-plan.md` M6-03, M6-05).

#![forbid(unsafe_code)]

use std::any::Any;
use std::sync::{Arc, Mutex, PoisonError};

use wasmos_abi::Errno;

use super::{SharedMemProvider, SharedObjectBacking};
use crate::mm::is_page_aligned;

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

    #[cfg(test)]
    pub(super) fn empty() -> Self {
        Self { data: Mutex::new(Vec::new()) }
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

    /// Zeroes `[offset, offset + len)`, or returns `Errno::Efault` if out of range.
    pub fn zero_range(&self, offset: u64, len: u64) -> Result<(), Errno> {
        let mut guard = self.data.lock().unwrap_or_else(PoisonError::into_inner);
        let start = usize::try_from(offset).map_err(|_| Errno::Efault)?;
        let count = usize::try_from(len).map_err(|_| Errno::Efault)?;
        let end = start.checked_add(count).ok_or(Errno::Efault)?;
        let dst = guard.get_mut(start..end).ok_or(Errno::Efault)?;
        dst.fill(0);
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

    fn read_at(&self, offset: u64, dst: &mut [u8]) -> Result<(), Errno> {
        Self::read_at(self, offset, dst)
    }

    fn write_at(&self, offset: u64, src: &[u8]) -> Result<(), Errno> {
        Self::write_at(self, offset, src)
    }

    fn zero_range(&self, offset: u64, len: u64) -> Result<(), Errno> {
        Self::zero_range(self, offset, len)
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

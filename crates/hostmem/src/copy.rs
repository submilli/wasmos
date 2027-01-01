//! Race-tolerant data copies and atomic word operations on a [`Reservation`]
//! (`docs/arch.md` I6, §5.3, §9.4, §11.2, §11.3; `docs/arch-plan.md` M6-02).
//!
//! This module contains no `unsafe`: it acquires the reservation's shared reader lock (so page
//! access cannot be lowered or unmapped mid-operation; [`Reservation::lock_data`], which also
//! covers a page of a host file that ends under the access), checks the permission table, and delegates
//! the validated mapping offset to [`crate::backing::Backing`]'s atomic primitives. No `&[u8]` or
//! `&mut [u8]` slice is ever formed over guest memory.

use crate::access::Access;
use crate::error::HostMemError;
use crate::layout::is_aligned;
use crate::reservation::Reservation;

impl Reservation {
    /// Copies `dst.len()` bytes starting at `offset` into `dst` without forming a slice or
    /// reference into the reservation.
    ///
    /// Fails with [`HostMemError::OutOfRange`] or [`HostMemError::AccessDenied`] (changing `dst`
    /// not at all) unless every touched page currently grants at least [`Access::Read`]. Aligned
    /// 2-, 4-, and 8-byte reads execute as a single atomic load.
    pub fn read_into(&self, offset: usize, dst: &mut [u8]) -> Result<(), HostMemError> {
        let _data = self.lock_data();
        self.check_access(offset, dst.len(), Access::Read)?;
        self.backing()
            .copy_in(self.layout().mapping_offset(offset), dst)
            .map_err(|_| self.out_of_range(offset, dst.len()))
    }

    /// Copies `src` into the reservation starting at `offset` without forming a slice or
    /// reference into the reservation.
    ///
    /// Fails with [`HostMemError::OutOfRange`] or [`HostMemError::AccessDenied`] (writing nothing)
    /// unless every touched page currently grants [`Access::ReadWrite`]. Aligned 2-, 4-, and
    /// 8-byte writes execute as a single atomic store.
    pub fn write_from(&self, offset: usize, src: &[u8]) -> Result<(), HostMemError> {
        let _data = self.lock_data();
        self.check_access(offset, src.len(), Access::ReadWrite)?;
        self.backing()
            .copy_out(self.layout().mapping_offset(offset), src)
            .map_err(|_| self.out_of_range(offset, src.len()))
    }

    /// Copies `dst.len()` instruction bytes starting at `offset` into `dst`, requiring every
    /// touched page to be marked readable and executable ([`Self::check_exec`]).
    pub fn fetch_into(&self, offset: usize, dst: &mut [u8]) -> Result<(), HostMemError> {
        let _data = self.lock_data();
        self.check_exec(offset, dst.len())?;
        self.backing()
            .copy_in(self.layout().mapping_offset(offset), dst)
            .map_err(|_| self.out_of_range(offset, dst.len()))
    }

    /// Returns whether every byte of `[offset, offset + len)` is `0`, checking [`Access::Read`]
    /// first and scanning via race-tolerant atomic loads without forming a slice.
    pub fn is_zero(&self, offset: usize, len: usize) -> Result<bool, HostMemError> {
        let _data = self.lock_data();
        self.check_access(offset, len, Access::Read)?;
        self.backing()
            .is_zero(self.layout().mapping_offset(offset), len)
            .map_err(|_| self.out_of_range(offset, len))
    }

    /// Sequentially consistent 8-bit atomic load at `offset`.
    pub fn atomic_load_u8(&self, offset: usize) -> Result<u8, HostMemError> {
        let _data = self.lock_data();
        self.check_access(offset, 1, Access::Read)?;
        self.backing()
            .atomic_load_u8(self.layout().mapping_offset(offset))
            .map_err(|_| self.out_of_range(offset, 1))
    }

    /// Sequentially consistent 8-bit atomic store at `offset`.
    pub fn atomic_store_u8(&self, offset: usize, val: u8) -> Result<(), HostMemError> {
        let _data = self.lock_data();
        self.check_access(offset, 1, Access::ReadWrite)?;
        self.backing()
            .atomic_store_u8(self.layout().mapping_offset(offset), val)
            .map_err(|_| self.out_of_range(offset, 1))
    }

    /// Sequentially consistent 2-byte-aligned 16-bit little-endian atomic load at `offset`.
    pub fn atomic_load_u16(&self, offset: usize) -> Result<u16, HostMemError> {
        check_word_align(offset, 2)?;
        let _data = self.lock_data();
        self.check_access(offset, 2, Access::Read)?;
        self.backing()
            .atomic_load_u16(self.layout().mapping_offset(offset))
            .map_err(|_| self.out_of_range(offset, 2))
    }

    /// Sequentially consistent 2-byte-aligned 16-bit little-endian atomic store at `offset`.
    pub fn atomic_store_u16(&self, offset: usize, val: u16) -> Result<(), HostMemError> {
        check_word_align(offset, 2)?;
        let _data = self.lock_data();
        self.check_access(offset, 2, Access::ReadWrite)?;
        self.backing()
            .atomic_store_u16(self.layout().mapping_offset(offset), val)
            .map_err(|_| self.out_of_range(offset, 2))
    }

    /// Sequentially consistent 4-byte-aligned 32-bit little-endian atomic load at `offset`.
    ///
    /// Fails with [`HostMemError::MisalignedAtomic`] when `offset` is not a multiple of 4, or with
    /// [`HostMemError::OutOfRange`] / [`HostMemError::AccessDenied`] when `[offset, offset + 4)`
    /// lacks [`Access::Read`].
    pub fn atomic_load_u32(&self, offset: usize) -> Result<u32, HostMemError> {
        check_word_align(offset, 4)?;
        let _data = self.lock_data();
        self.check_access(offset, 4, Access::Read)?;
        self.backing()
            .atomic_load_u32(self.layout().mapping_offset(offset))
            .map_err(|_| self.out_of_range(offset, 4))
    }

    /// Sequentially consistent 4-byte-aligned 32-bit little-endian atomic store at `offset`.
    ///
    /// Fails with [`HostMemError::MisalignedAtomic`] when `offset` is not a multiple of 4, or with
    /// [`HostMemError::OutOfRange`] / [`HostMemError::AccessDenied`] when `[offset, offset + 4)`
    /// lacks [`Access::ReadWrite`].
    pub fn atomic_store_u32(&self, offset: usize, val: u32) -> Result<(), HostMemError> {
        check_word_align(offset, 4)?;
        let _data = self.lock_data();
        self.check_access(offset, 4, Access::ReadWrite)?;
        self.backing()
            .atomic_store_u32(self.layout().mapping_offset(offset), val)
            .map_err(|_| self.out_of_range(offset, 4))
    }

    /// Sequentially consistent 4-byte-aligned 32-bit little-endian atomic compare-exchange at
    /// `offset`.
    ///
    /// Requires [`Access::ReadWrite`] whether or not `expected` matches the current word: without
    /// write permission, memory is untouched and [`HostMemError::AccessDenied`] is returned.
    /// Returns `Ok(Ok(expected))` when the swap succeeds or `Ok(Err(actual))` when memory held
    /// `actual != expected`.
    pub fn atomic_cmpxchg_u32(
        &self,
        offset: usize,
        expected: u32,
        desired: u32,
    ) -> Result<Result<u32, u32>, HostMemError> {
        check_word_align(offset, 4)?;
        let _data = self.lock_data();
        self.check_access(offset, 4, Access::ReadWrite)?;
        self.backing()
            .atomic_cmpxchg_u32(self.layout().mapping_offset(offset), expected, desired)
            .map_err(|_| self.out_of_range(offset, 4))
    }

    /// Sequentially consistent 8-byte-aligned 64-bit little-endian atomic load at `offset`.
    pub fn atomic_load_u64(&self, offset: usize) -> Result<u64, HostMemError> {
        check_word_align(offset, 8)?;
        let _data = self.lock_data();
        self.check_access(offset, 8, Access::Read)?;
        self.backing()
            .atomic_load_u64(self.layout().mapping_offset(offset))
            .map_err(|_| self.out_of_range(offset, 8))
    }

    /// Sequentially consistent 8-byte-aligned 64-bit little-endian atomic store at `offset`.
    pub fn atomic_store_u64(&self, offset: usize, val: u64) -> Result<(), HostMemError> {
        check_word_align(offset, 8)?;
        let _data = self.lock_data();
        self.check_access(offset, 8, Access::ReadWrite)?;
        self.backing()
            .atomic_store_u64(self.layout().mapping_offset(offset), val)
            .map_err(|_| self.out_of_range(offset, 8))
    }

    /// Sequentially consistent 8-byte-aligned 64-bit little-endian atomic compare-exchange at
    /// `offset`. Requires [`Access::ReadWrite`] whether or not `expected` matches.
    pub fn atomic_cmpxchg_u64(
        &self,
        offset: usize,
        expected: u64,
        desired: u64,
    ) -> Result<Result<u64, u64>, HostMemError> {
        check_word_align(offset, 8)?;
        let _data = self.lock_data();
        self.check_access(offset, 8, Access::ReadWrite)?;
        self.backing()
            .atomic_cmpxchg_u64(self.layout().mapping_offset(offset), expected, desired)
            .map_err(|_| self.out_of_range(offset, 8))
    }

    const fn out_of_range(&self, offset: usize, len: usize) -> HostMemError {
        HostMemError::OutOfRange {
            offset,
            len,
            size: self.size(),
        }
    }
}

const fn check_word_align(offset: usize, align: usize) -> Result<(), HostMemError> {
    if is_aligned(offset, align) {
        Ok(())
    } else {
        Err(HostMemError::MisalignedAtomic { offset, align })
    }
}

#[cfg(test)]
#[path = "copy_tests.rs"]
mod tests;

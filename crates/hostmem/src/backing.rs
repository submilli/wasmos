//! [`Backing`]: one host mapping together with the permission table stored at its start, plus
//! race-tolerant atomic copies and word operations on the data range (`docs/arch.md` I6, §11.2,
//! §11.3; `docs/arch-plan.md` M6-02).
//!
//! The table is one byte per page, encoded as in [`crate::access`]. Entries are [`AtomicU8`] so
//! a reader on one thread and a writer on another never form a data race. `Backing` owns the
//! [`Mapping`] and refuses every operation on the data range (`commit`, `protect`, `decommit`,
//! `map_shared`, raw copies, atomic word operations) that would overlap the table or leave the
//! mapping. No `&[u8]` or `&mut [u8]` is ever formed over the data range: every byte or word
//! goes through `AtomicU*`, so concurrent changes through aliased shared mappings are no data
//! race and are atomic at aligned 2, 4 and 8 bytes.

use std::io;
use std::ops::Range;
use std::ptr::NonNull;
use std::slice;
use std::sync::atomic::{AtomicU8, AtomicU16, AtomicU32, AtomicU64, Ordering};

use crate::access::Access;
use crate::layout::is_aligned;
use crate::sys::{FaultSlot, Mapping, SharedFile};

const ALIGN_U16: usize = align_of::<AtomicU16>();
const ALIGN_U32: usize = align_of::<AtomicU32>();
const ALIGN_U64: usize = align_of::<AtomicU64>();

/// A reserved mapping whose first `table_bytes` bytes hold `table_len` permission entries.
#[derive(Debug)]
pub(crate) struct Backing {
    mapping: Mapping,
    table_len: usize,
    table_bytes: usize,
}

/// Loads one byte at `ptr` atomically (`Relaxed`).
///
/// # Safety
///
/// `ptr` must point to an accessible (host-readable) byte inside a live `Mapping`'s data range,
/// strictly disjoint from `[0, table_bytes)`.
unsafe fn load_u8(ptr: *mut u8) -> u8 {
    // SAFETY: Caller guarantees `ptr` points to a live, host-readable data byte disjoint from the
    // permission table; `AtomicU8` has alignment 1 and the bit validity of `u8`.
    let cell = unsafe { AtomicU8::from_ptr(ptr) };
    cell.load(Ordering::Relaxed)
}

/// Stores one byte at `ptr` atomically (`Relaxed`).
///
/// # Safety
///
/// `ptr` must point to an accessible (host-writable) byte inside a live `Mapping`'s data range,
/// strictly disjoint from `[0, table_bytes)`.
unsafe fn store_u8(ptr: *mut u8, byte: u8) {
    // SAFETY: Caller guarantees `ptr` points to a live, host-writable data byte disjoint from the
    // permission table; `AtomicU8` has alignment 1 and the bit validity of `u8`.
    let cell = unsafe { AtomicU8::from_ptr(ptr) };
    cell.store(byte, Ordering::Relaxed);
}

/// Loads one native-endian `u64` at `ptr` atomically (`Relaxed`).
///
/// # Safety
///
/// `ptr` must be aligned to `ALIGN_U64` and `[ptr, ptr + 8)` must be host-readable inside a live
/// `Mapping`'s data range, strictly disjoint from `[0, table_bytes)`.
unsafe fn load_u64_relaxed(ptr: *mut u8) -> u64 {
    // SAFETY: Caller guarantees `ptr` is `ALIGN_U64`-aligned and `[ptr, ptr + 8)` is live,
    // host-readable data memory disjoint from the permission table.
    let cell = unsafe { AtomicU64::from_ptr(ptr.cast::<u64>()) };
    cell.load(Ordering::Relaxed)
}

/// Stores one native-endian `u64` at `ptr` atomically (`Relaxed`).
///
/// # Safety
///
/// `ptr` must be aligned to `ALIGN_U64` and `[ptr, ptr + 8)` must be host-writable inside a live
/// `Mapping`'s data range, strictly disjoint from `[0, table_bytes)`.
unsafe fn store_u64_relaxed(ptr: *mut u8, word: u64) {
    // SAFETY: Caller guarantees `ptr` is `ALIGN_U64`-aligned and `[ptr, ptr + 8)` is live,
    // host-writable data memory disjoint from the permission table.
    let cell = unsafe { AtomicU64::from_ptr(ptr.cast::<u64>()) };
    cell.store(word, Ordering::Relaxed);
}

/// Advances `ptr` by `step` bytes within the same validated `Mapping` allocation.
///
/// # Safety
///
/// `[ptr, ptr + step]` must lie within the single live `Mapping` allocation (`<= isize::MAX`).
unsafe fn advance(ptr: *mut u8, step: usize) -> *mut u8 {
    // SAFETY: Caller guarantees `ptr + step` stays within the single `Mapping` allocation.
    unsafe { ptr.add(step) }
}

impl Backing {
    /// Reserves `total` bytes and commits the first `table_bytes` of them, zero-filled, for a
    /// table of `table_len` entries. Nothing else is accessible.
    pub(crate) fn new(total: usize, table_len: usize, table_bytes: usize) -> io::Result<Self> {
        if table_len > table_bytes || table_bytes > total {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "permission table does not fit its mapping",
            ));
        }
        let mapping = Mapping::reserve(total)?;
        mapping.commit(0, table_bytes, Access::ReadWrite)?;
        Ok(Self { mapping, table_len, table_bytes })
    }

    fn entries(&self) -> &[AtomicU8] {
        let first = self.mapping.base().cast::<AtomicU8>();
        // SAFETY: `new` committed `[base, base + table_bytes)` read-write and zero-filled, and
        // `table_len <= table_bytes`. The range stays that way while `self` lives: `self` owns
        // the mapping, and `data_range` rejects every operation that reaches below
        // `table_bytes`. `AtomicU8` has the size, alignment and bit validity of `u8`, and the
        // memory is only ever accessed through these atomics.
        unsafe { slice::from_raw_parts(first.as_ptr(), self.table_len) }
    }

    #[cfg(test)]
    fn slice(&self, pages: Range<usize>) -> &[AtomicU8] {
        crate::table::slice(self.entries(), pages)
    }

    /// The entry of `page`, or `None` when `page` is past the end of the table.
    pub(crate) fn entry(&self, page: usize) -> Option<u8> {
        crate::table::entry(self.entries(), page)
    }

    /// Index of the first page in `pages` whose entry satisfies `pred`.
    pub(crate) fn find(&self, pages: Range<usize>, pred: impl Fn(u8) -> bool) -> Option<usize> {
        crate::table::find(self.entries(), pages, pred)
    }

    /// Calls `f(start_page, end_page, state)` for each maximal contiguous run of pages in `pages`
    /// that decode to the same [`crate::access::PageState`].
    pub(crate) fn for_each_run<E>(
        &self,
        pages: Range<usize>,
        f: impl FnMut(usize, usize, crate::access::PageState) -> Result<(), E>,
    ) -> Result<(), E> {
        crate::table::for_each_run(self.entries(), pages, f)
    }

    /// Replaces the entry of every page in `pages` with `f(entry)`. Callers hold the
    /// reservation's writer lock, so the load and store do not race another writer.
    pub(crate) fn update(&self, pages: Range<usize>, f: impl Fn(u8) -> u8) {
        crate::table::update(self.entries(), pages, f);
    }

    /// Counts entries matching `bit_a` and `bit_b` while clearing `clear_mask` in a single pass.
    /// Callers hold the reservation's writer lock.
    pub(crate) fn count_and_clear(
        &self,
        pages: Range<usize>,
        bit_a: u8,
        bit_b: u8,
        clear_mask: u8,
    ) -> (usize, usize) {
        crate::table::count_and_clear(self.entries(), pages, bit_a, bit_b, clear_mask)
    }

    /// Has faults on this mapping's pages of host files repaired (`sys::fault`); the pages the
    /// table describes start at `data_offset`.
    pub(crate) fn watch_faults(&self, data_offset: usize, page_size: usize) -> io::Result<()> {
        // SAFETY: `new` committed the table read-write, no operation reaches below
        // `table_bytes` to take that away, and it is only ever read through `entries`.
        unsafe { self.mapping.watch_faults(self.table_len, data_offset, page_size) }.map(|_| ())
    }

    /// The registration [`Self::watch_faults`] made, if any.
    pub(crate) fn faults(&self) -> Option<&FaultSlot> {
        self.mapping.faults()
    }

    /// Pointer to `offset` bytes into the mapping (clamped to its end).
    pub(crate) fn ptr_at(&self, offset: usize) -> NonNull<u8> {
        self.mapping.ptr_at(offset)
    }

    /// [`Mapping::commit`] for a range above the table.
    pub(crate) fn commit(&self, offset: usize, len: usize, access: Access) -> io::Result<()> {
        self.data_range(offset)?;
        self.mapping.commit(offset, len, access)
    }

    /// [`Mapping::protect`] for a range above the table.
    pub(crate) fn protect(&self, offset: usize, len: usize, access: Access) -> io::Result<()> {
        self.data_range(offset)?;
        self.mapping.protect(offset, len, access)
    }

    /// [`Mapping::decommit`] for a range above the table.
    pub(crate) fn decommit(&self, offset: usize, len: usize) -> io::Result<()> {
        self.data_range(offset)?;
        self.mapping.decommit(offset, len)
    }

    /// [`Mapping::map_shared`] for a range above the table.
    pub(crate) fn map_shared(
        &self,
        offset: usize,
        len: usize,
        file: &SharedFile,
        file_offset: usize,
        access: Access,
    ) -> io::Result<()> {
        self.data_range(offset)?;
        self.mapping.map_shared(offset, len, file, file_offset, access)
    }

    /// Copies `dst.len()` bytes starting at mapping `offset` into `dst` using race-tolerant
    /// atomic loads, never forming `&[u8]` over the mapping.
    ///
    /// Aligned 2-, 4-, and 8-byte copies execute as a single atomic load. Callers must ensure
    /// `[offset, offset + dst.len())` is currently host-readable.
    pub(crate) fn copy_in(&self, offset: usize, dst: &mut [u8]) -> io::Result<()> {
        let Some(base) = self.checked_data_ptr(offset, dst.len())? else {
            return Ok(());
        };
        let mut ptr = base.as_ptr();
        match dst {
            [b] => {
                // SAFETY: `checked_data_ptr` validated `[ptr, ptr + 1)` above `table_bytes`.
                *b = unsafe { load_u8(ptr) };
                return Ok(());
            }
            [b0, b1] if is_aligned(ptr.addr(), ALIGN_U16) => {
                // SAFETY: `checked_data_ptr` validated `[ptr, ptr + 2)` above `table_bytes`, and
                // `is_aligned` verified `ALIGN_U16` alignment.
                let cell = unsafe { AtomicU16::from_ptr(ptr.cast::<u16>()) };
                [*b0, *b1] = cell.load(Ordering::Relaxed).to_ne_bytes();
                return Ok(());
            }
            [b0, b1, b2, b3] if is_aligned(ptr.addr(), ALIGN_U32) => {
                // SAFETY: `checked_data_ptr` validated `[ptr, ptr + 4)` above `table_bytes`, and
                // `is_aligned` verified `ALIGN_U32` alignment.
                let cell = unsafe { AtomicU32::from_ptr(ptr.cast::<u32>()) };
                [*b0, *b1, *b2, *b3] = cell.load(Ordering::Relaxed).to_ne_bytes();
                return Ok(());
            }
            [b0, b1, b2, b3, b4, b5, b6, b7] if is_aligned(ptr.addr(), ALIGN_U64) => {
                // SAFETY: `checked_data_ptr` validated `[ptr, ptr + 8)` above `table_bytes`, and
                // `is_aligned` verified `ALIGN_U64` alignment.
                let word = unsafe { load_u64_relaxed(ptr) };
                [*b0, *b1, *b2, *b3, *b4, *b5, *b6, *b7] = word.to_ne_bytes();
                return Ok(());
            }
            _ => {}
        }

        let lead = (ptr.addr().wrapping_neg() & ALIGN_U64.wrapping_sub(1)).min(dst.len());
        let Some((head, mid_tail)) = dst.split_at_mut_checked(lead) else {
            return Ok(());
        };
        for byte in head {
            // SAFETY: `ptr` lies within the validated `[base, base + dst.len())` data range.
            *byte = unsafe { load_u8(ptr) };
            // SAFETY: Advancing by 1 stays within `[base, base + dst.len()]`.
            ptr = unsafe { advance(ptr, 1) };
        }
        let (chunks, tail) = mid_tail.as_chunks_mut::<8>();
        for chunk in chunks {
            // When `mid_tail.len() >= 8`, `lead` was not clamped by `dst.len()`, so `ptr` is now
            // a multiple of `ALIGN_U64`.
            debug_assert!(is_aligned(ptr.addr(), ALIGN_U64));
            // SAFETY: `ptr` is `ALIGN_U64`-aligned and `[ptr, ptr + 8)` lies within the validated
            // `[base, base + dst.len())` data range.
            let word = unsafe { load_u64_relaxed(ptr) };
            *chunk = word.to_ne_bytes();
            // SAFETY: Advancing by 8 stays within `[base, base + dst.len()]`.
            ptr = unsafe { advance(ptr, 8) };
        }
        for byte in tail {
            // SAFETY: `ptr` lies within the validated `[base, base + dst.len())` data range.
            *byte = unsafe { load_u8(ptr) };
            // SAFETY: Advancing by 1 stays within `[base, base + dst.len()]`.
            ptr = unsafe { advance(ptr, 1) };
        }
        Ok(())
    }

    /// Copies `src` into mapping `offset` using race-tolerant atomic stores, never forming
    /// `&mut [u8]` over the mapping.
    ///
    /// Aligned 2-, 4-, and 8-byte copies execute as a single atomic store. Callers must ensure
    /// `[offset, offset + src.len())` is currently host-writable.
    pub(crate) fn copy_out(&self, offset: usize, src: &[u8]) -> io::Result<()> {
        let Some(base) = self.checked_data_ptr(offset, src.len())? else {
            return Ok(());
        };
        let mut ptr = base.as_ptr();
        match *src {
            [b] => {
                // SAFETY: `checked_data_ptr` validated `[ptr, ptr + 1)` above `table_bytes`.
                unsafe { store_u8(ptr, b) };
                return Ok(());
            }
            [b0, b1] if is_aligned(ptr.addr(), ALIGN_U16) => {
                // SAFETY: `checked_data_ptr` validated `[ptr, ptr + 2)` above `table_bytes`, and
                // `is_aligned` verified `ALIGN_U16` alignment.
                let cell = unsafe { AtomicU16::from_ptr(ptr.cast::<u16>()) };
                cell.store(u16::from_ne_bytes([b0, b1]), Ordering::Relaxed);
                return Ok(());
            }
            [b0, b1, b2, b3] if is_aligned(ptr.addr(), ALIGN_U32) => {
                // SAFETY: `checked_data_ptr` validated `[ptr, ptr + 4)` above `table_bytes`, and
                // `is_aligned` verified `ALIGN_U32` alignment.
                let cell = unsafe { AtomicU32::from_ptr(ptr.cast::<u32>()) };
                cell.store(u32::from_ne_bytes([b0, b1, b2, b3]), Ordering::Relaxed);
                return Ok(());
            }
            [b0, b1, b2, b3, b4, b5, b6, b7] if is_aligned(ptr.addr(), ALIGN_U64) => {
                let word = u64::from_ne_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
                // SAFETY: `checked_data_ptr` validated `[ptr, ptr + 8)` above `table_bytes`, and
                // `is_aligned` verified `ALIGN_U64` alignment.
                unsafe { store_u64_relaxed(ptr, word) };
                return Ok(());
            }
            _ => {}
        }

        let lead = (ptr.addr().wrapping_neg() & ALIGN_U64.wrapping_sub(1)).min(src.len());
        let Some((head, mid_tail)) = src.split_at_checked(lead) else {
            return Ok(());
        };
        for &byte in head {
            // SAFETY: `ptr` lies within the validated `[base, base + src.len())` data range.
            unsafe { store_u8(ptr, byte) };
            // SAFETY: Advancing by 1 stays within `[base, base + src.len()]`.
            ptr = unsafe { advance(ptr, 1) };
        }
        let (chunks, tail) = mid_tail.as_chunks::<8>();
        for chunk in chunks {
            debug_assert!(is_aligned(ptr.addr(), ALIGN_U64));
            let word = u64::from_ne_bytes(*chunk);
            // SAFETY: `ptr` is `ALIGN_U64`-aligned and `[ptr, ptr + 8)` lies within the
            // validated `[base, base + src.len())` data range.
            unsafe { store_u64_relaxed(ptr, word) };
            // SAFETY: Advancing by 8 stays within `[base, base + src.len()]`.
            ptr = unsafe { advance(ptr, 8) };
        }
        for &byte in tail {
            // SAFETY: `ptr` lies within the validated `[base, base + src.len())` data range.
            unsafe { store_u8(ptr, byte) };
            // SAFETY: Advancing by 1 stays within `[base, base + src.len()]`.
            ptr = unsafe { advance(ptr, 1) };
        }
        Ok(())
    }

    /// Returns whether every byte in `[offset, offset + len)` is zero, using race-tolerant atomic
    /// loads without forming `&[u8]`. Callers must ensure the range is currently host-readable.
    pub(crate) fn is_zero(&self, offset: usize, len: usize) -> io::Result<bool> {
        let Some(base) = self.checked_data_ptr(offset, len)? else {
            return Ok(true);
        };
        let mut ptr = base.as_ptr();
        let lead = (ptr.addr().wrapping_neg() & ALIGN_U64.wrapping_sub(1)).min(len);
        for _ in 0..lead {
            // SAFETY: `ptr` lies within the validated `[base, base + len)` data range.
            if unsafe { load_u8(ptr) } != 0 {
                return Ok(false);
            }
            // SAFETY: Advancing by 1 stays within `[base, base + len]`.
            ptr = unsafe { advance(ptr, 1) };
        }
        let rem = len.saturating_sub(lead);
        let words = rem >> 3;
        for _ in 0..words {
            debug_assert!(is_aligned(ptr.addr(), ALIGN_U64));
            // SAFETY: `ptr` is `ALIGN_U64`-aligned and `[ptr, ptr + 8)` lies within the validated
            // `[base, base + len)` data range.
            if unsafe { load_u64_relaxed(ptr) } != 0 {
                return Ok(false);
            }
            // SAFETY: Advancing by 8 stays within `[base, base + len]`.
            ptr = unsafe { advance(ptr, 8) };
        }
        for _ in 0..(rem & 7) {
            // SAFETY: `ptr` lies within the validated `[base, base + len)` data range.
            if unsafe { load_u8(ptr) } != 0 {
                return Ok(false);
            }
            // SAFETY: Advancing by 1 stays within `[base, base + len]`.
            ptr = unsafe { advance(ptr, 1) };
        }
        Ok(true)
    }

    fn cell_u8(&self, offset: usize) -> io::Result<&AtomicU8> {
        let ptr = self.checked_aligned_ptr(offset, 1, 1)?;
        // SAFETY: `checked_aligned_ptr` proved `[ptr, ptr + 1)` lies above `table_bytes` inside
        // `self.mapping` (disjoint from the permission table); `&self` keeps the mapping alive
        // for the returned lifetime.
        Ok(unsafe { AtomicU8::from_ptr(ptr.as_ptr()) })
    }

    fn cell_u16(&self, offset: usize) -> io::Result<&AtomicU16> {
        let ptr = self.checked_aligned_ptr(offset, 2, ALIGN_U16)?;
        // SAFETY: `checked_aligned_ptr` proved `[ptr, ptr + 2)` lies above `table_bytes` inside
        // `self.mapping` (disjoint from the permission table) and is aligned to `ALIGN_U16`;
        // `&self` keeps the mapping alive for the returned lifetime.
        Ok(unsafe { AtomicU16::from_ptr(ptr.as_ptr().cast::<u16>()) })
    }

    fn cell_u32(&self, offset: usize) -> io::Result<&AtomicU32> {
        let ptr = self.checked_aligned_ptr(offset, 4, ALIGN_U32)?;
        // SAFETY: `checked_aligned_ptr` proved `[ptr, ptr + 4)` lies above `table_bytes` inside
        // `self.mapping` (disjoint from the permission table) and is aligned to `ALIGN_U32`;
        // `&self` keeps the mapping alive for the returned lifetime.
        Ok(unsafe { AtomicU32::from_ptr(ptr.as_ptr().cast::<u32>()) })
    }

    fn cell_u64(&self, offset: usize) -> io::Result<&AtomicU64> {
        let ptr = self.checked_aligned_ptr(offset, 8, ALIGN_U64)?;
        // SAFETY: `checked_aligned_ptr` proved `[ptr, ptr + 8)` lies above `table_bytes` inside
        // `self.mapping` (disjoint from the permission table) and is aligned to `ALIGN_U64`;
        // `&self` keeps the mapping alive for the returned lifetime.
        Ok(unsafe { AtomicU64::from_ptr(ptr.as_ptr().cast::<u64>()) })
    }

    /// Sequentially consistent 8-bit atomic load at `offset`.
    pub(crate) fn atomic_load_u8(&self, offset: usize) -> io::Result<u8> {
        Ok(self.cell_u8(offset)?.load(Ordering::SeqCst))
    }

    /// Sequentially consistent 8-bit atomic store at `offset`.
    pub(crate) fn atomic_store_u8(&self, offset: usize, val: u8) -> io::Result<()> {
        self.cell_u8(offset)?.store(val, Ordering::SeqCst);
        Ok(())
    }

    /// Sequentially consistent 16-bit little-endian atomic load at `offset`.
    pub(crate) fn atomic_load_u16(&self, offset: usize) -> io::Result<u16> {
        Ok(u16::from_le(self.cell_u16(offset)?.load(Ordering::SeqCst)))
    }

    /// Sequentially consistent 16-bit little-endian atomic store at `offset`.
    pub(crate) fn atomic_store_u16(&self, offset: usize, val: u16) -> io::Result<()> {
        self.cell_u16(offset)?.store(val.to_le(), Ordering::SeqCst);
        Ok(())
    }

    /// Sequentially consistent 32-bit little-endian atomic load at `offset`.
    pub(crate) fn atomic_load_u32(&self, offset: usize) -> io::Result<u32> {
        Ok(u32::from_le(self.cell_u32(offset)?.load(Ordering::SeqCst)))
    }

    /// Sequentially consistent 32-bit little-endian atomic store at `offset`.
    pub(crate) fn atomic_store_u32(&self, offset: usize, val: u32) -> io::Result<()> {
        self.cell_u32(offset)?.store(val.to_le(), Ordering::SeqCst);
        Ok(())
    }

    /// Sequentially consistent 32-bit little-endian atomic compare-exchange at `offset`.
    pub(crate) fn atomic_cmpxchg_u32(
        &self,
        offset: usize,
        expected: u32,
        desired: u32,
    ) -> io::Result<Result<u32, u32>> {
        Ok(self
            .cell_u32(offset)?
            .compare_exchange(
                expected.to_le(),
                desired.to_le(),
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .map(u32::from_le)
            .map_err(u32::from_le))
    }

    /// Sequentially consistent 64-bit little-endian atomic load at `offset`.
    pub(crate) fn atomic_load_u64(&self, offset: usize) -> io::Result<u64> {
        Ok(u64::from_le(self.cell_u64(offset)?.load(Ordering::SeqCst)))
    }

    /// Sequentially consistent 64-bit little-endian atomic store at `offset`.
    pub(crate) fn atomic_store_u64(&self, offset: usize, val: u64) -> io::Result<()> {
        self.cell_u64(offset)?.store(val.to_le(), Ordering::SeqCst);
        Ok(())
    }

    /// Sequentially consistent 64-bit little-endian atomic compare-exchange at `offset`.
    pub(crate) fn atomic_cmpxchg_u64(
        &self,
        offset: usize,
        expected: u64,
        desired: u64,
    ) -> io::Result<Result<u64, u64>> {
        Ok(self
            .cell_u64(offset)?
            .compare_exchange(
                expected.to_le(),
                desired.to_le(),
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .map(u64::from_le)
            .map_err(u64::from_le))
    }

    fn checked_data_ptr(&self, offset: usize, len: usize) -> io::Result<Option<NonNull<u8>>> {
        self.data_range(offset)?;
        self.mapping.byte_range(offset, len)
    }

    fn checked_aligned_ptr(
        &self,
        offset: usize,
        size: usize,
        align: usize,
    ) -> io::Result<NonNull<u8>> {
        let ptr = self
            .checked_data_ptr(offset, size)?
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "empty atomic word"))?;
        if !is_aligned(ptr.addr().get(), align) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "misaligned atomic word",
            ));
        }
        Ok(ptr)
    }

    /// Rejects a range that starts inside the permission table.
    fn data_range(&self, offset: usize) -> io::Result<()> {
        if offset < self.table_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "range overlaps the permission table",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "backing_tests.rs"]
mod tests;

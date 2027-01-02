//! The host's virtual memory, and its faults (`docs/wasm-engine.md` §8).
//!
//! [`Mapping`] is a range of address space the engine owns: a memory's reservation, a
//! module's code, a thread's stack. It is the only way the rest of the crate reaches raw
//! memory, and it checks every range against what it has made accessible before it touches
//! anything.

use std::io;
use std::ptr::NonNull;
use std::sync::atomic::{fence, AtomicU64, AtomicUsize, Ordering};

#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix as imp;
#[cfg(unix)]
pub(crate) mod signals;
#[cfg(unix)]
mod ucontext;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as imp;
#[cfg(windows)]
pub(crate) mod veh;

mod icache;

#[cfg(not(any(unix, windows)))]
compile_error!("wasmos-wasm-engine runs on Linux, macOS and Windows");

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("wasmos-wasm-engine runs on x86-64 and arm64");

/// The size of a page of the host, a power of two.
pub(crate) fn page_size() -> usize {
    imp::page_size()
}

/// `len` rounded up to whole pages.
pub(crate) fn round_to_pages(len: usize) -> Option<usize> {
    len.checked_next_multiple_of(page_size())
}

/// Installs the engine's fault handler for the process, once.
pub(crate) fn install_fault_handler() -> io::Result<()> {
    #[cfg(unix)]
    return signals::install();
    #[cfg(windows)]
    return veh::install();
}

/// A range of address space. Nothing in it is accessible until asked for.
pub(crate) struct Mapping {
    base: NonNull<u8>,
    len: usize,
    /// How many bytes at the start are never accessible: the guard below a stack.
    floor: usize,
    /// The end of what can be read and written, which starts at `floor`. Equal to `floor`
    /// once the mapping holds code, which is never written again.
    accessible: AtomicUsize,
    /// The end of what can be read: what is accessible, or all of it once it holds code.
    readable: AtomicUsize,
}

// SAFETY: a `Mapping` owns its range and hands out no reference into it; every access goes
// through a method that copies bytes in or out after checking the range.
unsafe impl Send for Mapping {}
// SAFETY: as for `Send`. Two threads may copy into the same bytes at once; the result is
// some mix of the two, as for any shared buffer the guest can also write.
unsafe impl Sync for Mapping {}

impl Mapping {
    /// Reserves `len` bytes, a multiple of the page size, with nothing accessible.
    pub(crate) fn reserve(len: usize) -> io::Result<Self> {
        Self::reserve_above(len, 0)
    }

    /// Reserves `len` bytes of which the first `floor` will never be accessible. Both are
    /// multiples of the page size.
    pub(crate) fn reserve_above(len: usize, floor: usize) -> io::Result<Self> {
        let page = page_size();
        if len == 0 || !len.is_multiple_of(page) || !floor.is_multiple_of(page) || floor > len {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a whole number of pages"));
        }
        let base = imp::reserve(len)?;
        let (accessible, readable) = (AtomicUsize::new(floor), AtomicUsize::new(floor));
        Ok(Self { base, len, floor, accessible, readable })
    }

    /// A mapping of `len` bytes that can all be read and written, and read as zero, but
    /// the first `floor`, which never can be: a stack above its guard, or with no floor
    /// something that is used whole. Both are multiples of the page size. One call to the
    /// system where [`Mapping::reserve_above`] and [`Mapping::grow_accessible`] are two,
    /// and the second of those costs more the more threads the process has.
    pub(crate) fn accessible_above(len: usize, floor: usize) -> io::Result<Self> {
        let page = page_size();
        if len == 0 || !len.is_multiple_of(page) || !floor.is_multiple_of(page) || floor > len {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a whole number of pages"));
        }
        let base = imp::map_accessible(len)?;
        // The mapping exists from here on, so a failure below releases it.
        let mapping = Self { base, len, floor, accessible: AtomicUsize::new(len), readable: AtomicUsize::new(len) };
        if floor > 0 {
            imp::protect_page(base, floor, false)?;
        }
        Ok(mapping)
    }

    /// Maps `len` bytes of `file` from `offset`, privately: what is written to the mapping
    /// stays in it. The bytes can be read and written until the mapping is made
    /// executable. `None` on a host where the engine does not map files; the caller then
    /// reads the file.
    pub(crate) fn map_file(file: &std::fs::File, offset: u64, len: usize) -> io::Result<Option<Self>> {
        let Some(whole) = round_to_pages(len).filter(|whole| *whole > 0) else {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "nothing to map"));
        };
        if !offset.is_multiple_of(page_size() as u64) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not at a page of the file"));
        }
        let Some(base) = imp::map_file(file, offset, whole)? else { return Ok(None) };
        let (accessible, readable) = (AtomicUsize::new(whole), AtomicUsize::new(whole));
        Ok(Some(Self { base, len: whole, floor: 0, accessible, readable }))
    }

    /// The address of the first byte.
    pub(crate) fn base(&self) -> usize {
        self.base.as_ptr() as usize
    }

    /// The size of the reservation.
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    /// The offset at which what can be read and written ends.
    pub(crate) fn accessible(&self) -> usize {
        self.accessible.load(Ordering::Acquire)
    }

    /// Makes the bytes up to offset `len` readable and writable. They read as zero until
    /// written. `len` is a multiple of the page size and no less than what is accessible
    /// already.
    pub(crate) fn grow_accessible(&self, len: usize) -> io::Result<()> {
        let old = self.accessible();
        if len > self.len || len < old || !len.is_multiple_of(page_size()) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "range outside the mapping"));
        }
        let Some(extra) = len.checked_sub(old).filter(|extra| *extra > 0) else {
            return Ok(());
        };
        // SAFETY: `old <= len <= self.len`, so the result is inside the mapping or one past
        // its end.
        let start = unsafe { self.base.add(old) };
        imp::commit(start, extra)?;
        self.accessible.store(len, Ordering::Release);
        self.readable.store(len, Ordering::Release);
        Ok(())
    }

    /// Turns the whole mapping into code: executable, readable, never written again.
    pub(crate) fn make_executable(&self) -> io::Result<()> {
        self.accessible.store(self.floor, Ordering::Release);
        imp::protect_executable(self.base, self.len)?;
        icache::flush(self.base, self.len);
        self.readable.store(self.len, Ordering::Release);
        Ok(())
    }

    /// Makes the whole mapping readable, or inaccessible again. For a mapping that holds
    /// nothing and is there to fault: nothing of it is ever read or written through the
    /// methods below.
    pub(crate) fn set_readable(&self, readable: bool) -> io::Result<()> {
        if self.accessible() != self.floor || self.readable.load(Ordering::Acquire) != self.floor {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "the mapping holds data"));
        }
        imp::protect_page(self.base, self.len, readable)
    }

    fn range(&self, offset: usize, len: usize) -> Option<NonNull<u8>> {
        self.range_below(offset, len, self.accessible())
    }

    fn range_below(&self, offset: usize, len: usize, limit: usize) -> Option<NonNull<u8>> {
        let end = offset.checked_add(len)?;
        if offset < self.floor || end > limit {
            return None;
        }
        // SAFETY: `offset <= end <= limit <= self.len`.
        Some(unsafe { self.base.add(offset) })
    }

    /// Copies `bytes` to `offset`. Refused, with nothing written, unless the whole range is
    /// accessible.
    pub(crate) fn write(&self, offset: usize, bytes: &[u8]) -> Option<()> {
        let dst = self.range(offset, bytes.len())?;
        if bytes.is_empty() {
            return Some(());
        }
        // SAFETY: `dst..dst + bytes.len()` is accessible memory of this mapping, and `bytes`
        // is a slice of the caller's, which cannot overlap a mapping nothing borrows from.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst.as_ptr(), bytes.len()) };
        Some(())
    }

    /// Copies from `offset` into `bytes`. Refused unless the whole range can be read: it
    /// is accessible, or the mapping is code.
    pub(crate) fn read(&self, offset: usize, bytes: &mut [u8]) -> Option<()> {
        let src = self.range_below(offset, bytes.len(), self.readable.load(Ordering::Acquire))?;
        if bytes.is_empty() {
            return Some(());
        }
        // SAFETY: as for `write`, with the directions exchanged.
        unsafe { std::ptr::copy_nonoverlapping(src.as_ptr(), bytes.as_mut_ptr(), bytes.len()) };
        Some(())
    }

    /// Copies `len` bytes from `src` in `other` to `dst` in `self`, allowing overlap when
    /// `self` and `other` are the same mapping. Refused unless both ranges are accessible.
    pub(crate) fn copy_from(
        &self,
        dst: usize,
        other: &Mapping,
        src: usize,
        len: usize,
    ) -> Option<()> {
        let src = other.range(src, len)?;
        let dst = self.range(dst, len)?;
        if len == 0 {
            return Some(());
        }
        // SAFETY: both ranges are accessible memory of their mappings, and `ptr::copy`
        // handles overlapping regions when `self` and `other` are the same mapping.
        unsafe { std::ptr::copy(src.as_ptr(), dst.as_ptr(), len) };
        Some(())
    }

    /// Fills `len` bytes starting at `dst` with `byte`. Refused unless the whole range is
    /// accessible.
    pub(crate) fn fill(&self, dst: usize, byte: u8, len: usize) -> Option<()> {
        let dst = self.range(dst, len)?;
        if len == 0 {
            return Some(());
        }
        // SAFETY: `dst..dst + len` is accessible writable memory of this mapping.
        unsafe { std::ptr::write_bytes(dst.as_ptr(), byte, len) };
        Some(())
    }

    /// Atomically reads an aligned 64-bit word at `offset`.
    pub(crate) fn load_u64(&self, offset: usize) -> Option<u64> {
        if !offset.is_multiple_of(8) {
            return None;
        }
        let ptr = self.range(offset, 8)?;
        // SAFETY: `base` is page-aligned and `offset` is a multiple of 8, so `ptr` is
        // 8-byte aligned and points to accessible memory of this mapping for the duration
        // of the atomic load.
        let atom = unsafe { AtomicU64::from_ptr(ptr.as_ptr().cast::<u64>()) };
        Some(atom.load(Ordering::Acquire))
    }

    /// Atomically writes an aligned 64-bit word at `offset`.
    pub(crate) fn store_u64(&self, offset: usize, value: u64) -> Option<()> {
        if !offset.is_multiple_of(8) {
            return None;
        }
        let ptr = self.range(offset, 8)?;
        // SAFETY: `base` is page-aligned and `offset` is a multiple of 8, so `ptr` is
        // 8-byte aligned and points to accessible writable memory of this mapping for the
        // duration of the atomic store.
        let atom = unsafe { AtomicU64::from_ptr(ptr.as_ptr().cast::<u64>()) };
        atom.store(value, Ordering::Release);
        Some(())
    }

    /// Atomically writes an aligned 64-bit word for each of `items` from `offset` on, the
    /// one of an item being `word(item)`, and stops at the first that is `None`. Refused,
    /// with nothing written, unless the whole range is accessible: a table is filled with
    /// one check.
    pub(crate) fn store_words<T: Copy>(
        &self,
        offset: usize,
        items: &[T],
        word: impl Fn(T) -> Option<u64>,
    ) -> Option<()> {
        if !offset.is_multiple_of(8) {
            return None;
        }
        let first = self.range(offset, items.len().checked_mul(8)?)?.cast::<u64>();
        for (at, item) in items.iter().enumerate() {
            let value = word(*item)?;
            // SAFETY: `at < items.len()`, and `range` found that many words from `first`
            // inside this mapping.
            let place = unsafe { first.add(at) };
            // SAFETY: `base` is page-aligned and `offset` is a multiple of 8, so `place` is
            // 8-byte aligned, and it points to accessible writable memory of this mapping,
            // which stays so while `self` is borrowed, for the duration of the atomic store.
            let atom = unsafe { AtomicU64::from_ptr(place.as_ptr()) };
            atom.store(value, Ordering::Relaxed);
        }
        // One release for them all: what is stored after this is after every word.
        fence(Ordering::Release);
        Some(())
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        imp::release(self.base, self.len);
    }
}

/// A part of a file, mapped to be read: what a loaded module leaves in its file. Unlike a
/// [`Mapping`] it lends its bytes, which nothing in the process can change while it lives:
/// the mapping is private, and this type has nothing that writes to it. The file is the
/// embedder's to keep whole, as it is for the code that is mapped from it
/// ([`Module::load`](crate::Module::load)).
pub(crate) struct FileBytes {
    mapping: Mapping,
    len: usize,
}

impl FileBytes {
    /// Maps `len` bytes of `file` from `offset`, which is a multiple of the page size.
    /// `None` on a host where the engine does not map files.
    pub(crate) fn map(file: &std::fs::File, offset: u64, len: usize) -> io::Result<Option<Self>> {
        Ok(Mapping::map_file(file, offset, len)?.map(|mapping| Self { mapping, len }))
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        // SAFETY: the mapping is `len` bytes or more, all readable, and stays mapped while
        // `self` lives, which the slice does not outlive. Nothing writes to it: the
        // mapping never leaves this value, which only reads.
        unsafe { std::slice::from_raw_parts(self.mapping.base.as_ptr(), self.len) }
    }
}

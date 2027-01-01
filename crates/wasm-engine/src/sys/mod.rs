//! The host's virtual memory, and its faults (`docs/wasm-engine.md` §8).
//!
//! [`Mapping`] is a range of address space the engine owns: a memory's reservation, a
//! module's code, a thread's stack. It is the only way the rest of the crate reaches raw
//! memory, and it checks every range against what it has made accessible before it touches
//! anything.

use std::io;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicUsize, Ordering};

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
        Ok(Self { base, len, floor, accessible: AtomicUsize::new(floor) })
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
        Ok(())
    }

    /// Turns the whole mapping into code: executable, readable, never written again.
    pub(crate) fn make_executable(&self) -> io::Result<()> {
        self.accessible.store(self.floor, Ordering::Release);
        imp::protect_executable(self.base, self.len)?;
        icache::flush(self.base, self.len);
        Ok(())
    }

    fn range(&self, offset: usize, len: usize) -> Option<NonNull<u8>> {
        let end = offset.checked_add(len)?;
        if offset < self.floor || end > self.accessible() {
            return None;
        }
        // SAFETY: `offset <= end <= accessible <= self.len`.
        Some(unsafe { self.base.add(offset) })
    }

    /// Copies `bytes` to `offset`. Refused, with nothing written, unless the whole range is
    /// accessible.
    pub(crate) fn write(&self, offset: usize, bytes: &[u8]) -> Option<()> {
        let dst = self.range(offset, bytes.len())?;
        // SAFETY: `dst..dst + bytes.len()` is accessible memory of this mapping, and `bytes`
        // is a slice of the caller's, which cannot overlap a mapping nothing borrows from.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst.as_ptr(), bytes.len()) };
        Some(())
    }

    /// Copies from `offset` into `bytes`. Refused unless the whole range is accessible.
    pub(crate) fn read(&self, offset: usize, bytes: &mut [u8]) -> Option<()> {
        let src = self.range(offset, bytes.len())?;
        // SAFETY: as for `write`, with the directions exchanged.
        unsafe { std::ptr::copy_nonoverlapping(src.as_ptr(), bytes.as_mut_ptr(), bytes.len()) };
        Some(())
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        imp::release(self.base, self.len);
    }
}

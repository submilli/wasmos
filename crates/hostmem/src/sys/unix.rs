//! Unix backend: `mmap`, `mprotect`, `munmap`.
//!
//! A reservation is one private anonymous `PROT_NONE` mapping. Private anonymous pages are
//! zero-filled on first touch, so committing is only a protection change. Decommitting maps
//! fresh `PROT_NONE` pages over the range with `MAP_FIXED`, which atomically drops the old
//! content and the access on every Unix (`madvise(MADV_DONTNEED)` does not zero on macOS).

use std::io;
use std::ptr::{self, NonNull};

use crate::access::Access;

/// Reserved address space is not charged against the host's commit limit.
#[cfg(any(target_os = "linux", target_os = "android"))]
const NORESERVE: libc::c_int = libc::MAP_NORESERVE;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const NORESERVE: libc::c_int = 0;

const RESERVE_FLAGS: libc::c_int = libc::MAP_PRIVATE | libc::MAP_ANON | NORESERVE;

const fn prot(access: Access) -> libc::c_int {
    match access {
        Access::None => libc::PROT_NONE,
        Access::Read => libc::PROT_READ,
        Access::ReadWrite => libc::PROT_READ | libc::PROT_WRITE,
    }
}

pub(super) fn page_size() -> usize {
    // SAFETY: `sysconf` has no preconditions.
    let raw = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(raw)
        .ok()
        .filter(|size| size.is_power_of_two())
        .unwrap_or(4096)
}

pub(super) fn reserve(len: usize) -> io::Result<NonNull<u8>> {
    // SAFETY: an anonymous mapping at a host-chosen address cannot affect existing memory.
    let ptr = unsafe { libc::mmap(ptr::null_mut(), len, libc::PROT_NONE, RESERVE_FLAGS, -1, 0) };
    if ptr == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    NonNull::new(ptr.cast::<u8>()).ok_or_else(|| io::Error::other("mmap returned a null mapping"))
}

/// # Safety
///
/// `[ptr, ptr + len)` must be a host-page-aligned range inside a live region returned by
/// [`reserve`], and its pages must not be committed.
pub(super) unsafe fn commit(ptr: NonNull<u8>, len: usize, access: Access) -> io::Result<()> {
    // SAFETY: forwarded from the caller. Uncommitted pages are untouched anonymous pages, so
    // granting access is all it takes to commit them.
    unsafe { protect(ptr, len, access) }
}

/// # Safety
///
/// `[ptr, ptr + len)` must be a host-page-aligned range inside a live region returned by
/// [`reserve`].
pub(super) unsafe fn protect(ptr: NonNull<u8>, len: usize, access: Access) -> io::Result<()> {
    // SAFETY: the caller guarantees the range lies inside a mapping this crate owns, so the
    // protection change cannot touch memory belonging to anything else.
    let rc = unsafe { libc::mprotect(ptr.as_ptr().cast(), len, prot(access)) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// # Safety
///
/// `[ptr, ptr + len)` must be a host-page-aligned range inside a live region returned by
/// [`reserve`], and no host code may be reading or writing it.
pub(super) unsafe fn decommit(ptr: NonNull<u8>, len: usize) -> io::Result<()> {
    let addr = ptr.as_ptr().cast::<libc::c_void>();
    // SAFETY: the caller guarantees the range lies inside a mapping this crate owns, so
    // `MAP_FIXED` replaces only this crate's own pages.
    let got = unsafe {
        libc::mmap(addr, len, libc::PROT_NONE, RESERVE_FLAGS | libc::MAP_FIXED, -1, 0)
    };
    if got == libc::MAP_FAILED {
        Err(io::Error::last_os_error())
    } else if got == addr {
        Ok(())
    } else {
        Err(io::Error::other("mmap(MAP_FIXED) returned a different address"))
    }
}

/// # Safety
///
/// `ptr`/`len` must be exactly a region returned by [`reserve`] that has not been released, and
/// no pointer into it may be used afterwards.
pub(super) unsafe fn release(ptr: NonNull<u8>, len: usize) {
    // SAFETY: the caller guarantees this is a whole live mapping owned by this crate.
    let rc = unsafe { libc::munmap(ptr.as_ptr().cast(), len) };
    debug_assert_eq!(rc, 0, "munmap of an owned reservation failed");
}

//! Windows backend: `VirtualAlloc`, `VirtualProtect`, `VirtualFree`.
//!
//! A reservation is one `MEM_RESERVE` region. Committing is `MEM_COMMIT` (zero-filled pages,
//! charged against the system commit limit), and decommitting is `MEM_DECOMMIT`, after which
//! the pages are reserved again and read as zeros when recommitted.

use std::io;
use std::ptr::{self, NonNull};

use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_DECOMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_NOACCESS, PAGE_PROTECTION_FLAGS,
    PAGE_READONLY, PAGE_READWRITE, VirtualAlloc, VirtualFree, VirtualProtect,
};
use windows_sys::Win32::System::SystemInformation::{
    GetSystemInfo, GlobalMemoryStatusEx, MEMORYSTATUSEX, SYSTEM_INFO,
};

use crate::access::Access;

const fn prot(access: Access) -> PAGE_PROTECTION_FLAGS {
    match access {
        Access::None => PAGE_NOACCESS,
        Access::Read => PAGE_READONLY,
        Access::ReadWrite => PAGE_READWRITE,
    }
}

pub(super) fn page_size() -> usize {
    let mut info = SYSTEM_INFO::default();
    // SAFETY: `info` is a valid, writable `SYSTEM_INFO`.
    unsafe { GetSystemInfo(&mut info) };
    usize::try_from(info.dwPageSize)
        .ok()
        .filter(|size| size.is_power_of_two())
        .unwrap_or(4096)
}

pub(super) fn rss_bytes() -> Option<u64> {
    None
}

pub(super) fn memory_stats() -> Option<crate::HostMemoryStats> {
    None
}

pub(super) fn cpu_time() -> Option<crate::HostCpuTime> {
    None
}

/// The host's physical memory in bytes.
pub(super) fn physical_memory() -> Option<u64> {
    let mut status = MEMORYSTATUSEX {
        dwLength: u32::try_from(std::mem::size_of::<MEMORYSTATUSEX>()).ok()?,
        ..MEMORYSTATUSEX::default()
    };
    // SAFETY: `status` is a valid, writable `MEMORYSTATUSEX` whose `dwLength` is its size.
    let ok = unsafe { GlobalMemoryStatusEx(&mut status) };
    (ok != 0 && status.ullTotalPhys > 0).then_some(status.ullTotalPhys)
}

/// User-mode virtual address space of this process in bytes.
pub(super) fn address_space_rlimit() -> Option<u64> {
    let mut status = MEMORYSTATUSEX {
        dwLength: u32::try_from(std::mem::size_of::<MEMORYSTATUSEX>()).ok()?,
        ..MEMORYSTATUSEX::default()
    };
    // SAFETY: `status` is a valid, writable `MEMORYSTATUSEX` whose `dwLength` is its size.
    let ok = unsafe { GlobalMemoryStatusEx(&mut status) };
    (ok != 0 && status.ullTotalVirtual > 0).then_some(status.ullTotalVirtual)
}

pub(super) fn reserve(len: usize) -> io::Result<NonNull<u8>> {
    // SAFETY: reserving address space at a system-chosen address cannot affect existing memory.
    let ptr = unsafe { VirtualAlloc(ptr::null(), len, MEM_RESERVE, PAGE_NOACCESS) };
    NonNull::new(ptr.cast::<u8>()).ok_or_else(io::Error::last_os_error)
}

/// # Safety
///
/// `[ptr, ptr + len)` must be a host-page-aligned range inside a live region returned by
/// [`reserve`], and its pages must not be committed.
pub(super) unsafe fn commit(ptr: NonNull<u8>, len: usize, access: Access) -> io::Result<()> {
    // SAFETY: the caller guarantees the range lies inside a region this crate reserved, so the
    // commit cannot touch memory belonging to anything else.
    let got = unsafe { VirtualAlloc(ptr.as_ptr().cast(), len, MEM_COMMIT, prot(access)) };
    if got.is_null() {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// # Safety
///
/// `[ptr, ptr + len)` must be a host-page-aligned range of committed pages inside a live region
/// returned by [`reserve`].
pub(super) unsafe fn protect(ptr: NonNull<u8>, len: usize, access: Access) -> io::Result<()> {
    let mut old: PAGE_PROTECTION_FLAGS = 0;
    // SAFETY: the caller guarantees the range lies inside a region this crate reserved, and
    // `old` is a valid place for the previous protection.
    let ok = unsafe { VirtualProtect(ptr.as_ptr().cast(), len, prot(access), &mut old) };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// # Safety
///
/// `[ptr, ptr + len)` must be a host-page-aligned range inside a live region returned by
/// [`reserve`], and no host code may be reading or writing it.
pub(super) unsafe fn decommit(ptr: NonNull<u8>, len: usize) -> io::Result<()> {
    // SAFETY: the caller guarantees the range lies inside a region this crate reserved.
    // Decommitting pages that are not committed is allowed and does nothing.
    let ok = unsafe { VirtualFree(ptr.as_ptr().cast(), len, MEM_DECOMMIT) };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// # Safety
///
/// `ptr` must be the base of a region returned by [`reserve`] that has not been released, and
/// no pointer into it may be used afterwards.
pub(super) unsafe fn release(ptr: NonNull<u8>, _len: usize) {
    // SAFETY: the caller guarantees this is the base of a whole live region owned by this
    // crate. `MEM_RELEASE` requires a size of zero.
    let ok = unsafe { VirtualFree(ptr.as_ptr().cast(), 0, MEM_RELEASE) };
    debug_assert_ne!(ok, 0, "VirtualFree(MEM_RELEASE) of an owned reservation failed");
}

#[derive(Debug)]
pub(super) struct SharedHandle;

fn shm_unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "shared memory objects are supported on Linux and macOS only",
    )
}

pub(super) fn create_shm() -> io::Result<SharedHandle> {
    Err(shm_unsupported())
}

pub(super) fn adopt_file(_file: std::fs::File) -> io::Result<SharedHandle> {
    Err(shm_unsupported())
}

pub(super) fn grow_shm(_handle: &SharedHandle, _len: usize) -> io::Result<()> {
    Err(shm_unsupported())
}

pub(super) fn read_shm(_handle: &SharedHandle, _offset: usize, _dst: &mut [u8]) -> io::Result<()> {
    Err(shm_unsupported())
}

pub(super) fn write_shm(_handle: &SharedHandle, _offset: usize, _src: &[u8]) -> io::Result<()> {
    Err(shm_unsupported())
}

/// # Safety
///
/// Same preconditions as the Unix backend; always fails with `Unsupported` on Windows.
pub(super) unsafe fn map_shared(
    _ptr: NonNull<u8>,
    _len: usize,
    _handle: &SharedHandle,
    _file_offset: usize,
    _access: Access,
) -> io::Result<()> {
    Err(shm_unsupported())
}

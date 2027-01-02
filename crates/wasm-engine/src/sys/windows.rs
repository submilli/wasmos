//! Virtual memory on Windows.

use std::io;
use std::ptr::NonNull;

use windows_sys::Win32::System::Memory::{
    VirtualAlloc, VirtualFree, VirtualProtect, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE,
    PAGE_EXECUTE_READ, PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE,
};
use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};

pub(super) fn page_size() -> usize {
    // SAFETY: `SYSTEM_INFO` is plain data for which all-zero is a valid value.
    let mut info: SYSTEM_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: `info` is a valid place for the one structure the call writes.
    unsafe { GetSystemInfo(&mut info) };
    usize::try_from(info.dwPageSize).ok().filter(|size| size.is_power_of_two()).unwrap_or(4096)
}

pub(super) fn reserve(len: usize) -> io::Result<NonNull<u8>> {
    // SAFETY: reserving address space at an address the system picks aliases nothing.
    let base = unsafe { VirtualAlloc(std::ptr::null(), len, MEM_RESERVE, PAGE_NOACCESS) };
    NonNull::new(base.cast::<u8>()).ok_or_else(io::Error::last_os_error)
}

/// Reserves `len` bytes that can be read and written, and read as zero.
pub(super) fn map_accessible(len: usize) -> io::Result<NonNull<u8>> {
    // SAFETY: reserving and committing at an address the system picks aliases nothing.
    let base = unsafe { VirtualAlloc(std::ptr::null(), len, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) };
    NonNull::new(base.cast::<u8>()).ok_or_else(io::Error::last_os_error)
}

pub(super) fn commit(start: NonNull<u8>, len: usize) -> io::Result<()> {
    // SAFETY: the caller checked that the range lies inside a reservation this module made.
    let base = unsafe { VirtualAlloc(start.as_ptr().cast(), len, MEM_COMMIT, PAGE_READWRITE) };
    if base.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(super) fn protect_executable(base: NonNull<u8>, len: usize) -> io::Result<()> {
    let mut old = 0u32;
    // SAFETY: the range is a whole reservation of this module's, committed, and its owner
    // writes it no more; `old` is a valid place for the previous protection.
    let ok = unsafe { VirtualProtect(base.as_ptr().cast(), len, PAGE_EXECUTE_READ, &mut old) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Makes pages that hold nothing readable, or inaccessible.
pub(super) fn protect_page(base: NonNull<u8>, len: usize, readable: bool) -> io::Result<()> {
    let access = if readable { PAGE_READONLY } else { PAGE_NOACCESS };
    // SAFETY: the range is a whole reservation of this module's that nothing is stored in.
    // Committing it again is allowed and gives it this protection.
    let base = unsafe { VirtualAlloc(base.as_ptr().cast(), len, MEM_COMMIT, access) };
    if base.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Files are not mapped on Windows yet: the caller reads the file.
pub(super) fn map_file(_file: &std::fs::File, _offset: u64, _len: usize) -> io::Result<Option<NonNull<u8>>> {
    Ok(None)
}

pub(super) fn release(base: NonNull<u8>, _len: usize) {
    // SAFETY: `base` is the start of a reservation made by `reserve`, released once, by its
    // owner's destructor. A failure leaves it reserved, which is a leak and nothing worse.
    let _ = unsafe { VirtualFree(base.as_ptr().cast(), 0, MEM_RELEASE) };
}

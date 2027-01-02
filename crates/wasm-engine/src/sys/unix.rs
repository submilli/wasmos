//! Virtual memory on Linux and macOS.

use std::io;
use std::ptr::NonNull;

pub(super) fn page_size() -> usize {
    // SAFETY: `sysconf` reads a constant of the system and touches no memory of ours.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(size).ok().filter(|size| size.is_power_of_two()).unwrap_or(4096)
}

pub(super) fn reserve(len: usize) -> io::Result<NonNull<u8>> {
    let flags = libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_NORESERVE;
    // SAFETY: an anonymous mapping at an address the system picks aliases nothing.
    let base = unsafe { libc::mmap(std::ptr::null_mut(), len, libc::PROT_NONE, flags, -1, 0) };
    if base == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    NonNull::new(base.cast::<u8>()).ok_or_else(|| io::Error::other("mmap returned null"))
}

/// Maps `len` bytes that can be read and written, and read as zero.
pub(super) fn map_accessible(len: usize) -> io::Result<NonNull<u8>> {
    let flags = libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_NORESERVE;
    let access = libc::PROT_READ | libc::PROT_WRITE;
    // SAFETY: an anonymous mapping at an address the system picks aliases nothing.
    let base = unsafe { libc::mmap(std::ptr::null_mut(), len, access, flags, -1, 0) };
    if base == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    NonNull::new(base.cast::<u8>()).ok_or_else(|| io::Error::other("mmap returned null"))
}

pub(super) fn commit(start: NonNull<u8>, len: usize) -> io::Result<()> {
    let access = libc::PROT_READ | libc::PROT_WRITE;
    // SAFETY: the caller checked that the range lies inside a mapping this module made;
    // giving access to pages takes nothing from anyone.
    let result = unsafe { libc::mprotect(start.as_ptr().cast(), len, access) };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(super) fn protect_executable(base: NonNull<u8>, len: usize) -> io::Result<()> {
    let access = libc::PROT_READ | libc::PROT_EXEC;
    // SAFETY: the range is a whole mapping of this module's, and its owner writes it no
    // more (`Mapping::make_executable` set its accessible length to zero first).
    let result = unsafe { libc::mprotect(base.as_ptr().cast(), len, access) };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Makes pages that hold nothing readable, or inaccessible.
pub(super) fn protect_page(base: NonNull<u8>, len: usize, readable: bool) -> io::Result<()> {
    let access = if readable { libc::PROT_READ } else { libc::PROT_NONE };
    // SAFETY: the range is a whole mapping of this module's that nothing is stored in;
    // whether it can be read decides only whether a read of it faults.
    let result = unsafe { libc::mprotect(base.as_ptr().cast(), len, access) };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Maps `len` bytes of a file from `offset`, copy-on-write.
pub(super) fn map_file(file: &std::fs::File, offset: u64, len: usize) -> io::Result<Option<NonNull<u8>>> {
    use std::os::fd::AsRawFd;
    let offset = libc::off_t::try_from(offset)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "offset"))?;
    let access = libc::PROT_READ | libc::PROT_WRITE;
    // SAFETY: a private mapping at an address the system picks aliases nothing, and a
    // write to it never reaches the file. The descriptor is open for the call.
    let base = unsafe {
        libc::mmap(std::ptr::null_mut(), len, access, libc::MAP_PRIVATE, file.as_raw_fd(), offset)
    };
    if base == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    NonNull::new(base.cast::<u8>()).map(Some).ok_or_else(|| io::Error::other("mmap returned null"))
}

pub(super) fn release(base: NonNull<u8>, len: usize) {
    // SAFETY: the range is a whole mapping made by `reserve`, released once, by its owner's
    // destructor. A failure leaves the range mapped, which is a leak and nothing worse.
    let _ = unsafe { libc::munmap(base.as_ptr().cast(), len) };
}

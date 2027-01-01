//! Unix backend: `mmap`, `mprotect`, `munmap`, and shared-object descriptors (`memfd_create` on
//! Linux, an unlinked file in a private directory on macOS; `docs/arch.md` §11.6).
//!
//! A reservation is one private anonymous `PROT_NONE` mapping. Private anonymous pages are
//! zero-filled on first touch, so committing is only a protection change. Decommitting maps
//! fresh `PROT_NONE` pages over the range with `MAP_FIXED`, which atomically drops the old
//! content and the access on every Unix (`madvise(MADV_DONTNEED)` does not zero on macOS).

use std::fs::File;
use std::io;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::os::fd::FromRawFd;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::FileExt;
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

/// Parses a KiB field (such as `VmRSS:`, `RssAnon:`, `RssFile:`, `RssShmem:`) from Linux
/// `/proc/self/status` into bytes.
#[cfg(any(test, target_os = "linux"))]
pub(super) fn parse_proc_status_kib(text: &str, key: &str) -> Option<u64> {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(key) {
            let kib: u64 = rest.split_whitespace().next()?.parse().ok()?;
            return kib.checked_mul(1024);
        }
    }
    None
}

/// Parses `VmRSS:` (reported in KiB) from Linux `/proc/self/status`.
#[cfg(any(test, target_os = "linux"))]
pub(super) fn parse_proc_status_rss(text: &str) -> Option<u64> {
    parse_proc_status_kib(text, "VmRSS:")
}

/// Parses `VmRSS`, `RssAnon`, `RssFile`, and `RssShmem` from Linux `/proc/self/status`.
#[cfg(any(test, target_os = "linux"))]
pub(super) fn parse_proc_status_memory(text: &str) -> Option<crate::HostMemoryStats> {
    let rss_bytes = parse_proc_status_kib(text, "VmRSS:")?;
    let private_bytes = parse_proc_status_kib(text, "RssAnon:");
    let shared_bytes = match (
        parse_proc_status_kib(text, "RssFile:"),
        parse_proc_status_kib(text, "RssShmem:"),
    ) {
        (Some(file), Some(shmem)) => Some(file.saturating_add(shmem)),
        (Some(file), None) => Some(file),
        (None, Some(shmem)) => Some(shmem),
        (None, None) => None,
    };
    Some(crate::HostMemoryStats {
        rss_bytes,
        private_bytes,
        shared_bytes,
    })
}

#[cfg(target_os = "linux")]
pub(super) fn rss_bytes() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/self/status").ok()?;
    parse_proc_status_rss(&text)
}

#[cfg(target_os = "linux")]
pub(super) fn memory_stats() -> Option<crate::HostMemoryStats> {
    let text = std::fs::read_to_string("/proc/self/status").ok()?;
    parse_proc_status_memory(&text)
}

#[cfg(target_os = "macos")]
pub(super) fn rss_bytes() -> Option<u64> {
    // SAFETY: `getpid` has no preconditions.
    let pid = unsafe { libc::getpid() };
    // SAFETY: `proc_taskinfo` is a plain C struct of integer counters; all-zero is valid.
    let mut info: libc::proc_taskinfo = unsafe { std::mem::zeroed() };
    let size = libc::c_int::try_from(std::mem::size_of::<libc::proc_taskinfo>()).ok()?;
    let out = ptr::from_mut(&mut info).cast::<libc::c_void>();
    // SAFETY: `out` points to `size` writable bytes of `proc_taskinfo` for `PROC_PIDTASKINFO`.
    let got = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDTASKINFO, 0, out, size) };
    (got == size).then_some(info.pti_resident_size)
}

#[cfg(target_os = "macos")]
pub(super) fn memory_stats() -> Option<crate::HostMemoryStats> {
    let rss_bytes = rss_bytes()?;
    // SAFETY: `getpid` has no preconditions.
    let pid = unsafe { libc::getpid() };
    // SAFETY: `rusage_info_v2` is a plain C struct of integer counters; all-zero is valid.
    let mut rinfo: libc::rusage_info_v2 = unsafe { std::mem::zeroed() };
    let out = ptr::from_mut(&mut rinfo).cast::<libc::rusage_info_t>();
    // SAFETY: `out` points to writable `rusage_info_v2` storage matching `RUSAGE_INFO_V2`.
    let rc = unsafe { libc::proc_pid_rusage(pid, libc::RUSAGE_INFO_V2, out) };
    if rc == 0 {
        let footprint = rinfo.ri_phys_footprint;
        Some(crate::HostMemoryStats {
            rss_bytes,
            private_bytes: Some(footprint),
            shared_bytes: Some(rss_bytes.saturating_sub(footprint)),
        })
    } else {
        Some(crate::HostMemoryStats {
            rss_bytes,
            private_bytes: None,
            shared_bytes: None,
        })
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(super) fn rss_bytes() -> Option<u64> {
    None
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(super) fn memory_stats() -> Option<crate::HostMemoryStats> {
    None
}

fn timeval_to_ns(tv: libc::timeval) -> u64 {
    let secs = u64::try_from(tv.tv_sec).unwrap_or(0);
    let usecs = u64::try_from(tv.tv_usec).unwrap_or(0);
    secs.saturating_mul(1_000_000_000)
        .saturating_add(usecs.saturating_mul(1_000))
}

pub(super) fn cpu_time() -> Option<crate::HostCpuTime> {
    // SAFETY: `libc::rusage` is a plain C struct of integer fields; all-zero is valid.
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: `usage` is valid writable storage for `getrusage(RUSAGE_SELF)`.
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, ptr::from_mut(&mut usage)) };
    if rc != 0 {
        return None;
    }
    Some(crate::HostCpuTime {
        user_ns: timeval_to_ns(usage.ru_utime),
        system_ns: timeval_to_ns(usage.ru_stime),
    })
}

/// The host's physical memory in bytes: its pages times the page size.
pub(super) fn physical_memory() -> Option<u64> {
    // SAFETY: `sysconf` has no preconditions.
    let pages = unsafe { libc::sysconf(libc::_SC_PHYS_PAGES) };
    let pages = u64::try_from(pages).ok().filter(|&n| n > 0)?;
    pages.checked_mul(u64::try_from(page_size()).ok()?)
}

/// Finite `RLIMIT_AS` soft limit for this process, or `None` if unlimited or unavailable.
pub(super) fn address_space_rlimit() -> Option<u64> {
    // SAFETY: `libc::rlimit` is a plain C struct of integer fields; all-zero is valid.
    let mut rl: libc::rlimit = unsafe { std::mem::zeroed() };
    // SAFETY: `rl` is valid writable storage for `getrlimit(RLIMIT_AS)`.
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_AS, ptr::from_mut(&mut rl)) };
    if rc != 0 || rl.rlim_cur == libc::RLIM_INFINITY {
        return None;
    }
    #[allow(clippy::useless_conversion)]
    u64::try_from(rl.rlim_cur).ok().filter(|&limit| limit > 0)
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
/// [`reserve`], and no host code may be reading or writing it.
unsafe fn map_anon_fixed(ptr: NonNull<u8>, len: usize, access: Access) -> io::Result<()> {
    let addr = ptr.as_ptr().cast::<libc::c_void>();
    // SAFETY: the caller guarantees the range lies inside a mapping this crate owns, so
    // `MAP_FIXED` replaces only this crate's own pages.
    let got = unsafe {
        libc::mmap(addr, len, prot(access), RESERVE_FLAGS | libc::MAP_FIXED, -1, 0)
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
/// `[ptr, ptr + len)` must be a host-page-aligned range inside a live region returned by
/// [`reserve`], and its pages must not be committed.
pub(super) unsafe fn commit(ptr: NonNull<u8>, len: usize, access: Access) -> io::Result<()> {
    // On macOS, `mprotect(RW)` across a multi-megabyte range inside a populated 32 MiB L2 page
    // table walks every PTE in `pmap_protect` (~3 us for an 8 MiB stack), whereas
    // `mmap(MAP_FIXED, prot)` enters fresh anonymous pages without scanning PTEs (~0.35 us).
    // Splitting the top 64 KiB into its own VM entry also keeps downward-growing thread stacks
    // from attaching a VM object to the untouched lower megabytes, cutting subsequent `decommit`
    // from ~5.8 us to ~2.5 us.
    #[cfg(target_os = "macos")]
    {
        const SPLIT_THRESHOLD: usize = 1 << 20;
        const SPLIT_TAIL: usize = 65_536;
        let tail = SPLIT_TAIL.max(page_size());
        if len >= SPLIT_THRESHOLD && len > tail {
            let head_len = len.saturating_sub(tail);
            // SAFETY: `head_len < len` and `[ptr, ptr + len)` lies inside one owned reservation.
            let tail_ptr = unsafe { ptr.add(head_len) };
            // SAFETY: `[ptr, ptr + head_len)` is a host-page-aligned sub-range of the input.
            unsafe { map_anon_fixed(ptr, head_len, access)? };
            // SAFETY: `[tail_ptr, tail_ptr + tail)` is the remaining host-page-aligned sub-range.
            return unsafe { map_anon_fixed(tail_ptr, tail, access) };
        }
    }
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
    // Paired with the macOS split in `commit`: replacing the top 64 KiB first removes the
    // resident pages of a downward-growing stack before replacing the untouched lower range.
    #[cfg(target_os = "macos")]
    {
        const SPLIT_THRESHOLD: usize = 1 << 20;
        const SPLIT_TAIL: usize = 65_536;
        let tail = SPLIT_TAIL.max(page_size());
        if len >= SPLIT_THRESHOLD && len > tail {
            let head_len = len.saturating_sub(tail);
            // SAFETY: `head_len < len` and `[ptr, ptr + len)` lies inside one owned reservation.
            let tail_ptr = unsafe { ptr.add(head_len) };
            // SAFETY: `[tail_ptr, tail_ptr + tail)` is a host-page-aligned sub-range of the input.
            unsafe { map_anon_fixed(tail_ptr, tail, Access::None)? };
            // SAFETY: `[ptr, ptr + head_len)` is the remaining host-page-aligned sub-range.
            return unsafe { map_anon_fixed(ptr, head_len, Access::None) };
        }
    }
    // SAFETY: forwarded from the caller.
    unsafe { map_anon_fixed(ptr, len, Access::None) }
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

/// Platform descriptor backing a [`super::SharedFile`].
#[derive(Debug)]
pub(super) struct SharedHandle(File);

#[cfg(any(test, not(any(target_os = "linux", target_os = "android"))))]
pub(super) fn create_unlinked_shm_file_in(base: &std::path::Path) -> io::Result<OwnedFd> {
    use std::fs::{self, DirBuilder, OpenOptions, Permissions};
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);
    let pid = std::process::id();
    let mut attempt = 0_u32;
    let dir_path = loop {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = base.join(format!(".wasmos-shm-{pid}-{seq}"));
        match DirBuilder::new().mode(0o700).create(&candidate) {
            Ok(()) => break candidate,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && attempt < 256 => {
                attempt = attempt.saturating_add(1);
            }
            Err(e) => return Err(e),
        }
    };
    // Ensure owner `rwx` even under a restrictive process umask; group/other bits were already
    // masked off atomically by `mkdir(..., 0o700)`.
    if let Err(e) = fs::set_permissions(&dir_path, Permissions::from_mode(0o700)) {
        let _ = fs::remove_dir(&dir_path);
        return Err(e);
    }
    let file_path = dir_path.join("obj");
    let opened = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&file_path);
    let file = match opened {
        Ok(f) => f,
        Err(e) => {
            let _ = fs::remove_file(&file_path);
            let _ = fs::remove_dir(&dir_path);
            return Err(e);
        }
    };
    if let Err(e) = fs::remove_file(&file_path) {
        drop(file);
        let _ = fs::remove_dir(&dir_path);
        return Err(e);
    }
    fs::remove_dir(&dir_path)?;
    Ok(OwnedFd::from(file))
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn create_unlinked_shm_file() -> io::Result<OwnedFd> {
    let primary = std::env::temp_dir();
    match create_unlinked_shm_file_in(&primary) {
        Ok(fd) => Ok(fd),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem
            ) && primary != std::path::Path::new("/tmp") =>
        {
            create_unlinked_shm_file_in(std::path::Path::new("/tmp"))
        }
        Err(e) => Err(e),
    }
}

pub(super) fn create_shm() -> io::Result<SharedHandle> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let name = c"wasmos-shm";
        // SAFETY: `name` is a valid NUL-terminated C string; `memfd_create` reads only `name` and
        // returns a fresh descriptor or `-1`.
        let raw = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw >= 0` is a freshly created descriptor owned solely by this caller.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        Ok(SharedHandle(File::from(fd)))
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        create_unlinked_shm_file().map(|fd| SharedHandle(File::from(fd)))
    }
}

/// A host file opened by the caller, as the backing of a shared object.
#[allow(clippy::unnecessary_wraps)]
pub(super) fn adopt_file(file: File) -> io::Result<SharedHandle> {
    Ok(SharedHandle(file))
}

pub(super) fn grow_shm(handle: &SharedHandle, len: usize) -> io::Result<()> {
    let off = libc::off_t::try_from(len).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "shared object size overflows off_t")
    })?;
    let raw = handle.0.as_raw_fd();
    loop {
        // SAFETY: `raw` is a valid open descriptor owned by `handle`; `ftruncate` only changes
        // the backing object's size.
        let rc = unsafe { libc::ftruncate(raw, off) };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

/// # Safety
///
/// `[ptr, ptr + len)` must be a non-empty, host-page-aligned range inside a live region returned
/// by [`reserve`], no host code may be reading or writing `[ptr, ptr + len)`, and `file_offset`
/// must be host-page-aligned with `file_offset + len` at most the backing length of `handle`.
pub(super) unsafe fn map_shared(
    ptr: NonNull<u8>,
    len: usize,
    handle: &SharedHandle,
    file_offset: usize,
    access: Access,
) -> io::Result<()> {
    let off = libc::off_t::try_from(file_offset).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "shared object offset overflows off_t")
    })?;
    let addr = ptr.as_ptr().cast::<libc::c_void>();
    let flags = libc::MAP_SHARED | libc::MAP_FIXED;
    let raw = handle.0.as_raw_fd();
    // SAFETY: the caller guarantees `[addr, addr + len)` lies inside a reservation owned by this
    // crate with no concurrent host access, and `handle` backs at least `off + len` bytes and
    // never shrinks, so `MAP_FIXED` replaces only this crate's own pages.
    let got = unsafe { libc::mmap(addr, len, prot(access), flags, raw, off) };
    if got == libc::MAP_FAILED {
        Err(io::Error::last_os_error())
    } else if got == addr {
        Ok(())
    } else {
        Err(io::Error::other("mmap(MAP_SHARED | MAP_FIXED) returned a different address"))
    }
}

pub(super) fn read_shm(handle: &SharedHandle, offset: usize, dst: &mut [u8]) -> io::Result<()> {
    let off = u64::try_from(offset).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "shared object offset overflows u64")
    })?;
    handle.0.read_exact_at(dst, off)
}

pub(super) fn write_shm(handle: &SharedHandle, offset: usize, src: &[u8]) -> io::Result<()> {
    let off = u64::try_from(offset).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "shared object offset overflows u64")
    })?;
    handle.0.write_all_at(src, off)
}

#[cfg(test)]
pub(crate) fn raw_shm_fd(handle: &SharedHandle) -> libc::c_int {
    handle.0.as_raw_fd()
}

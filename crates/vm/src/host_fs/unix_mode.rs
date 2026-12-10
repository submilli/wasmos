//! Permission bits on a Unix host: setting them exactly whatever the host's umask, never
//! through a symbolic link, and opening what the host user owns when its own mode refuses
//! the host user, which it would not refuse the guest (root).
//!
//! A guest that is root reads and writes a file whatever its mode, as root in a Linux
//! container reads a bind-mounted file its user namespace owns: `git` creates an object
//! `0444` and a later process opens it to write. An open the host refuses with `EACCES` is
//! retried once with the missing owner bits added for the open, then the mode is put back;
//! the descriptor that open gives stays good for as long as the guest holds it. The host
//! refuses the `chmod` for a file the host user does not own, and the original `EACCES`
//! stands. One lock orders these windows so two of them never restore each other's temporary
//! mode, and a guest `chmod` waits for them.

#![forbid(unsafe_code)]

use std::os::fd::{AsFd, BorrowedFd};
use std::sync::{Mutex, MutexGuard, PoisonError};

use rustix::fs::{AtFlags, FileType, Mode};
use rustix::io::Errno as HostErrno;
use wasmos_abi::Errno;

use super::unix::{errno, perm_bits};

static OVERRIDE: Mutex<()> = Mutex::new(());

fn order() -> MutexGuard<'static, ()> {
    OVERRIDE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `bits` as the host's `mode_t`, which is not the same width everywhere.
fn narrow<T: TryFrom<u32> + Default>(bits: u32) -> T {
    T::try_from(bits).unwrap_or_default()
}

pub(super) fn mode_of(bits: u32) -> Mode {
    Mode::from_bits_truncate(narrow(bits & 0o7777))
}

/// `chmod`'s errors: `EPERM` (not the owner) stays `EPERM`.
fn chmod_errno(err: HostErrno) -> Errno {
    if err == HostErrno::PERM { Errno::Eperm } else { errno(err) }
}

/// The path of an open descriptor in `/proc`, for the calls Linux has no descriptor form of.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn proc_fd(fd: BorrowedFd<'_>) -> String {
    use std::os::fd::AsRawFd;
    format!("/proc/self/fd/{}", fd.as_raw_fd())
}

fn fchmod(fd: BorrowedFd<'_>, bits: u32) -> Result<(), HostErrno> {
    match rustix::fs::fchmod(fd, mode_of(bits)) {
        // A descriptor opened only to search (`O_PATH`) is not one `fchmod` takes.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        Err(HostErrno::BADF) => rustix::fs::chmod(proc_fd(fd), mode_of(bits)),
        other => other,
    }
}

/// `chmod` of `name` in `dir`, which is not followed if it is a symbolic link
/// (`EOPNOTSUPP`, as Linux answers `fchmodat(AT_SYMLINK_NOFOLLOW)` for one).
#[cfg(any(target_os = "linux", target_os = "android"))]
fn chmod_at(dir: BorrowedFd<'_>, name: &str, bits: u32) -> Result<(), HostErrno> {
    use rustix::fs::OFlags;
    // Linux has no `chmod` that refuses a symbolic link, so the entry is opened without
    // following it and the descriptor is what is changed.
    let flags = OFlags::PATH.union(OFlags::NOFOLLOW).union(OFlags::CLOEXEC);
    let fd = rustix::fs::openat(dir, name, flags, Mode::empty())?;
    if FileType::from_raw_mode(rustix::fs::fstat(&fd)?.st_mode) == FileType::Symlink {
        return Err(HostErrno::OPNOTSUPP);
    }
    match rustix::fs::chmod(proc_fd(fd.as_fd()), mode_of(bits)) {
        // No `/proc` in this host process's namespace: by name, right after the check.
        Err(HostErrno::NOENT) => rustix::fs::chmodat(dir, name, mode_of(bits), AtFlags::empty()),
        other => other,
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn chmod_at(dir: BorrowedFd<'_>, name: &str, bits: u32) -> Result<(), HostErrno> {
    let st = rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
    if FileType::from_raw_mode(st.st_mode) == FileType::Symlink {
        return Err(HostErrno::OPNOTSUPP);
    }
    rustix::fs::chmodat(dir, name, mode_of(bits), AtFlags::SYMLINK_NOFOLLOW)
}

/// Sets the mode of an open file or directory. Waits for any [`overriding`] window, so a
/// guest `chmod` is never undone by the mode such a window puts back.
pub(super) fn set_mode_fd(fd: impl AsFd, bits: u32) -> Result<(), Errno> {
    let _order = order();
    fchmod(fd.as_fd(), bits).map_err(chmod_errno)
}

/// Sets the mode of `name` in `dir`; see [`set_mode_fd`].
pub(super) fn set_mode_at(dir: BorrowedFd<'_>, name: &str, bits: u32) -> Result<(), Errno> {
    let _order = order();
    chmod_at(dir, name, bits).map_err(|e| {
        if e == HostErrno::OPNOTSUPP { Errno::Eopnotsupp } else { chmod_errno(e) }
    })
}

/// Runs `op`, which opens `name` in `dir`. If the host refuses it (`EACCES`) and the entry is
/// a file or directory whose mode lacks the owner bits `need`, runs it again with them added.
pub(super) fn overriding<T>(
    dir: BorrowedFd<'_>,
    name: &str,
    need: u32,
    op: impl Fn() -> Result<T, HostErrno>,
) -> Result<T, HostErrno> {
    let refused = match op() {
        Err(HostErrno::ACCESS) => HostErrno::ACCESS,
        other => return other,
    };
    let _order = order();
    let Ok(st) = rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) else {
        return Err(refused);
    };
    let kind = FileType::from_raw_mode(st.st_mode);
    if kind != FileType::RegularFile && kind != FileType::Directory {
        return Err(refused);
    }
    let bits = perm_bits(&st);
    if bits & need == need {
        // Another window had its mode changed when the open was refused.
        return op();
    }
    if chmod_at(dir, name, bits | need).is_err() {
        return Err(refused);
    }
    let out = op();
    let _ = chmod_at(dir, name, bits);
    out
}

/// [`overriding`] for an operation on the open directory `fd` itself (listing it).
pub(super) fn overriding_fd<T>(
    fd: BorrowedFd<'_>,
    need: u32,
    op: impl Fn() -> Result<T, HostErrno>,
) -> Result<T, HostErrno> {
    let refused = match op() {
        Err(HostErrno::ACCESS) => HostErrno::ACCESS,
        other => return other,
    };
    let _order = order();
    let Ok(st) = rustix::fs::fstat(fd) else {
        return Err(refused);
    };
    let bits = perm_bits(&st);
    if bits & need == need {
        return op();
    }
    if fchmod(fd, bits | need).is_err() {
        return Err(refused);
    }
    let out = op();
    let _ = fchmod(fd, bits);
    out
}

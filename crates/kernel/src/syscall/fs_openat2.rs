//! `openat2`: `openat` with a size-versioned `struct open_how` and the `RESOLVE_*` flags, which
//! the path walker enforces (`vfs/resolve_scope.rs`).

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    FASYNC, O_ACCMODE, O_APPEND, O_CLOEXEC, O_CREAT, O_DIRECT, O_DIRECTORY, O_DSYNC, O_EXCL,
    O_LARGEFILE, O_NOATIME, O_NOCTTY, O_NOFOLLOW, O_NONBLOCK, O_PATH, O_RDONLY, O_SYNC, O_TMPFILE,
    O_TRUNC, OPEN_HOW_SIZE_VER0, RESOLVE_BENEATH, RESOLVE_CACHED, RESOLVE_IN_ROOT,
    RESOLVE_NO_MAGICLINKS, RESOLVE_NO_SYMLINKS, RESOLVE_NO_XDEV,
};

use super::open::open_resolve;
use crate::syscall::seam::{SyscallCtx, SyscallOutcome};

/// The open flags Linux accepts (`VALID_OPEN_FLAGS`); `openat2` refuses any other bit.
const VALID_OPEN_FLAGS: i32 = O_ACCMODE | O_CREAT | O_EXCL | O_NOCTTY | O_TRUNC | O_APPEND
    | O_NONBLOCK | O_DSYNC | FASYNC | O_DIRECT | O_LARGEFILE | O_DIRECTORY | O_NOFOLLOW
    | O_NOATIME | O_CLOEXEC | O_PATH | O_TMPFILE | O_SYNC;
/// The flags an `O_PATH` open may also carry.
const O_PATH_FLAGS: i32 = O_DIRECTORY | O_NOFOLLOW | O_PATH | O_CLOEXEC;
const VALID_RESOLVE_FLAGS: u64 = RESOLVE_NO_XDEV | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS
    | RESOLVE_BENEATH | RESOLVE_IN_ROOT | RESOLVE_CACHED;
/// The largest `struct open_how` read; Linux's limit is the page size.
const OPEN_HOW_MAX: u64 = 4096;

/// `struct open_how` as the caller sized it: smaller than the first version is `EINVAL`, a
/// larger one is accepted if every byte past the fields known here is zero (`E2BIG` if not).
fn read_open_how(ctx: &SyscallCtx<'_>, how_ptr: u64, size: u64) -> Result<[u64; 3], Errno> {
    if size < OPEN_HOW_SIZE_VER0 {
        return Err(Errno::Einval);
    }
    if size > OPEN_HOW_MAX {
        return Err(Errno::E2big);
    }
    let raw = ctx.mem.read_bytes(how_ptr, size)?;
    if raw.iter().skip(24).any(|&b| b != 0) {
        return Err(Errno::E2big);
    }
    let word = |at: usize| {
        let bytes = raw.get(at..at.saturating_add(8)).and_then(|b| <[u8; 8]>::try_from(b).ok());
        bytes.map(u64::from_le_bytes).ok_or(Errno::Efault)
    };
    Ok([word(0)?, word(8)?, word(16)?])
}

/// Linux's `build_open_flags` checks: the open flags and mode `openat2` passes to the open.
fn check_open_how(flags: u64, mode: u64, resolve: u64) -> Result<(i32, i32), Errno> {
    let flags = i32::try_from(flags).map_err(|_| Errno::Einval)?;
    if flags & !VALID_OPEN_FLAGS != 0 || resolve & !VALID_RESOLVE_FLAGS != 0 {
        return Err(Errno::Einval);
    }
    let tmpfile = flags & O_TMPFILE == O_TMPFILE;
    if flags & O_CREAT != 0 || tmpfile {
        if mode & !0o7777 != 0 {
            return Err(Errno::Einval);
        }
    } else if mode != 0 {
        return Err(Errno::Einval);
    }
    if flags & O_TMPFILE & !O_DIRECTORY != 0 && !tmpfile {
        return Err(Errno::Einval);
    }
    if flags & O_PATH != 0 && flags & !O_PATH_FLAGS != 0 {
        return Err(Errno::Einval);
    }
    if flags & O_CREAT != 0 && flags & O_DIRECTORY != 0 {
        return Err(Errno::Einval);
    }
    if resolve & RESOLVE_BENEATH != 0 && resolve & RESOLVE_IN_ROOT != 0 {
        return Err(Errno::Einval);
    }
    if resolve & RESOLVE_CACHED != 0 {
        // No lookup here is known to be served without blocking; the caller retries without it.
        return Err(Errno::Eagain);
    }
    if tmpfile {
        return Err(Errno::Eopnotsupp);
    }
    let mode = i32::try_from(mode).map_err(|_| Errno::Einval)?;
    let flags = if flags & O_PATH != 0 { (flags & !O_ACCMODE) | O_RDONLY } else { flags };
    Ok((flags, mode))
}

pub fn sys_openat2(
    ctx: &mut SyscallCtx<'_>,
    dirfd: i32,
    path_ptr: u64,
    how_ptr: u64,
    size: u64,
) -> SyscallOutcome {
    let checked = read_open_how(ctx, how_ptr, size).and_then(|[flags, mode, resolve]| {
        // A value with bits above the low 32 is refused as it is.
        let flags = i32::try_from(flags).map_or(flags, |f| {
            u64::from(crate::syscall::riscv::open_flags_in(ctx, f).cast_unsigned())
        });
        check_open_how(flags, mode, resolve).map(|(f, m)| (f, m, resolve))
    });
    match checked {
        Ok((flags, mode, resolve)) => open_resolve(ctx, (dirfd, path_ptr, resolve), flags, mode),
        Err(e) => SyscallOutcome::err(e),
    }
}

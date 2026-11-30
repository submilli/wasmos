//! Positioned scatter-gather I/O syscalls (`preadv`, `pwritev`, `preadv2`, `pwritev2`).

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    O_ACCMODE, O_RDWR, O_WRONLY, POLLIN, POLLOUT, RWF_APPEND, RWF_DSYNC, RWF_HIPRI, RWF_NOWAIT,
    RWF_SYNC,
};
use wasmos_abi::wire::IoVec;

use super::{lookup_ofd, sys_readv, sys_writev};
use crate::fd::{FdOps, OpenFileKind};
use crate::syscall::seam::{SyscallCtx, SyscallOutcome};

const UIO_MAXIOV: i32 = 1024;
const CHUNK_CAP: usize = 1 << 20;
const RWF_SUPPORTED: i32 = RWF_HIPRI | RWF_DSYNC | RWF_SYNC | RWF_NOWAIT | RWF_APPEND;

fn read_iovecs(ctx: &mut SyscallCtx<'_>, iov_ptr: u64, iovcnt: i32) -> Result<Vec<IoVec>, Errno> {
    if !(0..=UIO_MAXIOV).contains(&iovcnt) {
        return Err(Errno::Einval);
    }
    let cnt = usize::try_from(iovcnt).unwrap_or(0);
    let stride = u64::try_from(IoVec::BYTES).unwrap_or(16);
    let mut iovs = Vec::with_capacity(cnt);
    let mut total: u64 = 0;
    let max_total = u64::try_from(i64::MAX).unwrap_or(u64::MAX);
    for idx in 0..cnt {
        let offset = u64::try_from(idx)
            .ok()
            .and_then(|i| i.checked_mul(stride))
            .ok_or(Errno::Efault)?;
        let addr = iov_ptr.checked_add(offset).ok_or(Errno::Efault)?;
        let iov = ctx.read_struct::<IoVec>(addr)?;
        total = total.checked_add(iov.iov_len).ok_or(Errno::Einval)?;
        if total > max_total {
            return Err(Errno::Einval);
        }
        iovs.push(iov);
    }
    Ok(iovs)
}

fn validate_flags(flags: i32) -> Result<(), Errno> {
    if (flags & !RWF_SUPPORTED) != 0 {
        return Err(Errno::Eopnotsupp);
    }
    Ok(())
}

fn positioned_preadv(
    ctx: &mut SyscallCtx<'_>,
    fd: i32,
    iov_ptr: u64,
    iovcnt: i32,
    offset: u64,
) -> Result<i64, Errno> {
    let iovs = read_iovecs(ctx, iov_ptr, iovcnt)?;
    let (_, kind, status_flags) = lookup_ofd(ctx.kernel, fd)?;
    if (status_flags & O_ACCMODE) == O_WRONLY {
        return Err(Errno::Ebadf);
    }
    let OpenFileKind::VfsFile { path, .. } = kind else {
        return Err(Errno::Espipe);
    };
    let view = ctx.kernel.build_proc_view();
    if iovs.is_empty() {
        let _ = ctx.kernel.vfs.read_at(&path, offset, 0, &view)?;
        return Ok(0);
    }

    let mut cur_off = offset;
    let mut total: usize = 0;
    for iov in iovs {
        if iov.iov_len == 0 {
            continue;
        }
        let mut remaining = usize::try_from(iov.iov_len).unwrap_or(usize::MAX);
        let mut dst = iov.iov_base;
        let mut hit_eof = false;
        while remaining > 0 {
            let avail = usize::try_from(
                ctx.kernel.budget.limit().saturating_sub(ctx.kernel.budget.used()),
            )
            .unwrap_or(usize::MAX)
            .max(1);
            let want = remaining.min(CHUNK_CAP).min(avail);
            let chunk = ctx.kernel.vfs.read_at(&path, cur_off, want, &view)?;
            if chunk.is_empty() {
                hit_eof = true;
                break;
            }
            ctx.mem.copy_out(dst, &chunk)?;
            let got = chunk.len();
            let got_u64 = u64::try_from(got).unwrap_or(0);
            cur_off = cur_off.checked_add(got_u64).ok_or(Errno::Eoverflow)?;
            dst = dst.checked_add(got_u64).ok_or(Errno::Efault)?;
            total = total.saturating_add(got);
            remaining = remaining.saturating_sub(got);
            if got < want {
                hit_eof = true;
                break;
            }
        }
        if hit_eof {
            break;
        }
    }
    Ok(i64::try_from(total).unwrap_or(0))
}

fn positioned_pwritev(
    ctx: &mut SyscallCtx<'_>,
    fd: i32,
    iov_ptr: u64,
    iovcnt: i32,
    offset: u64,
    append: bool,
    update_ofd_offset: bool,
) -> Result<i64, Errno> {
    let iovs = read_iovecs(ctx, iov_ptr, iovcnt)?;
    let (ofd_id, kind, status_flags) = lookup_ofd(ctx.kernel, fd)?;
    let acc = status_flags & O_ACCMODE;
    if acc != O_WRONLY && acc != O_RDWR {
        return Err(Errno::Ebadf);
    }
    let OpenFileKind::VfsFile { path, .. } = kind else {
        return Err(Errno::Espipe);
    };
    if iovs.is_empty() {
        let (_, end) = ctx.kernel.vfs.write_at(&path, offset, &[], append)?;
        if update_ofd_offset {
            if let Some(ofd) = ctx.kernel.open_files.get_mut(&ofd_id) {
                if let OpenFileKind::VfsFile { offset: cur, .. } = &mut ofd.kind {
                    *cur = end;
                }
            }
        }
        return Ok(0);
    }

    let mut cur_off = offset;
    let mut total: usize = 0;
    let mut last_end: Option<u64> = None;
    for iov in iovs {
        if iov.iov_len == 0 {
            continue;
        }
        let bytes = ctx.mem.read_bytes(iov.iov_base, iov.iov_len)?;
        let (written, next_end) = ctx.kernel.vfs.write_at(&path, cur_off, &bytes, append)?;
        let written_u64 = u64::try_from(written).unwrap_or(0);
        cur_off = if append {
            next_end
        } else {
            cur_off.checked_add(written_u64).ok_or(Errno::Eoverflow)?
        };
        last_end = Some(next_end);
        total = total.saturating_add(written);
    }
    if update_ofd_offset {
        if let Some(end) = last_end {
            if let Some(ofd) = ctx.kernel.open_files.get_mut(&ofd_id) {
                if let OpenFileKind::VfsFile { offset: cur, .. } = &mut ofd.kind {
                    *cur = end;
                }
            }
        }
    }
    Ok(i64::try_from(total).unwrap_or(0))
}

pub fn sys_preadv(
    ctx: &mut SyscallCtx<'_>,
    fd: i32,
    iov_ptr: u64,
    iovcnt: i32,
    pos_l: i64,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let offset = u64::try_from(pos_l).map_err(|_| Errno::Einval)?;
        positioned_preadv(ctx, fd, iov_ptr, iovcnt, offset)
    })();
    res.into()
}

pub fn sys_pwritev(
    ctx: &mut SyscallCtx<'_>,
    fd: i32,
    iov_ptr: u64,
    iovcnt: i32,
    pos_l: i64,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let offset = u64::try_from(pos_l).map_err(|_| Errno::Einval)?;
        positioned_pwritev(ctx, fd, iov_ptr, iovcnt, offset, false, false)
    })();
    res.into()
}

pub fn sys_preadv2(
    ctx: &mut SyscallCtx<'_>,
    fd: i32,
    iov_ptr: u64,
    iovcnt: i32,
    pos_l: i64,
    flags: i32,
) -> SyscallOutcome {
    if let Err(e) = validate_flags(flags) {
        return SyscallOutcome::err(e);
    }
    if pos_l == -1 {
        if (flags & RWF_NOWAIT) != 0 {
            let (_, kind, _) = match lookup_ofd(ctx.kernel, fd) {
                Ok(v) => v,
                Err(e) => return SyscallOutcome::err(e),
            };
            if !matches!(kind, OpenFileKind::VfsFile { .. })
                && (kind.poll_events(ctx.kernel) & POLLIN) == 0
            {
                return SyscallOutcome::err(Errno::Eagain);
            }
        }
        return sys_readv(ctx, fd, iov_ptr, iovcnt);
    }
    let res = (|| -> Result<i64, Errno> {
        let offset = u64::try_from(pos_l).map_err(|_| Errno::Einval)?;
        positioned_preadv(ctx, fd, iov_ptr, iovcnt, offset)
    })();
    res.into()
}

pub fn sys_pwritev2(
    ctx: &mut SyscallCtx<'_>,
    fd: i32,
    iov_ptr: u64,
    iovcnt: i32,
    pos_l: i64,
    flags: i32,
) -> SyscallOutcome {
    if let Err(e) = validate_flags(flags) {
        return SyscallOutcome::err(e);
    }
    let append = (flags & RWF_APPEND) != 0;
    if pos_l == -1 {
        let (_, kind, _) = match lookup_ofd(ctx.kernel, fd) {
            Ok(v) => v,
            Err(e) => return SyscallOutcome::err(e),
        };
        if append && matches!(kind, OpenFileKind::VfsFile { .. }) {
            return positioned_pwritev(ctx, fd, iov_ptr, iovcnt, 0, true, true).into();
        }
        if (flags & RWF_NOWAIT) != 0
            && !matches!(kind, OpenFileKind::VfsFile { .. })
            && (kind.poll_events(ctx.kernel) & POLLOUT) == 0
        {
            return SyscallOutcome::err(Errno::Eagain);
        }
        return sys_writev(ctx, fd, iov_ptr, iovcnt);
    }
    let res = (|| -> Result<i64, Errno> {
        let offset = u64::try_from(pos_l).map_err(|_| Errno::Einval)?;
        positioned_pwritev(ctx, fd, iov_ptr, iovcnt, offset, append, false)
    })();
    res.into()
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use wasmos_abi::linux::{O_RDONLY, O_RDWR, O_WRONLY, RWF_APPEND, RWF_NOWAIT};

    use super::*;
    use crate::fd::FdEntry;
    use crate::mem::{GuestMem, GuestMemExt};
    use crate::syscall::SyscallHarness;
    use crate::syscall::io::{sys_lseek, sys_pipe2};

    fn open_vfs_fd(h: &mut SyscallHarness, fd: i32, path: &str, flags: i32) {
        let ofd = h.kernel.alloc_ofd(
            OpenFileKind::VfsFile { path: path.to_string(), offset: 0, dir_index: 0 },
            flags,
        );
        if let Ok(p) = h.kernel.active_proc_mut() {
            p.fds.insert(fd, FdEntry { ofd_id: ofd, cloexec: false });
        }
    }

    #[test]
    fn preadv_pwritev_preserve_offset_and_handle_errors() {
        let mut h = SyscallHarness::new();
        assert_eq!(h.kernel.vfs.ensure_file("/pvec.bin", 0o644, true, false), Ok(()));
        open_vfs_fd(&mut h, 10, "/pvec.bin", O_RDWR);
        open_vfs_fd(&mut h, 11, "/pvec.bin", O_RDONLY);
        open_vfs_fd(&mut h, 12, "/pvec.bin", O_WRONLY);

        let a = h.alloc(16);
        let b = h.alloc(16);
        assert_eq!(h.mem.write_bytes(a, b"hello"), Ok(()));
        assert_eq!(h.mem.write_bytes(b, b"-wasmos"), Ok(()));
        let wiov = h.alloc(48);
        assert_eq!(h.mem.write_struct(wiov, &IoVec { iov_base: a, iov_len: 5 }), Ok(()));
        assert_eq!(h.mem.write_struct(wiov.saturating_add(16), &IoVec { iov_base: 0, iov_len: 0 }), Ok(()));
        assert_eq!(h.mem.write_struct(wiov.saturating_add(32), &IoVec { iov_base: b, iov_len: 7 }), Ok(()));

        assert_eq!(h.call(|c| sys_pwritev(c, 10, wiov, 3, 4)), SyscallOutcome::ok(12));
        // Cursor must stay at 0 after positioned pwritev.
        assert_eq!(h.call(|c| sys_lseek(c, 10, 0, 1)), SyscallOutcome::ok(0));

        let r1 = h.alloc(16);
        let r2 = h.alloc(16);
        let riov = h.alloc(32);
        assert_eq!(h.mem.write_struct(riov, &IoVec { iov_base: r1, iov_len: 5 }), Ok(()));
        assert_eq!(h.mem.write_struct(riov.saturating_add(16), &IoVec { iov_base: r2, iov_len: 10 }), Ok(()));
        assert_eq!(h.call(|c| sys_preadv(c, 10, riov, 2, 4)), SyscallOutcome::ok(12));
        assert_eq!(h.mem.read_bytes(r1, 5), Ok(b"hello".to_vec()));
        assert_eq!(h.mem.read_bytes(r2, 7), Ok(b"-wasmos".to_vec()));
        assert_eq!(h.call(|c| sys_lseek(c, 10, 0, 1)), SyscallOutcome::ok(0));

        // Access mode, negative offset, bad iovcnt, and non-seekable pipe errors.
        assert_eq!(h.call(|c| sys_pwritev(c, 11, wiov, 1, 0)), SyscallOutcome::err(Errno::Ebadf));
        assert_eq!(h.call(|c| sys_preadv(c, 12, riov, 1, 0)), SyscallOutcome::err(Errno::Ebadf));
        assert_eq!(h.call(|c| sys_preadv(c, 10, riov, 1, -1)), SyscallOutcome::err(Errno::Einval));
        assert_eq!(h.call(|c| sys_pwritev(c, 10, wiov, -1, 0)), SyscallOutcome::err(Errno::Einval));
        assert_eq!(h.call(|c| sys_preadv(c, 10, riov, 0, 0)), SyscallOutcome::ok(0));

        let pair = h.alloc(16);
        assert_eq!(h.call(|c| sys_pipe2(c, pair, 0)), SyscallOutcome::ok(0));
        let rfd = h.mem.read_i32(pair).unwrap_or(-1);
        assert_eq!(h.call(|c| sys_preadv(c, rfd, riov, 1, 0)), SyscallOutcome::err(Errno::Espipe));
    }

    #[test]
    fn preadv2_pwritev2_support_minus_one_offset_rwf_append_nowait_and_reject_unknown_flags() {
        let mut h = SyscallHarness::new();
        assert_eq!(h.kernel.vfs.ensure_file("/pvec2.bin", 0o644, true, false), Ok(()));
        open_vfs_fd(&mut h, 20, "/pvec2.bin", O_RDWR);

        let ab = h.alloc(16);
        let cd = h.alloc(16);
        let ef = h.alloc(16);
        assert_eq!(h.mem.write_bytes(ab, b"AB"), Ok(()));
        assert_eq!(h.mem.write_bytes(cd, b"CD"), Ok(()));
        assert_eq!(h.mem.write_bytes(ef, b"EF"), Ok(()));

        let iov1 = h.alloc(16);
        assert_eq!(h.mem.write_struct(iov1, &IoVec { iov_base: ab, iov_len: 2 }), Ok(()));
        // offset == -1 updates file offset.
        assert_eq!(h.call(|c| sys_pwritev2(c, 20, iov1, 1, -1, 0)), SyscallOutcome::ok(2));
        assert_eq!(h.call(|c| sys_lseek(c, 20, 0, 1)), SyscallOutcome::ok(2));

        // RWF_APPEND with explicit offset appends at EOF and leaves cursor at 2.
        let iov2 = h.alloc(16);
        assert_eq!(h.mem.write_struct(iov2, &IoVec { iov_base: cd, iov_len: 2 }), Ok(()));
        assert_eq!(h.call(|c| sys_pwritev2(c, 20, iov2, 1, 0, RWF_APPEND)), SyscallOutcome::ok(2));
        assert_eq!(h.call(|c| sys_lseek(c, 20, 0, 1)), SyscallOutcome::ok(2));

        // RWF_APPEND with offset == -1 appends at EOF and advances cursor to 6.
        let iov3 = h.alloc(16);
        assert_eq!(h.mem.write_struct(iov3, &IoVec { iov_base: ef, iov_len: 2 }), Ok(()));
        assert_eq!(h.call(|c| sys_pwritev2(c, 20, iov3, 1, -1, RWF_APPEND)), SyscallOutcome::ok(2));
        assert_eq!(h.call(|c| sys_lseek(c, 20, 0, 1)), SyscallOutcome::ok(6));

        // Seek back to 0 and read via preadv2(offset=-1).
        assert_eq!(h.call(|c| sys_lseek(c, 20, 0, 0)), SyscallOutcome::ok(0));
        let out = h.alloc(16);
        let riov = h.alloc(16);
        assert_eq!(h.mem.write_struct(riov, &IoVec { iov_base: out, iov_len: 6 }), Ok(()));
        assert_eq!(h.call(|c| sys_preadv2(c, 20, riov, 1, -1, 0)), SyscallOutcome::ok(6));
        assert_eq!(h.mem.read_bytes(out, 6), Ok(b"ABCDEF".to_vec()));
        assert_eq!(h.call(|c| sys_lseek(c, 20, 0, 1)), SyscallOutcome::ok(6));

        // Unknown flags -> EOPNOTSUPP; offset < -1 -> EINVAL.
        assert_eq!(h.call(|c| sys_preadv2(c, 20, riov, 1, 0, 0x1000)), SyscallOutcome::err(Errno::Eopnotsupp));
        assert_eq!(h.call(|c| sys_pwritev2(c, 20, iov1, 1, -2, 0)), SyscallOutcome::err(Errno::Einval));

        // Pipe with offset == -1 and RWF_NOWAIT -> EAGAIN when empty, succeeds after write.
        let pair = h.alloc(16);
        assert_eq!(h.call(|c| sys_pipe2(c, pair, 0)), SyscallOutcome::ok(0));
        let rfd = h.mem.read_i32(pair).unwrap_or(-1);
        let wfd = h.mem.read_i32(pair.saturating_add(4)).unwrap_or(-1);
        assert_eq!(h.call(|c| sys_preadv2(c, rfd, riov, 1, -1, RWF_NOWAIT)), SyscallOutcome::err(Errno::Eagain));
        assert_eq!(h.call(|c| sys_pwritev2(c, wfd, iov1, 1, -1, 0)), SyscallOutcome::ok(2));
        assert_eq!(h.call(|c| sys_preadv2(c, rfd, riov, 1, -1, RWF_NOWAIT)), SyscallOutcome::ok(2));
        assert_eq!(h.mem.read_bytes(out, 2), Ok(b"AB".to_vec()));
    }
}

//! Positioned (`pread64`, `pwrite64`) and scatter-gather (`readv`, `writev`) I/O syscalls.

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{O_ACCMODE, O_RDWR, O_WRONLY};
use wasmos_abi::wire::IoVec;

use super::{lookup_ofd, sys_read, write_single_step};
use crate::fd::OpenFileKind;
use crate::syscall::seam::{SyscallBlockState, SyscallCtx, SyscallOutcome};

pub fn sys_pread64(
    ctx: &mut SyscallCtx<'_>,
    fd: i32,
    buf: u64,
    count: u64,
    offset: u64,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let (_, kind, _) = lookup_ofd(ctx.kernel, fd)?;
        let OpenFileKind::VfsFile { path, .. } = kind else {
            return Err(Errno::Espipe);
        };
        let max_len = usize::try_from(count).unwrap_or(usize::MAX).min(1 << 20);
        let view = ctx.kernel.build_proc_view();
        let avail = usize::try_from(ctx.kernel.budget.limit().saturating_sub(ctx.kernel.budget.used()))
            .unwrap_or(usize::MAX)
            .max(1);
        let chunk = ctx.kernel.vfs.read_at(&path, offset, max_len.min(avail), &view)?;
        ctx.mem.copy_out(buf, &chunk)?;
        Ok(i64::try_from(chunk.len()).unwrap_or(0))
    })();
    res.into()
}

pub fn sys_pwrite64(
    ctx: &mut SyscallCtx<'_>,
    fd: i32,
    buf: u64,
    count: u64,
    offset: u64,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let (_, kind, status_flags) = lookup_ofd(ctx.kernel, fd)?;
        let acc = status_flags & O_ACCMODE;
        if acc != O_WRONLY && acc != O_RDWR {
            return Err(Errno::Ebadf);
        }
        let OpenFileKind::VfsFile { path, .. } = kind else {
            return Err(Errno::Espipe);
        };
        let bytes = ctx.mem.read_bytes(buf, count)?;
        let (written, _) = ctx.kernel.vfs.write_at(&path, offset, &bytes, false)?;
        Ok(i64::try_from(written).unwrap_or(0))
    })();
    res.into()
}

fn iov_transfer(
    ctx: &mut SyscallCtx<'_>,
    fd: i32,
    iov_ptr: u64,
    iovcnt: i32,
    is_write: bool,
) -> SyscallOutcome {
    if !(0..=1024).contains(&iovcnt) {
        return SyscallOutcome::err(Errno::Einval);
    }
    let cnt = usize::try_from(iovcnt).unwrap_or(0);
    let stride = u64::try_from(IoVec::BYTES).unwrap_or(16);
    let (mut idx, mut cur_off, mut total) = match ctx.block_state() {
        SyscallBlockState::IovTransfer { iov_idx, cur_off, total } => (iov_idx, cur_off, total),
        _ => (0, 0, 0),
    };

    while idx < cnt {
        let Some(entry_addr) = iov_ptr.checked_add(u64::try_from(idx).unwrap_or(0).saturating_mul(stride)) else {
            return SyscallOutcome::err(Errno::Efault);
        };
        let iov = match ctx.read_struct::<IoVec>(entry_addr) {
            Ok(v) => v,
            Err(e) => return SyscallOutcome::err(e),
        };
        if iov.iov_len == 0 {
            idx = idx.saturating_add(1);
            cur_off = 0;
            continue;
        }
        let (step, next_cur_off) = if is_write {
            write_single_step(ctx, fd, iov.iov_base, iov.iov_len, cur_off)
        } else {
            (sys_read(ctx, fd, iov.iov_base, iov.iov_len), 0)
        };
        match step {
            SyscallOutcome::Done(n) if n >= 0 => {
                let n_usize = usize::try_from(n).unwrap_or(0);
                let delta = n_usize.saturating_sub(cur_off);
                total = total.saturating_add(delta);
                if u64::try_from(n_usize).unwrap_or(0) < iov.iov_len {
                    break;
                }
                idx = idx.saturating_add(1);
                cur_off = 0;
            }
            SyscallOutcome::Done(err_ret)
                if total > 0
                    && (err_ret == Errno::Eagain.to_syscall_ret()
                        || err_ret == Errno::Eintr.to_syscall_ret()) =>
            {
                break;
            }
            SyscallOutcome::Done(err_ret) => return SyscallOutcome::Done(err_ret),
            SyscallOutcome::Block => {
                let delta = next_cur_off.saturating_sub(cur_off);
                ctx.set_block_state(SyscallBlockState::IovTransfer {
                    iov_idx: idx,
                    cur_off: next_cur_off,
                    total: total.saturating_add(delta),
                });
                return SyscallOutcome::Block;
            }
            SyscallOutcome::Control(ctrl) => return SyscallOutcome::Control(ctrl),
        }
    }
    SyscallOutcome::ok(i64::try_from(total).unwrap_or(0))
}

pub fn sys_readv(ctx: &mut SyscallCtx<'_>, fd: i32, iov_ptr: u64, iovcnt: i32) -> SyscallOutcome {
    iov_transfer(ctx, fd, iov_ptr, iovcnt, false)
}

pub fn sys_writev(ctx: &mut SyscallCtx<'_>, fd: i32, iov_ptr: u64, iovcnt: i32) -> SyscallOutcome {
    iov_transfer(ctx, fd, iov_ptr, iovcnt, true)
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use wasmos_abi::linux::{
        F_DUPFD_CLOEXEC, F_GETFD, F_GETFL, F_SETFL, O_APPEND, O_CLOEXEC, O_NONBLOCK, O_RDWR,
    };

    use super::*;
    use crate::fd::FdEntry;
    use crate::mem::{GuestMem, GuestMemExt};
    use crate::signal::{SIGPIPE, sig_bit};
    use crate::syscall::SyscallHarness;
    use crate::syscall::io::{
        sys_close, sys_close_range, sys_dup3, sys_fcntl, sys_lseek, sys_pipe2, sys_write,
    };

    #[test]
    fn blocking_pipe_read_wakes_on_block_and_tracks_epipe_sigpipe() {
        let mut h = SyscallHarness::new();
        let pair_ptr = h.alloc(16);
        assert_eq!(h.call(|c| sys_pipe2(c, pair_ptr, 0)), SyscallOutcome::ok(0));
        let rfd = h.mem.read_i32(pair_ptr).unwrap_or(-1);
        let wfd = h.mem.read_i32(pair_ptr.saturating_add(4)).unwrap_or(-1);

        let read_buf = h.alloc(64);
        let out = h.run_fn_with_wakeup(
            |c| sys_read(c, rfd, read_buf, 64),
            |kernel, _mem| {
                if let Some(pipe) = kernel.pipes.values_mut().next() {
                    assert_eq!(pipe.buf.write(b"hello-pipe"), 10);
                }
            },
        );
        assert_eq!(out, SyscallOutcome::ok(10));
        assert_eq!(h.mem.read_bytes(read_buf, 10), Ok(b"hello-pipe".to_vec()));

        assert_eq!(h.call(|c| sys_close(c, rfd)), SyscallOutcome::ok(0));
        let byte_ptr = h.alloc(16);
        assert_eq!(h.mem.write_bytes(byte_ptr, b"x"), Ok(()));
        assert_eq!(h.call(|c| sys_write(c, wfd, byte_ptr, 1)), SyscallOutcome::err(Errno::Epipe));
        let pending = h.kernel.active_proc().map(|p| p.sig_pending).unwrap_or(0);
        assert_ne!(pending & sig_bit(SIGPIPE), 0);
    }

    #[test]
    fn dup3_fcntl_scatter_gather_iov_and_append_pwrite_work() {
        let mut h = SyscallHarness::new();
        let pair_ptr = h.alloc(16);
        assert_eq!(h.call(|c| sys_pipe2(c, pair_ptr, O_NONBLOCK)), SyscallOutcome::ok(0));
        let rfd = h.mem.read_i32(pair_ptr).unwrap_or(-1);
        let wfd = h.mem.read_i32(pair_ptr.saturating_add(4)).unwrap_or(-1);

        let tmp = h.alloc(16);
        assert_eq!(h.call(|c| sys_read(c, rfd, tmp, 8)), SyscallOutcome::err(Errno::Eagain));
        assert_eq!(h.call(|c| sys_dup3(c, rfd, rfd, 0)), SyscallOutcome::err(Errno::Einval));
        assert_eq!(h.call(|c| sys_dup3(c, rfd, 20, O_CLOEXEC)), SyscallOutcome::ok(20));
        assert_eq!(h.call(|c| sys_fcntl(c, 20, F_GETFD, 0)), SyscallOutcome::ok(1));
        assert_eq!(h.call(|c| sys_fcntl(c, 20, F_DUPFD_CLOEXEC, 25)), SyscallOutcome::ok(25));
        assert_eq!(h.call(|c| sys_fcntl(c, 20, F_SETFL, 0)), SyscallOutcome::ok(0));
        assert_eq!(h.call(|c| sys_fcntl(c, rfd, F_GETFL, 0)), SyscallOutcome::ok(0));
        assert_eq!(h.call(|c| sys_close_range(c, 20, 25, 0)), SyscallOutcome::ok(0));

        let b1 = h.alloc(16);
        let b2 = h.alloc(16);
        assert_eq!(h.mem.write_bytes(b1, b"wasm"), Ok(()));
        assert_eq!(h.mem.write_bytes(b2, b"-os!"), Ok(()));
        let wiov = h.alloc(32);
        assert_eq!(h.mem.write_struct(wiov, &IoVec { iov_base: b1, iov_len: 4 }), Ok(()));
        assert_eq!(h.mem.write_struct(wiov.saturating_add(16), &IoVec { iov_base: b2, iov_len: 4 }), Ok(()));
        assert_eq!(h.call(|c| sys_writev(c, wfd, wiov, 2)), SyscallOutcome::ok(8));

        let r1 = h.alloc(16);
        let r2 = h.alloc(16);
        let riov = h.alloc(32);
        assert_eq!(h.mem.write_struct(riov, &IoVec { iov_base: r1, iov_len: 3 }), Ok(()));
        assert_eq!(h.mem.write_struct(riov.saturating_add(16), &IoVec { iov_base: r2, iov_len: 5 }), Ok(()));
        assert_eq!(h.call(|c| sys_readv(c, rfd, riov, 2)), SyscallOutcome::ok(8));
        assert_eq!(h.mem.read_bytes(r1, 3), Ok(b"was".to_vec()));
        assert_eq!(h.mem.read_bytes(r2, 5), Ok(b"m-os!".to_vec()));

        assert_eq!(h.kernel.vfs.ensure_file("/log", 0o644, true, false), Ok(()));
        let vfs_ofd = h.kernel.alloc_ofd(
            OpenFileKind::VfsFile { path: "/log".to_string(), offset: 0, dir_index: 0 },
            O_RDWR | O_APPEND,
        );
        if let Ok(p) = h.kernel.active_proc_mut() {
            p.fds.insert(30, FdEntry { ofd_id: vfs_ofd, cloexec: false });
        }
        let ab = h.alloc(16);
        let cd = h.alloc(16);
        let out = h.alloc(16);
        assert_eq!(h.mem.write_bytes(ab, b"AB"), Ok(()));
        assert_eq!(h.call(|c| sys_write(c, 30, ab, 2)), SyscallOutcome::ok(2));
        assert_eq!(h.call(|c| sys_lseek(c, 30, 0, 0)), SyscallOutcome::ok(0));
        assert_eq!(h.mem.write_bytes(cd, b"CD"), Ok(()));
        assert_eq!(h.call(|c| sys_write(c, 30, cd, 2)), SyscallOutcome::ok(2));
        assert_eq!(h.call(|c| sys_pwrite64(c, 30, b1, 1, 1)), SyscallOutcome::ok(1));
        assert_eq!(h.call(|c| sys_pread64(c, 30, out, 4, 0)), SyscallOutcome::ok(4));
        assert_eq!(h.mem.read_bytes(out, 4), Ok(b"AwCD".to_vec()));
    }
}

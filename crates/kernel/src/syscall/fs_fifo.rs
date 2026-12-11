//! Named pipe (FIFO) creation (`mknodat`) and POSIX FIFO `openat` rendezvous semantics.

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    O_ACCMODE, O_CLOEXEC, O_NONBLOCK, O_RDONLY, O_RDWR, O_WRONLY, POLLIN, POLLOUT, S_IFBLK,
    S_IFCHR, S_IFIFO, S_IFMT, S_IFREG, S_IFSOCK,
};

use super::super::fs_async::{AsyncFsStep, dispatch_path_at};
use super::super::seam::{SyscallBlockState, SyscallCtx, SyscallOutcome};
use crate::fd::{FdEntry, OpenFileKind, PIPE_CAPACITY_BYTES, PipeChannel};
use crate::inotify::hooks::FsChange;
use crate::vfs::HostFsResult;

pub fn sys_mknodat(
    ctx: &mut SyscallCtx<'_>,
    dirfd: i32,
    path_ptr: u64,
    mode: i32,
    _dev: u64,
) -> SyscallOutcome {
    let umask = match ctx.kernel.active_proc() {
        Ok(p) => p.umask,
        Err(e) => return SyscallOutcome::err(e),
    };
    let raw_mode = u32::try_from(mode).unwrap_or(0);
    let ftype = raw_mode & S_IFMT;
    let eff_mode = (raw_mode & 0o7777) & !umask;
    let step = dispatch_path_at(
        ctx,
        dirfd,
        path_ptr,
        false,
        move |binds, norm| match ftype {
            S_IFIFO | S_IFSOCK => Err(Errno::Eopnotsupp),
            S_IFCHR | S_IFBLK => Err(Errno::Eperm),
            0 | S_IFREG => {
                binds.ensure_file(&norm, eff_mode, false, true)?;
                Ok(HostFsResult::OpenBind { norm_path: norm, is_dir: false, ino: 0, created: true, node: None })
            }
            _ => Err(Errno::Einval),
        },
        |_c, norm, _view| Ok(HostFsResult::Resolved(norm)),
    );
    let norm = match step {
        AsyncFsStep::Blocked => return SyscallOutcome::Block,
        AsyncFsStep::Ready(Err(e)) => return SyscallOutcome::err(e),
        AsyncFsStep::Ready(Ok(HostFsResult::OpenBind { norm_path, .. })) => {
            ctx.kernel.fsn_changed(&norm_path, FsChange::Create { dir: false }, None);
            return SyscallOutcome::ok(0);
        }
        AsyncFsStep::Ready(Ok(HostFsResult::Resolved(n))) => n,
        AsyncFsStep::Ready(Ok(_)) => return SyscallOutcome::err(Errno::Eio),
    };
    let res = (|| -> Result<i64, Errno> {
        match ftype {
            S_IFIFO => {
                let pipe_id = ctx.kernel.next_pipe_id;
                ctx.kernel.next_pipe_id = ctx.kernel.next_pipe_id.saturating_add(1);
                let chan = PipeChannel::new_fifo(&ctx.kernel.budget, PIPE_CAPACITY_BYTES)?;
                ctx.kernel.pipes.insert(pipe_id, chan);
                if let Err(e) = ctx.kernel.vfs.create_fifo(&norm, eff_mode, pipe_id) {
                    ctx.kernel.pipes.remove(&pipe_id);
                    return Err(e);
                }
                Ok(0)
            }
            0 | S_IFREG => {
                ctx.kernel.vfs.ensure_file(&norm, eff_mode, false, true)?;
                Ok(0)
            }
            S_IFSOCK => {
                ctx.kernel.vfs.create_unix_socket(&norm, eff_mode).map_err(|e| {
                    if e == Errno::Eaddrinuse { Errno::Eexist } else { e }
                })?;
                Ok(0)
            }
            S_IFCHR | S_IFBLK => Err(Errno::Eperm),
            _ => Err(Errno::Einval),
        }
    })();
    if res.is_ok() {
        ctx.kernel.fsn_changed(&norm, FsChange::Create { dir: false }, None);
    }
    res.into()
}

fn finish_fifo_open(
    ctx: &mut SyscallCtx<'_>,
    kind: OpenFileKind,
    flags: i32,
    cloexec: bool,
) -> SyscallOutcome {
    let fd = match ctx.kernel.fs_async.take_reserved_fd(ctx.tid) {
        Some(f) => f,
        None => match ctx.kernel.alloc_proc_fd(0) {
            Ok(f) => f,
            Err(e) => {
                ctx.kernel.release_unowned_kind(&kind);
                return SyscallOutcome::err(e);
            }
        },
    };
    if ctx.kernel.active_proc().is_err() {
        ctx.kernel.release_unowned_kind(&kind);
        return SyscallOutcome::err(Errno::Esrch);
    }
    let ofd_id = match ctx.kernel.alloc_ofd(kind, flags) {
        Ok(id) => id,
        Err(e) => return SyscallOutcome::err(e),
    };
    if let Ok(p) = ctx.kernel.active_proc_mut() {
        p.fds.insert(fd, FdEntry { ofd_id, cloexec });
    }
    SyscallOutcome::ok(i64::from(fd))
}

/// Outcome of polling an in-progress blocking FIFO `open` rendezvous.
pub(crate) enum FifoOpenPoll {
    Ready(OpenFileKind),
    Blocked,
    Interrupted(SyscallOutcome),
}

/// Polls a thread blocked in `FifoOpen` waiting for a peer reader or writer.
pub(crate) fn poll_fifo_open(ctx: &mut SyscallCtx<'_>) -> Option<FifoOpenPoll> {
    let SyscallBlockState::FifoOpen { pipe_id, is_reader, peer_counter } = ctx.block_state() else {
        return None;
    };
    if let Some(sig_out) = ctx.check_signals_for_wait(true) {
        if sig_out != SyscallOutcome::Block {
            ctx.kernel.cancel_fifo_open(ctx.tid);
        }
        return Some(FifoOpenPoll::Interrupted(sig_out));
    }

    let Some((ready, open_wq)) = ctx.kernel.pipes.get(&pipe_id).map(|p| {
        let ok = if is_reader {
            p.writers > 0 || p.w_counter != peer_counter
        } else {
            p.readers > 0 || p.r_counter != peer_counter
        };
        (ok, p.open_wq.clone())
    }) else {
        ctx.set_block_state(SyscallBlockState::Fresh);
        return Some(FifoOpenPoll::Interrupted(SyscallOutcome::err(Errno::Enxio)));
    };
    if ready {
        ctx.set_block_state(SyscallBlockState::Fresh);
        let kind = if is_reader {
            OpenFileKind::PipeRead(pipe_id)
        } else {
            OpenFileKind::PipeWrite(pipe_id)
        };
        return Some(FifoOpenPoll::Ready(kind));
    }

    let wait_ev = if is_reader { POLLIN } else { POLLOUT };
    ctx.set_block_state(SyscallBlockState::FifoOpen { pipe_id, is_reader, peer_counter });
    let _ = ctx.block_on_wq(&open_wq, wait_ev);
    Some(FifoOpenPoll::Blocked)
}

/// Initiates a POSIX FIFO open, returning `Ok(Some(kind))` if ready immediately or `Ok(None)` if
/// the thread is now registered on `open_wq` in [`SyscallBlockState::FifoOpen`].
pub(crate) fn begin_fifo_open(
    ctx: &mut SyscallCtx<'_>,
    pipe_id: u32,
    flags: i32,
) -> Result<Option<OpenFileKind>, Errno> {
    let accmode = flags & O_ACCMODE;
    let nonblock = (flags & O_NONBLOCK) != 0;
    let Some(pipe) = ctx.kernel.pipes.get_mut(&pipe_id) else {
        return Err(Errno::Enxio);
    };

    match accmode {
        O_RDWR => {
            pipe.readers = pipe.readers.saturating_add(1);
            pipe.writers = pipe.writers.saturating_add(1);
            pipe.r_counter = pipe.r_counter.saturating_add(1);
            pipe.w_counter = pipe.w_counter.saturating_add(1);
            let open_wq = pipe.open_wq.clone();
            let _ = ctx.kernel.notify_wq(&open_wq, POLLIN | POLLOUT);
            Ok(Some(OpenFileKind::PipeRdWr(pipe_id)))
        }
        O_RDONLY => {
            pipe.readers = pipe.readers.saturating_add(1);
            pipe.r_counter = pipe.r_counter.saturating_add(1);
            let writers_now = pipe.writers;
            let peer_counter = pipe.w_counter;
            let open_wq = pipe.open_wq.clone();
            let _ = ctx.kernel.notify_wq(&open_wq, POLLOUT);
            if nonblock || writers_now > 0 {
                Ok(Some(OpenFileKind::PipeRead(pipe_id)))
            } else {
                ctx.set_block_state(SyscallBlockState::FifoOpen {
                    pipe_id,
                    is_reader: true,
                    peer_counter,
                });
                let _ = ctx.block_on_wq(&open_wq, POLLIN);
                Ok(None)
            }
        }
        O_WRONLY => {
            if nonblock && pipe.readers == 0 {
                return Err(Errno::Enxio);
            }
            pipe.writers = pipe.writers.saturating_add(1);
            pipe.w_counter = pipe.w_counter.saturating_add(1);
            let readers_now = pipe.readers;
            let peer_counter = pipe.r_counter;
            let open_wq = pipe.open_wq.clone();
            let _ = ctx.kernel.notify_wq(&open_wq, POLLIN);
            if nonblock || readers_now > 0 {
                Ok(Some(OpenFileKind::PipeWrite(pipe_id)))
            } else {
                ctx.set_block_state(SyscallBlockState::FifoOpen {
                    pipe_id,
                    is_reader: false,
                    peer_counter,
                });
                let _ = ctx.block_on_wq(&open_wq, POLLOUT);
                Ok(None)
            }
        }
        _ => Err(Errno::Einval),
    }
}

/// Resumes a thread blocked in `openat` waiting for a FIFO peer reader or writer.
pub(super) fn resume_fifo_open(ctx: &mut SyscallCtx<'_>, flags: i32) -> Option<SyscallOutcome> {
    let cloexec = (flags & O_CLOEXEC) != 0;
    match poll_fifo_open(ctx)? {
        FifoOpenPoll::Ready(kind) => Some(finish_fifo_open(ctx, kind, flags, cloexec)),
        FifoOpenPoll::Blocked => Some(SyscallOutcome::Block),
        FifoOpenPoll::Interrupted(out) => Some(out),
    }
}

/// Opens a resolved FIFO (`ResolvedTarget::Fifo(pipe_id)`) according to POSIX semantics.
pub(super) fn open_fifo(
    ctx: &mut SyscallCtx<'_>,
    pipe_id: u32,
    flags: i32,
    cloexec: bool,
) -> SyscallOutcome {
    match begin_fifo_open(ctx, pipe_id, flags) {
        Ok(Some(kind)) => finish_fifo_open(ctx, kind, flags, cloexec),
        Ok(None) => SyscallOutcome::Block,
        Err(e) => SyscallOutcome::err(e),
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use wasmos_abi::linux::{
        AT_FDCWD, O_NONBLOCK, O_RDONLY, O_RDWR, O_WRONLY, S_IFIFO, S_IFMT,
    };
    use wasmos_abi::wire::KStat;

    use super::*;
    use crate::mem::{GuestMem, GuestMemExt};
    use crate::syscall::SyscallHarness;
    use crate::syscall::fs::{sys_newfstatat, sys_openat, sys_unlinkat};
    use crate::syscall::io::{sys_close, sys_read, sys_write};

    #[test]
    fn mkfifo_nonblock_rdwr_jobserver_and_unlink_gc_work() {
        let mut h = SyscallHarness::new();
        let path = h.alloc_cstr("/tmp/GMfifo1");
        let mode = i32::try_from(S_IFIFO | 0o600).unwrap_or(0);
        assert_eq!(h.call(|c| sys_mknodat(c, AT_FDCWD, path, mode, 0)), SyscallOutcome::ok(0));
        assert_eq!(
            h.call(|c| sys_mknodat(c, AT_FDCWD, path, mode, 0)),
            SyscallOutcome::err(Errno::Eexist)
        );

        let st_ptr = h.alloc(128);
        assert_eq!(h.call(|c| sys_newfstatat(c, AT_FDCWD, path, st_ptr, 0)), SyscallOutcome::ok(0));
        let st = h.mem.read_struct::<KStat>(st_ptr).unwrap_or_default();
        assert_eq!(st.mode & S_IFMT, S_IFIFO);

        assert_eq!(
            h.call(|c| sys_openat(c, AT_FDCWD, path, O_WRONLY | O_NONBLOCK, 0)),
            SyscallOutcome::err(Errno::Enxio)
        );

        let SyscallOutcome::Done(rfd) =
            h.call(|c| sys_openat(c, AT_FDCWD, path, O_RDONLY | O_NONBLOCK, 0))
        else {
            panic!("expected read fd");
        };
        let SyscallOutcome::Done(wfd) =
            h.call(|c| sys_openat(c, AT_FDCWD, path, O_WRONLY | O_NONBLOCK, 0))
        else {
            panic!("expected write fd");
        };
        let tok_in = h.alloc(8);
        let tok_out = h.alloc(8);
        assert_eq!(h.mem.write_bytes(tok_in, b"+++"), Ok(()));
        assert_eq!(h.call(|c| sys_write(c, i32::try_from(wfd).unwrap_or(-1), tok_in, 3)), SyscallOutcome::ok(3));
        assert_eq!(h.call(|c| sys_read(c, i32::try_from(rfd).unwrap_or(-1), tok_out, 1)), SyscallOutcome::ok(1));
        assert_eq!(h.mem.read_bytes(tok_out, 1), Ok(b"+".to_vec()));

        let SyscallOutcome::Done(rwfd) = h.call(|c| sys_openat(c, AT_FDCWD, path, O_RDWR, 0)) else {
            panic!("expected rdwr fd");
        };
        let rwfd_i32 = i32::try_from(rwfd).unwrap_or(-1);
        assert_eq!(h.call(|c| sys_read(c, rwfd_i32, tok_out, 2)), SyscallOutcome::ok(2));
        assert_eq!(h.mem.read_bytes(tok_out, 2), Ok(b"++".to_vec()));
        assert_eq!(h.call(|c| sys_write(c, rwfd_i32, tok_in, 1)), SyscallOutcome::ok(1));
        assert_eq!(h.call(|c| sys_read(c, rwfd_i32, tok_out, 1)), SyscallOutcome::ok(1));

        assert_eq!(h.call(|c| sys_unlinkat(c, AT_FDCWD, path, 0)), SyscallOutcome::ok(0));
        assert_eq!(h.kernel.pipes.len(), 1);
        assert_eq!(h.call(|c| sys_close(c, i32::try_from(rfd).unwrap_or(-1))), SyscallOutcome::ok(0));
        assert_eq!(h.call(|c| sys_close(c, i32::try_from(wfd).unwrap_or(-1))), SyscallOutcome::ok(0));
        assert_eq!(h.call(|c| sys_close(c, rwfd_i32)), SyscallOutcome::ok(0));
        assert!(h.kernel.pipes.is_empty());
    }

    #[test]
    fn blocking_fifo_open_rendezvous_wakes_reader_when_writer_opens() {
        let mut h = SyscallHarness::new();
        let path = h.alloc_cstr("/tmp/rendezvous");
        let mode = i32::try_from(S_IFIFO | 0o600).unwrap_or(0);
        assert_eq!(h.call(|c| sys_mknodat(c, AT_FDCWD, path, mode, 0)), SyscallOutcome::ok(0));

        let out = h.run_fn_with_wakeup(
            |c| sys_openat(c, AT_FDCWD, path, O_RDONLY, 0),
            |kernel, _mem| {
                let open_wq = kernel.pipes.values_mut().next().map(|pipe| {
                    assert_eq!(pipe.readers, 1);
                    pipe.writers = pipe.writers.saturating_add(1);
                    pipe.w_counter = pipe.w_counter.saturating_add(1);
                    pipe.open_wq.clone()
                });
                if let Some(wq) = open_wq {
                    assert_eq!(kernel.notify_wq(&wq, POLLIN), 1);
                }
            },
        );
        assert!(matches!(out, SyscallOutcome::Done(fd) if fd >= 0));
    }
}

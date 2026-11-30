//! Named pipe (FIFO) creation (`mknodat`) and POSIX FIFO `openat` rendezvous semantics.

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    O_ACCMODE, O_CLOEXEC, O_NONBLOCK, O_RDONLY, O_RDWR, O_WRONLY, S_IFBLK, S_IFCHR, S_IFIFO,
    S_IFMT, S_IFREG, S_IFSOCK,
};

use super::super::resolve_at;
use super::super::seam::{SyscallBlockState, SyscallCtx, SyscallOutcome};
use crate::fd::{FdEntry, OpenFileKind, PIPE_CAPACITY_BYTES, PipeChannel};
use crate::state::WaitReason;

pub fn sys_mknodat(
    ctx: &mut SyscallCtx<'_>,
    dirfd: i32,
    path_ptr: u64,
    mode: i32,
    _dev: u64,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let (norm, _) = resolve_at(ctx, dirfd, path_ptr, false)?;
        let umask = ctx.kernel.active_proc()?.umask;
        let raw_mode = u32::try_from(mode).unwrap_or(0);
        let ftype = raw_mode & S_IFMT;
        let eff_mode = (raw_mode & 0o7777) & !umask;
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
    res.into()
}

fn finish_fifo_open(
    ctx: &mut SyscallCtx<'_>,
    kind: OpenFileKind,
    flags: i32,
    cloexec: bool,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let fd = ctx.kernel.active_proc()?.alloc_fd(0)?;
        let ofd_id = ctx.kernel.alloc_ofd(kind, flags);
        ctx.kernel.active_proc_mut()?.fds.insert(fd, FdEntry { ofd_id, cloexec });
        Ok(i64::from(fd))
    })();
    res.into()
}

/// Resumes a thread blocked in `openat` waiting for a FIFO peer reader or writer.
pub(super) fn resume_fifo_open(ctx: &mut SyscallCtx<'_>, flags: i32) -> Option<SyscallOutcome> {
    let SyscallBlockState::FifoOpen { pipe_id, is_reader, peer_counter } = ctx.block_state() else {
        return None;
    };
    let cloexec = (flags & O_CLOEXEC) != 0;
    if let Some(sig_out) = ctx.check_signals_for_wait(true) {
        if let Some(pipe) = ctx.kernel.pipes.get_mut(&pipe_id) {
            if is_reader {
                pipe.readers = pipe.readers.saturating_sub(1);
            } else {
                pipe.writers = pipe.writers.saturating_sub(1);
            }
            let remove = !pipe.is_fifo && pipe.readers == 0 && pipe.writers == 0;
            if remove {
                ctx.kernel.pipes.remove(&pipe_id);
            }
        }
        return Some(sig_out);
    }

    let ready = ctx.kernel.pipes.get(&pipe_id).is_some_and(|p| {
        if is_reader {
            p.writers > 0 || p.w_counter != peer_counter
        } else {
            p.readers > 0 || p.r_counter != peer_counter
        }
    });
    if ready {
        let kind = if is_reader {
            OpenFileKind::PipeRead(pipe_id)
        } else {
            OpenFileKind::PipeWrite(pipe_id)
        };
        return Some(finish_fifo_open(ctx, kind, flags, cloexec));
    }

    let wait = if is_reader {
        WaitReason::FifoOpenRead(pipe_id)
    } else {
        WaitReason::FifoOpenWrite(pipe_id)
    };
    ctx.set_block_state(SyscallBlockState::FifoOpen { pipe_id, is_reader, peer_counter });
    Some(ctx.block_on(wait))
}

/// Opens a resolved FIFO (`ResolvedTarget::Fifo(pipe_id)`) according to POSIX semantics.
pub(super) fn open_fifo(
    ctx: &mut SyscallCtx<'_>,
    pipe_id: u32,
    flags: i32,
    cloexec: bool,
) -> SyscallOutcome {
    let accmode = flags & O_ACCMODE;
    let nonblock = (flags & O_NONBLOCK) != 0;
    let Some(pipe) = ctx.kernel.pipes.get_mut(&pipe_id) else {
        return SyscallOutcome::err(Errno::Enxio);
    };

    match accmode {
        O_RDWR => {
            pipe.readers = pipe.readers.saturating_add(1);
            pipe.writers = pipe.writers.saturating_add(1);
            pipe.r_counter = pipe.r_counter.saturating_add(1);
            pipe.w_counter = pipe.w_counter.saturating_add(1);
            ctx.kernel.wake_matching(|r| {
                matches!(r, WaitReason::FifoOpenRead(id) | WaitReason::FifoOpenWrite(id) if id == pipe_id)
            });
            finish_fifo_open(ctx, OpenFileKind::PipeRdWr(pipe_id), flags, cloexec)
        }
        O_RDONLY => {
            pipe.readers = pipe.readers.saturating_add(1);
            pipe.r_counter = pipe.r_counter.saturating_add(1);
            let writers_now = pipe.writers;
            let peer_counter = pipe.w_counter;
            ctx.kernel.wake_matching(|r| {
                matches!(r, WaitReason::FifoOpenWrite(id) if id == pipe_id)
            });
            if nonblock || writers_now > 0 {
                finish_fifo_open(ctx, OpenFileKind::PipeRead(pipe_id), flags, cloexec)
            } else {
                ctx.set_block_state(SyscallBlockState::FifoOpen {
                    pipe_id,
                    is_reader: true,
                    peer_counter,
                });
                ctx.block_on(WaitReason::FifoOpenRead(pipe_id))
            }
        }
        O_WRONLY => {
            if nonblock && pipe.readers == 0 {
                return SyscallOutcome::err(Errno::Enxio);
            }
            pipe.writers = pipe.writers.saturating_add(1);
            pipe.w_counter = pipe.w_counter.saturating_add(1);
            let readers_now = pipe.readers;
            let peer_counter = pipe.r_counter;
            ctx.kernel.wake_matching(|r| {
                matches!(r, WaitReason::FifoOpenRead(id) if id == pipe_id)
            });
            if nonblock || readers_now > 0 {
                finish_fifo_open(ctx, OpenFileKind::PipeWrite(pipe_id), flags, cloexec)
            } else {
                ctx.set_block_state(SyscallBlockState::FifoOpen {
                    pipe_id,
                    is_reader: false,
                    peer_counter,
                });
                ctx.block_on(WaitReason::FifoOpenWrite(pipe_id))
            }
        }
        _ => SyscallOutcome::err(Errno::Einval),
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

        // stat reports S_IFIFO.
        let st_ptr = h.alloc(128);
        assert_eq!(h.call(|c| sys_newfstatat(c, AT_FDCWD, path, st_ptr, 0)), SyscallOutcome::ok(0));
        let st = h.mem.read_struct::<KStat>(st_ptr).unwrap_or_default();
        assert_eq!(st.mode & S_IFMT, S_IFIFO);

        // O_WRONLY | O_NONBLOCK with no readers -> ENXIO.
        assert_eq!(
            h.call(|c| sys_openat(c, AT_FDCWD, path, O_WRONLY | O_NONBLOCK, 0)),
            SyscallOutcome::err(Errno::Enxio)
        );

        // GNU Make jobserver pattern: O_RDONLY|O_NONBLOCK then O_WRONLY|O_NONBLOCK, write tokens, read tokens.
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

        // O_RDWR opens immediately and can read remaining tokens + write new ones.
        let SyscallOutcome::Done(rwfd) = h.call(|c| sys_openat(c, AT_FDCWD, path, O_RDWR, 0)) else {
            panic!("expected rdwr fd");
        };
        let rwfd_i32 = i32::try_from(rwfd).unwrap_or(-1);
        assert_eq!(h.call(|c| sys_read(c, rwfd_i32, tok_out, 2)), SyscallOutcome::ok(2));
        assert_eq!(h.mem.read_bytes(tok_out, 2), Ok(b"++".to_vec()));
        assert_eq!(h.call(|c| sys_write(c, rwfd_i32, tok_in, 1)), SyscallOutcome::ok(1));
        assert_eq!(h.call(|c| sys_read(c, rwfd_i32, tok_out, 1)), SyscallOutcome::ok(1));

        // Unlink while open keeps channel alive until all FDs close, then frees pipe & budget.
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

        // Blocking O_RDONLY blocks until a writer opens the same FIFO, then succeeds.
        let out = h.run_fn_with_wakeup(
            |c| sys_openat(c, AT_FDCWD, path, O_RDONLY, 0),
            |kernel, _mem| {
                if let Some(pipe) = kernel.pipes.values_mut().next() {
                    assert_eq!(pipe.readers, 1);
                    pipe.writers = pipe.writers.saturating_add(1);
                    pipe.w_counter = pipe.w_counter.saturating_add(1);
                }
            },
        );
        assert!(matches!(out, SyscallOutcome::Done(fd) if fd >= 0));
    }
}

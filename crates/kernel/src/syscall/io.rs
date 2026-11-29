//! File descriptor table operations and stream/scatter-gather I/O syscalls.

#[path = "ioctl.rs"]
mod ioctl;

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    EPOLLRDNORM, EPOLLWRNORM, O_ACCMODE, O_APPEND, O_NONBLOCK, O_RDWR, O_WRONLY, POLLIN, POLLOUT,
};
use wasmos_abi::wire::IoVec;

pub use self::ioctl::{
    sys_close, sys_close_range, sys_dup, sys_dup3, sys_fcntl, sys_ioctl, sys_lseek, sys_pipe2,
};
use super::{SuspendError, SyscallEnv, check_and_deliver_signals};
use crate::fd::OpenFileKind;
use crate::signal::SIGPIPE;
use crate::state::{KernelState, WaitReason};
use crate::vfs::CharDevice;

type BlockingRet = Result<Result<i64, Errno>, SuspendError>;

macro_rules! tri {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(e) => return Ok(Err(e)),
        }
    };
}

fn lookup_ofd(k: &KernelState, fd: i32) -> Result<(u64, OpenFileKind, i32), Errno> {
    let entry = k.active_proc()?.fds.get(&fd).ok_or(Errno::Ebadf)?;
    let ofd = k.open_files.get(&entry.ofd_id).ok_or(Errno::Ebadf)?;
    Ok((entry.ofd_id, ofd.kind.clone(), ofd.status_flags))
}

fn broken_pipe(env: &mut dyn SyscallEnv, written: usize) -> Result<i64, Errno> {
    if written > 0 {
        return Ok(i64::try_from(written).unwrap_or(0));
    }
    let cur = env.kernel().current_pid;
    env.kernel_mut().send_signal_to_pid(cur, SIGPIPE);
    Err(Errno::Epipe)
}

pub fn sys_read(env: &mut dyn SyscallEnv, fd: i32, buf: u64, count: u64) -> BlockingRet {
    let max_len = usize::try_from(count).unwrap_or(usize::MAX).min(1 << 20);
    loop {
        if check_and_deliver_signals(env, true, false)? {
            return Ok(Err(Errno::Eintr));
        }
        let (ofd_id, kind, status_flags) = tri!(lookup_ofd(env.kernel(), fd));
        if (status_flags & O_ACCMODE) == O_WRONLY {
            return Ok(Err(Errno::Ebadf));
        }
        let chunk_opt: Option<Vec<u8>> = match kind {
            OpenFileKind::StdinPipe => {
                let k = env.kernel_mut();
                let avail = k.stdin_data.get(k.stdin_pos..).unwrap_or(&[]);
                let take = avail.len().min(max_len);
                let out = avail.get(..take).unwrap_or(&[]).to_vec();
                k.stdin_pos = k.stdin_pos.saturating_add(take);
                Some(out)
            }
            OpenFileKind::Tty | OpenFileKind::CharDev(CharDevice::Tty) => {
                env.kernel_mut().tty.try_read(max_len)
            }
            OpenFileKind::CharDev(CharDevice::Null) => Some(Vec::new()),
            OpenFileKind::CharDev(CharDevice::Zero) => Some(vec![0_u8; max_len.min(65_536)]),
            OpenFileKind::CharDev(CharDevice::Urandom) => {
                Some(tri!(env.kernel().generate_random_bytes(max_len.min(65_536))))
            }
            OpenFileKind::PipeRead(pipe_id) => {
                let (result, w_wq) = {
                    let pipe = tri!(env.kernel_mut().pipes.get_mut(&pipe_id).ok_or(Errno::Ebadf));
                    if max_len == 0 || (pipe.buf.is_empty() && pipe.writers == 0) {
                        (Some(Vec::new()), None)
                    } else if !pipe.buf.is_empty() {
                        (Some(pipe.buf.read(max_len)), Some(pipe.write_wq.clone()))
                    } else {
                        (None, None)
                    }
                };
                if let Some(wq) = w_wq {
                    wq.notify(POLLOUT | EPOLLWRNORM);
                    env.kernel_mut().wake_matching(|r| {
                        matches!(r, WaitReason::PipeWrite(id) if id == pipe_id)
                            || matches!(r, WaitReason::Poll { .. })
                    });
                }
                result
            }
            OpenFileKind::Socket(sock_id) => match tri!(env.kernel_mut().net.try_recv_socket(sock_id, max_len, 0)) {
                Some((bytes, _, orphaned_ofds, _)) => {
                    for orphan in orphaned_ofds {
                        env.kernel_mut().release_ofd(orphan);
                    }
                    Some(bytes)
                }
                None => None,
            },
            OpenFileKind::EventFd(efd_id) => {
                if max_len < 8 {
                    return Ok(Err(Errno::Einval));
                }
                let efd = tri!(env.kernel_mut().net.eventfds.get_mut(&efd_id).ok_or(Errno::Ebadf));
                if efd.counter > 0 {
                    let val = if efd.semaphore {
                        efd.counter = efd.counter.saturating_sub(1);
                        1_u64
                    } else {
                        std::mem::replace(&mut efd.counter, 0)
                    };
                    efd.wq.notify(POLLOUT | EPOLLWRNORM);
                    Some(val.to_le_bytes().to_vec())
                } else {
                    None
                }
            }
            OpenFileKind::VfsFile { ref path, offset, .. } => {
                let k = env.kernel();
                let view = k.build_proc_view();
                let avail = usize::try_from(k.budget.limit().saturating_sub(k.budget.used()))
                    .unwrap_or(usize::MAX)
                    .max(1);
                let out = tri!(k.vfs.read_at(path, offset, max_len.min(avail), &view));
                let n_u64 = u64::try_from(out.len()).unwrap_or(0);
                if let Some(ofd) = env.kernel_mut().open_files.get_mut(&ofd_id) {
                    if let OpenFileKind::VfsFile { offset: off_ref, .. } = &mut ofd.kind {
                        *off_ref = off_ref.saturating_add(n_u64);
                    }
                }
                Some(out)
            }
            OpenFileKind::StdoutCapture
            | OpenFileKind::StderrCapture
            | OpenFileKind::PipeWrite(_)
            | OpenFileKind::Epoll(_) => return Ok(Err(Errno::Ebadf)),
        };

        if let Some(chunk) = chunk_opt {
            tri!(env.write_bytes(buf, &chunk));
            return Ok(Ok(i64::try_from(chunk.len()).unwrap_or(0)));
        }
        if (status_flags & O_NONBLOCK) != 0 {
            return Ok(Err(Errno::Eagain));
        }
        let wait_reason = match kind {
            OpenFileKind::PipeRead(pipe_id) => WaitReason::PipeRead(pipe_id),
            OpenFileKind::Socket(_) => WaitReason::NetIo,
            OpenFileKind::EventFd(_) => WaitReason::Poll { deadline: None },
            _ => WaitReason::TtyRead,
        };
        env.kernel_mut().set_active_wait(wait_reason);
        env.suspend()?;
    }
}

fn write_socket(env: &mut dyn SyscallEnv, sock_id: u64, buf: u64, count: u64, nonblock: bool) -> BlockingRet {
    let payload = tri!(env.read_bytes(buf, count));
    let mut sent_total = 0_usize;
    loop {
        if check_and_deliver_signals(env, true, false)? {
            return if sent_total > 0 {
                Ok(Ok(i64::try_from(sent_total).unwrap_or(0)))
            } else {
                Ok(Err(Errno::Eintr))
            };
        }
        let rem = payload.get(sent_total..).unwrap_or(&[]);
        match env.kernel_mut().net.try_send_socket(sock_id, rem, None, Vec::new()) {
            Ok(Some(n)) => {
                sent_total = sent_total.saturating_add(n);
                if sent_total >= payload.len() || nonblock {
                    return Ok(Ok(i64::try_from(sent_total).unwrap_or(0)));
                }
            }
            Ok(None) if sent_total > 0 => return Ok(Ok(i64::try_from(sent_total).unwrap_or(0))),
            Ok(None) if nonblock => return Ok(Err(Errno::Eagain)),
            Ok(None) => {
                env.kernel_mut().set_active_wait(WaitReason::NetIo);
                env.suspend()?;
            }
            Err(Errno::Epipe) => return Ok(broken_pipe(env, 0)),
            Err(e) => return Ok(Err(e)),
        }
    }
}

pub fn sys_write(env: &mut dyn SyscallEnv, fd: i32, buf: u64, count: u64) -> BlockingRet {
    let (ofd_id, kind, status_flags) = tri!(lookup_ofd(env.kernel(), fd));
    let acc = status_flags & O_ACCMODE;
    if acc != O_WRONLY && acc != O_RDWR {
        return Ok(Err(Errno::Ebadf));
    }
    let nonblock = (status_flags & O_NONBLOCK) != 0;
    if let OpenFileKind::Socket(sock_id) = kind {
        return write_socket(env, sock_id, buf, count, nonblock);
    }
    if let OpenFileKind::PipeWrite(pipe_id) = kind {
        return sys_write_pipe(env, pipe_id, buf, count, nonblock);
    }

    let bytes = tri!(env.read_bytes(buf, count));
    match kind {
        OpenFileKind::StdoutCapture => tri!(env.kernel_mut().emit_live_output(&bytes, false, false)),
        OpenFileKind::StderrCapture => tri!(env.kernel_mut().emit_live_output(&bytes, true, false)),
        OpenFileKind::Tty | OpenFileKind::CharDev(CharDevice::Tty) => {
            tri!(env.kernel_mut().emit_live_output(&bytes, false, true));
        }
        OpenFileKind::CharDev(CharDevice::Null | CharDevice::Zero | CharDevice::Urandom) => {}
        OpenFileKind::EventFd(efd_id) => {
            let add_val = tri!(
                bytes
                    .get(..8)
                    .and_then(|s| <[u8; 8]>::try_from(s).ok())
                    .map(u64::from_le_bytes)
                    .filter(|&v| v != u64::MAX)
                    .ok_or(Errno::Einval)
            );
            let wq = {
                let efd = tri!(env.kernel_mut().net.eventfds.get_mut(&efd_id).ok_or(Errno::Ebadf));
                let next = tri!(
                    efd.counter
                        .checked_add(add_val)
                        .filter(|&n| n != u64::MAX)
                        .ok_or(Errno::Eagain)
                );
                efd.counter = next;
                efd.wq.clone()
            };
            wq.notify(POLLIN | EPOLLRDNORM);
            env.kernel_mut().wake_matching(|r| matches!(r, WaitReason::Poll { .. }));
            return Ok(Ok(8));
        }
        OpenFileKind::VfsFile { path, offset, .. } => {
            let (_, new_off) = tri!(
                env.kernel_mut()
                    .vfs
                    .write_at(&path, offset, &bytes, (status_flags & O_APPEND) != 0)
            );
            if let Some(ofd) = env.kernel_mut().open_files.get_mut(&ofd_id) {
                if let OpenFileKind::VfsFile { offset: off_ref, .. } = &mut ofd.kind {
                    *off_ref = new_off;
                }
            }
        }
        OpenFileKind::StdinPipe
        | OpenFileKind::PipeRead(_)
        | OpenFileKind::PipeWrite(_)
        | OpenFileKind::Epoll(_)
        | OpenFileKind::Socket(_) => return Ok(Err(Errno::Ebadf)),
    }
    Ok(Ok(i64::try_from(bytes.len()).unwrap_or(0)))
}

pub fn sys_write_pipe(env: &mut dyn SyscallEnv, pipe_id: u32, buf: u64, count: u64, nonblock: bool) -> BlockingRet {
    let _ = tri!(env.validate_range(buf, count));
    let total = tri!(usize::try_from(count).map_err(|_| Errno::Efbig));
    if total == 0 {
        let has_readers = env.kernel().pipes.get(&pipe_id).is_some_and(|p| p.readers > 0);
        return if has_readers { Ok(Ok(0)) } else { Ok(broken_pipe(env, 0)) };
    }

    let mut written = 0_usize;
    loop {
        if check_and_deliver_signals(env, true, false)? {
            return if written > 0 {
                Ok(Ok(i64::try_from(written).unwrap_or(0)))
            } else {
                Ok(Err(Errno::Eintr))
            };
        }
        let Some(space) = env
            .kernel()
            .pipes
            .get(&pipe_id)
            .and_then(|p| (p.readers > 0).then(|| p.buf.free_space()))
        else {
            return Ok(broken_pipe(env, written));
        };
        if space > 0 {
            let chunk_len = space.min(total.saturating_sub(written));
            let src_addr = tri!(buf.checked_add(u64::try_from(written).unwrap_or(0)).ok_or(Errno::Efault));
            let chunk = tri!(env.read_bytes(src_addr, u64::try_from(chunk_len).unwrap_or(0)));
            let (n, r_wq) = {
                let Some(pipe) = env.kernel_mut().pipes.get_mut(&pipe_id) else {
                    return if written > 0 {
                        Ok(Ok(i64::try_from(written).unwrap_or(0)))
                    } else {
                        Ok(Err(Errno::Epipe))
                    };
                };
                (pipe.buf.write(&chunk), pipe.read_wq.clone())
            };
            written = written.saturating_add(n);
            if n > 0 {
                r_wq.notify(POLLIN | EPOLLRDNORM);
                env.kernel_mut().wake_matching(|r| {
                    matches!(r, WaitReason::PipeRead(id) if id == pipe_id)
                        || matches!(r, WaitReason::Poll { .. })
                });
            }
            if written >= total || nonblock {
                return Ok(Ok(i64::try_from(written).unwrap_or(0)));
            }
        } else if nonblock {
            return if written > 0 {
                Ok(Ok(i64::try_from(written).unwrap_or(0)))
            } else {
                Ok(Err(Errno::Eagain))
            };
        }
        env.kernel_mut().set_active_wait(WaitReason::PipeWrite(pipe_id));
        env.suspend()?;
    }
}

pub fn sys_pread64(env: &mut dyn SyscallEnv, fd: i32, buf: u64, count: u64, offset: u64) -> Result<i64, Errno> {
    let (_, kind, _) = lookup_ofd(env.kernel(), fd)?;
    let OpenFileKind::VfsFile { path, .. } = kind else { return Err(Errno::Espipe) };
    let max_len = usize::try_from(count).unwrap_or(usize::MAX).min(1 << 20);
    let k = env.kernel();
    let view = k.build_proc_view();
    let avail = usize::try_from(k.budget.limit().saturating_sub(k.budget.used()))
        .unwrap_or(usize::MAX)
        .max(1);
    let chunk = k.vfs.read_at(&path, offset, max_len.min(avail), &view)?;
    env.write_bytes(buf, &chunk)?;
    Ok(i64::try_from(chunk.len()).unwrap_or(0))
}

pub fn sys_pwrite64(env: &mut dyn SyscallEnv, fd: i32, buf: u64, count: u64, offset: u64) -> Result<i64, Errno> {
    let (_, kind, status_flags) = lookup_ofd(env.kernel(), fd)?;
    let acc = status_flags & O_ACCMODE;
    if acc != O_WRONLY && acc != O_RDWR {
        return Err(Errno::Ebadf);
    }
    let OpenFileKind::VfsFile { path, .. } = kind else { return Err(Errno::Espipe) };
    let bytes = env.read_bytes(buf, count)?;
    let (written, _) = env.kernel_mut().vfs.write_at(&path, offset, &bytes, false)?;
    Ok(i64::try_from(written).unwrap_or(0))
}

fn iov_transfer(env: &mut dyn SyscallEnv, fd: i32, iov_ptr: u64, iovcnt: i32, is_write: bool) -> BlockingRet {
    if !(0..=1024).contains(&iovcnt) {
        return Ok(Err(Errno::Einval));
    }
    let cnt = u64::try_from(iovcnt).unwrap_or(0);
    let stride = u64::try_from(IoVec::BYTES).unwrap_or(16);
    let mut total = 0_i64;
    for i in 0..cnt {
        let entry_addr = tri!(iov_ptr.checked_add(i.saturating_mul(stride)).ok_or(Errno::Efault));
        let mut raw = [0_u8; IoVec::BYTES];
        tri!(env.read_into(entry_addr, &mut raw));
        let iov = tri!(IoVec::decode(&raw));
        if iov.iov_len == 0 {
            continue;
        }
        let step = if is_write {
            sys_write(env, fd, iov.iov_base, iov.iov_len)?
        } else {
            sys_read(env, fd, iov.iov_base, iov.iov_len)?
        };
        match step {
            Ok(n) => {
                total = total.saturating_add(n);
                if u64::try_from(n).unwrap_or(0) < iov.iov_len {
                    break;
                }
            }
            Err(Errno::Eagain | Errno::Eintr) if total > 0 => break,
            Err(e) => return Ok(Err(e)),
        }
    }
    Ok(Ok(total))
}

pub fn sys_readv(env: &mut dyn SyscallEnv, fd: i32, iov_ptr: u64, iovcnt: i32) -> BlockingRet {
    iov_transfer(env, fd, iov_ptr, iovcnt, false)
}

pub fn sys_writev(env: &mut dyn SyscallEnv, fd: i32, iov_ptr: u64, iovcnt: i32) -> BlockingRet {
    iov_transfer(env, fd, iov_ptr, iovcnt, true)
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use wasmos_abi::linux::{F_DUPFD_CLOEXEC, F_GETFD, F_GETFL, F_SETFL, O_CLOEXEC};

    use super::*;
    use crate::fd::FdEntry;
    use crate::mem::GuestMemory;
    use crate::signal::sig_bit;
    use crate::syscall::TestSyscallEnv;

    #[test]
    fn blocking_pipe_read_wakes_on_suspend_write_and_tracks_epipe_sigpipe() {
        let mut env = TestSyscallEnv::new();
        assert_eq!(sys_pipe2(&mut env, 0x2000, 0), Ok(0));
        let rfd = env.read_i32(0x2000).unwrap_or(-1);
        let wfd = env.read_i32(0x2004).unwrap_or(-1);

        env.set_on_suspend(move |kernel, _mem| {
            let reason = kernel.active_thread().ok().and_then(|t| t.wait_reason);
            assert!(matches!(reason, Some(WaitReason::PipeRead(_))));
            if let Some(pipe) = kernel.pipes.values_mut().next() {
                assert_eq!(pipe.buf.write(b"hello-pipe"), 10);
            }
            if let Ok(t) = kernel.active_thread_mut() {
                t.wait_reason = None;
            }
            Ok(())
        });

        assert_eq!(sys_read(&mut env, rfd, 0x3000, 64), Ok(Ok(10)));
        assert_eq!(env.read_bytes(0x3000, 10), Ok(b"hello-pipe".to_vec()));

        assert_eq!(sys_close(&mut env, rfd), Ok(0));
        assert_eq!(env.write_bytes(0x3100, b"x"), Ok(()));
        assert_eq!(sys_write(&mut env, wfd, 0x3100, 1), Ok(Err(Errno::Epipe)));
        let pending = env.kernel.active_proc().map(|p| p.sig_pending).unwrap_or(0);
        assert_ne!(pending & sig_bit(SIGPIPE), 0);
    }

    #[test]
    fn dup3_fcntl_scatter_gather_iov_and_append_pwrite_work() {
        let mut env = TestSyscallEnv::new();
        assert_eq!(sys_pipe2(&mut env, 0x2000, O_NONBLOCK), Ok(0));
        let rfd = env.read_i32(0x2000).unwrap_or(-1);
        let wfd = env.read_i32(0x2004).unwrap_or(-1);
        assert_eq!(sys_read(&mut env, rfd, 0x3000, 8), Ok(Err(Errno::Eagain)));

        assert_eq!(sys_dup3(&mut env, rfd, rfd, 0), Err(Errno::Einval));
        assert_eq!(sys_dup3(&mut env, rfd, 20, O_CLOEXEC), Ok(20));
        assert_eq!(sys_fcntl(&mut env, 20, F_GETFD, 0), Ok(1));
        assert_eq!(sys_fcntl(&mut env, 20, F_DUPFD_CLOEXEC, 25), Ok(25));
        assert_eq!(sys_fcntl(&mut env, 20, F_SETFL, 0), Ok(0));
        assert_eq!(sys_fcntl(&mut env, rfd, F_GETFL, 0), Ok(0));
        assert_eq!(sys_close_range(&mut env, 20, 25, 0), Ok(0));

        assert_eq!(env.write_bytes(0x4000, b"wasm"), Ok(()));
        assert_eq!(env.write_bytes(0x4010, b"-os!"), Ok(()));
        assert_eq!(env.write_bytes(0x4100, &IoVec { iov_base: 0x4000, iov_len: 4 }.encode()), Ok(()));
        assert_eq!(env.write_bytes(0x4110, &IoVec { iov_base: 0x4010, iov_len: 4 }.encode()), Ok(()));
        assert_eq!(sys_writev(&mut env, wfd, 0x4100, 2), Ok(Ok(8)));

        assert_eq!(env.write_bytes(0x4300, &IoVec { iov_base: 0x4200, iov_len: 3 }.encode()), Ok(()));
        assert_eq!(env.write_bytes(0x4310, &IoVec { iov_base: 0x4210, iov_len: 5 }.encode()), Ok(()));
        assert_eq!(sys_readv(&mut env, rfd, 0x4300, 2), Ok(Ok(8)));
        assert_eq!(env.read_bytes(0x4200, 3), Ok(b"was".to_vec()));
        assert_eq!(env.read_bytes(0x4210, 5), Ok(b"m-os!".to_vec()));

        assert_eq!(env.kernel.vfs.ensure_file("/log", 0o644, true, false), Ok(()));
        let vfs_ofd = env.kernel.alloc_ofd(
            OpenFileKind::VfsFile { path: "/log".to_string(), offset: 0, dir_index: 0 },
            O_RDWR | O_APPEND,
        );
        if let Ok(p) = env.kernel.active_proc_mut() {
            p.fds.insert(30, FdEntry { ofd_id: vfs_ofd, cloexec: false });
        }
        assert_eq!(env.write_bytes(0x4400, b"AB"), Ok(()));
        assert_eq!(sys_write(&mut env, 30, 0x4400, 2), Ok(Ok(2)));
        assert_eq!(sys_lseek(&mut env, 30, 0, 0), Ok(0));
        assert_eq!(env.write_bytes(0x4402, b"CD"), Ok(()));
        assert_eq!(sys_write(&mut env, 30, 0x4402, 2), Ok(Ok(2)));
        assert_eq!(sys_pwrite64(&mut env, 30, 0x4000, 1, 1), Ok(1));
        assert_eq!(sys_pread64(&mut env, 30, 0x4500, 4, 0), Ok(4));
        assert_eq!(env.read_bytes(0x4500, 4), Ok(b"AwCD".to_vec()));
    }
}

//! Descriptor-table control (`dup*`, `fcntl`, `close*`, `pipe2`, `lseek`) and `ioctl` handlers.

#![forbid(unsafe_code)]

use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    CLOSE_RANGE_CLOEXEC, F_ADD_SEALS, F_DUPFD, F_DUPFD_CLOEXEC, F_GET_SEALS, F_GETFD, F_GETFL,
    F_GETLK, F_SETFD, F_SETFL, F_SETLK, F_SETLKW, FD_CLOEXEC, FIONBIO, FIONREAD, O_APPEND,
    O_CLOEXEC, O_NONBLOCK, O_WRONLY, SIOCGIFADDR, SIOCGIFCONF, SIOCGIFFLAGS, SIOCGIFINDEX,
    SIOCGIFNETMASK, SIOCGIFTXQLEN,
};
use wasmos_abi::wire::{IfConf, IfReq};

use crate::syscall::fs_async::{AsyncFsStep, dispatch_bind_stat, lookup_or_pinned_ofd};
use crate::syscall::seam::{SyscallCtx, SyscallOutcome};
use crate::fd::{
    DirStream, FdEntry, FdOps, MAX_FD_TABLE_SIZE, OpenFileKind, PIPE_CAPACITY_BYTES, PipeChannel,
    VfsFileTarget,
};
use crate::net::{LINK_INDEX, LINK_NAME, NetLink};
use crate::tty::pty_side;
use crate::vfs::CharDevice;

#[path = "ioctl_tty.rs"]
mod ioctl_tty;

pub fn sys_dup(ctx: &mut SyscallCtx<'_>, oldfd: i32, min_fd: i32, cloexec: bool) -> SyscallOutcome {
    sys_dup_inner(ctx, oldfd, min_fd, cloexec, false)
}

fn sys_dup_inner(
    ctx: &mut SyscallCtx<'_>,
    oldfd: i32,
    min_fd: i32,
    cloexec: bool,
    einval_past_rlimit: bool,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        if !(0..MAX_FD_TABLE_SIZE).contains(&min_fd) {
            return Err(Errno::Einval);
        }
        let (ofd_id, newfd) = {
            let p = ctx.kernel.active_proc()?;
            let ofd_id = p.fds.get(&oldfd).ok_or(Errno::Ebadf)?.ofd_id;
            if einval_past_rlimit && min_fd >= p.fd_limit() {
                return Err(Errno::Einval);
            }
            (ofd_id, ctx.kernel.alloc_proc_fd(min_fd)?)
        };
        ctx.kernel.retain_ofd(ofd_id)?;
        ctx.kernel.active_proc_mut()?.fds.insert(newfd, FdEntry { ofd_id, cloexec });
        Ok(i64::from(newfd))
    })();
    res.into()
}

pub fn sys_dup3(ctx: &mut SyscallCtx<'_>, oldfd: i32, newfd: i32, flags: i32) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let fd_limit = ctx.kernel.active_proc()?.fd_limit();
        if !(0..fd_limit).contains(&newfd) {
            return Err(Errno::Ebadf);
        }
        if oldfd == newfd || (flags & !O_CLOEXEC) != 0 {
            return Err(Errno::Einval);
        }
        let pid = ctx.kernel.current_pid;
        if ctx.kernel.fs_async.is_proc_fd_reserved(pid, newfd) {
            return Err(Errno::Ebusy);
        }
        let ofd_id = ctx.kernel.active_proc()?.fds.get(&oldfd).ok_or(Errno::Ebadf)?.ofd_id;
        ctx.kernel.retain_ofd(ofd_id)?;
        if let Some(prev) = ctx.kernel.active_proc_mut()?.fds.remove(&newfd) {
            ctx.kernel.release_locks_on_fd_close(pid, prev.ofd_id);
            ctx.kernel.release_ofd(prev.ofd_id);
        }
        let cloexec = (flags & O_CLOEXEC) != 0;
        ctx.kernel.active_proc_mut()?.fds.insert(newfd, FdEntry { ofd_id, cloexec });
        Ok(i64::from(newfd))
    })();
    res.into()
}

pub fn sys_fcntl(ctx: &mut SyscallCtx<'_>, fd: i32, cmd: i32, arg: u64) -> SyscallOutcome {
    let arg_i32 = i32::from_ne_bytes(u32::try_from(arg & 0xffff_ffff).unwrap_or(0).to_ne_bytes());
    match cmd {
        F_DUPFD => sys_dup_inner(ctx, fd, arg_i32, false, true),
        F_DUPFD_CLOEXEC => sys_dup_inner(ctx, fd, arg_i32, true, true),
        F_GETFD => ctx
            .kernel
            .active_proc()
            .and_then(|p| p.fds.get(&fd).ok_or(Errno::Ebadf))
            .map(|entry| i64::from(entry.cloexec))
            .into(),
        F_SETFD => ctx
            .kernel
            .active_proc_mut()
            .and_then(|p| p.fds.get_mut(&fd).ok_or(Errno::Ebadf))
            .map(|entry| {
                entry.cloexec = (arg_i32 & FD_CLOEXEC) != 0;
                0
            })
            .into(),
        F_GETFL => (|| -> Result<i64, Errno> {
            let ofd_id = ctx.kernel.active_proc()?.fds.get(&fd).ok_or(Errno::Ebadf)?.ofd_id;
            let flags = ctx.kernel.open_files.get(&ofd_id).ok_or(Errno::Ebadf)?.status_flags;
            Ok(i64::from(crate::syscall::riscv::open_flags_out(ctx, flags)))
        })()
        .into(),
        F_SETFL => (|| -> Result<i64, Errno> {
            let arg_i32 = crate::syscall::riscv::open_flags_in(ctx, arg_i32);
            let ofd_id = ctx.kernel.active_proc()?.fds.get(&fd).ok_or(Errno::Ebadf)?.ofd_id;
            let ofd = ctx.kernel.open_files.get_mut(&ofd_id).ok_or(Errno::Ebadf)?;
            // The other flags stay as `open` set them, as on Linux, less those that only
            // matter while opening.
            let settable = O_APPEND | O_NONBLOCK;
            let kept = ofd.status_flags & !settable & !crate::fd::OPEN_ONLY_FLAGS;
            ofd.status_flags = kept | (arg_i32 & settable);
            Ok(0)
        })()
        .into(),
        F_GETLK | F_SETLK | F_SETLKW => crate::fd::locks::fcntl_record_lock(ctx, fd, cmd, arg),
        F_GET_SEALS => crate::syscall::memfd::fcntl_get_seals(ctx, fd),
        F_ADD_SEALS => crate::syscall::memfd::fcntl_add_seals(ctx, fd, arg),
        _ => SyscallOutcome::ok(0),
    }
}

pub fn sys_close(ctx: &mut SyscallCtx<'_>, fd: i32) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let pid = ctx.kernel.current_pid;
        let entry = ctx.kernel.active_proc_mut()?.fds.remove(&fd).ok_or(Errno::Ebadf)?;
        ctx.kernel.release_locks_on_fd_close(pid, entry.ofd_id);
        ctx.kernel.release_ofd(entry.ofd_id);
        Ok(0)
    })();
    res.into()
}

pub fn sys_close_range(
    ctx: &mut SyscallCtx<'_>,
    first: i32,
    last: i32,
    flags: i32,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        if first < 0 || (last >= 0 && last < first) {
            return Err(Errno::Einval);
        }
        let upper = if last < 0 { i32::MAX } else { last };
        if (flags & CLOSE_RANGE_CLOEXEC) != 0 {
            for (&fd, entry) in &mut ctx.kernel.active_proc_mut()?.fds {
                if fd >= first && fd <= upper {
                    entry.cloexec = true;
                }
            }
            return Ok(0);
        }
        let to_close: Vec<(i32, u64)> = ctx
            .kernel
            .active_proc()?
            .fds
            .iter()
            .filter(|(&fd, _)| fd >= first && fd <= upper)
            .map(|(&fd, e)| (fd, e.ofd_id))
            .collect();
        let pid = ctx.kernel.current_pid;
        for (fd, ofd_id) in to_close {
            if let Ok(p) = ctx.kernel.active_proc_mut() {
                p.fds.remove(&fd);
            }
            ctx.kernel.release_locks_on_fd_close(pid, ofd_id);
            ctx.kernel.release_ofd(ofd_id);
        }
        Ok(0)
    })();
    res.into()
}

pub fn sys_pipe2(ctx: &mut SyscallCtx<'_>, fds_ptr: u64, flags: i32) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let cloexec = (flags & O_CLOEXEC) != 0;
        let nonblock = flags & O_NONBLOCK;
        let _ = ctx.mem.check_access(fds_ptr, 8, true)?;
        let (rfd, wfd) = {
            let rfd = ctx.kernel.alloc_proc_fd(0)?;
            (rfd, ctx.kernel.alloc_proc_fd(rfd.saturating_add(1))?)
        };
        let chan = PipeChannel::new(&Arc::clone(&ctx.kernel.budget), PIPE_CAPACITY_BYTES)?;
        let pipe_id = ctx.kernel.next_pipe_id;
        ctx.kernel.next_pipe_id = ctx.kernel.next_pipe_id.saturating_add(1);
        ctx.kernel.pipes.insert(pipe_id, chan);
        // A refused description has closed its own end of the pipe; the other end goes with
        // the description that holds it, or by hand if it has none yet.
        let r_ofd = ctx
            .kernel
            .alloc_ofd(OpenFileKind::PipeRead(pipe_id), nonblock)
            .inspect_err(|_| ctx.kernel.release_unowned_kind(&OpenFileKind::PipeWrite(pipe_id)))?;
        let w_ofd = ctx
            .kernel
            .alloc_ofd(OpenFileKind::PipeWrite(pipe_id), O_WRONLY | nonblock)
            .inspect_err(|_| ctx.kernel.release_ofd(r_ofd))?;
        let p = ctx.kernel.active_proc_mut()?;
        p.fds.insert(rfd, FdEntry { ofd_id: r_ofd, cloexec });
        p.fds.insert(wfd, FdEntry { ofd_id: w_ofd, cloexec });

        let mut pair = [0_u8; 8];
        if let Some(s) = pair.get_mut(..4) {
            s.copy_from_slice(&rfd.to_le_bytes());
        }
        if let Some(s) = pair.get_mut(4..) {
            s.copy_from_slice(&wfd.to_le_bytes());
        }
        ctx.mem.copy_out(fds_ptr, &pair)?;
        Ok(0)
    })();
    res.into()
}

pub fn sys_lseek(ctx: &mut SyscallCtx<'_>, fd: i32, off_u64: u64, whence: i32) -> SyscallOutcome {
    let off = i64::from_ne_bytes(off_u64.to_ne_bytes());
    let ofd_id = match lookup_or_pinned_ofd(ctx.kernel, ctx.tid, fd) {
        Ok((id, OpenFileKind::VfsFile { .. }, _)) => id,
        Ok((_, OpenFileKind::CharDev(_), _)) => return SyscallOutcome::ok(0),
        Ok(_) => return SyscallOutcome::err(Errno::Espipe),
        Err(e) => return SyscallOutcome::err(e),
    };
    if let Err(out) = crate::syscall::fs_async::acquire_ofd_pos(ctx, ofd_id) {
        return out;
    }
    let Some((target, cur_off)) = ctx.kernel.open_files.get(&ofd_id).and_then(|o| match &o.kind {
        OpenFileKind::VfsFile { target, offset, .. } => Some((target.clone(), *offset)),
        _ => None,
    }) else {
        ctx.kernel.clear_fs_async_tid(ctx.tid);
        return SyscallOutcome::err(Errno::Ebadf);
    };
    let res: Result<i64, Errno> = (|| {
        let base_i64 = match whence {
            0 => 0_i64,
            1 => i64::try_from(cur_off).unwrap_or(0),
            2 => match &target {
                VfsFileTarget::Inode { ino, .. } => ctx.kernel.vfs.stat_inode(*ino)?.size,
                VfsFileTarget::Path(path) if ctx.kernel.vfs.is_bind_path(path) => {
                    match dispatch_bind_stat(ctx, ofd_id, path.clone()) {
                        AsyncFsStep::Blocked => return Err(Errno::Eagain),
                        AsyncFsStep::Ready(Ok(st)) => st.size,
                        AsyncFsStep::Ready(Err(e)) => return Err(e),
                    }
                }
                VfsFileTarget::Path(path) => {
                    let view = ctx.kernel.build_proc_view();
                    ctx.kernel.vfs.stat(path, &view)?.size
                }
            },
            _ => return Err(Errno::Einval),
        };
        let next_i64 = base_i64.checked_add(off).filter(|&v| v >= 0).ok_or(Errno::Einval)?;
        let next_u64 = u64::try_from(next_i64).unwrap_or(0);
        let seek_state = match &target {
            VfsFileTarget::Inode { ino, .. } if ctx.kernel.vfs.inode_is_dir(*ino) => {
                let mut st = ctx
                    .kernel
                    .open_files
                    .get(&ofd_id)
                    .and_then(|o| match &o.kind {
                        OpenFileKind::VfsFile { dir: DirStream::Cursor(s), .. } => Some(s.clone()),
                        _ => None,
                    })
                    .unwrap_or_default();
                ctx.kernel.vfs.seek_dir_inode(*ino, &mut st, next_u64);
                Some(st)
            }
            _ => None,
        };
        if let Some(ofd) = ctx.kernel.open_files.get_mut(&ofd_id) {
            if let OpenFileKind::VfsFile { offset, dir, .. } = &mut ofd.kind {
                *offset = next_u64;
                if let Some(st) = seek_state {
                    *dir = DirStream::Cursor(st);
                } else {
                    let idx = usize::try_from(next_u64).unwrap_or(usize::MAX);
                    let held = match dir {
                        DirStream::Snapshot { held, .. } if next_u64 != 0 => held.take(),
                        _ => None,
                    };
                    *dir = DirStream::Snapshot { index: idx, held };
                }
            }
        }
        Ok(next_i64)
    })();
    if whence == 2 && matches!(res, Err(Errno::Eagain)) && ctx.kernel.fs_async.has_pending(ctx.tid) {
        return SyscallOutcome::Block;
    }
    ctx.kernel.clear_fs_async_tid(ctx.tid);
    res.into()
}

/// The interface an `ifreq` names: `None` for loopback, the OS's link to a network for
/// `eth0` when it has one, `ENODEV` for any other name.
fn named_iface(ifr: &IfReq, link: Option<NetLink>) -> Result<Option<NetLink>, Errno> {
    if ifr.is_loopback() {
        return Ok(None);
    }
    let name = ifr.ifr_name.split(|&b| b == 0).next().unwrap_or(&[]);
    link.filter(|_| name == LINK_NAME.as_bytes()).map(Some).ok_or(Errno::Enodev)
}

/// The interface ioctls on a socket: loopback and, for an OS on a network, its link
/// (`docs/arch.md` §12.6).
fn ioctl_socket(ctx: &mut SyscallCtx<'_>, req: u64, arg_ptr: u64) -> Result<i64, Errno> {
    let link = ctx.kernel.net.config.link().copied();
    if req == SIOCGIFCONF {
        let mut conf = ctx.read_struct::<IfConf>(arg_ptr)?;
        let mut lo = IfReq::with_name(b"lo");
        lo.set_ipv4([127, 0, 0, 1]);
        let mut recs = lo.encode().to_vec();
        if let Some(link) = link {
            let mut eth = IfReq::with_name(LINK_NAME.as_bytes());
            eth.set_ipv4(link.addr().octets());
            recs.extend_from_slice(&eth.encode());
        }
        let take = if conf.ifc_buf == 0 {
            recs.len()
        } else {
            let cap = usize::try_from(conf.ifc_len.max(0)).unwrap_or(0).min(recs.len());
            let take = (cap / IfReq::BYTES).saturating_mul(IfReq::BYTES);
            if let Some(slice) = recs.get(..take) {
                ctx.mem.copy_out(conf.ifc_buf, slice)?;
            }
            take
        };
        conf.ifc_len = i32::try_from(take).unwrap_or(0);
        ctx.write_struct(arg_ptr, &conf)?;
        return Ok(0);
    }
    if !matches!(req, SIOCGIFFLAGS | SIOCGIFADDR | SIOCGIFNETMASK | SIOCGIFINDEX | SIOCGIFTXQLEN) {
        return Err(Errno::Enotty);
    }
    let mut ifr = ctx.read_struct::<IfReq>(arg_ptr)?;
    let iface = named_iface(&ifr, link)?;
    match req {
        // `IFF_UP | IFF_RUNNING` and `IFF_LOOPBACK`, or `IFF_BROADCAST | IFF_MULTICAST`.
        SIOCGIFFLAGS => ifr.set_flags(if iface.is_some() { 0x1043 } else { 0x49 }),
        SIOCGIFADDR => ifr.set_ipv4(iface.map_or([127, 0, 0, 1], |l| l.addr().octets())),
        SIOCGIFNETMASK => ifr.set_ipv4(iface.map_or([255, 0, 0, 0], |l| l.netmask().octets())),
        SIOCGIFINDEX => ifr.set_ifindex(iface.map_or(1, |_| i32::try_from(LINK_INDEX).unwrap_or(2))),
        _ => ifr.set_qlen(1000),
    }
    ctx.write_struct(arg_ptr, &ifr)?;
    Ok(0)
}

pub fn sys_ioctl(ctx: &mut SyscallCtx<'_>, fd: i32, req: u64, arg_ptr: u64) -> SyscallOutcome {
    // The request is an `unsigned int`; libc's `int` parameter arrives sign-extended.
    let req = req & 0xffff_ffff;
    let res = (|| -> Result<i64, Errno> {
        let (ofd_id, kind) = {
            let ofd_id = ctx.kernel.active_proc()?.fds.get(&fd).ok_or(Errno::Ebadf)?.ofd_id;
            let ofd = ctx.kernel.open_files.get(&ofd_id).ok_or(Errno::Ebadf)?;
            (ofd_id, ofd.kind.clone())
        };

        if req == FIONBIO {
            let nb = ctx.mem.read_i32(arg_ptr)? != 0;
            if let Some(ofd) = ctx.kernel.open_files.get_mut(&ofd_id) {
                if nb {
                    ofd.status_flags |= O_NONBLOCK;
                } else {
                    ofd.status_flags &= !O_NONBLOCK;
                }
            }
            return Ok(0);
        }
        if req == FIONREAD {
            let avail = kind.readable_bytes(ctx.kernel).unwrap_or(0);
            ctx.mem.write_i32(arg_ptr, i32::try_from(avail).unwrap_or(i32::MAX))?;
            return Ok(0);
        }
        if matches!(kind, OpenFileKind::Socket(_)) {
            return ioctl_socket(ctx, req, arg_ptr);
        }
        if let Some((idx, master)) = pty_side(&kind) {
            return ioctl_tty::ioctl_pty(ctx, idx, master, req, arg_ptr);
        }
        if !matches!(kind, OpenFileKind::Tty | OpenFileKind::CharDev(CharDevice::Tty))
            || !ctx.kernel.tty.enabled
        {
            return Err(Errno::Enotty);
        }
        ioctl_tty::ioctl_console(ctx, req, arg_ptr)
    })();
    res.into()
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use wasmos_abi::linux::{AF_INET, SOCK_DGRAM, TCGETS, TIOCGWINSZ, TIOCSWINSZ};
    use wasmos_abi::wire::WinSize;

    use super::*;
    use crate::mem::{GuestMem, GuestMemExt};
    use crate::signal::{KSigAction, SIGWINCH, sig_bit};
    use crate::syscall::SyscallHarness;
    use crate::syscall::io::sys_write;

    #[test]
    fn ioctl_fionbio_fionread_tty_and_socket_ifconf_work() {
        let mut h = SyscallHarness::new();
        let pair_ptr = h.alloc(16);
        assert_eq!(h.call(|c| sys_pipe2(c, pair_ptr, 0)), SyscallOutcome::ok(0));
        let rfd = h.mem.read_i32(pair_ptr).unwrap_or(-1);
        let wfd = h.mem.read_i32(pair_ptr.saturating_add(4)).unwrap_or(-1);

        let data_ptr = h.alloc(16);
        let int_ptr = h.alloc(16);
        assert_eq!(h.mem.write_bytes(data_ptr, b"abcdef"), Ok(()));
        assert_eq!(h.call(|c| sys_write(c, wfd, data_ptr, 6)), SyscallOutcome::ok(6));
        assert_eq!(h.call(|c| sys_ioctl(c, rfd, FIONREAD, int_ptr)), SyscallOutcome::ok(0));
        assert_eq!(h.mem.read_i32(int_ptr), Ok(6));

        assert_eq!(h.mem.write_i32(int_ptr, 1), Ok(()));
        assert_eq!(h.call(|c| sys_ioctl(c, rfd, FIONBIO, int_ptr)), SyscallOutcome::ok(0));
        let term_ptr = h.alloc(64);
        assert_eq!(h.call(|c| sys_ioctl(c, 1, TCGETS, term_ptr)), SyscallOutcome::err(Errno::Enotty));

        h.kernel.tty.enabled = true;
        let tty_ofd = h.kernel.alloc_ofd(OpenFileKind::Tty, 0).unwrap_or_default();
        if let Ok(p) = h.kernel.active_proc_mut() {
            p.fds.insert(10, FdEntry { ofd_id: tty_ofd, cloexec: false });
            let _ = p.sig_actions.set(SIGWINCH, KSigAction { handler: 4, ..KSigAction::default() });
        }
        assert_eq!(h.call(|c| sys_ioctl(c, 10, TCGETS, term_ptr)), SyscallOutcome::ok(0));
        let ws = WinSize { rows: 40, cols: 120, xpixel: 0, ypixel: 0 };
        let ws_in = h.alloc(16);
        let ws_out = h.alloc(16);
        assert_eq!(h.mem.write_struct(ws_in, &ws), Ok(()));
        assert_eq!(h.call(|c| sys_ioctl(c, 10, TIOCSWINSZ, ws_in)), SyscallOutcome::ok(0));
        assert_eq!(h.call(|c| sys_ioctl(c, 10, TIOCGWINSZ, ws_out)), SyscallOutcome::ok(0));
        assert_eq!(h.mem.read_struct::<WinSize>(ws_out), Ok(ws));
        let pending = h.kernel.active_proc().map(|p| p.sig_pending.mask()).unwrap_or(0);
        assert_ne!(pending & sig_bit(SIGWINCH), 0);

        let Ok((sid, _, _)) = h.kernel.net.create_socket(i32::from(AF_INET), SOCK_DGRAM, 0) else {
            panic!("create_socket failed");
        };
        let sock_ofd = h.kernel.alloc_ofd(OpenFileKind::Socket(sid), 0).unwrap_or_default();
        if let Ok(p) = h.kernel.active_proc_mut() {
            p.fds.insert(11, FdEntry { ofd_id: sock_ofd, cloexec: false });
        }
        let conf_ptr = h.alloc(16);
        let recs_ptr = h.alloc(128);
        assert_eq!(h.mem.write_struct(conf_ptr, &IfConf { ifc_len: 80, ifc_buf: recs_ptr }), Ok(()));
        assert_eq!(h.call(|c| sys_ioctl(c, 11, SIOCGIFCONF, conf_ptr)), SyscallOutcome::ok(0));
        assert_eq!(h.mem.read_struct::<IfConf>(conf_ptr).map(|c| c.ifc_len), Ok(40), "an OS on no network has `lo`");
        let ifr_ptr = h.alloc(64);
        assert_eq!(h.mem.write_struct(ifr_ptr, &IfReq::with_name(LINK_NAME.as_bytes())), Ok(()));
        assert_eq!(h.call(|c| sys_ioctl(c, 11, SIOCGIFADDR, ifr_ptr)), SyscallOutcome::err(Errno::Enodev));
        // On a network it has its link as well.
        h.kernel.net.config.link = NetLink::new([10, 42, 0, 4].into(), 24, [10, 42, 0, 1].into());
        assert_eq!(h.mem.write_struct(conf_ptr, &IfConf { ifc_len: 80, ifc_buf: recs_ptr }), Ok(()));
        assert_eq!(h.call(|c| sys_ioctl(c, 11, SIOCGIFCONF, conf_ptr)), SyscallOutcome::ok(0));
        assert_eq!(h.mem.read_struct::<IfConf>(conf_ptr).map(|c| c.ifc_len), Ok(80));
        assert_eq!(h.call(|c| sys_ioctl(c, 11, SIOCGIFADDR, ifr_ptr)), SyscallOutcome::ok(0));
        assert_eq!(h.mem.read_bytes(ifr_ptr.saturating_add(20), 4), Ok(vec![10, 42, 0, 4]));
        assert_eq!(h.call(|c| sys_ioctl(c, 11, SIOCGIFNETMASK, ifr_ptr)), SyscallOutcome::ok(0));
        assert_eq!(h.mem.read_bytes(ifr_ptr.saturating_add(20), 4), Ok(vec![255, 255, 255, 0]));
        assert_eq!(h.mem.write_struct(ifr_ptr, &IfReq::with_name(b"lo")), Ok(()));
        assert_eq!(h.call(|c| sys_ioctl(c, 11, SIOCGIFADDR, ifr_ptr)), SyscallOutcome::ok(0));
        assert_eq!(h.mem.read_bytes(ifr_ptr.saturating_add(20), 4), Ok(vec![127, 0, 0, 1]));
        assert_eq!(h.call(|c| sys_ioctl(c, 11, SIOCGIFTXQLEN, ifr_ptr)), SyscallOutcome::ok(0));
        assert_eq!(h.mem.read_i32(ifr_ptr.saturating_add(16)), Ok(1000));
    }
}

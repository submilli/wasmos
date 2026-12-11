//! Terminal `ioctl`s: the session console (`KernelState::tty`) and both sides of a
//! pseudo-terminal pair (`tty/pty.rs`). As on Linux, termios and window-size requests on a
//! master act on its slave, and `TIOCGPTN` / `TIOCSPTLCK` / `TIOCGPTPEER` are master-only.

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    EPOLLRDNORM, EPOLLWRNORM, O_ACCMODE, O_CLOEXEC, O_NOCTTY, O_NONBLOCK, POLLIN, POLLOUT, TCFLSH,
    TCGETS, TCSBRK, TCSETS, TCSETSF, TCSETSW, TCXONC, TIOCGPGRP, TIOCGPTLCK, TIOCGPTN, TIOCGPTPEER, TIOCGSID, TIOCGWINSZ, TIOCNOTTY,
    TIOCOUTQ, TIOCSCTTY, TIOCSPGRP, TIOCSPTLCK, TIOCSWINSZ,
};
use wasmos_abi::wire::{Termios, WinSize};

use crate::fd::FdEntry;
use crate::syscall::seam::SyscallCtx;

/// Console requests, as before pseudo-terminals existed.
pub(super) fn ioctl_console(ctx: &mut SyscallCtx<'_>, req: u64, arg_ptr: u64) -> Result<i64, Errno> {
    match req {
        TCGETS => {
            let termios = ctx.kernel.tty.termios;
            ctx.write_struct(arg_ptr, &termios)?;
        }
        TCSETS | TCSETSW | TCSETSF => {
            let next = ctx.read_struct::<Termios>(arg_ptr)?;
            ctx.kernel.tty.apply_termios(next, req == TCSETSF);
        }
        TIOCGWINSZ => {
            let ws = ctx.kernel.tty.winsize;
            ctx.write_struct(arg_ptr, &ws)?;
        }
        TIOCSWINSZ => {
            let ws = ctx.read_struct::<WinSize>(arg_ptr)?;
            ctx.kernel.apply_tty_resize(ws);
        }
        TIOCGPGRP => ctx.mem.write_i32(arg_ptr, ctx.kernel.tty.fg_pgid)?,
        TIOCSPGRP => {
            let pgid = ctx.mem.read_i32(arg_ptr)?;
            if pgid <= 0 {
                return Err(Errno::Einval);
            }
            ctx.kernel.tty.fg_pgid = pgid;
        }
        TIOCGSID => ctx.mem.write_i32(arg_ptr, ctx.kernel.tty.session_sid)?,
        TIOCSCTTY => {
            let (sid, pgid) = {
                let p = ctx.kernel.active_proc()?;
                (p.sid, p.pgid)
            };
            ctx.kernel.tty.session_sid = sid;
            ctx.kernel.tty.fg_pgid = pgid;
        }
        TIOCOUTQ => ctx.mem.write_i32(arg_ptr, 0)?,
        _ => return Err(Errno::Enotty),
    }
    Ok(0)
}

/// Requests on the `master` or slave of pair `idx`.
pub(super) fn ioctl_pty(
    ctx: &mut SyscallCtx<'_>,
    idx: u32,
    master: bool,
    req: u64,
    arg: u64,
) -> Result<i64, Errno> {
    let (pid, sid, pgid) = {
        let p = ctx.kernel.active_proc()?;
        (p.pid, p.sid, p.pgid)
    };
    let is_ctty = ctx.kernel.ptys.ctty_of(sid) == Some(idx);
    let pair = ctx.kernel.ptys.get(idx).ok_or(Errno::Ebadf)?;
    if !master && pair.hung_up() {
        // Linux's `hung_up_tty_ioctl`.
        return Err(if req == TIOCSPGRP { Errno::Enotty } else { Errno::Eio });
    }
    let (termios, winsize, locked) = (pair.term.termios, pair.term.winsize, pair.locked);
    let (session, fg_pgid, queued) = (pair.term.session_sid, pair.term.fg_pgid, pair.master_readable_len());
    match req {
        TIOCGPTN | TIOCGPTLCK | TIOCSPTLCK | TIOCGPTPEER if !master => Err(Errno::Enotty),
        TCGETS => ctx.write_struct(arg, &termios).map(|()| 0),
        TCSETS | TCSETSW | TCSETSF => {
            let next = ctx.read_struct::<Termios>(arg)?;
            let pair = ctx.kernel.ptys.get_mut(idx).ok_or(Errno::Ebadf)?;
            pair.term.apply_termios(next, req == TCSETSF);
            let (readable, wq) = (pair.term.can_read_immediately(), pair.slave_wq.clone());
            if readable {
                let _ = ctx.kernel.notify_wq(&wq, POLLIN | EPOLLRDNORM);
            }
            Ok(0)
        }
        TIOCGWINSZ => ctx.write_struct(arg, &winsize).map(|()| 0),
        TIOCSWINSZ => {
            let ws = ctx.read_struct::<WinSize>(arg)?;
            ctx.kernel.pty_set_winsize(idx, ws).map(|()| 0)
        }
        TIOCGPTN => ctx.mem.write_u32(arg, idx).map(|()| 0),
        TIOCGPTLCK => ctx.mem.write_i32(arg, i32::from(locked)).map(|()| 0),
        TIOCSPTLCK => set_lock(ctx, idx, arg),
        TIOCGPTPEER => open_peer(ctx, idx, arg),
        TIOCGPGRP if master || is_ctty => ctx.mem.write_i32(arg, fg_pgid).map(|()| 0),
        TIOCGSID if (master || is_ctty) && session > 0 => ctx.mem.write_i32(arg, session).map(|()| 0),
        TIOCGPGRP | TIOCGSID => Err(Errno::Enotty),
        TIOCSPGRP => set_fg_pgrp(ctx, idx, is_ctty, sid, arg),
        TIOCSCTTY => set_ctty(ctx, idx, (pid, sid, pgid), is_ctty, session, arg),
        TIOCNOTTY if is_ctty => {
            if pid == sid {
                ctx.kernel.pty_disassociate_session(sid, false);
            }
            Ok(0)
        }
        TIOCNOTTY => Err(Errno::Enotty),
        TCSBRK | TCXONC => Ok(0),
        TCFLSH => flush(ctx, idx, master, arg),
        TIOCOUTQ => {
            let n = if master { 0 } else { queued };
            ctx.mem.write_i32(arg, i32::try_from(n).unwrap_or(i32::MAX)).map(|()| 0)
        }
        _ => Err(Errno::Enotty),
    }
}

/// `TCFLSH` with `TCIFLUSH` (0), `TCOFLUSH` (1) or `TCIOFLUSH` (2), named from the side it is
/// called on: the master's input is the slave's output.
fn flush(ctx: &mut SyscallCtx<'_>, idx: u32, master: bool, arg: u64) -> Result<i64, Errno> {
    let (input, output) = match arg {
        0 => (true, false),
        1 => (false, true),
        2 => (true, true),
        _ => return Err(Errno::Einval),
    };
    let (slave_in, slave_out) = if master { (output, input) } else { (input, output) };
    let pair = ctx.kernel.ptys.get_mut(idx).ok_or(Errno::Ebadf)?;
    pair.flush(slave_in, slave_out);
    let (master_wq, slave_wq) = (pair.master_wq.clone(), pair.slave_wq.clone());
    let _ = ctx.kernel.notify_wq(&master_wq, POLLOUT | EPOLLWRNORM);
    let _ = ctx.kernel.notify_wq(&slave_wq, POLLOUT | EPOLLWRNORM);
    Ok(0)
}

fn set_lock(ctx: &mut SyscallCtx<'_>, idx: u32, arg: u64) -> Result<i64, Errno> {
    let lock = ctx.mem.read_i32(arg)? != 0;
    ctx.kernel.ptys.get_mut(idx).ok_or(Errno::Ebadf)?.locked = lock;
    Ok(0)
}

/// `TIOCGPTPEER`: opens the slave with open flags `arg`, as `open("/dev/pts/<n>")` would.
fn open_peer(ctx: &mut SyscallCtx<'_>, idx: u32, arg: u64) -> Result<i64, Errno> {
    let flags = i32::try_from(arg & 0xffff_ffff).unwrap_or(0);
    let kind = ctx.kernel.pty_slave_kind(idx)?;
    let fd = ctx.kernel.alloc_proc_fd(0)?;
    let ofd_id = ctx.kernel.alloc_ofd(kind.clone(), flags & (O_ACCMODE | O_NONBLOCK))?;
    if (flags & O_NOCTTY) == 0 {
        ctx.kernel.pty_open_acquires_ctty(&kind, ctx.pid);
    }
    let cloexec = (flags & O_CLOEXEC) != 0;
    ctx.kernel.active_proc_mut()?.fds.insert(fd, FdEntry { ofd_id, cloexec });
    Ok(i64::from(fd))
}

/// `TIOCSPGRP`: only on the caller's controlling terminal, to a group of its session.
fn set_fg_pgrp(ctx: &mut SyscallCtx<'_>, idx: u32, is_ctty: bool, sid: i32, arg: u64) -> Result<i64, Errno> {
    if !is_ctty {
        return Err(Errno::Enotty);
    }
    let pgid = ctx.mem.read_i32(arg)?;
    if pgid < 0 {
        return Err(Errno::Einval);
    }
    if !ctx.kernel.processes.values().any(|p| p.pgid == pgid && p.sid == sid) {
        return Err(Errno::Eperm);
    }
    ctx.kernel.ptys.get_mut(idx).ok_or(Errno::Ebadf)?.term.fg_pgid = pgid;
    Ok(0)
}

/// `TIOCSCTTY`: a session leader without a controlling terminal takes this one. One that
/// another session has is taken from it only with `arg == 1` (the caller is root).
fn set_ctty(
    ctx: &mut SyscallCtx<'_>,
    idx: u32,
    (pid, sid, pgid): (i32, i32, i32),
    is_ctty: bool,
    session: i32,
    arg: u64,
) -> Result<i64, Errno> {
    if is_ctty {
        return Ok(0);
    }
    if pid != sid || ctx.kernel.session_has_ctty(sid) {
        return Err(Errno::Eperm);
    }
    if session > 0 && arg != 1 {
        return Err(Errno::Eperm);
    }
    let pair = ctx.kernel.ptys.get_mut(idx).ok_or(Errno::Ebadf)?;
    pair.term.session_sid = sid;
    pair.term.fg_pgid = pgid;
    Ok(0)
}

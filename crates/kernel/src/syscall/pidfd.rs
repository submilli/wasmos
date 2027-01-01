//! Process file descriptor syscalls (`pidfd_open`, `pidfd_send_signal`, `pidfd_getfd`) and
//! `waitid(P_PIDFD)` lookup.

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{O_NONBLOCK, PIDFD_NONBLOCK};
use wasmos_abi::signal::{SI_TKILL, SigInfo};

use super::seam::{SyscallCtx, SyscallOutcome};
use crate::fd::{FdEntry, OpenFileKind};
use crate::signal::user_siginfo;

fn lookup_pidfd(ctx: &SyscallCtx<'_>, pidfd: i32) -> Result<i32, Errno> {
    let ofd_id = ctx
        .kernel
        .active_fds()?
        .get(&pidfd)
        .ok_or(Errno::Ebadf)?
        .ofd_id;
    let ofd = ctx.kernel.open_files.get(&ofd_id).ok_or(Errno::Ebadf)?;
    let OpenFileKind::PidFd(id) = ofd.kind else {
        return Err(Errno::Ebadf);
    };
    ctx.kernel.pidfds.get(id).map(|p| p.pid).ok_or(Errno::Ebadf)
}

/// Resolves `P_PIDFD` for `waitid(2)`: returns `(target_pid, nonblock)`.
///
/// Linux returns `EINVAL` for negative `upid` or an open non-pidfd descriptor, and `EBADF`
/// when `upid` is not open in the caller's table.
pub(super) fn resolve_waitid_pidfd(ctx: &SyscallCtx<'_>, upid: i32) -> Result<(i32, bool), Errno> {
    if upid < 0 {
        return Err(Errno::Einval);
    }
    let ofd_id = ctx
        .kernel
        .active_fds()?
        .get(&upid)
        .ok_or(Errno::Ebadf)?
        .ofd_id;
    let ofd = ctx.kernel.open_files.get(&ofd_id).ok_or(Errno::Ebadf)?;
    let OpenFileKind::PidFd(id) = ofd.kind else {
        return Err(Errno::Einval);
    };
    let pid = ctx.kernel.pidfds.get(id).map(|p| p.pid).ok_or(Errno::Einval)?;
    Ok((pid, (ofd.status_flags & O_NONBLOCK) != 0))
}

/// `SYS_pidfd_open(pid, flags)`.
pub fn sys_pidfd_open(ctx: &mut SyscallCtx<'_>, pid: i32, flags: i32) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        if pid <= 0 || (flags & !PIDFD_NONBLOCK) != 0 {
            return Err(Errno::Einval);
        }
        let exited = if ctx.kernel.processes.contains_key(&pid) {
            false
        } else if ctx.kernel.zombies.contains_key(&pid) {
            true
        } else if ctx.kernel.threads.contains_key(&pid) {
            // Non-leader thread without `PIDFD_THREAD`: Linux returns `EINVAL`.
            return Err(Errno::Einval);
        } else {
            return Err(Errno::Esrch);
        };
        let fd = ctx.kernel.alloc_proc_fd(0)?;
        let ofd_id = ctx
            .kernel
            .prepare_pidfd(pid, exited, (flags & PIDFD_NONBLOCK) != 0)?;
        ctx.kernel
            .active_fds_mut()?
            .insert(fd, FdEntry { ofd_id, cloexec: true });
        Ok(i64::from(fd))
    })();
    res.into()
}

/// `SYS_pidfd_send_signal(pidfd, sig, info_ptr, flags)`.
pub fn sys_pidfd_send_signal(
    ctx: &mut SyscallCtx<'_>,
    pidfd: i32,
    sig: i32,
    info_ptr: u64,
    flags: i32,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        if flags != 0 {
            return Err(Errno::Einval);
        }
        let target_pid = lookup_pidfd(ctx, pidfd)?;
        if !(0..=64).contains(&sig) {
            return Err(Errno::Einval);
        }
        let sig_u8 = u8::try_from(sig).map_err(|_| Errno::Einval)?;
        let queued_info = if info_ptr != 0 {
            let info = ctx.read_struct::<SigInfo>(info_ptr)?;
            if info.si_signo != sig {
                return Err(Errno::Einval);
            }
            if (info.si_code >= 0 || info.si_code == SI_TKILL) && ctx.pid != target_pid {
                return Err(Errno::Eperm);
            }
            Some(info)
        } else {
            None
        };
        if !ctx.kernel.processes.contains_key(&target_pid)
            && !ctx.kernel.zombies.contains_key(&target_pid)
        {
            return Err(Errno::Esrch);
        }
        if sig_u8 == 0 {
            return Ok(0);
        }
        if let Some(info) = queued_info {
            ctx.kernel.queue_signal_to_pid(target_pid, sig_u8, info)?;
        } else {
            let info = user_siginfo(sig_u8, ctx.pid, false);
            ctx.kernel.send_signal_to_pid_info(target_pid, sig_u8, info);
        }
        Ok(0)
    })();
    res.into()
}

/// `SYS_pidfd_getfd(pidfd, targetfd, flags)`.
pub fn sys_pidfd_getfd(
    ctx: &mut SyscallCtx<'_>,
    pidfd: i32,
    targetfd: i32,
    flags: i32,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        if flags != 0 {
            return Err(Errno::Einval);
        }
        let target_pid = lookup_pidfd(ctx, pidfd)?;
        if !ctx.kernel.processes.contains_key(&target_pid) {
            return if ctx.kernel.zombies.contains_key(&target_pid) {
                Err(Errno::Ebadf)
            } else {
                Err(Errno::Esrch)
            };
        }
        let target_ofd_id = ctx
            .kernel
            .proc_fds(target_pid)
            .and_then(|fds| fds.get(&targetfd))
            .ok_or(Errno::Ebadf)?
            .ofd_id;
        if !ctx.kernel.open_files.contains_key(&target_ofd_id) {
            return Err(Errno::Ebadf);
        }
        let newfd = ctx.kernel.alloc_proc_fd(0)?;
        ctx.kernel.retain_ofd(target_ofd_id)?;
        ctx.kernel
            .active_fds_mut()?
            .insert(newfd, FdEntry { ofd_id: target_ofd_id, cloexec: true });
        Ok(i64::from(newfd))
    })();
    res.into()
}

//! Extended POSIX/Linux signal and wait syscalls (`rt_sigtimedwait`, `rt_sigqueueinfo`,
//! `rt_tgsigqueueinfo`, `signalfd4`, and `waitid`; `docs/arch-plan.md` M5-03).

#![forbid(unsafe_code)]

use std::time::Duration;

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    __WALL, __WCLONE, __WNOTHREAD, EPOLLRDNORM, O_NONBLOCK, O_RDWR, P_ALL, P_PGID, P_PID, P_PIDFD,
    POLLIN, SFD_CLOEXEC, SFD_NONBLOCK, WCONTINUED, WEXITED, WNOHANG, WNOWAIT, WSTOPPED,
};
use wasmos_abi::signal::{
    CLD_CONTINUED, CLD_DUMPED, CLD_EXITED, CLD_KILLED, CLD_STOPPED, SI_TKILL, SIGCHLD, SIGCONT,
    SIGKILL, SIGSTOP, SigInfo,
};
use wasmos_abi::wire::{RUsage, Timespec};

use super::seam::{SyscallBlockState, SyscallCtx, SyscallOutcome};
use crate::fd::{FdEntry, OpenFileKind};
use crate::signal::{dequeue_from_pair, sig_bit};

const UNBLOCKABLE: u64 = sig_bit(SIGKILL) | sig_bit(SIGSTOP);

/// `SYS_rt_sigtimedwait(uthese_ptr, uinfo_ptr, uts_ptr, sigsetsize)`.
///
/// Implements `sigwait`, `sigwaitinfo`, and `sigtimedwait`: dequeues the highest-priority pending
/// signal in `*uthese_ptr` (lowest real-time signal in FIFO order) without invoking any signal
/// handler, or blocks until a matching signal arrives, an unmasked signal interrupts (`-EINTR`,
/// never `SA_RESTART`), or `*uts_ptr` expires (`-EAGAIN`).
pub fn sys_rt_sigtimedwait(
    ctx: &mut SyscallCtx<'_>,
    uthese_ptr: u64,
    uinfo_ptr: u64,
    uts_ptr: u64,
    sigsetsize: u64,
) -> SyscallOutcome {
    let (wait_mask, deadline, poll_only) = match ctx.block_state() {
        SyscallBlockState::SigTimedWait {
            wait_mask,
            deadline,
        } => (wait_mask, deadline, false),
        _ => {
            if sigsetsize != 8 {
                return SyscallOutcome::err(Errno::Einval);
            }
            let raw_these = match ctx.mem.read_u64(uthese_ptr) {
                Ok(m) => m,
                Err(e) => return SyscallOutcome::err(e),
            };
            let (dl, is_zero) = if uts_ptr != 0 {
                let ts = match ctx.read_struct::<Timespec>(uts_ptr) {
                    Ok(t) => t,
                    Err(e) => return SyscallOutcome::err(e),
                };
                if ts.secs < 0 || !(0..1_000_000_000).contains(&ts.nsecs) {
                    return SyscallOutcome::err(Errno::Einval);
                }
                let dur = Duration::new(
                    u64::try_from(ts.secs).unwrap_or(0),
                    u32::try_from(ts.nsecs).unwrap_or(0),
                );
                let now = ctx.kernel.clock.now_instant();
                (Some(now.checked_add(dur).unwrap_or(now)), dur.is_zero())
            } else {
                (None, false)
            };
            let mask = raw_these & !UNBLOCKABLE;
            ctx.set_block_state(SyscallBlockState::SigTimedWait {
                wait_mask: mask,
                deadline: dl,
            });
            (mask, dl, is_zero)
        }
    };

    if uinfo_ptr != 0 {
        let len = u64::try_from(SigInfo::BYTES).unwrap_or(128);
        if let Err(e) = ctx.mem.check_access(uinfo_ptr, len, true) {
            ctx.clear_block_state();
            return SyscallOutcome::err(e);
        }
    }

    if wait_mask != 0 {
        let held = !wait_mask;
        let dequeued = match (
            ctx.kernel.threads.get_mut(&ctx.tid),
            ctx.kernel.processes.get_mut(&ctx.pid),
        ) {
            (Some(t), Some(p)) => dequeue_from_pair(&mut t.sig_pending, &mut p.sig_pending, held),
            (Some(t), None) => t.sig_pending.dequeue_unmasked(held),
            (None, Some(p)) => p.sig_pending.dequeue_unmasked(held),
            (None, None) => None,
        };
        if let Some((sig, info)) = dequeued {
            ctx.clear_block_state();
            if uinfo_ptr != 0 {
                if let Err(e) = ctx.write_struct(uinfo_ptr, &info) {
                    return SyscallOutcome::err(e);
                }
            }
            return SyscallOutcome::ok(i64::from(sig));
        }
    }

    if let Some(sig_out) = ctx.check_signals_for_wait(false) {
        if sig_out != SyscallOutcome::Block {
            ctx.clear_block_state();
        }
        return sig_out;
    }

    if let Some(dl) = deadline {
        if poll_only || ctx.kernel.clock.now_instant() >= dl {
            ctx.clear_block_state();
            return SyscallOutcome::err(Errno::Eagain);
        }
        return ctx.block_until_deadline(dl);
    }
    ctx.block_until_signal()
}

/// `SYS_rt_sigqueueinfo(tgid, sig, uinfo_ptr)`.
pub fn sys_rt_sigqueueinfo(
    ctx: &mut SyscallCtx<'_>,
    tgid: i32,
    sig: i32,
    uinfo_ptr: u64,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        if !(0..=64).contains(&sig) {
            return Err(Errno::Einval);
        }
        let mut info = ctx.read_struct::<SigInfo>(uinfo_ptr)?;
        if (info.si_code >= 0 || info.si_code == SI_TKILL) && ctx.pid != tgid {
            return Err(Errno::Eperm);
        }
        if tgid <= 0
            || (!ctx.kernel.processes.contains_key(&tgid)
                && !ctx.kernel.zombies.contains_key(&tgid))
        {
            return Err(Errno::Esrch);
        }
        if sig == 0 {
            return Ok(0);
        }
        let sig_u8 = u8::try_from(sig).map_err(|_| Errno::Einval)?;
        info.si_signo = sig;
        ctx.kernel.queue_signal_to_pid(tgid, sig_u8, info)?;
        Ok(0)
    })();
    res.into()
}

/// `SYS_rt_tgsigqueueinfo(tgid, tid, sig, uinfo_ptr)`.
pub fn sys_rt_tgsigqueueinfo(
    ctx: &mut SyscallCtx<'_>,
    tgid: i32,
    tid: i32,
    sig: i32,
    uinfo_ptr: u64,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        if tid <= 0 || tgid <= 0 || !(0..=64).contains(&sig) {
            return Err(Errno::Einval);
        }
        let mut info = ctx.read_struct::<SigInfo>(uinfo_ptr)?;
        if (info.si_code >= 0 || info.si_code == SI_TKILL) && ctx.pid != tgid {
            return Err(Errno::Eperm);
        }
        let thread_pid = ctx
            .kernel
            .threads
            .get(&tid)
            .map(|t| t.pid)
            .ok_or(Errno::Esrch)?;
        if thread_pid != tgid {
            return Err(Errno::Esrch);
        }
        if sig == 0 {
            return Ok(0);
        }
        let sig_u8 = u8::try_from(sig).map_err(|_| Errno::Einval)?;
        info.si_signo = sig;
        ctx.kernel.queue_signal_to_tid(tid, sig_u8, info)?;
        Ok(0)
    })();
    res.into()
}

/// `SYS_signalfd4(ufd, user_mask_ptr, sizemask, flags)`.
pub fn sys_signalfd4(
    ctx: &mut SyscallCtx<'_>,
    ufd: i32,
    user_mask_ptr: u64,
    sizemask: u64,
    flags: i32,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        if sizemask != 8 || ufd < -1 || (flags & !(SFD_CLOEXEC | SFD_NONBLOCK)) != 0 {
            return Err(Errno::Einval);
        }
        let raw_mask = ctx.mem.read_u64(user_mask_ptr)?;
        let mask = raw_mask & !UNBLOCKABLE;
        if ufd == -1 {
            let fd = ctx.kernel.alloc_proc_fd(0)?;
            let sfd_id = ctx.kernel.sig2.alloc_signalfd(mask);
            let status = O_RDWR | if (flags & SFD_NONBLOCK) != 0 { O_NONBLOCK } else { 0 };
            let ofd_id = ctx.kernel.alloc_ofd(OpenFileKind::SignalFd(sfd_id), status)?;
            let cloexec = (flags & SFD_CLOEXEC) != 0;
            ctx.kernel
                .active_fds_mut()?
                .insert(fd, FdEntry { ofd_id, cloexec });
            Ok(i64::from(fd))
        } else {
            let ofd_id = ctx
                .kernel
                .active_fds()?
                .get(&ufd)
                .ok_or(Errno::Ebadf)?
                .ofd_id;
            let kind = ctx
                .kernel
                .open_files
                .get(&ofd_id)
                .ok_or(Errno::Ebadf)?
                .kind
                .clone();
            let OpenFileKind::SignalFd(sfd_id) = kind else {
                return Err(Errno::Einval);
            };
            let wq = {
                let sfd = ctx
                    .kernel
                    .sig2
                    .signalfds
                    .get_mut(&sfd_id)
                    .ok_or(Errno::Ebadf)?;
                sfd.mask = mask;
                sfd.wq.clone()
            };
            let tp = ctx
                .kernel
                .threads
                .get(&ctx.tid)
                .map_or(0, |t| t.sig_pending.mask());
            let pp = ctx
                .kernel
                .processes
                .get(&ctx.pid)
                .map_or(0, |p| p.sig_pending.mask());
            if ((tp | pp) & mask) != 0 {
                let _ = ctx.kernel.notify_wq(&wq, POLLIN | EPOLLRDNORM);
            }
            Ok(i64::from(ufd))
        }
    })();
    res.into()
}

/// Attempts to dequeue one or more `signalfd_siginfo` (128-byte) records for `read(sfd)`.
pub fn try_read_signalfd(
    ctx: &mut SyscallCtx<'_>,
    sfd_id: u64,
    buf: u64,
    max_len: usize,
) -> Result<Option<Vec<u8>>, Errno> {
    if max_len < SigInfo::BYTES {
        return Err(Errno::Einval);
    }
    let mask = ctx
        .kernel
        .sig2
        .signalfds
        .get(&sfd_id)
        .ok_or(Errno::Ebadf)?
        .mask;
    let max_records = max_len / SigInfo::BYTES;
    if max_records == 0 {
        return Err(Errno::Einval);
    }
    let check_bytes = u64::try_from(SigInfo::BYTES).unwrap_or(128);
    let _ = ctx.mem.check_access(buf, check_bytes, true)?;
    if mask == 0 {
        return Ok(None);
    }
    let held = !mask;
    let mut out = Vec::new();
    for _ in 0..max_records {
        let next = match (
            ctx.kernel.threads.get_mut(&ctx.tid),
            ctx.kernel.processes.get_mut(&ctx.pid),
        ) {
            (Some(t), Some(p)) => dequeue_from_pair(&mut t.sig_pending, &mut p.sig_pending, held),
            (Some(t), None) => t.sig_pending.dequeue_unmasked(held),
            (None, Some(p)) => p.sig_pending.dequeue_unmasked(held),
            (None, None) => None,
        };
        let Some((_, info)) = next else {
            break;
        };
        out.extend_from_slice(&info.encode_signalfd());
    }
    if out.is_empty() {
        Ok(None)
    } else {
        Ok(Some(out))
    }
}

fn matches_waitid(which: i32, upid: i32, caller_pgid: i32, cpid: i32, cpgid: i32) -> bool {
    match which {
        P_ALL => true,
        P_PID => cpid == upid,
        P_PGID => cpgid == if upid == 0 { caller_pgid } else { upid },
        _ => false,
    }
}

fn exit_status_to_cld(wait_status: i32) -> (i32, i32) {
    if (wait_status & 0x7f) == 0 {
        (CLD_EXITED, (wait_status >> 8) & 0xff)
    } else if (wait_status & 0x80) != 0 {
        (CLD_DUMPED, wait_status & 0x7f)
    } else {
        (CLD_KILLED, wait_status & 0x7f)
    }
}

/// `SYS_waitid(which, upid, infop, options, rusage_ptr)`.
pub fn sys_waitid(
    ctx: &mut SyscallCtx<'_>,
    which: i32,
    upid: i32,
    infop: u64,
    options: i32,
    rusage_ptr: u64,
) -> SyscallOutcome {
    let valid_opts =
        WNOHANG | WNOWAIT | WEXITED | WSTOPPED | WCONTINUED | __WNOTHREAD | __WALL | __WCLONE;
    if (options & !valid_opts) != 0 || (options & (WEXITED | WSTOPPED | WCONTINUED)) == 0 {
        return SyscallOutcome::err(Errno::Einval);
    }
    let (which, upid, pidfd_nonblock) = match which {
        P_ALL => (P_ALL, 0, false),
        P_PID if upid > 0 => (P_PID, upid, false),
        P_PGID if upid >= 0 => (P_PGID, upid, false),
        P_PIDFD => match super::pidfd::resolve_waitid_pidfd(ctx, upid) {
            Ok((pid, nonblock)) => (P_PID, pid, nonblock),
            Err(e) => return SyscallOutcome::err(e),
        },
        _ => return SyscallOutcome::err(Errno::Einval),
    };

    let (cur_pid, cur_pgid, child_wq) = match ctx.kernel.active_proc() {
        Ok(p) => (p.pid, p.pgid, p.child_wq.clone()),
        Err(e) => return SyscallOutcome::err(e),
    };
    let nowait = (options & WNOWAIT) != 0;

    if (options & WEXITED) != 0 {
        let z_match = ctx
            .kernel
            .zombies
            .iter()
            .find(|(&cpid, z)| {
                z.ppid == cur_pid && matches_waitid(which, upid, cur_pgid, cpid, z.pgid)
            })
            .map(|(&cpid, z)| (cpid, z.wait_status, z.usage));
        if let Some((cpid, wstatus, usage)) = z_match {
            let (si_code, si_status) = exit_status_to_cld(wstatus);
            let info = SigInfo {
                si_signo: i32::from(SIGCHLD),
                si_code,
                si_pid: cpid,
                si_status,
                ..SigInfo::default()
            };
            if let Err(e) = ctx.write_opt_struct(infop, &info) {
                return SyscallOutcome::err(e);
            }
            if let Err(e) = ctx.write_opt_struct(rusage_ptr, &usage.to_rusage()) {
                return SyscallOutcome::err(e);
            }
            if !nowait {
                ctx.kernel.zombies.remove(&cpid);
                ctx.kernel.record_reaped_child_usage(cur_pid, usage);
            }
            return SyscallOutcome::ok(0);
        }
    }

    if (options & WSTOPPED) != 0 {
        let s_match = ctx
            .kernel
            .processes
            .values()
            .find(|c| {
                c.ppid == cur_pid
                    && matches_waitid(which, upid, cur_pgid, c.pid, c.pgid)
                    && c.stop_report.is_some()
            })
            .and_then(|c| c.stop_report.map(|sig| (c.pid, sig)));
        if let Some((cpid, sig)) = s_match {
            let info = SigInfo {
                si_signo: i32::from(SIGCHLD),
                si_code: CLD_STOPPED,
                si_pid: cpid,
                si_status: i32::from(sig),
                ..SigInfo::default()
            };
            if let Err(e) = ctx.write_opt_struct(infop, &info) {
                return SyscallOutcome::err(e);
            }
            let ru = ctx.kernel.process_rusage(cpid).unwrap_or_default();
            if let Err(e) = ctx.write_opt_struct(rusage_ptr, &ru) {
                return SyscallOutcome::err(e);
            }
            if !nowait {
                if let Some(c) = ctx.kernel.processes.get_mut(&cpid) {
                    c.stop_report = None;
                }
            }
            return SyscallOutcome::ok(0);
        }
    }

    if (options & WCONTINUED) != 0 {
        let c_match = ctx
            .kernel
            .processes
            .values()
            .find(|c| {
                c.ppid == cur_pid
                    && matches_waitid(which, upid, cur_pgid, c.pid, c.pgid)
                    && c.continue_report
            })
            .map(|c| c.pid);
        if let Some(cpid) = c_match {
            let info = SigInfo {
                si_signo: i32::from(SIGCHLD),
                si_code: CLD_CONTINUED,
                si_pid: cpid,
                si_status: i32::from(SIGCONT),
                ..SigInfo::default()
            };
            if let Err(e) = ctx.write_opt_struct(infop, &info) {
                return SyscallOutcome::err(e);
            }
            let ru = ctx.kernel.process_rusage(cpid).unwrap_or_default();
            if let Err(e) = ctx.write_opt_struct(rusage_ptr, &ru) {
                return SyscallOutcome::err(e);
            }
            if !nowait {
                if let Some(c) = ctx.kernel.processes.get_mut(&cpid) {
                    c.continue_report = false;
                }
            }
            return SyscallOutcome::ok(0);
        }
    }

    let has_matching = ctx
        .kernel
        .processes
        .values()
        .any(|c| c.ppid == cur_pid && matches_waitid(which, upid, cur_pgid, c.pid, c.pgid))
        || ctx.kernel.zombies.iter().any(|(&cpid, z)| {
            z.ppid == cur_pid && matches_waitid(which, upid, cur_pgid, cpid, z.pgid)
        });
    if !has_matching {
        return SyscallOutcome::err(Errno::Echild);
    }
    if (options & WNOHANG) != 0 {
        if let Err(e) = ctx.write_opt_struct(infop, &SigInfo::default()) {
            return SyscallOutcome::err(e);
        }
        if let Err(e) = ctx.write_opt_struct(rusage_ptr, &RUsage::default()) {
            return SyscallOutcome::err(e);
        }
        return SyscallOutcome::ok(0);
    }
    if pidfd_nonblock {
        return SyscallOutcome::err(Errno::Eagain);
    }
    if let Some(sig_out) = ctx.check_signals_for_wait(true) {
        return sig_out;
    }
    ctx.block_on_wq(&child_wq, POLLIN)
}

//! Atomic signal-mask swap and deadline helpers for `ppoll`, `pselect6`, and `epoll_pwait*`.

#![forbid(unsafe_code)]

use std::time::{Duration, Instant};

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    EPOLLRDHUP, EPOLLRDNORM, EPOLLWRNORM, POLLERR, POLLHUP, POLLIN, POLLOUT, POLLPRI,
};
use wasmos_abi::wire::Timespec;

use super::super::seam::{SyscallBlockState, SyscallCtx, SyscallOutcome};
use crate::event::WaitQueue;
use crate::fd::OpenFileKind;
use crate::signal::{SIGKILL, SIGSTOP, sig_bit};
use crate::state::KernelState;

const SIGSET_BYTES: u64 = 8;
const UNBLOCKABLE: u64 = sig_bit(SIGKILL) | sig_bit(SIGSTOP);

/// Timeout representation distinguishing `epoll_pwait` (`i32` milliseconds) from
/// `epoll_pwait2` (optional guest `struct timespec` pointer).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EpollTimeout {
    Millis(i32),
    TimespecPtr(u64),
}

/// Guest `sigmask` argument layout for readiness multiplexing syscalls.
#[derive(Clone, Copy, Debug)]
pub(super) enum PollSigMask {
    /// Direct `(sigmask_ptr, sigsetsize)` used by `ppoll`, `epoll_pwait`, and `epoll_pwait2`.
    Direct { ptr: u64, size: u64 },
    /// Linux 64-bit `struct { const sigset_t *ss; size_t ss_len; }` pointer used by `pselect6`.
    PselectStruct { data_ptr: u64 },
}

/// Active deadline and optional saved signal mask for one poll/select/epoll wait.
#[derive(Clone, Copy, Debug)]
pub(super) struct PollWaitGuard {
    pub(super) deadline: Option<Instant>,
    pub(super) saved_mask: Option<u64>,
}

pub(super) fn read_opt_timespec_deadline(
    ctx: &SyscallCtx<'_>,
    ts_ptr: u64,
) -> Result<Option<Instant>, Errno> {
    if ts_ptr == 0 {
        return Ok(None);
    }
    let dur = ctx.read_struct::<Timespec>(ts_ptr)?.to_duration()?;
    Ok(Some(ctx.kernel.clock.deadline_after(dur)))
}

pub(super) fn read_epoll_deadline(
    ctx: &SyscallCtx<'_>,
    timeout: EpollTimeout,
) -> Result<Option<Instant>, Errno> {
    match timeout {
        EpollTimeout::Millis(ms) => Ok((ms >= 0).then(|| {
            let dur = Duration::from_millis(u64::try_from(ms).unwrap_or(0));
            ctx.kernel.clock.deadline_after(dur)
        })),
        EpollTimeout::TimespecPtr(ts_ptr) => read_opt_timespec_deadline(ctx, ts_ptr),
    }
}

fn read_poll_sigmask(ctx: &SyscallCtx<'_>, spec: PollSigMask) -> Result<Option<u64>, Errno> {
    let (mask_ptr, size) = match spec {
        PollSigMask::Direct { ptr, size } => {
            if ptr == 0 {
                return Ok(None);
            }
            (ptr, size)
        }
        PollSigMask::PselectStruct { data_ptr } => {
            if data_ptr == 0 {
                return Ok(None);
            }
            let ss_ptr = ctx.mem.read_u64(data_ptr)?;
            let len_addr = data_ptr.checked_add(8).ok_or(Errno::Efault)?;
            let ss_len = ctx.mem.read_u64(len_addr)?;
            if ss_ptr == 0 {
                return Ok(None);
            }
            (ss_ptr, ss_len)
        }
    };
    if size != SIGSET_BYTES {
        return Err(Errno::Einval);
    }
    let raw_mask = ctx.mem.read_u64(mask_ptr)?;
    Ok(Some(raw_mask & !UNBLOCKABLE))
}

/// On first entry, computes `deadline`, validates/swaps `sigmask` if present, and persists
/// [`SyscallBlockState::PollWait`]. On wakeup re-entry, returns the cached state unchanged.
pub(super) fn enter_poll_wait(
    ctx: &mut SyscallCtx<'_>,
    sigmask: PollSigMask,
    compute_deadline: impl FnOnce(&SyscallCtx<'_>) -> Result<Option<Instant>, Errno>,
) -> Result<PollWaitGuard, Errno> {
    if let SyscallBlockState::PollWait { deadline, saved_mask } = ctx.block_state() {
        return Ok(PollWaitGuard { deadline, saved_mask });
    }
    let deadline = compute_deadline(ctx)?;
    let new_mask = read_poll_sigmask(ctx, sigmask)?;
    let saved_mask = if let Some(sanitized) = new_mask {
        let t = ctx.kernel.active_thread_mut()?;
        let prev = t.sig_blocked;
        t.sig_blocked = sanitized;
        Some(prev)
    } else {
        None
    };
    ctx.set_block_state(SyscallBlockState::PollWait { deadline, saved_mask });
    Ok(PollWaitGuard { deadline, saved_mask })
}

impl PollWaitGuard {
    /// Restores the original thread signal mask if one was swapped on entry.
    pub(super) fn restore_mask(self, ctx: &mut SyscallCtx<'_>) {
        if let Some(saved) = self.saved_mask {
            if let Ok(t) = ctx.kernel.active_thread_mut() {
                t.sig_blocked = saved;
            }
        }
    }

    /// Checks pending signals under non-restartable wait semantics (`signal(7)`):
    /// `ppoll` / `pselect6` / `epoll_pwait*` always fail with `EINTR` even with `SA_RESTART`.
    ///
    /// - Caught signal (`Done`): stashes `saved_mask` for `rt_sigreturn` and returns `EINTR`.
    /// - Fatal signal (`Control`): restores `saved_mask` directly before returning `Control`.
    /// - Stop signal (`Block`): keeps `PollWait` and temporary mask active until `SIGCONT`.
    pub(super) fn check_signals(self, ctx: &mut SyscallCtx<'_>) -> Option<SyscallOutcome> {
        let sig_out = ctx.check_signals_for_wait(false)?;
        match sig_out {
            SyscallOutcome::Done(_) => {
                if let Some(saved) = self.saved_mask {
                    ctx.kernel.stash_suspend_mask(saved);
                }
                Some(SyscallOutcome::err(Errno::Eintr))
            }
            SyscallOutcome::Control(ctrl) => {
                self.restore_mask(ctx);
                Some(SyscallOutcome::Control(ctrl))
            }
            SyscallOutcome::Block => Some(SyscallOutcome::Block),
        }
    }

    /// Restores the saved mask (if any) before returning `res` (`Ok` or `Err`).
    pub(super) fn finish_result(
        self,
        ctx: &mut SyscallCtx<'_>,
        res: Result<i64, Errno>,
    ) -> SyscallOutcome {
        self.restore_mask(ctx);
        res.into()
    }

    #[must_use]
    pub(super) fn is_expired(self, ctx: &SyscallCtx<'_>) -> bool {
        self.deadline
            .is_some_and(|dl| ctx.kernel.clock.now_instant() >= dl)
    }
}

pub(super) fn fd_wait_info(kernel: &KernelState, fd: i32) -> Option<(WaitQueue, Option<u64>)> {
    if fd < 0 {
        return None;
    }
    let ofd_id = kernel.active_proc().ok()?.fds.get(&fd)?.ofd_id;
    let ofd = kernel.open_files.get(&ofd_id)?;
    let sock_id = match ofd.kind {
        OpenFileKind::Socket(sid) => Some(sid),
        _ => None,
    };
    Some((ofd.wq.clone(), sock_id))
}

/// Computes the unsatisfied host-socket interest bits to arm given `interest` and `live_ev`.
pub(super) fn unsatisfied_socket_mask(interest: u32, live_ev: u32) -> Option<u32> {
    let want_read = (interest & (POLLIN | EPOLLRDNORM | EPOLLRDHUP | POLLPRI)) != 0;
    let want_write = (interest & (POLLOUT | EPOLLWRNORM)) != 0;
    let mut arm = 0_u32;
    if want_read && (live_ev & (POLLIN | EPOLLRDNORM | EPOLLRDHUP | POLLERR | POLLHUP)) == 0 {
        arm |= POLLIN;
    }
    if want_write && (live_ev & (POLLOUT | EPOLLWRNORM | POLLERR | POLLHUP)) == 0 {
        arm |= POLLOUT;
    }
    if arm != 0 {
        return Some(arm);
    }
    if interest == 0 && (live_ev & (POLLERR | POLLHUP)) == 0 {
        return Some(0);
    }
    None
}

//! Engine-free `timerfd` (`timerfd_create`, `timerfd_settime`, `timerfd_gettime`, and `read`)
//! syscall handlers (`docs/arch-plan.md` M5-04).

#![forbid(unsafe_code)]

use std::time::{Duration, Instant};

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    EPOLLRDNORM, O_NONBLOCK, O_RDWR, POLLIN, TFD_CLOEXEC, TFD_NONBLOCK, TFD_TIMER_ABSTIME,
    TFD_TIMER_CANCEL_ON_SET,
};
use wasmos_abi::wire::ITimerSpec;

use super::seam::{SyscallCtx, SyscallOutcome};
use crate::fd::{FdEntry, OpenFileKind};
use crate::sched::timer::TimerKey;
use crate::timers::{
    TIMERFD_BYTES, TimerClock, advance_past_abstime, format_itimerspec, safe_deadline_after,
};

fn lookup_timerfd_id(ctx: &SyscallCtx<'_>, fd: i32) -> Result<u64, Errno> {
    let ofd_id = ctx
        .kernel
        .active_proc()?
        .fds
        .get(&fd)
        .ok_or(Errno::Ebadf)?
        .ofd_id;
    let ofd = ctx.kernel.open_files.get(&ofd_id).ok_or(Errno::Ebadf)?;
    match ofd.kind {
        OpenFileKind::TimerFd(id) => Ok(id),
        _ => Err(Errno::Einval),
    }
}

/// `SYS_timerfd_create(clockid, flags)`.
pub fn sys_timerfd_create(ctx: &mut SyscallCtx<'_>, clockid: i32, flags: i32) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let clock = TimerClock::from_timerfd_clockid(clockid)?;
        if (flags & !(TFD_CLOEXEC | TFD_NONBLOCK)) != 0 {
            return Err(Errno::Einval);
        }
        let fd = ctx.kernel.alloc_proc_fd(0)?;
        let budget = ctx
            .kernel
            .budget
            .try_reserve(TIMERFD_BYTES)
            .map_err(|_| Errno::Enomem)?;
        let tfd_id = ctx.kernel.timer_objs.alloc_timerfd(clock, budget);
        let status = O_RDWR | if (flags & TFD_NONBLOCK) != 0 { O_NONBLOCK } else { 0 };
        let ofd_id = ctx.kernel.alloc_ofd(OpenFileKind::TimerFd(tfd_id), status)?;
        let cloexec = (flags & TFD_CLOEXEC) != 0;
        ctx.kernel
            .active_proc_mut()?
            .fds
            .insert(fd, FdEntry { ofd_id, cloexec });
        Ok(i64::from(fd))
    })();
    res.into()
}

/// `SYS_timerfd_settime(fd, flags, new_value_ptr, old_value_ptr)`.
pub fn sys_timerfd_settime(
    ctx: &mut SyscallCtx<'_>,
    fd: i32,
    flags: i32,
    new_value_ptr: u64,
    old_value_ptr: u64,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        if (flags & !(TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET)) != 0 {
            return Err(Errno::Einval);
        }
        let tfd_id = lookup_timerfd_id(ctx, fd)?;
        let new_spec = ctx.read_struct::<ITimerSpec>(new_value_ptr)?;
        let val_dur = new_spec.it_value.to_duration()?;
        let iv_dur = new_spec.it_interval.to_duration()?;
        if old_value_ptr != 0 {
            let _ = ctx
                .mem
                .check_access(old_value_ptr, u64::try_from(ITimerSpec::BYTES).unwrap_or(32), true)?;
        }
        let now = ctx.kernel.clock.now_instant();
        let _ = ctx.kernel.sync_timerfd(tfd_id, now);
        let (old_spec, old_dl, was_in_heap, clock) = {
            let tfd = ctx
                .kernel
                .timer_objs
                .timerfds
                .get(&tfd_id)
                .ok_or(Errno::Ebadf)?;
            (
                format_itimerspec(tfd.next_expiry, tfd.interval, now),
                tfd.next_expiry,
                tfd.in_heap,
                tfd.clock,
            )
        };
        if old_value_ptr != 0 {
            ctx.write_struct(old_value_ptr, &old_spec)?;
        }
        if was_in_heap {
            if let Some(dl) = old_dl {
                let _ = ctx.kernel.timers.remove_key(dl, TimerKey::TimerFd(tfd_id));
            }
        }

        let mut arm_dl: Option<Instant> = None;
        let mut immediate_wq = None;
        let (next_expiry, next_interval, expirations, in_heap) = if val_dur.is_zero() {
            (None, Duration::ZERO, 0_u64, false)
        } else if (flags & TFD_TIMER_ABSTIME) != 0 {
            match clock.classify_abstime(ctx.kernel.clock.as_ref(), now, val_dur) {
                Ok(dl) => {
                    arm_dl = Some(dl);
                    (Some(dl), iv_dur, 0_u64, true)
                }
                Err(past_elapsed) => {
                    if iv_dur.is_zero() {
                        (None, Duration::ZERO, 1_u64, false)
                    } else {
                        let (ticks, next) = advance_past_abstime(past_elapsed, iv_dur, now);
                        (Some(next), iv_dur, ticks, false)
                    }
                }
            }
        } else {
            let dl = safe_deadline_after(now, val_dur);
            arm_dl = Some(dl);
            (Some(dl), iv_dur, 0_u64, true)
        };

        if let Some(tfd) = ctx.kernel.timer_objs.timerfds.get_mut(&tfd_id) {
            tfd.next_expiry = next_expiry;
            tfd.interval = next_interval;
            tfd.expirations = expirations;
            tfd.in_heap = in_heap;
            if expirations > 0 {
                immediate_wq = Some(tfd.wq.clone());
            }
        }
        if let Some(dl) = arm_dl {
            let _ = ctx.kernel.timers.insert_key(dl, TimerKey::TimerFd(tfd_id));
        }
        if let Some(wq) = immediate_wq {
            let _ = ctx.kernel.notify_wq(&wq, POLLIN | EPOLLRDNORM);
        }
        Ok(0)
    })();
    res.into()
}

/// `SYS_timerfd_gettime(fd, curr_value_ptr)`.
pub fn sys_timerfd_gettime(
    ctx: &mut SyscallCtx<'_>,
    fd: i32,
    curr_value_ptr: u64,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let tfd_id = lookup_timerfd_id(ctx, fd)?;
        let now = ctx.kernel.clock.now_instant();
        if let Some(wq) = ctx.kernel.sync_timerfd(tfd_id, now) {
            let _ = ctx.kernel.notify_wq(&wq, POLLIN | EPOLLRDNORM);
        }
        let spec = {
            let tfd = ctx
                .kernel
                .timer_objs
                .timerfds
                .get(&tfd_id)
                .ok_or(Errno::Ebadf)?;
            format_itimerspec(tfd.next_expiry, tfd.interval, now)
        };
        ctx.write_struct(curr_value_ptr, &spec)?;
        Ok(0)
    })();
    res.into()
}

/// Attempts to consume an 8-byte `u64` expiration count from `timerfd` `tfd_id` for `read(2)`.
pub fn try_read_timerfd(
    ctx: &mut SyscallCtx<'_>,
    tfd_id: u64,
    buf: u64,
    max_len: usize,
) -> Result<Option<Vec<u8>>, Errno> {
    if max_len < 8 {
        return Err(Errno::Einval);
    }
    let _ = ctx.mem.check_access(buf, 8, true)?;
    let now = ctx.kernel.clock.now_instant();
    let _ = ctx.kernel.sync_timerfd(tfd_id, now);
    let (val_opt, rearm_dl) = {
        let tfd = ctx
            .kernel
            .timer_objs
            .timerfds
            .get_mut(&tfd_id)
            .ok_or(Errno::Ebadf)?;
        if tfd.expirations > 0 {
            let val = std::mem::replace(&mut tfd.expirations, 0);
            let rearm = if !tfd.in_heap {
                if let Some(dl) = tfd.next_expiry {
                    tfd.in_heap = true;
                    Some(dl)
                } else {
                    None
                }
            } else {
                None
            };
            (Some(val.to_le_bytes().to_vec()), rearm)
        } else {
            (None, None)
        }
    };
    if let Some(dl) = rearm_dl {
        let _ = ctx.kernel.timers.insert_key(dl, TimerKey::TimerFd(tfd_id));
    }
    Ok(val_opt)
}

//! Engine-free interval timer (`getitimer`/`setitimer`/`alarm`) and POSIX timer
//! (`timer_create`/`timer_settime`/`timer_gettime`/`timer_getoverrun`/`timer_delete`)
//! syscall handlers (`docs/arch-plan.md` M5-04).

#![forbid(unsafe_code)]

use std::time::{Duration, Instant};

use wasmos_abi::Errno;
use wasmos_abi::linux::{SIGEV_NONE, SIGEV_SIGNAL, SIGEV_THREAD_ID, TIMER_ABSTIME};
use wasmos_abi::signal::{NSIG, SIGALRM};
use wasmos_abi::wire::{ITimerSpec, ITimerVal, SigEvent};

use super::seam::{SyscallCtx, SyscallOutcome};
use crate::sched::ThreadState;
use crate::sched::timer::TimerKey;
use crate::timers::{
    POSIX_TIMER_BYTES, PosixTimerEntry, PosixTimerNotify, TimerClock, advance_past_abstime,
    advance_periodic, format_itimer_val, format_itimerspec, itimer_index_and_signal,
    safe_deadline_after,
};

fn sync_sigev_none_entry(entry: &mut PosixTimerEntry, now: Instant) {
    if entry.notify != PosixTimerNotify::None {
        return;
    }
    let Some(dl) = entry.next_expiry else {
        return;
    };
    if now < dl {
        return;
    }
    if entry.interval.is_zero() {
        entry.next_expiry = None;
        entry.last_overrun = 0;
    } else {
        let (ticks, next) = advance_periodic(dl, entry.interval, now);
        entry.next_expiry = Some(next);
        let max_overrun = u64::try_from(i32::MAX).unwrap_or(0);
        entry.last_overrun =
            i32::try_from(ticks.saturating_sub(1).min(max_overrun)).unwrap_or(i32::MAX);
    }
}

/// `SYS_getitimer(which, curr_value_ptr)`.
pub fn sys_getitimer(ctx: &mut SyscallCtx<'_>, which: i32, curr_value_ptr: u64) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let (idx, _) = itimer_index_and_signal(which)?;
        let now = ctx.kernel.clock.now_instant();
        let slot = ctx
            .kernel
            .timer_objs
            .itimers
            .get(&ctx.pid)
            .and_then(|arr| arr.get(idx))
            .copied()
            .unwrap_or_default();
        let val = format_itimer_val(slot.next_expiry, slot.interval, now);
        ctx.write_struct(curr_value_ptr, &val)?;
        Ok(0)
    })();
    res.into()
}

/// `SYS_setitimer(which, new_value_ptr, old_value_ptr)` (also backs musl `alarm(2)`).
pub fn sys_setitimer(
    ctx: &mut SyscallCtx<'_>,
    which: i32,
    new_value_ptr: u64,
    old_value_ptr: u64,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let (idx, _) = itimer_index_and_signal(which)?;
        let which_u8 = u8::try_from(idx).map_err(|_| Errno::Einval)?;
        let new_val = if new_value_ptr != 0 {
            ctx.read_struct::<ITimerVal>(new_value_ptr)?
        } else {
            ITimerVal::default()
        };
        let val_dur = new_val.it_value.to_duration()?;
        let iv_dur = new_val.it_interval.to_duration()?;
        if old_value_ptr != 0 {
            let _ = ctx
                .mem
                .check_access(old_value_ptr, u64::try_from(ITimerVal::BYTES).unwrap_or(32), true)?;
        }
        let now = ctx.kernel.clock.now_instant();
        let old_slot = ctx
            .kernel
            .timer_objs
            .itimers
            .get(&ctx.pid)
            .and_then(|arr| arr.get(idx))
            .copied()
            .unwrap_or_default();
        if old_value_ptr != 0 {
            let old_val = format_itimer_val(old_slot.next_expiry, old_slot.interval, now);
            ctx.write_struct(old_value_ptr, &old_val)?;
        }
        if let Some(old_dl) = old_slot.next_expiry {
            let _ = ctx.kernel.timers.remove_key(
                old_dl,
                TimerKey::ITimer {
                    pid: ctx.pid,
                    which: which_u8,
                },
            );
        }
        let slots = ctx.kernel.timer_objs.itimers.entry(ctx.pid).or_default();
        if let Some(slot) = slots.get_mut(idx) {
            if val_dur.is_zero() {
                slot.next_expiry = None;
                slot.interval = Duration::ZERO;
            } else {
                let dl = safe_deadline_after(now, val_dur);
                slot.next_expiry = Some(dl);
                slot.interval = iv_dur;
                let _ = ctx.kernel.timers.insert_key(
                    dl,
                    TimerKey::ITimer {
                        pid: ctx.pid,
                        which: which_u8,
                    },
                );
            }
        }
        Ok(0)
    })();
    res.into()
}

/// `SYS_timer_create(clockid, sevp, timerid_ptr)`.
pub fn sys_timer_create(
    ctx: &mut SyscallCtx<'_>,
    clockid: i32,
    sevp: u64,
    timerid_ptr: u64,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let clock = TimerClock::from_posix_clockid(clockid)?;
        let _ = ctx.mem.check_access(timerid_ptr, 4, true)?;
        let parsed_sev = if sevp != 0 {
            let sev = ctx.read_struct::<SigEvent>(sevp)?;
            let notify = match sev.sigev_notify {
                SIGEV_NONE => PosixTimerNotify::None,
                SIGEV_SIGNAL => {
                    let sig = u8::try_from(sev.sigev_signo)
                        .ok()
                        .filter(|&s| (1..=NSIG).contains(&s))
                        .ok_or(Errno::Einval)?;
                    PosixTimerNotify::Signal {
                        sig,
                        value: sev.sigev_value,
                    }
                }
                SIGEV_THREAD_ID => {
                    let sig = u8::try_from(sev.sigev_signo)
                        .ok()
                        .filter(|&s| (1..=NSIG).contains(&s))
                        .ok_or(Errno::Einval)?;
                    let target_tid = sev.sigev_notify_thread_id;
                    let valid_tid = ctx
                        .kernel
                        .threads
                        .get(&target_tid)
                        .is_some_and(|t| t.pid == ctx.pid && t.state != ThreadState::Dead);
                    if !valid_tid {
                        return Err(Errno::Einval);
                    }
                    PosixTimerNotify::ThreadId {
                        tid: target_tid,
                        sig,
                        value: sev.sigev_value,
                    }
                }
                _ => return Err(Errno::Einval),
            };
            Some(notify)
        } else {
            None
        };

        let budget = ctx
            .kernel
            .budget
            .try_reserve(POSIX_TIMER_BYTES)
            .map_err(|_| Errno::Eagain)?;
        let timer_id = ctx
            .kernel
            .timer_objs
            .posix
            .entry(ctx.pid)
            .or_default()
            .alloc_id()?;
        let notify = parsed_sev.unwrap_or_else(|| PosixTimerNotify::Signal {
            sig: SIGALRM,
            value: u64::try_from(timer_id).unwrap_or(0),
        });
        ctx.mem
            .write_u32(timerid_ptr, u32::from_ne_bytes(timer_id.to_ne_bytes()))?;
        let entry = PosixTimerEntry {
            clock,
            notify,
            next_expiry: None,
            interval: Duration::ZERO,
            last_overrun: 0,
            _budget: budget,
        };
        let _ = ctx
            .kernel
            .timer_objs
            .posix
            .entry(ctx.pid)
            .or_default()
            .timers
            .insert(timer_id, entry);
        Ok(0)
    })();
    res.into()
}

/// `SYS_timer_settime(timerid, flags, new_value_ptr, old_value_ptr)`.
pub fn sys_timer_settime(
    ctx: &mut SyscallCtx<'_>,
    timerid_raw: i64,
    flags: i32,
    new_value_ptr: u64,
    old_value_ptr: u64,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        if (flags & !TIMER_ABSTIME) != 0 {
            return Err(Errno::Einval);
        }
        let timer_id = i32::try_from(timerid_raw).map_err(|_| Errno::Einval)?;
        if !ctx
            .kernel
            .timer_objs
            .posix
            .get(&ctx.pid)
            .is_some_and(|tbl| tbl.timers.contains_key(&timer_id))
        {
            return Err(Errno::Einval);
        }
        let new_spec = ctx.read_struct::<ITimerSpec>(new_value_ptr)?;
        let val_dur = new_spec.it_value.to_duration()?;
        let iv_dur = new_spec.it_interval.to_duration()?;
        if old_value_ptr != 0 {
            let _ = ctx
                .mem
                .check_access(old_value_ptr, u64::try_from(ITimerSpec::BYTES).unwrap_or(32), true)?;
        }
        let now = ctx.kernel.clock.now_instant();
        let (old_spec, old_dl, clock, notify) = {
            let entry = ctx
                .kernel
                .timer_objs
                .posix
                .get_mut(&ctx.pid)
                .and_then(|tbl| tbl.timers.get_mut(&timer_id))
                .ok_or(Errno::Einval)?;
            sync_sigev_none_entry(entry, now);
            let old = format_itimerspec(entry.next_expiry, entry.interval, now);
            (old, entry.next_expiry, entry.clock, entry.notify)
        };
        if old_value_ptr != 0 {
            ctx.write_struct(old_value_ptr, &old_spec)?;
        }
        if let Some(dl) = old_dl {
            let _ = ctx.kernel.timers.remove_key(
                dl,
                TimerKey::Posix {
                    pid: ctx.pid,
                    timer_id,
                },
            );
        }

        let mut immediate_ticks: Option<u64> = None;
        let mut arm_dl: Option<Instant> = None;
        let (next_expiry, next_interval) = if val_dur.is_zero() {
            (None, Duration::ZERO)
        } else if (flags & TIMER_ABSTIME) != 0 {
            match clock.classify_abstime(ctx.kernel.clock.as_ref(), now, val_dur) {
                Ok(dl) => {
                    arm_dl = Some(dl);
                    (Some(dl), iv_dur)
                }
                Err(past_elapsed) => {
                    if iv_dur.is_zero() {
                        immediate_ticks = Some(1);
                        (None, Duration::ZERO)
                    } else {
                        let (ticks, next) = advance_past_abstime(past_elapsed, iv_dur, now);
                        immediate_ticks = Some(ticks);
                        arm_dl = Some(next);
                        (Some(next), iv_dur)
                    }
                }
            }
        } else {
            let dl = safe_deadline_after(now, val_dur);
            arm_dl = Some(dl);
            (Some(dl), iv_dur)
        };

        if let Some(entry) = ctx
            .kernel
            .timer_objs
            .posix
            .get_mut(&ctx.pid)
            .and_then(|tbl| tbl.timers.get_mut(&timer_id))
        {
            entry.next_expiry = next_expiry;
            entry.interval = next_interval;
            entry.last_overrun = 0;
        }
        if let Some(dl) = arm_dl {
            if notify != PosixTimerNotify::None {
                let _ = ctx.kernel.timers.insert_key(
                    dl,
                    TimerKey::Posix {
                        pid: ctx.pid,
                        timer_id,
                    },
                );
            }
        }
        if let Some(ticks) = immediate_ticks {
            let _ = ctx
                .kernel
                .deliver_posix_timer_ticks(ctx.pid, timer_id, notify, ticks);
        }
        Ok(0)
    })();
    res.into()
}

/// `SYS_timer_gettime(timerid, curr_value_ptr)`.
pub fn sys_timer_gettime(
    ctx: &mut SyscallCtx<'_>,
    timerid_raw: i64,
    curr_value_ptr: u64,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let timer_id = i32::try_from(timerid_raw).map_err(|_| Errno::Einval)?;
        let now = ctx.kernel.clock.now_instant();
        let spec = {
            let entry = ctx
                .kernel
                .timer_objs
                .posix
                .get_mut(&ctx.pid)
                .and_then(|tbl| tbl.timers.get_mut(&timer_id))
                .ok_or(Errno::Einval)?;
            sync_sigev_none_entry(entry, now);
            format_itimerspec(entry.next_expiry, entry.interval, now)
        };
        ctx.write_struct(curr_value_ptr, &spec)?;
        Ok(0)
    })();
    res.into()
}

/// `SYS_timer_getoverrun(timerid)`.
pub fn sys_timer_getoverrun(ctx: &mut SyscallCtx<'_>, timerid_raw: i64) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let timer_id = i32::try_from(timerid_raw).map_err(|_| Errno::Einval)?;
        let now = ctx.kernel.clock.now_instant();
        let entry = ctx
            .kernel
            .timer_objs
            .posix
            .get_mut(&ctx.pid)
            .and_then(|tbl| tbl.timers.get_mut(&timer_id))
            .ok_or(Errno::Einval)?;
        sync_sigev_none_entry(entry, now);
        Ok(i64::from(entry.last_overrun))
    })();
    res.into()
}

/// `SYS_timer_delete(timerid)`.
pub fn sys_timer_delete(ctx: &mut SyscallCtx<'_>, timerid_raw: i64) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let timer_id = i32::try_from(timerid_raw).map_err(|_| Errno::Einval)?;
        let entry = ctx
            .kernel
            .timer_objs
            .posix
            .get_mut(&ctx.pid)
            .and_then(|tbl| tbl.timers.remove(&timer_id))
            .ok_or(Errno::Einval)?;
        if let Some(dl) = entry.next_expiry {
            let _ = ctx.kernel.timers.remove_key(
                dl,
                TimerKey::Posix {
                    pid: ctx.pid,
                    timer_id,
                },
            );
        }
        Ok(0)
    })();
    res.into()
}

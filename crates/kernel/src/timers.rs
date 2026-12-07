//! Interval timers (`setitimer`/`getitimer`/`alarm`), POSIX per-process timers
//! (`timer_create`/`timer_settime`/`timer_gettime`/`timer_getoverrun`/`timer_delete`),
//! and `timerfd` (`timerfd_create`/`timerfd_settime`/`timerfd_gettime`) backed by the
//! per-OS [`TimerHeap`] (`docs/arch.md` §4.6; `docs/arch-plan.md` M5-04).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    CLOCK_BOOTTIME, CLOCK_BOOTTIME_ALARM, CLOCK_MONOTONIC, CLOCK_MONOTONIC_COARSE,
    CLOCK_MONOTONIC_RAW, CLOCK_PROCESS_CPUTIME_ID, CLOCK_REALTIME, CLOCK_REALTIME_ALARM,
    CLOCK_REALTIME_COARSE, CLOCK_THREAD_CPUTIME_ID, EPOLLRDNORM, ITIMER_PROF, ITIMER_REAL,
    ITIMER_VIRTUAL, POLLERR, POLLHUP, POLLIN, POLLNVAL,
};
use wasmos_abi::signal::{SI_KERNEL, SIGALRM, SIGPROF, SIGVTALRM, SigInfo};
use wasmos_abi::wire::{ITimerSpec, ITimerVal, Timespec, Timeval};

use crate::budget::BudgetGuard;
use crate::clock::Clock;
use crate::event::WaitQueue;
use crate::sched::timer::TimerKey;
use crate::state::KernelState;

/// Cap on simultaneous POSIX timers per process (returns `EAGAIN` at the cap).
pub const MAX_POSIX_TIMERS_PER_PROC: usize = 1024;
/// `MemoryBudget` charge per POSIX timer object.
pub const POSIX_TIMER_BYTES: u64 = 128;
/// `MemoryBudget` charge per `timerfd` open file object.
pub const TIMERFD_BYTES: u64 = 128;

const MAX_TIMER_DELTA: Duration = Duration::from_secs(100 * 365 * 86_400);

/// Clock base for POSIX timers and `timerfd`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimerClock {
    Realtime,
    Monotonic,
}

impl TimerClock {
    /// Validates a `clockid` for `timer_create(2)`.
    pub fn from_posix_clockid(clockid: i32) -> Result<Self, Errno> {
        match clockid {
            CLOCK_REALTIME | CLOCK_REALTIME_ALARM => Ok(Self::Realtime),
            CLOCK_MONOTONIC
            | CLOCK_PROCESS_CPUTIME_ID
            | CLOCK_THREAD_CPUTIME_ID
            | CLOCK_BOOTTIME
            | CLOCK_BOOTTIME_ALARM => Ok(Self::Monotonic),
            CLOCK_MONOTONIC_RAW | CLOCK_REALTIME_COARSE | CLOCK_MONOTONIC_COARSE => {
                Err(Errno::Eopnotsupp)
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Validates a `clockid` for `timerfd_create(2)`.
    pub fn from_timerfd_clockid(clockid: i32) -> Result<Self, Errno> {
        match clockid {
            CLOCK_REALTIME | CLOCK_REALTIME_ALARM => Ok(Self::Realtime),
            CLOCK_MONOTONIC | CLOCK_BOOTTIME | CLOCK_BOOTTIME_ALARM => Ok(Self::Monotonic),
            _ => Err(Errno::Einval),
        }
    }

    #[must_use]
    pub fn current_duration(self, clock: &dyn Clock) -> Duration {
        match self {
            Self::Realtime => clock.realtime(),
            Self::Monotonic => clock.monotonic_elapsed(),
        }
    }

    /// Computes either a future deadline (`Ok(dl)`) or how far in the past `target` is
    /// (`Err(past_elapsed)`) for `TIMER_ABSTIME`.
    pub fn classify_abstime(self, clock: &dyn Clock, now: Instant, target: Duration) -> Result<Instant, Duration> {
        let cur = self.current_duration(clock);
        if target <= cur {
            Err(cur.saturating_sub(target))
        } else {
            Ok(safe_deadline_after(now, target.saturating_sub(cur)))
        }
    }
}

/// Converts a `u128` nanosecond duration into [`Duration`] without overflow.
#[must_use]
pub fn duration_from_nanos_u128(ns: u128) -> Duration {
    let secs = ns.checked_div(1_000_000_000).unwrap_or(0);
    let sub = ns.checked_rem(1_000_000_000).unwrap_or(0);
    Duration::new(
        u64::try_from(secs).unwrap_or(u64::MAX),
        u32::try_from(sub).unwrap_or(0),
    )
}

/// Adds `delta` to `now` safely without wrapping back to `now` on huge durations.
#[must_use]
pub fn safe_deadline_after(now: Instant, delta: Duration) -> Instant {
    now.checked_add(delta)
        .or_else(|| now.checked_add(MAX_TIMER_DELTA))
        .unwrap_or(now)
}

/// Computes `(expirations_in_[dl, now], next_future_deadline)` for a periodic timer in O(1).
#[must_use]
pub fn advance_periodic(dl: Instant, interval: Duration, now: Instant) -> (u64, Instant) {
    let elapsed = now.saturating_duration_since(dl);
    advance_past_abstime(elapsed, interval, now)
}

/// Computes `(expirations, next_future_deadline)` given `elapsed` since the first due time.
#[must_use]
pub fn advance_past_abstime(elapsed: Duration, interval: Duration, now: Instant) -> (u64, Instant) {
    let iv_ns = interval.as_nanos();
    if iv_ns == 0 {
        return (1, now);
    }
    let elapsed_ns = elapsed.as_nanos();
    let extra = elapsed_ns.checked_div(iv_ns).unwrap_or(0);
    let ticks = u64::try_from(extra.saturating_add(1)).unwrap_or(u64::MAX);
    let rem_in_period = elapsed_ns.checked_rem(iv_ns).unwrap_or(0);
    let until_next = duration_from_nanos_u128(iv_ns.saturating_sub(rem_in_period));
    (ticks, safe_deadline_after(now, until_next))
}

/// Maps `ITIMER_*` (`0..=2`) to its slot index and delivered signal number.
pub const fn itimer_index_and_signal(which: i32) -> Result<(usize, u8), Errno> {
    match which {
        ITIMER_REAL => Ok((0, SIGALRM)),
        ITIMER_VIRTUAL => Ok((1, SIGVTALRM)),
        ITIMER_PROF => Ok((2, SIGPROF)),
        _ => Err(Errno::Einval),
    }
}

/// Formats remaining time for an armed `setitimer`/`getitimer` without rounding `< 1us` to zero.
#[must_use]
pub fn format_itimer_val(next_expiry: Option<Instant>, interval: Duration, now: Instant) -> ITimerVal {
    let Some(dl) = next_expiry else {
        return ITimerVal::default();
    };
    let rem = dl.saturating_duration_since(now);
    let mut tv = Timeval::from_duration(rem);
    if tv.secs == 0 && tv.usecs == 0 {
        tv.usecs = 1;
    }
    ITimerVal {
        it_interval: Timeval::from_duration(interval),
        it_value: tv,
    }
}

/// Formats remaining time for an armed POSIX timer or `timerfd` without rounding `< 1ns` to zero.
#[must_use]
pub fn format_itimerspec(next_expiry: Option<Instant>, interval: Duration, now: Instant) -> ITimerSpec {
    let Some(dl) = next_expiry else {
        return ITimerSpec::default();
    };
    let rem = dl.saturating_duration_since(now);
    let mut ts = Timespec::from_duration(rem);
    if ts.secs == 0 && ts.nsecs == 0 {
        ts.nsecs = 1;
    }
    ITimerSpec {
        it_interval: Timespec::from_duration(interval),
        it_value: ts,
    }
}

/// One per-process interval timer slot (`ITIMER_REAL`, `ITIMER_VIRTUAL`, `ITIMER_PROF`).
#[derive(Clone, Copy, Debug, Default)]
pub struct ITimerSlot {
    pub next_expiry: Option<Instant>,
    pub interval: Duration,
}

/// Notification mode for a POSIX timer (`timer_create`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PosixTimerNotify {
    None,
    Signal { sig: u8, value: u64 },
    ThreadId { tid: i32, sig: u8, value: u64 },
}

/// Kernel state for one POSIX per-process timer.
#[derive(Debug)]
pub struct PosixTimerEntry {
    pub clock: TimerClock,
    pub notify: PosixTimerNotify,
    pub next_expiry: Option<Instant>,
    pub interval: Duration,
    pub last_overrun: i32,
    pub _budget: BudgetGuard,
}

/// Per-process POSIX timer table holding non-negative `i32` timer IDs (`0..=i32::MAX`).
#[derive(Debug, Default)]
pub struct PosixTimerTable {
    pub timers: BTreeMap<i32, PosixTimerEntry>,
    pub next_id: i32,
}

impl PosixTimerTable {
    /// Allocates the next unused non-negative `i32` timer ID (`< MAX_POSIX_TIMERS_PER_PROC`).
    pub fn alloc_id(&mut self) -> Result<i32, Errno> {
        if self.timers.len() >= MAX_POSIX_TIMERS_PER_PROC {
            return Err(Errno::Eagain);
        }
        let mut cand = self.next_id.max(0);
        for _ in 0..=MAX_POSIX_TIMERS_PER_PROC {
            if !self.timers.contains_key(&cand) {
                self.next_id = cand.checked_add(1).unwrap_or(0);
                return Ok(cand);
            }
            cand = cand.checked_add(1).unwrap_or(0);
        }
        Err(Errno::Eagain)
    }
}

/// Kernel state for one open `timerfd` description.
pub struct TimerFdState {
    pub clock: TimerClock,
    pub next_expiry: Option<Instant>,
    pub interval: Duration,
    pub expirations: u64,
    pub in_heap: bool,
    pub wq: WaitQueue,
    pub _budget: BudgetGuard,
}

/// Per-OS container owning interval timers, POSIX timers, and `timerfd` objects.
#[derive(Default)]
pub struct KernelTimers {
    pub itimers: BTreeMap<i32, [ITimerSlot; 3]>,
    pub posix: BTreeMap<i32, PosixTimerTable>,
    pub timerfds: BTreeMap<u64, TimerFdState>,
    pub next_timerfd_id: u64,
}

impl KernelTimers {
    pub fn alloc_timerfd(
        &mut self,
        clock: TimerClock,
        budget: BudgetGuard,
    ) -> u64 {
        let id = self.next_timerfd_id;
        self.next_timerfd_id = self.next_timerfd_id.saturating_add(1);
        self.timerfds.insert(
            id,
            TimerFdState {
                clock,
                next_expiry: None,
                interval: Duration::ZERO,
                expirations: 0,
                in_heap: false,
                wq: WaitQueue::new(),
                _budget: budget,
            },
        );
        id
    }
}

fn advance_timerfd_at(tfd: &mut TimerFdState, dl: Instant, now: Instant) {
    let (ticks, next) = if tfd.interval.is_zero() {
        (1_u64, None)
    } else {
        let (t, n) = advance_periodic(dl, tfd.interval, now);
        (t, Some(n))
    };
    tfd.expirations = tfd.expirations.saturating_add(ticks);
    tfd.next_expiry = next;
}

fn ticks_to_overrun_i32(ticks: u64) -> i32 {
    let max_overrun = u64::try_from(i32::MAX).unwrap_or(0);
    i32::try_from(ticks.saturating_sub(1).min(max_overrun)).unwrap_or(i32::MAX)
}

impl KernelState {
    /// Returns `true` if `key` in `self.timers` can make forward progress (skipping entries
    /// belonging to `SIGSTOP`-stopped processes so `timer_task` and deadlock detection stay exact).
    #[must_use]
    pub fn is_timer_key_active(&self, key: TimerKey) -> bool {
        match key {
            TimerKey::Thread(tid) => self
                .threads
                .get(&tid)
                .and_then(|t| self.processes.get(&t.pid))
                .is_some_and(|p| !p.stopped),
            TimerKey::ITimer { pid, .. } | TimerKey::Posix { pid, .. } => {
                self.processes.get(&pid).is_some_and(|p| !p.stopped)
            }
            TimerKey::TimerFd(tfd_id) => {
                self.timer_objs.timerfds.contains_key(&tfd_id)
                    && self.processes.values().any(|p| !p.stopped && !self.is_builtin_init(p.pid))
            }
        }
    }

    /// Dispatches a single expired `(dl, key)` popped from `self.timers`, returning the count of
    /// threads woken.
    pub(crate) fn fire_expired_timer_key(&mut self, dl: Instant, key: TimerKey, now: Instant) -> usize {
        match key {
            TimerKey::Thread(tid) => {
                if let Some(t) = self.threads.get_mut(&tid) {
                    t.wait_deadline = None;
                }
                usize::from(self.wake_thread(tid))
            }
            TimerKey::ITimer { pid, which } => self.fire_itimer(pid, which, dl, now),
            TimerKey::Posix { pid, timer_id } => self.fire_posix_timer(pid, timer_id, dl, now),
            TimerKey::TimerFd(tfd_id) => self.fire_timerfd(tfd_id, dl, now),
        }
    }

    fn fire_itimer(&mut self, pid: i32, which: u8, dl: Instant, now: Instant) -> usize {
        let Ok((idx, sig)) = itimer_index_and_signal(i32::from(which)) else {
            return 0;
        };
        let Some(slots) = self.timer_objs.itimers.get_mut(&pid) else {
            return 0;
        };
        let Some(slot) = slots.get_mut(idx) else {
            return 0;
        };
        if slot.next_expiry != Some(dl) {
            return 0;
        }
        let next_dl = if slot.interval.is_zero() {
            slot.next_expiry = None;
            None
        } else {
            let (_, next) = advance_periodic(dl, slot.interval, now);
            slot.next_expiry = Some(next);
            Some(next)
        };
        if let Some(next) = next_dl {
            let _ = self.timers.insert_key(next, TimerKey::ITimer { pid, which });
        }
        let info = SigInfo {
            si_signo: i32::from(sig),
            si_code: SI_KERNEL,
            ..SigInfo::default()
        };
        usize::from(self.send_signal_to_pid_info_woke(pid, sig, info))
    }

    fn set_posix_overrun(&mut self, pid: i32, timer_id: i32, overrun: i32) {
        if let Some(entry) = self
            .timer_objs
            .posix
            .get_mut(&pid)
            .and_then(|tbl| tbl.timers.get_mut(&timer_id))
        {
            entry.last_overrun = overrun;
        }
    }

    /// Delivers `ticks` expirations for POSIX timer `(pid, timer_id)`, coalescing into any
    /// already-queued `SI_TIMER` entry for the same timer so overruns accumulate without flooding
    /// `RLIMIT_SIGPENDING`.
    pub(crate) fn deliver_posix_timer_ticks(
        &mut self,
        pid: i32,
        timer_id: i32,
        notify: PosixTimerNotify,
        ticks: u64,
    ) -> usize {
        let overrun = ticks_to_overrun_i32(ticks);
        match notify {
            PosixTimerNotify::None => {
                self.set_posix_overrun(pid, timer_id, overrun);
                0
            }
            PosixTimerNotify::Signal { sig, value } => {
                if let Some(new_ov) = self
                    .processes
                    .get_mut(&pid)
                    .and_then(|p| p.sig_pending.coalesce_pending_timer(sig, timer_id, ticks))
                {
                    self.set_posix_overrun(pid, timer_id, new_ov);
                    return 0;
                }
                self.set_posix_overrun(pid, timer_id, overrun);
                let info = SigInfo::timer(sig, timer_id, overrun, value);
                usize::from(self.send_signal_to_pid_info_woke(pid, sig, info))
            }
            PosixTimerNotify::ThreadId { tid, sig, value } => {
                let target_alive = self
                    .threads
                    .get(&tid)
                    .is_some_and(|t| t.pid == pid && t.state != crate::sched::ThreadState::Dead);
                if !target_alive {
                    return 0;
                }
                if let Some(new_ov) = self
                    .threads
                    .get_mut(&tid)
                    .and_then(|t| t.sig_pending.coalesce_pending_timer(sig, timer_id, ticks))
                {
                    self.set_posix_overrun(pid, timer_id, new_ov);
                    return 0;
                }
                self.set_posix_overrun(pid, timer_id, overrun);
                let info = SigInfo::timer(sig, timer_id, overrun, value);
                usize::from(self.send_signal_to_tid_info_woke(tid, sig, info))
            }
        }
    }

    fn fire_posix_timer(&mut self, pid: i32, timer_id: i32, dl: Instant, now: Instant) -> usize {
        let Some((notify, ticks, next_dl)) = self
            .timer_objs
            .posix
            .get_mut(&pid)
            .and_then(|tbl| tbl.timers.get_mut(&timer_id))
            .and_then(|entry| {
                if entry.next_expiry != Some(dl) {
                    return None;
                }
                let (ticks, next) = if entry.interval.is_zero() {
                    entry.next_expiry = None;
                    (1_u64, None)
                } else {
                    let (t, n) = advance_periodic(dl, entry.interval, now);
                    entry.next_expiry = Some(n);
                    (t, Some(n))
                };
                Some((entry.notify, ticks, next))
            })
        else {
            return 0;
        };
        if let Some(next) = next_dl {
            if notify != PosixTimerNotify::None {
                let _ = self
                    .timers
                    .insert_key(next, TimerKey::Posix { pid, timer_id });
            }
        }
        self.deliver_posix_timer_ticks(pid, timer_id, notify, ticks)
    }

    /// Catches up any elapsed ticks on `tfd_id` up to `now` (updating `expirations` and
    /// `next_expiry` in O(1), and removing a stale `TimerHeap` entry if it was armed).
    pub(crate) fn sync_timerfd(&mut self, tfd_id: u64, now: Instant) -> Option<WaitQueue> {
        let (remove_dl, wq) = {
            let tfd = self.timer_objs.timerfds.get_mut(&tfd_id)?;
            let dl = tfd.next_expiry.filter(|&d| now >= d)?;
            let rem = tfd.in_heap.then_some(dl);
            tfd.in_heap = false;
            advance_timerfd_at(tfd, dl, now);
            (rem, tfd.wq.clone())
        };
        if let Some(dl) = remove_dl {
            let _ = self.timers.remove_key(dl, TimerKey::TimerFd(tfd_id));
        }
        Some(wq)
    }

    fn fire_timerfd(&mut self, tfd_id: u64, dl: Instant, now: Instant) -> usize {
        let Some(wq) = self.timer_objs.timerfds.get_mut(&tfd_id).and_then(|tfd| {
            if tfd.next_expiry != Some(dl) {
                return None;
            }
            tfd.in_heap = false;
            advance_timerfd_at(tfd, dl, now);
            Some(tfd.wq.clone())
        }) else {
            return 0;
        };
        self.notify_wq(&wq, POLLIN | EPOLLRDNORM)
    }

    /// Removes `tfd_id` when its last open file description closes, disarming any heap entry and
    /// waking blocked waiters.
    pub fn close_timerfd(&mut self, tfd_id: u64) {
        if let Some(tfd) = self.timer_objs.timerfds.remove(&tfd_id) {
            if tfd.in_heap {
                if let Some(dl) = tfd.next_expiry {
                    let _ = self.timers.remove_key(dl, TimerKey::TimerFd(tfd_id));
                }
            }
            let _ = self.notify_wq(&tfd.wq, POLLERR | POLLHUP | POLLNVAL);
        }
    }

    /// POSIX `execve(2)` timer rule: deletes all POSIX timers of `pid` (and removes them from
    /// `TimerHeap`) while **preserving** `setitimer` / `alarm` interval timers.
    pub fn clear_posix_timers_for_exec(&mut self, pid: i32) {
        if let Some(tbl) = self.timer_objs.posix.remove(&pid) {
            for (timer_id, entry) in tbl.timers {
                if let Some(dl) = entry.next_expiry {
                    let _ = self
                        .timers
                        .remove_key(dl, TimerKey::Posix { pid, timer_id });
                }
            }
        }
    }

    /// Process exit cleanup: disarms and removes all interval timers and POSIX timers of `pid`.
    pub fn forget_process_timers(&mut self, pid: i32) {
        if let Some(slots) = self.timer_objs.itimers.remove(&pid) {
            for (idx, slot) in slots.into_iter().enumerate() {
                if let Some(dl) = slot.next_expiry {
                    if let Ok(which) = u8::try_from(idx) {
                        let _ = self
                            .timers
                            .remove_key(dl, TimerKey::ITimer { pid, which });
                    }
                }
            }
        }
        self.clear_posix_timers_for_exec(pid);
    }
}

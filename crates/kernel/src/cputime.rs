//! Per-thread and per-process CPU time accounting, dynamic CPU clock IDs, `times(2)`,
//! and `getrusage(2)` (`docs/arch-plan.md` M5-06).
//!
//! Upholds Invariant I12: all elapsed execution intervals are derived from [`KernelState::clock`]
//! (`wasmos_vm::HostClock` by default, `FakeClock` in deterministic tests), never from ambient host clock
//! calls. CPU clocks advance strictly while a thread is actively stepping on a vCPU and never
//! while blocked, stopped, or queued.

#![forbid(unsafe_code)]

use std::time::{Duration, Instant};

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    CLOCK_BOOTTIME, CLOCK_BOOTTIME_ALARM, CLOCK_MONOTONIC, CLOCK_MONOTONIC_COARSE,
    CLOCK_MONOTONIC_RAW, CLOCK_PROCESS_CPUTIME_ID, CLOCK_REALTIME, CLOCK_REALTIME_ALARM,
    CLOCK_REALTIME_COARSE, CLOCK_TAI, CLOCK_THREAD_CPUTIME_ID, CPUCLOCK_CLOCK_MASK,
    CPUCLOCK_PERTHREAD_MASK, CPUCLOCK_SCHED, CPUCLOCK_VIRT, RUSAGE_CHILDREN, RUSAGE_SELF,
    RUSAGE_THREAD,
};
use wasmos_abi::wire::{RUsage, Timeval, Tms};

use crate::sched::ThreadState;
use crate::state::{KernelState, ProcessEntry};

/// Nanoseconds per Linux `USER_HZ` (100 Hz) clock tick used by `times(2)` and `/proc/<pid>/stat`.
pub const NS_PER_CLOCK_TICK: u64 = 10_000_000;

/// Per-thread CPU time accounting state (`docs/arch-plan.md` M5-06).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ThreadCpuTime {
    /// Committed user-mode execution time in nanoseconds.
    pub user_ns: u64,
    /// Committed kernel/syscall-mode execution time in nanoseconds.
    pub sys_ns: u64,
    /// Start timestamp of the active running slice on a vCPU, or `None` when not executing.
    pub slice_start: Option<Instant>,
    /// `true` while the active running slice is inside a synchronous syscall handler.
    pub in_sys: bool,
}

/// Per-process CPU time and reaped-children usage accounting (`docs/arch-plan.md` M5-06).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProcessCpuTime {
    /// Committed user-mode CPU time summed across all live and exited threads of this process.
    pub user_ns: u64,
    /// Committed kernel-mode CPU time summed across all live and exited threads of this process.
    pub sys_ns: u64,
    /// Single thread currently holding an active CPU slice in this process, if any.
    pub active_tid: Option<i32>,
    /// Cumulative user CPU time (`utime + cutime`) of waited-for terminated children.
    pub children_user_ns: u64,
    /// Cumulative system CPU time (`stime + cstime`) of waited-for terminated children.
    pub children_sys_ns: u64,
    /// Maximum peak RSS (bytes) observed across all waited-for terminated children.
    pub children_max_rss_bytes: u64,
    /// Monotonic time since boot at which the process was created (`/proc/<pid>/stat` field 22).
    pub started_ns: u64,
}

impl ProcessCpuTime {
    /// Accounting for a process created `since_boot` after boot.
    #[must_use]
    pub fn started_at(since_boot: Duration) -> Self {
        Self { started_ns: duration_to_u64_ns(since_boot), ..Self::default() }
    }
}

/// Resource usage snapshot carried on [`crate::state::ZombieChild`] until reaped by `wait4`/`waitid`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChildExitUsage {
    /// Child's total user CPU time plus its reaped descendants' user CPU time, in nanoseconds.
    pub cpu_user_ns: u64,
    /// Child's total system CPU time plus its reaped descendants' system CPU time, in nanoseconds.
    pub cpu_sys_ns: u64,
    /// Maximum peak RSS (bytes) of the child and its reaped descendants.
    pub max_rss_bytes: u64,
}

impl ChildExitUsage {
    /// Converts this child usage record into a Linux `struct rusage`.
    #[must_use]
    pub fn to_rusage(self) -> RUsage {
        rusage_from_ns_and_bytes(self.cpu_user_ns, self.cpu_sys_ns, self.max_rss_bytes)
    }
}

/// Decoded negative Linux dynamic CPU clock ID (`clock_getcpuclockid` / `pthread_getcpuclockid`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DynamicCpuClock {
    pub per_thread: bool,
    pub which: i32,
    pub id: i32,
}

/// Encodes a Linux per-process dynamic CPU clock ID (`MAKE_PROCESS_CPUCLOCK`).
#[must_use]
pub const fn make_process_cpu_clock_id(pid: i32, which: i32) -> i32 {
    ((!pid).wrapping_shl(3)) | (which & CPUCLOCK_CLOCK_MASK)
}

/// Encodes a Linux per-thread dynamic CPU clock ID (`MAKE_THREAD_CPUCLOCK`).
#[must_use]
pub const fn make_thread_cpu_clock_id(tid: i32, which: i32) -> i32 {
    ((!tid).wrapping_shl(3)) | (which & CPUCLOCK_CLOCK_MASK) | CPUCLOCK_PERTHREAD_MASK
}

/// Decodes a negative Linux dynamic CPU clock ID, rejecting FD clocks (`which == 3`) and
/// non-negative or invalid IDs with [`Errno::Einval`].
pub const fn decode_dynamic_cpu_clock(clk_id: i32) -> Result<DynamicCpuClock, Errno> {
    if clk_id >= 0 {
        return Err(Errno::Einval);
    }
    let which = clk_id & CPUCLOCK_CLOCK_MASK;
    if which > CPUCLOCK_SCHED {
        return Err(Errno::Einval);
    }
    let per_thread = (clk_id & CPUCLOCK_PERTHREAD_MASK) != 0;
    let id = !(clk_id >> 3);
    if id < 0 {
        return Err(Errno::Einval);
    }
    Ok(DynamicCpuClock {
        per_thread,
        which,
        id,
    })
}

#[must_use]
pub fn duration_to_u64_ns(dur: Duration) -> u64 {
    u64::try_from(dur.as_nanos()).unwrap_or(u64::MAX)
}

/// Converts nanoseconds to 100 Hz `clock_t` ticks (`USER_HZ = 100`).
#[must_use]
pub fn ns_to_clock_ticks(ns: u64) -> i64 {
    i64::try_from(ns.checked_div(NS_PER_CLOCK_TICK).unwrap_or(0)).unwrap_or(i64::MAX)
}

#[must_use]
fn bytes_to_kib_i64(bytes: u64) -> i64 {
    i64::try_from(bytes >> 10).unwrap_or(i64::MAX)
}

#[must_use]
pub fn rusage_from_ns_and_bytes(user_ns: u64, sys_ns: u64, max_rss_bytes: u64) -> RUsage {
    RUsage {
        utime: Timeval::from_duration(Duration::from_nanos(user_ns)),
        stime: Timeval::from_duration(Duration::from_nanos(sys_ns)),
        maxrss: bytes_to_kib_i64(max_rss_bytes),
    }
}

/// Builds the total exit usage snapshot of `p` (itself plus its waited-for descendants) once its
/// active CPU slice has been flushed.
#[must_use]
pub fn exit_usage_for_proc(p: &ProcessEntry) -> ChildExitUsage {
    ChildExitUsage {
        cpu_user_ns: p.cpu.user_ns.saturating_add(p.cpu.children_user_ns),
        cpu_sys_ns: p.cpu.sys_ns.saturating_add(p.cpu.children_sys_ns),
        max_rss_bytes: p
            .mm
            .peak_committed_bytes()
            .max(p.cpu.children_max_rss_bytes),
    }
}

impl KernelState {
    fn flush_thread_slice_at(&mut self, tid: i32, now: Instant, next_active: Option<bool>) {
        let Some((pid, delta_ns, was_sys)) = self.threads.get_mut(&tid).map(|t| {
            let delta = t
                .cpu
                .slice_start
                .take()
                .map_or(0, |s| duration_to_u64_ns(now.saturating_duration_since(s)));
            let was_sys = t.cpu.in_sys;
            if delta > 0 {
                if was_sys {
                    t.cpu.sys_ns = t.cpu.sys_ns.saturating_add(delta);
                } else {
                    t.cpu.user_ns = t.cpu.user_ns.saturating_add(delta);
                }
            }
            match next_active {
                Some(in_sys) => {
                    t.cpu.slice_start = Some(now);
                    t.cpu.in_sys = in_sys;
                }
                None => {
                    t.cpu.slice_start = None;
                    t.cpu.in_sys = false;
                }
            }
            (t.pid, delta, was_sys)
        }) else {
            return;
        };
        if let Some(p) = self.processes.get_mut(&pid) {
            if delta_ns > 0 {
                if was_sys {
                    p.cpu.sys_ns = p.cpu.sys_ns.saturating_add(delta_ns);
                } else {
                    p.cpu.user_ns = p.cpu.user_ns.saturating_add(delta_ns);
                }
            }
            match next_active {
                Some(_) => p.cpu.active_tid = Some(tid),
                None => {
                    if p.cpu.active_tid == Some(tid) {
                        p.cpu.active_tid = None;
                    }
                }
            }
        }
    }

    /// Marks `tid` as actively executing user code on a vCPU from `clock.now_instant()`.
    pub fn begin_thread_cpu_slice(&mut self, tid: i32) {
        let now = self.clock.now_instant();
        self.flush_thread_slice_at(tid, now, Some(false));
    }

    /// Commits any active CPU slice for `tid` and pauses its CPU clock until the next vCPU step.
    pub fn end_thread_cpu_slice(&mut self, tid: i32) {
        let now = self.clock.now_instant();
        self.flush_thread_slice_at(tid, now, None);
    }

    /// Transitions an actively running `tid` from user mode into syscall mode, returning `true`
    /// iff `tid` had an active vCPU slice.
    pub fn enter_syscall_cpu_if_active(&mut self, tid: i32) -> bool {
        let active = self
            .threads
            .get(&tid)
            .is_some_and(|t| t.cpu.slice_start.is_some());
        if active {
            let now = self.clock.now_instant();
            self.flush_thread_slice_at(tid, now, Some(true));
        }
        active
    }

    /// Commits syscall-mode CPU time for an active `tid` and either resumes user mode
    /// (`stay_in_sys == false`) or keeps syscall mode (`stay_in_sys == true`, e.g. `GrowMemory`).
    pub fn leave_syscall_cpu(&mut self, tid: i32, stay_in_sys: bool) {
        let now = self.clock.now_instant();
        self.flush_thread_slice_at(tid, now, Some(stay_in_sys));
    }

    /// Resumes user-mode CPU accounting if `tid` is still [`ThreadState::Running`] without an
    /// active slice (e.g. returning to Wasm after `SYS_fork` to unwind frames).
    pub fn resume_user_cpu_if_running(&mut self, tid: i32) {
        let should_resume = self
            .threads
            .get(&tid)
            .is_some_and(|t| t.state == ThreadState::Running && t.cpu.slice_start.is_none());
        if should_resume {
            self.begin_thread_cpu_slice(tid);
        }
    }

    /// Flushes whichever thread currently holds an active CPU slice in `pid`, if any.
    pub fn flush_process_active_cpu_slice(&mut self, pid: i32) {
        if let Some(active_tid) = self.processes.get(&pid).and_then(|p| p.cpu.active_tid) {
            self.end_thread_cpu_slice(active_tid);
        }
    }

    /// Returns `(user_ns, sys_ns)` for `tid` including any in-progress vCPU slice.
    #[must_use]
    pub fn thread_cpu_time_ns(&self, tid: i32) -> Option<(u64, u64)> {
        let t = self.threads.get(&tid)?;
        let (mut user, mut sys) = (t.cpu.user_ns, t.cpu.sys_ns);
        if let Some(start) = t.cpu.slice_start {
            let delta = duration_to_u64_ns(self.clock.now_instant().saturating_duration_since(start));
            if t.cpu.in_sys {
                sys = sys.saturating_add(delta);
            } else {
                user = user.saturating_add(delta);
            }
        }
        Some((user, sys))
    }

    /// Returns `(user_ns, sys_ns)` for process `pid` (all live and exited threads, plus any
    /// in-progress vCPU slice) in O(1).
    #[must_use]
    pub fn process_cpu_time_ns(&self, pid: i32) -> Option<(u64, u64)> {
        let p = self.processes.get(&pid)?;
        let (mut user, mut sys) = (p.cpu.user_ns, p.cpu.sys_ns);
        if let Some(active_tid) = p.cpu.active_tid {
            if let Some(t) = self.threads.get(&active_tid) {
                if let Some(start) = t.cpu.slice_start {
                    let delta = duration_to_u64_ns(
                        self.clock.now_instant().saturating_duration_since(start),
                    );
                    if t.cpu.in_sys {
                        sys = sys.saturating_add(delta);
                    } else {
                        user = user.saturating_add(delta);
                    }
                }
            }
        }
        Some((user, sys))
    }

    /// Reads any static or negative dynamic Linux clock ID for `(caller_pid, caller_tid)`.
    pub fn read_clock(
        &self,
        caller_pid: i32,
        caller_tid: i32,
        clk_id: i32,
    ) -> Result<Duration, Errno> {
        match clk_id {
            CLOCK_REALTIME | CLOCK_REALTIME_COARSE | CLOCK_REALTIME_ALARM | CLOCK_TAI => {
                Ok(self.clock.realtime())
            }
            CLOCK_MONOTONIC
            | CLOCK_MONOTONIC_RAW
            | CLOCK_MONOTONIC_COARSE
            | CLOCK_BOOTTIME
            | CLOCK_BOOTTIME_ALARM => Ok(self.clock.monotonic_elapsed()),
            CLOCK_PROCESS_CPUTIME_ID => {
                let (u, s) = self.process_cpu_time_ns(caller_pid).ok_or(Errno::Einval)?;
                Ok(Duration::from_nanos(u.saturating_add(s)))
            }
            CLOCK_THREAD_CPUTIME_ID => {
                let (u, s) = self.thread_cpu_time_ns(caller_tid).ok_or(Errno::Einval)?;
                Ok(Duration::from_nanos(u.saturating_add(s)))
            }
            id if id < 0 => {
                let dyn_clk = decode_dynamic_cpu_clock(id)?;
                let (u, s) = if dyn_clk.per_thread {
                    let target_tid = if dyn_clk.id == 0 { caller_tid } else { dyn_clk.id };
                    let t = self.threads.get(&target_tid).ok_or(Errno::Einval)?;
                    if t.pid != caller_pid {
                        return Err(Errno::Einval);
                    }
                    self.thread_cpu_time_ns(target_tid).ok_or(Errno::Einval)?
                } else {
                    let target_pid = if dyn_clk.id == 0 { caller_pid } else { dyn_clk.id };
                    self.process_cpu_time_ns(target_pid).ok_or(Errno::Einval)?
                };
                let ns = if dyn_clk.which == CPUCLOCK_VIRT {
                    u
                } else {
                    u.saturating_add(s)
                };
                Ok(Duration::from_nanos(ns))
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Validates `clk_id` for `clock_getres(2)` (including dynamic CPU clock targets).
    pub fn validate_clock(
        &self,
        caller_pid: i32,
        caller_tid: i32,
        clk_id: i32,
    ) -> Result<(), Errno> {
        self.read_clock(caller_pid, caller_tid, clk_id).map(|_| ())
    }

    /// Builds `struct tms` (`times(2)`) for process `pid` in 100 Hz clock ticks.
    pub fn process_tms(&self, pid: i32) -> Result<Tms, Errno> {
        let p = self.processes.get(&pid).ok_or(Errno::Esrch)?;
        let (u, s) = self.process_cpu_time_ns(pid).ok_or(Errno::Esrch)?;
        Ok(Tms {
            utime: ns_to_clock_ticks(u),
            stime: ns_to_clock_ticks(s),
            cutime: ns_to_clock_ticks(p.cpu.children_user_ns),
            cstime: ns_to_clock_ticks(p.cpu.children_sys_ns),
        })
    }

    /// Builds `struct rusage` for process `pid` (`RUSAGE_SELF`).
    pub fn process_rusage(&self, pid: i32) -> Result<RUsage, Errno> {
        let p = self.processes.get(&pid).ok_or(Errno::Esrch)?;
        let (u, s) = self.process_cpu_time_ns(pid).ok_or(Errno::Esrch)?;
        Ok(rusage_from_ns_and_bytes(u, s, p.mm.peak_committed_bytes()))
    }

    /// Builds `struct rusage` for thread `tid` in `pid` (`RUSAGE_THREAD`).
    pub fn thread_rusage(&self, pid: i32, tid: i32) -> Result<RUsage, Errno> {
        let p = self.processes.get(&pid).ok_or(Errno::Esrch)?;
        let (u, s) = self.thread_cpu_time_ns(tid).ok_or(Errno::Esrch)?;
        Ok(rusage_from_ns_and_bytes(u, s, p.mm.peak_committed_bytes()))
    }

    /// Builds `struct rusage` for waited-for children of `pid` (`RUSAGE_CHILDREN`).
    pub fn children_rusage(&self, pid: i32) -> Result<RUsage, Errno> {
        let p = self.processes.get(&pid).ok_or(Errno::Esrch)?;
        Ok(rusage_from_ns_and_bytes(
            p.cpu.children_user_ns,
            p.cpu.children_sys_ns,
            p.cpu.children_max_rss_bytes,
        ))
    }

    /// Dispatches `getrusage(who, ...)` (`RUSAGE_SELF`, `RUSAGE_CHILDREN`, `RUSAGE_THREAD`).
    pub fn rusage_for_who(&self, pid: i32, tid: i32, who: i32) -> Result<RUsage, Errno> {
        match who {
            RUSAGE_SELF => self.process_rusage(pid),
            RUSAGE_CHILDREN => self.children_rusage(pid),
            RUSAGE_THREAD => self.thread_rusage(pid, tid),
            _ => Err(Errno::Einval),
        }
    }

    /// Accumulates a reaped child's resource usage into `parent_pid`'s `RUSAGE_CHILDREN` /
    /// `tms_cutime` / `tms_cstime` counters.
    pub fn record_reaped_child_usage(&mut self, parent_pid: i32, usage: ChildExitUsage) {
        if let Some(p) = self.processes.get_mut(&parent_pid) {
            p.cpu.children_user_ns = p.cpu.children_user_ns.saturating_add(usage.cpu_user_ns);
            p.cpu.children_sys_ns = p.cpu.children_sys_ns.saturating_add(usage.cpu_sys_ns);
            p.cpu.children_max_rss_bytes = p.cpu.children_max_rss_bytes.max(usage.max_rss_bytes);
        }
    }
}

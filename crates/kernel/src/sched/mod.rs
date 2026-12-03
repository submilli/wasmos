//! Thread states (`ThreadState`), process VM scheduling states (`ProcRunState`), and the
//! `docs/arch.md` §4.3 wait-queue / `woken_while_running` wake protocol (`M2-01`).
//!
//! Upholds `docs/arch.md` §4.3:
//! - Every thread has an explicit [`ThreadState`]: `Running`, `Runnable`, `Blocked`, `Stopped`,
//!   or `Dead`.
//! - Every wake path addresses only the affected wait queue, futex key, timer deadline, or target
//!   process/thread — **never** iterating over `KernelState::threads`.
//! - Wakes arriving while a thread or its owning process VM is `Running` set `woken_while_running`
//!   so no wakeup can be lost between handler unlock and fiber suspension.

#![forbid(unsafe_code)]

mod signal;
pub mod timer;
#[cfg(test)]
#[allow(clippy::panic)]
mod hook_tests;
#[cfg(test)]
#[allow(clippy::panic)]
mod tests;

use std::time::Instant;

pub use self::timer::TimerHeap;
use crate::event::WaitQueue;
use crate::state::{FutexKey, KernelState, ThreadEntry};

/// Explicit kernel-side thread state (`docs/arch.md` §4.3; `docs/arch-plan.md` M2-01).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThreadState {
    /// Currently executing on a vCPU (or inside a synchronous syscall handler on that vCPU).
    Running,
    /// Ready to execute and queued on its owning process's runnable-thread deque.
    Runnable,
    /// Sleeping on per-object [`WaitQueue`]s, a futex key, a timer deadline, or a signal.
    Blocked,
    /// Paused by a job-control stop signal (`SIGSTOP`, `SIGTSTP`, `SIGTTIN`, `SIGTTOU`).
    Stopped,
    /// Exited and cleaned up from all wait queues and run queues.
    Dead,
}

/// Kernel-side process VM scheduling state (`docs/arch.md` §4.2, §4.3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProcRunState {
    /// No runnable threads; neither queued nor held by any vCPU.
    #[default]
    Parked,
    /// Queued in [`KernelState::proc_run_queue`] awaiting a vCPU.
    Queued,
    /// Checked out and executing on a vCPU; `woken_while_running` records wakeups arriving
    /// before the vCPU finishes its step (`docs/arch.md` §4.3 step 3).
    Running { woken_while_running: bool },
}

/// Engine-free observer notified under the per-OS kernel lock whenever a process transitions
/// between [`ProcRunState::Parked`] and [`ProcRunState::Queued`] (`docs/arch.md` §4.2, §4.3;
/// `docs/arch-plan.md` M2-02).
pub trait VmSchedHook: Send + Sync {
    /// Invoked under the kernel lock when `pid` transitions `Parked -> Queued`.
    fn on_queued(&self, pid: i32);

    /// Invoked under the kernel lock when `pid` transitions `Queued -> Parked` without running.
    fn on_unqueued_to_parked(&self, pid: i32);
}

impl KernelState {
    /// Returns `true` if `tid` exists and its state is [`ThreadState::Runnable`].
    #[must_use]
    pub fn is_thread_runnable(&self, tid: i32) -> bool {
        self.threads
            .get(&tid)
            .is_some_and(|t| t.state == ThreadState::Runnable)
    }

    /// Removes `tid` from every wait queue, timer deadline, and futex key it registered on.
    pub fn cleanup_thread_wait(&mut self, tid: i32) {
        let (wqs, deadline, futex_key) = match self.threads.get_mut(&tid) {
            Some(t) => (
                std::mem::take(&mut t.wait_queues),
                t.wait_deadline.take(),
                t.wait_futex_key.take(),
            ),
            None => return,
        };
        for wq in wqs {
            wq.unregister_thread(tid);
        }
        if let Some(dl) = deadline {
            let _ = self.timers.remove(dl, tid);
        }
        if let Some(fkey) = futex_key {
            let _ = self.futex_queues.remove_tid(fkey, tid);
        }
    }

    /// Phase 1 of two-phase waiting (`docs/arch.md` §4.3): registers `tid` on `wqs` and optional
    /// `deadline` while `tid` is still [`ThreadState::Running`], clearing `woken_while_running`.
    pub fn prepare_thread_wait(
        &mut self,
        tid: i32,
        wqs: &[(WaitQueue, u32)],
        deadline: Option<Instant>,
    ) {
        self.cleanup_thread_wait(tid);
        let Some(t) = self.threads.get_mut(&tid) else {
            return;
        };
        t.woken_while_running = false;
        for (wq, mask) in wqs {
            wq.register_thread(tid, *mask);
            if !t.wait_queues.iter().any(|existing| existing.same(wq)) {
                t.wait_queues.push(wq.clone());
            }
        }
        if let Some(dl) = deadline {
            t.wait_deadline = Some(dl);
            let _ = self.timers.insert(dl, tid);
        }
    }

    /// Phase 2 of two-phase waiting (`docs/arch.md` §4.3): transitions `tid` to
    /// [`ThreadState::Blocked`] unless a wake arrived after [`Self::prepare_thread_wait`],
    /// in which case `woken_while_running` is consumed and `false` is returned.
    pub fn commit_thread_wait(&mut self, tid: i32) -> bool {
        let woken = self
            .threads
            .get_mut(&tid)
            .is_some_and(|t| std::mem::replace(&mut t.woken_while_running, false));
        if woken {
            self.cleanup_thread_wait(tid);
            return false;
        }
        if let Some(t) = self.threads.get_mut(&tid) {
            t.state = ThreadState::Blocked;
            return true;
        }
        false
    }

    /// Single-phase atomic block under the kernel lock (`docs/arch.md` §4.3 step 1): registers
    /// `tid` on `wqs` + optional `deadline` and marks `tid` [`ThreadState::Blocked`].
    pub fn block_thread(
        &mut self,
        tid: i32,
        wqs: &[(WaitQueue, u32)],
        deadline: Option<Instant>,
    ) {
        self.prepare_thread_wait(tid, wqs, deadline);
        if let Some(t) = self.threads.get_mut(&tid) {
            t.state = ThreadState::Blocked;
        }
    }

    /// Registers `tid` on per-key futex queue `key` + optional `deadline` and marks it
    /// [`ThreadState::Blocked`].
    pub fn block_thread_futex(
        &mut self,
        tid: i32,
        key: FutexKey,
        bitset: u32,
        deadline: Option<Instant>,
    ) {
        self.cleanup_thread_wait(tid);
        self.futex_queues.enqueue(key, tid, bitset);
        if let Some(t) = self.threads.get_mut(&tid) {
            t.woken_while_running = false;
            t.wait_futex_key = Some(key);
            if let Some(dl) = deadline {
                t.wait_deadline = Some(dl);
                let _ = self.timers.insert(dl, tid);
            }
            t.state = ThreadState::Blocked;
        }
    }

    pub(super) fn enqueue_proc_thread(&mut self, pid: i32, tid: i32) {
        let mut became_queued = false;
        {
            let Some(p) = self.processes.get_mut(&pid) else {
                return;
            };
            if !p.runnable_threads.contains(&tid) {
                p.runnable_threads.push_back(tid);
            }
            match p.run_state {
                ProcRunState::Parked => {
                    p.run_state = ProcRunState::Queued;
                    if !self.proc_run_queue.contains(&pid) {
                        self.proc_run_queue.push_back(pid);
                    }
                    became_queued = true;
                }
                ProcRunState::Queued => {}
                ProcRunState::Running { .. } => {
                    p.run_state = ProcRunState::Running {
                        woken_while_running: true,
                    };
                }
            }
        }
        if became_queued {
            if let Some(hook) = &self.sched_hook {
                hook.on_queued(pid);
            }
        }
    }

    /// Marks newly created or control-resumed `tid` [`ThreadState::Runnable`] (or
    /// [`ThreadState::Stopped`] if its process is currently stopped) and queues its process VM.
    pub fn enqueue_runnable(&mut self, tid: i32) {
        self.cleanup_thread_wait(tid);
        let Some((pid, cur_state)) = self.threads.get(&tid).map(|t| (t.pid, t.state)) else {
            return;
        };
        if cur_state == ThreadState::Dead {
            return;
        }
        let is_stopped =
            self.processes.get(&pid).is_some_and(|p| p.stopped) && !self.has_inflight_fs_op(tid);
        if let Some(t) = self.threads.get_mut(&tid) {
            t.woken_while_running = false;
            t.state = if is_stopped {
                ThreadState::Stopped
            } else {
                ThreadState::Runnable
            };
        }
        if !is_stopped {
            self.enqueue_proc_thread(pid, tid);
        }
    }

    /// Wakes `tid` per `docs/arch.md` §4.3 step 3:
    /// - Cleans up all active wait registrations for `tid`.
    /// - `Blocked` -> `Runnable` (or `Stopped` if its process is stopped, preserving the wakeup
    ///   for `SIGCONT`), queuing the process VM if `Parked` or flagging `woken_while_running` if
    ///   the process VM is currently `Running`.
    /// - `Running` -> sets `t.woken_while_running = true` and `p.run_state`'s
    ///   `woken_while_running = true`.
    pub fn wake_thread(&mut self, tid: i32) -> bool {
        self.cleanup_thread_wait(tid);
        let Some((pid, state)) = self.threads.get(&tid).map(|t| (t.pid, t.state)) else {
            return false;
        };
        let is_stopped =
            self.processes.get(&pid).is_some_and(|p| p.stopped) && !self.has_inflight_fs_op(tid);
        match state {
            ThreadState::Blocked => {
                if is_stopped {
                    if let Some(t) = self.threads.get_mut(&tid) {
                        t.state = ThreadState::Stopped;
                    }
                    false
                } else {
                    if let Some(t) = self.threads.get_mut(&tid) {
                        t.state = ThreadState::Runnable;
                    }
                    self.enqueue_proc_thread(pid, tid);
                    true
                }
            }
            ThreadState::Running => {
                if let Some(t) = self.threads.get_mut(&tid) {
                    t.woken_while_running = true;
                }
                if let Some(p) = self.processes.get_mut(&pid) {
                    if matches!(p.run_state, ProcRunState::Running { .. }) {
                        p.run_state = ProcRunState::Running {
                            woken_while_running: true,
                        };
                    }
                }
                true
            }
            ThreadState::Runnable => {
                if !is_stopped {
                    self.enqueue_proc_thread(pid, tid);
                }
                false
            }
            ThreadState::Stopped | ThreadState::Dead => false,
        }
    }

    /// Selects the next queued `(pid, tid)` in round-robin order and transitions both into
    /// `Running` (`docs/arch.md` §4.2, §4.7).
    pub fn pop_next_runnable_step(&mut self) -> Option<(i32, i32)> {
        while let Some(pid) = self.proc_run_queue.pop_front() {
            let is_stopped = match self.processes.get(&pid) {
                Some(p) => p.stopped,
                None => continue,
            };
            if is_stopped {
                self.park_stopped_process(pid);
                if self.processes.get(&pid).is_none_or(|p| p.runnable_threads.is_empty()) {
                    continue;
                }
            }
            let mut picked = None;
            let mut unqueued_to_parked = false;
            if let Some(p) = self.processes.get_mut(&pid) {
                while let Some(cand_tid) = p.runnable_threads.pop_front() {
                    if self
                        .threads
                        .get(&cand_tid)
                        .is_some_and(|t| t.pid == pid && t.state == ThreadState::Runnable)
                    {
                        picked = Some(cand_tid);
                        break;
                    }
                }
                if picked.is_none() {
                    p.run_state = ProcRunState::Parked;
                    unqueued_to_parked = true;
                }
            }
            if unqueued_to_parked {
                if let Some(hook) = &self.sched_hook {
                    hook.on_unqueued_to_parked(pid);
                }
            }
            if let Some(tid) = picked {
                if let Some(t) = self.threads.get_mut(&tid) {
                    t.state = ThreadState::Running;
                    t.woken_while_running = false;
                }
                if let Some(p) = self.processes.get_mut(&pid) {
                    p.run_state = ProcRunState::Running {
                        woken_while_running: false,
                    };
                }
                return Some((pid, tid));
            }
        }
        None
    }

    /// Completes a vCPU step on `(pid, tid)` (`docs/arch.md` §4.2, §4.3), requeuing `pid` if
    /// `tid` yielded/preempted, sibling threads remain runnable, or `woken_while_running` fired.
    pub fn finish_process_step(&mut self, pid: i32, tid: i32) {
        let Some(is_stopped) = self.processes.get(&pid).map(|p| p.stopped) else {
            return;
        };
        if is_stopped && !self.has_inflight_fs_op(tid) {
            if let Some(t) = self.threads.get_mut(&tid) {
                if matches!(t.state, ThreadState::Running | ThreadState::Runnable) {
                    t.woken_while_running = false;
                    t.state = ThreadState::Stopped;
                }
            }
            self.park_stopped_process(pid);
        } else if let Some(t) = self.threads.get_mut(&tid) {
            if t.pid == pid && t.state == ThreadState::Running {
                t.woken_while_running = false;
                t.state = ThreadState::Runnable;
            }
        }
        let push_tid = self
            .threads
            .get(&tid)
            .is_some_and(|t| t.pid == pid && t.state == ThreadState::Runnable);

        let valid_tids = &self.threads;
        if let Some(p) = self.processes.get_mut(&pid) {
            if push_tid && !p.runnable_threads.contains(&tid) {
                p.runnable_threads.push_back(tid);
            }
            p.runnable_threads.retain(|cand| {
                valid_tids
                    .get(cand)
                    .is_some_and(|t| t.pid == pid && t.state == ThreadState::Runnable)
            });
            if !p.runnable_threads.is_empty() {
                p.run_state = ProcRunState::Queued;
                if !self.proc_run_queue.contains(&pid) {
                    self.proc_run_queue.push_back(pid);
                }
            } else {
                p.run_state = ProcRunState::Parked;
            }
        }
    }

    pub(super) fn park_stopped_process(&mut self, pid: i32) {
        let tids = match self.processes.get(&pid) {
            Some(p) => p.threads.clone(),
            None => return,
        };
        let mut inflight = Vec::new();
        for &tid in &tids {
            if self.has_inflight_fs_op(tid) {
                inflight.push(tid);
            } else if let Some(t) = self.threads.get_mut(&tid) {
                if matches!(t.state, ThreadState::Running | ThreadState::Runnable) {
                    t.woken_while_running = false;
                    t.state = ThreadState::Stopped;
                }
            }
        }
        let mut unqueued_to_parked = false;
        if let Some(p) = self.processes.get_mut(&pid) {
            p.runnable_threads.retain(|t| inflight.contains(t));
            if p.runnable_threads.is_empty() {
                if p.run_state == ProcRunState::Queued {
                    self.proc_run_queue.retain(|&q| q != pid);
                    unqueued_to_parked = true;
                }
                if !matches!(p.run_state, ProcRunState::Running { .. }) {
                    p.run_state = ProcRunState::Parked;
                }
            }
        }
        if unqueued_to_parked {
            if let Some(hook) = &self.sched_hook {
                hook.on_unqueued_to_parked(pid);
            }
        }
    }

    /// Transitions `tid` to [`ThreadState::Dead`], cleans up all wait and run-queue registrations,
    /// and removes its [`ThreadEntry`] from `self.threads`.
    pub fn mark_thread_dead(&mut self, tid: i32) -> Option<ThreadEntry> {
        self.cleanup_thread_wait(tid);
        self.futex_queues.detach_dead_owner(tid);
        self.cancel_fifo_open(tid);
        self.clear_fs_async_tid(tid);
        self.clear_spawn_draft(tid);
        let mut entry = self.threads.remove(&tid)?;
        entry.state = ThreadState::Dead;
        entry.woken_while_running = false;
        if let Some(p) = self.processes.get_mut(&entry.pid) {
            p.runnable_threads.retain(|&t| t != tid);
        }
        Some(entry)
    }

    /// Dispatches `events` on `wq` (including subscribed `epoll` instances) and wakes every
    /// matching thread under the kernel lock.
    pub fn notify_wq(&mut self, wq: &WaitQueue, events: u32) -> usize {
        let tids = wq.notify_and_take_threads(events);
        let mut count = 0_usize;
        for tid in tids {
            if self.wake_thread(tid) {
                count = count.saturating_add(1);
            }
        }
        count
    }

    /// Drains pending socket/async-fs [`WaitQueue`] notifications from `self.net` and wakes
    /// matching threads.
    pub fn flush_net_wakes(&mut self) {
        let _ = self.flush_net_wakes_count();
    }

    /// Drains pending socket/async-fs [`WaitQueue`] notifications from `self.net` and wakes
    /// matching threads, returning `(drained_events, woken_threads)`.
    pub fn flush_net_wakes_count(&mut self) -> (usize, usize) {
        let wakes = self.net.drain_wakes();
        let drained = wakes.len();
        let mut woken = 0_usize;
        for (wq, events) in wakes {
            woken = woken.saturating_add(self.notify_wq(&wq, events));
        }
        (drained, woken)
    }

    /// Returns the earliest armed timer deadline belonging to a non-stopped process without
    /// scanning `self.threads`.
    #[must_use]
    pub fn earliest_deadline(&self) -> Option<Instant> {
        self.timers.earliest_matching(|tid| {
            self.threads
                .get(&tid)
                .and_then(|t| self.processes.get(&t.pid))
                .is_some_and(|p| !p.stopped)
        })
    }

    /// Wakes all threads whose timer deadline `<= now` in `O(expired * log W)` without scanning
    /// uninvolved threads.
    pub fn wake_expired_timers(&mut self, now: Instant) -> usize {
        let expired = self.timers.pop_expired(now);
        let mut count = 0_usize;
        for tid in expired {
            if let Some(t) = self.threads.get_mut(&tid) {
                t.wait_deadline = None;
            }
            if self.wake_thread(tid) {
                count = count.saturating_add(1);
            }
        }
        count
    }
}

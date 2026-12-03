//! Per-OS monotonic timer heap (`TimerHeap`) and asynchronous timer-task wakeup signalling
//! (`docs/arch.md` §4.6; `docs/arch-plan.md` M2-04).
//!
//! Upholds `docs/arch.md` §4.3 & §4.6:
//! - Every sleeping or timed-out thread (`nanosleep`, `clock_nanosleep`, `ppoll`, `pselect6`,
//!   `epoll_pwait`, `futex`) registers its deadline in the per-OS [`TimerHeap`].
//! - Finding the earliest active deadline or draining expired deadlines never scans
//!   `KernelState::threads`.
//! - Inserting a deadline earlier than the timer task's currently armed sleep target (or when no
//!   timer is armed) notifies the per-OS timer task via [`tokio::sync::Notify`].

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Instant;

use tokio::sync::Notify;

/// Identifier of an armed entry in the per-OS [`TimerHeap`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TimerKey {
    /// Sleeping or timed-out thread (`nanosleep`, `ppoll`, `futex`, `rt_sigtimedwait`, ...).
    Thread(i32),
    /// Per-process interval timer (`ITIMER_REAL`, `ITIMER_VIRTUAL`, `ITIMER_PROF`).
    ITimer { pid: i32, which: u8 },
    /// Per-process POSIX timer created with `timer_create(2)`.
    Posix { pid: i32, timer_id: i32 },
    /// Kernel-wide `timerfd_create(2)` open file object.
    TimerFd(u64),
}

/// Per-OS min-ordered timer heap tracking armed thread, interval, POSIX, and `timerfd` deadlines
/// and waking the OS timer task whenever an earlier deadline is inserted or a stopped process with
/// armed timers resumes.
#[derive(Default)]
pub struct TimerHeap {
    entries: BTreeSet<(Instant, TimerKey)>,
    armed_deadline: Option<Instant>,
    notify: Arc<Notify>,
}

impl TimerHeap {
    /// Creates an empty [`TimerHeap`] with a fresh wakeup [`Notify`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an empty [`TimerHeap`] backed by a caller-supplied [`Notify`] handle so the VM
    /// layer can share the handle with the per-OS timer task and shutdown path without locking.
    #[must_use]
    pub fn with_notify(notify: Arc<Notify>) -> Self {
        Self {
            entries: BTreeSet::new(),
            armed_deadline: None,
            notify,
        }
    }

    /// Returns the shared [`Notify`] woken whenever the timer task must re-arm.
    #[must_use]
    pub fn notify_handle(&self) -> &Arc<Notify> {
        &self.notify
    }

    /// Returns `true` if no timer deadlines are currently armed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the total number of armed timer entries in the heap.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns the deadline the OS timer task last recorded as its active sleep target.
    #[must_use]
    pub const fn armed_deadline(&self) -> Option<Instant> {
        self.armed_deadline
    }

    /// Records the deadline the OS timer task is about to sleep on (called under the kernel lock).
    pub fn set_armed_deadline(&mut self, deadline: Option<Instant>) {
        self.armed_deadline = deadline;
    }

    /// Inserts `(deadline, key)` into the heap and wakes the timer task if `deadline` is strictly
    /// earlier than the timer task's currently armed sleep target (or if none is armed).
    ///
    /// Returns `true` if the timer task was notified.
    pub fn insert_key(&mut self, deadline: Instant, key: TimerKey) -> bool {
        self.entries.insert((deadline, key));
        if self.armed_deadline.is_none_or(|armed| deadline < armed) {
            self.notify.notify_one();
            true
        } else {
            false
        }
    }

    /// Removes `(deadline, key)` from the heap in `O(log N)` without leaving tombstones.
    pub fn remove_key(&mut self, deadline: Instant, key: TimerKey) -> bool {
        self.entries.remove(&(deadline, key))
    }

    /// Inserts `(deadline, tid)` into the heap and wakes the timer task if `deadline` is strictly
    /// earlier than the timer task's currently armed sleep target (or if none is armed).
    ///
    /// Returns `true` if the timer task was notified.
    pub fn insert(&mut self, deadline: Instant, tid: i32) -> bool {
        self.insert_key(deadline, TimerKey::Thread(tid))
    }

    /// Removes `(deadline, tid)` from the heap in `O(log N)` without leaving tombstones.
    pub fn remove(&mut self, deadline: Instant, tid: i32) -> bool {
        self.remove_key(deadline, TimerKey::Thread(tid))
    }

    /// Returns the earliest deadline in the heap whose [`TimerKey`] satisfies `is_active`
    /// without scanning `KernelState::threads`.
    #[must_use]
    pub fn earliest_matching_key(&self, is_active: impl Fn(TimerKey) -> bool) -> Option<Instant> {
        self.entries
            .iter()
            .find(|&&(_, key)| is_active(key))
            .map(|&(dl, _)| dl)
    }

    /// Returns the earliest thread deadline in the heap whose `tid` satisfies `is_active`
    /// without scanning `KernelState::threads`.
    #[must_use]
    pub fn earliest_matching(&self, is_active: impl Fn(i32) -> bool) -> Option<Instant> {
        self.earliest_matching_key(|key| match key {
            TimerKey::Thread(tid) => is_active(tid),
            _ => false,
        })
    }

    /// Pops and returns all `(deadline, key)` pairs whose deadline is `<= now` in chronological
    /// order (`O(expired * log W)`).
    pub fn pop_expired_keys(&mut self, now: Instant) -> Vec<(Instant, TimerKey)> {
        let mut expired = Vec::new();
        while let Some(&(dl, key)) = self.entries.first() {
            if dl > now {
                break;
            }
            self.entries.pop_first();
            expired.push((dl, key));
        }
        expired
    }

    /// Pops and returns all thread IDs whose deadline is `<= now` in chronological order
    /// (`O(expired * log W)`).
    pub fn pop_expired(&mut self, now: Instant) -> Vec<i32> {
        self.pop_expired_keys(now)
            .into_iter()
            .filter_map(|(_, key)| match key {
                TimerKey::Thread(tid) => Some(tid),
                _ => None,
            })
            .collect()
    }

    /// Explicitly wakes the timer task (used on `SIGCONT` when a resumed process may own pending
    /// timers in the heap).
    pub fn notify_one(&self) {
        self.notify.notify_one();
    }

    /// Wakes all waiters on this heap's [`Notify`] (used on OS shutdown).
    pub fn notify_all(&self) {
        self.notify.notify_waiters();
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn insert_notifies_only_when_earlier_than_armed_or_unarmed() {
        let mut heap = TimerHeap::new();
        let t0 = Instant::now();
        let t10 = t0.checked_add(Duration::from_millis(10)).unwrap_or(t0);
        let t20 = t0.checked_add(Duration::from_millis(20)).unwrap_or(t0);
        let t30 = t0.checked_add(Duration::from_millis(30)).unwrap_or(t0);

        // Unarmed heap: inserting notifies the timer task.
        assert!(heap.insert(t20, 1));
        assert_eq!(heap.len(), 1);
        assert_eq!(heap.earliest_matching(|_| true), Some(t20));

        // Timer task arms `t20`.
        heap.set_armed_deadline(Some(t20));
        // Later deadline does NOT spuriously wake the timer task.
        assert!(!heap.insert(t30, 2));
        // Equal deadline does NOT spuriously wake the timer task.
        assert!(!heap.insert(t20, 3));
        // Strictly earlier deadline MUST wake the timer task to re-arm.
        assert!(heap.insert(t10, 4));

        assert_eq!(heap.earliest_matching(|_| true), Some(t10));
        // Filtering out `tid == 4` skips directly to `t20`.
        assert_eq!(heap.earliest_matching(|tid| tid != 4), Some(t20));

        // Removing `t10` frees the entry immediately without tombstones.
        assert!(heap.remove(t10, 4));
        assert!(!heap.remove(t10, 4));
        assert_eq!(heap.len(), 3);
        assert_eq!(heap.earliest_matching(|_| true), Some(t20));

        // Draining expired at `t20` pops `tid 1` and `tid 3` in deterministic order, leaving `tid 2`.
        assert_eq!(heap.pop_expired(t20), vec![1, 3]);
        assert_eq!(heap.len(), 1);
        assert_eq!(heap.pop_expired(t20), Vec::<i32>::new());
        assert_eq!(heap.pop_expired(t30), vec![2]);
        assert!(heap.is_empty());
    }

    #[test]
    fn stopped_earlier_entry_still_notifies_when_armed_is_none() {
        let mut heap = TimerHeap::new();
        let t0 = Instant::now();
        let t10 = t0.checked_add(Duration::from_millis(10)).unwrap_or(t0);
        let t50 = t0.checked_add(Duration::from_millis(50)).unwrap_or(t0);

        // Stopped thread inserts `t10`, then timer task skips it and records `armed = None`.
        assert!(heap.insert(t10, 22));
        assert_eq!(heap.earliest_matching(|tid| tid != 22), None);
        heap.set_armed_deadline(None);

        // Active thread inserts `t50 > t10`: because `armed == None`, timer task MUST be notified!
        assert!(heap.insert(t50, 1));
        assert_eq!(heap.earliest_matching(|tid| tid != 22), Some(t50));
    }

    #[test]
    fn embedder_signal_routes_terminal_signals_to_fg_pgid_and_others_to_pid1() {
        use crate::clock::Clock;
        use crate::signal::{SIGCONT, SIGINT, SIGSTOP, SIGTERM, SIGWINCH, sig_bit};
        use crate::state::tests::insert_test_proc_and_thread;
        use crate::syscall::SyscallHarness;

        let mut h = SyscallHarness::new();
        insert_test_proc_and_thread(&mut h.kernel, 2, 2, 0x2_0000);
        if let Some(p2) = h.kernel.processes.get_mut(&2) {
            p2.pgid = 2;
        }
        h.kernel.tty.enabled = true;
        h.kernel.tty.fg_pgid = 2;

        // Invalid signals fail cleanly.
        assert!(!h.kernel.apply_embedder_signal(0));
        assert!(!h.kernel.apply_embedder_signal(65));
        assert!(!h.kernel.apply_embedder_signal_to_pid(999, SIGTERM));

        // Terminal signal (`SIGINT`, `SIGWINCH`) routes to foreground process group (`pgid == 2`), not PID 1.
        assert!(h.kernel.apply_embedder_signal(SIGINT));
        assert_eq!(h.kernel.processes.get(&1).map(|p| p.sig_pending.mask() & sig_bit(SIGINT)), Some(0));
        assert_ne!(h.kernel.processes.get(&2).map(|p| p.sig_pending.mask() & sig_bit(SIGINT)), Some(0));

        // `SIGWINCH` is ignored by default on Linux unless caught; install a handler on both processes.
        for pid in [1, 2] {
            if let Some(p) = h.kernel.processes.get_mut(&pid) {
                let _ = p.sig_actions.set(
                    SIGWINCH,
                    crate::signal::KSigAction {
                        handler: 4,
                        flags: 0,
                        restorer: 0,
                        mask: 0,
                    },
                );
            }
        }
        assert!(h.kernel.apply_embedder_signal(SIGWINCH));
        assert_eq!(h.kernel.processes.get(&1).map(|p| p.sig_pending.mask() & sig_bit(SIGWINCH)), Some(0));
        assert_ne!(h.kernel.processes.get(&2).map(|p| p.sig_pending.mask() & sig_bit(SIGWINCH)), Some(0));

        // Non-terminal embedder signal (`SIGTERM`) routes to PID 1 even when `fg_pgid == 2`.
        assert!(h.kernel.apply_embedder_signal(SIGTERM));
        assert_ne!(h.kernel.processes.get(&1).map(|p| p.sig_pending.mask() & sig_bit(SIGTERM)), Some(0));
        assert_eq!(h.kernel.processes.get(&2).map(|p| p.sig_pending.mask() & sig_bit(SIGTERM)), Some(0));

        // With TTY disabled, `SIGINT` falls back to PID 1.
        h.kernel.tty.enabled = false;
        assert!(h.kernel.apply_embedder_signal(SIGINT));
        assert_ne!(h.kernel.processes.get(&1).map(|p| p.sig_pending.mask() & sig_bit(SIGINT)), Some(0));

        // `SIGCONT` on a stopped multi-threaded process whose sibling thread holds an armed timer
        // wakes `TimerHeap::notify_handle()` so `timer_task` re-arms `earliest_deadline()`.
        insert_test_proc_and_thread(&mut h.kernel, 2, 22, 0x2_1000);
        let dl = h
            .fake_clock
            .now_instant()
            .checked_add(Duration::from_secs(30))
            .unwrap_or_else(|| h.fake_clock.now_instant());
        h.kernel.block_thread(22, &[], Some(dl));
        h.kernel.stop_process(2, SIGSTOP);
        h.kernel.timers.set_armed_deadline(None);
        let notify = Arc::clone(h.kernel.timers.notify_handle());
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap_or_else(|e| panic!("tokio rt: {e}"));
        rt.block_on(async {
            let fut = notify.notified();
            tokio::pin!(fut);
            fut.as_mut().enable();
            h.kernel.send_signal_to_pid(2, SIGCONT);
            fut.await;
        });
        assert_eq!(h.kernel.earliest_deadline(), Some(dl));
    }
}

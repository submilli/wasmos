//! Priority-inheritance (`FUTEX_LOCK_PI` / `FUTEX_UNLOCK_PI` / `FUTEX_CMP_REQUEUE_PI`) per-key
//! state and per-owner `owner_pi_keys` tracking (`docs/arch-plan.md` M5-02).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::time::Instant;

use super::{FutexKey, FutexTable};
use crate::sched::ThreadState;
use crate::state::KernelState;
use crate::syscall::seam::SyscallBlockState;

/// Kernel-tracked state of an active contended PI futex (`docs/arch-plan.md` M5-02).
#[derive(Clone, Debug, Default)]
pub struct PiFutexState {
    owner_tid: Option<i32>,
    fifo: BTreeMap<u64, i32>,
    by_tid: BTreeMap<i32, u64>,
}

impl PiFutexState {
    #[must_use]
    pub const fn owner_tid(&self) -> Option<i32> {
        self.owner_tid
    }

    #[must_use]
    pub fn waiter_count(&self) -> usize {
        self.fifo.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.fifo.is_empty()
    }

    #[must_use]
    pub fn contains_tid(&self, tid: i32) -> bool {
        self.by_tid.contains_key(&tid)
    }

    #[must_use]
    pub fn front_tid(&self) -> Option<i32> {
        self.fifo.first_key_value().map(|(_, &tid)| tid)
    }

    fn insert_waiter(&mut self, next_seq: &mut u64, tid: i32) {
        if self.by_tid.contains_key(&tid) {
            return;
        }
        let seq = *next_seq;
        *next_seq = next_seq.saturating_add(1);
        self.fifo.insert(seq, tid);
        self.by_tid.insert(tid, seq);
    }

    fn remove_waiter(&mut self, tid: i32) -> bool {
        let Some(seq) = self.by_tid.remove(&tid) else {
            return false;
        };
        self.fifo.remove(&seq).is_some()
    }

    fn pop_front_waiter(&mut self) -> Option<i32> {
        let (_, tid) = self.fifo.pop_first()?;
        self.by_tid.remove(&tid);
        Some(tid)
    }
}

impl FutexTable {
    #[must_use]
    pub fn has_pi_state(&self, key: FutexKey) -> bool {
        self.pi_states.contains_key(&key)
    }

    #[must_use]
    pub fn pi_waiter_count(&self, key: FutexKey) -> usize {
        self.pi_states.get(&key).map_or(0, PiFutexState::waiter_count)
    }

    #[must_use]
    pub fn pi_owner(&self, key: FutexKey) -> Option<i32> {
        self.pi_states.get(&key).and_then(PiFutexState::owner_tid)
    }

    /// Peeks `(front_waiter_tid, has_more_waiters)` on `key` in `O(1)` without mutating state.
    #[must_use]
    pub fn peek_pi_waiter(&self, key: FutexKey) -> Option<(i32, bool)> {
        let ps = self.pi_states.get(&key)?;
        let front = ps.front_tid()?;
        Some((front, ps.waiter_count() > 1))
    }

    fn unlink_owner_key(&mut self, owner_tid: i32, key: FutexKey) {
        if let Some(set) = self.owner_pi_keys.get_mut(&owner_tid) {
            set.remove(&key);
            if set.is_empty() {
                self.owner_pi_keys.remove(&owner_tid);
            }
        }
    }

    fn link_owner_key(&mut self, owner_tid: i32, key: FutexKey) {
        self.owner_pi_keys.entry(owner_tid).or_default().insert(key);
    }

    /// Enqueues `waiter_tid` onto `key`'s PI wait queue owned by `owner_tid` in `O(log Q)`.
    pub fn enqueue_pi(&mut self, key: FutexKey, owner_tid: i32, waiter_tid: i32) {
        let prev_owner = self.pi_states.get(&key).and_then(PiFutexState::owner_tid);
        if let Some(old) = prev_owner {
            if old != owner_tid {
                self.unlink_owner_key(old, key);
            }
        }
        let mut seq = self.next_seq;
        let ps = self.pi_states.entry(key).or_default();
        ps.owner_tid = Some(owner_tid);
        ps.insert_waiter(&mut seq, waiter_tid);
        self.next_seq = seq;
        self.link_owner_key(owner_tid, key);
    }

    pub(super) fn remove_pi_waiter(&mut self, key: FutexKey, tid: i32) -> bool {
        let Some(ps) = self.pi_states.get_mut(&key) else {
            return false;
        };
        let removed = ps.remove_waiter(tid);
        if ps.is_empty() {
            let owner = ps.owner_tid;
            self.pi_states.remove(&key);
            if let Some(owner_tid) = owner {
                self.unlink_owner_key(owner_tid, key);
            }
        }
        removed
    }

    /// Pops the front PI waiter on `key` and transfers `pi_state` ownership to it if further
    /// waiters remain (or removes `pi_state` when no waiters remain).
    pub fn transfer_pi_to_front(&mut self, key: FutexKey) -> Option<(i32, bool)> {
        let (old_owner, next_tid, has_more) = {
            let ps = self.pi_states.get_mut(&key)?;
            let old = ps.owner_tid;
            let next = ps.pop_front_waiter()?;
            let more = !ps.is_empty();
            if more {
                ps.owner_tid = Some(next);
            }
            (old, next, more)
        };
        if let Some(old) = old_owner {
            self.unlink_owner_key(old, key);
        }
        if has_more {
            self.link_owner_key(next_tid, key);
        } else {
            self.pi_states.remove(&key);
        }
        Some((next_tid, has_more))
    }

    /// Updates the recorded owner of `key`'s PI state (e.g. when a live thread snatched an
    /// orphaned lock in userspace before the dead owner's `SYS_exit` ran).
    pub fn reparent_pi_owner(&mut self, key: FutexKey, new_owner: i32) {
        let Some(ps) = self.pi_states.get_mut(&key) else {
            return;
        };
        let old = ps.owner_tid.replace(new_owner);
        if let Some(old_tid) = old {
            if old_tid != new_owner {
                self.unlink_owner_key(old_tid, key);
            }
        }
        self.link_owner_key(new_owner, key);
    }

    /// Clears `key`'s PI state and unlinks its owner (used on unrecoverable `EFAULT`).
    pub fn clear_pi_state(&mut self, key: FutexKey) {
        if let Some(ps) = self.pi_states.remove(&key) {
            if let Some(owner_tid) = ps.owner_tid {
                self.unlink_owner_key(owner_tid, key);
            }
        }
    }

    /// Removes `key`'s PI state, unlinks its owner, and returns all queued PI waiter TIDs in FIFO
    /// order (used when an exiting owner already unmapped a shared PI futex).
    pub fn take_pi_waiters_and_clear(&mut self, key: FutexKey) -> Vec<i32> {
        let Some(ps) = self.pi_states.remove(&key) else {
            return Vec::new();
        };
        if let Some(owner_tid) = ps.owner_tid {
            self.unlink_owner_key(owner_tid, key);
        }
        ps.fifo.into_values().collect()
    }

    /// Takes all PI futex keys currently owned by `tid` in `O(1)` (`exit_pi_state_list`).
    pub fn take_owner_pi_keys(&mut self, tid: i32) -> Vec<FutexKey> {
        self.owner_pi_keys
            .remove(&tid)
            .map_or_else(Vec::new, |s| s.into_iter().collect())
    }

    /// Safety-net owner cleanup called from `KernelState::mark_thread_dead` if a thread is
    /// removed without `exit_thread_futex_state` (e.g. in engine-free scheduler unit tests).
    pub fn detach_dead_owner(&mut self, tid: i32) {
        if let Some(keys) = self.owner_pi_keys.remove(&tid) {
            for key in keys {
                if let Some(ps) = self.pi_states.get_mut(&key) {
                    if ps.owner_tid == Some(tid) {
                        ps.owner_tid = None;
                    }
                }
            }
        }
    }

    /// Pops up to `max_pop` waiters from a `FUTEX_WAIT_REQUEUE_PI` source queue in `O(popped * log Q)`.
    pub fn pop_requeue_pi_waiters(&mut self, from: FutexKey, max_pop: u32) -> Vec<i32> {
        if max_pop == 0 {
            return Vec::new();
        }
        let Some(src) = self.queues.get_mut(&from) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for _ in 0..max_pop {
            let Some(w) = src.pop_front() else {
                break;
            };
            out.push(w.tid);
        }
        if src.is_empty() {
            self.queues.remove(&from);
        }
        out
    }
}

impl KernelState {
    /// Registers `tid` on PI futex `key` owned by `owner_tid` + optional `deadline` and marks it `Blocked`.
    pub fn block_thread_futex_pi(
        &mut self,
        tid: i32,
        key: FutexKey,
        owner_tid: i32,
        deadline: Option<Instant>,
    ) {
        self.cleanup_thread_wait(tid);
        self.futex_queues.enqueue_pi(key, owner_tid, tid);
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

    /// Registers `tid` on `FUTEX_WAIT_REQUEUE_PI` source `key1` targeting PI futex `key2`.
    pub fn block_thread_futex_requeue_pi(
        &mut self,
        tid: i32,
        key1: FutexKey,
        key2: FutexKey,
        deadline: Option<Instant>,
    ) {
        self.cleanup_thread_wait(tid);
        self.futex_queues.enqueue_requeue_pi_source(key1, key2, tid);
        if let Some(t) = self.threads.get_mut(&tid) {
            t.woken_while_running = false;
            t.wait_futex_key = Some(key1);
            if let Some(dl) = deadline {
                t.wait_deadline = Some(dl);
                let _ = self.timers.insert(dl, tid);
            }
            t.state = ThreadState::Blocked;
        }
    }

    /// Marks `next_tid` as having acquired PI futex `key` and wakes it.
    pub fn wake_pi_waiter_acquired(&mut self, next_tid: i32, key: FutexKey) {
        if let Some(t) = self.threads.get_mut(&next_tid) {
            t.wait_futex_key = None;
            let deadline = match t.block_state {
                SyscallBlockState::FutexPiWaiting { deadline, .. }
                | SyscallBlockState::FutexWaiting { deadline, .. } => deadline,
                _ => t.wait_deadline,
            };
            t.block_state = SyscallBlockState::FutexPiWaiting {
                key,
                deadline,
                acquired: true,
            };
        }
        let _ = self.wake_thread(next_tid);
    }

    /// Moves a `FUTEX_WAIT_REQUEUE_PI` waiter from `key1` onto `key2`'s PI queue owned by `owner_tid`.
    pub fn requeue_waiter_to_pi(&mut self, tid: i32, key2: FutexKey, owner_tid: i32) {
        self.futex_queues.enqueue_pi(key2, owner_tid, tid);
        if let Some(t) = self.threads.get_mut(&tid) {
            t.wait_futex_key = Some(key2);
            let deadline = match t.block_state {
                SyscallBlockState::FutexWaiting { deadline, .. }
                | SyscallBlockState::FutexPiWaiting { deadline, .. } => deadline,
                _ => t.wait_deadline,
            };
            t.block_state = SyscallBlockState::FutexPiWaiting {
                key: key2,
                deadline,
                acquired: false,
            };
        }
    }
}

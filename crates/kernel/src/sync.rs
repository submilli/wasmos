//! Synchronization primitives (`FutexKey`, indexed per-key `FutexTable`, PI futex state, and
//! robust list / PI exit cleanup) (`docs/arch.md` §4.3, §9.4; `docs/arch-plan.md` M2-01, M5-02).
//!
//! Every wait, wake, timeout removal, requeue, and PI ownership handoff indexes directly by
//! `FutexKey`, per-queue FIFO sequence, or per-owner `owner_pi_keys` — never scanning all threads
//! or scanning untouched waiters.

#![forbid(unsafe_code)]

#[path = "sync_pi.rs"]
mod pi;
#[path = "sync_robust.rs"]
mod robust;
#[cfg(test)]
#[path = "sync_unit_tests.rs"]
mod tests;

use std::collections::{BTreeMap, BTreeSet};

pub use self::pi::PiFutexState;
pub use self::robust::{exit_pi_state_list, walk_robust_list};
use crate::state::KernelState;
use crate::syscall::seam::SyscallBlockState;

/// Futex wait-queue key (`docs/arch.md` §9.4; `docs/arch-plan.md` M5-02, M6-07).
///
/// - [`FutexKey::Private`] keys process-private futexes (and any futex with `FUTEX_PRIVATE_FLAG`,
///   or outside a `MAP_SHARED` [`crate::mm::VmaBacking::SharedObject`] mapping) by
///   `(mem_id, guest_addr)`.
/// - [`FutexKey::Shared`] keys non-private futexes inside a `MAP_SHARED` shared-object mapping by
///   `(object_id, object_offset)` so processes mapping the same [`crate::mm::SharedMemObject`] at
///   different virtual addresses or offsets meet on the same wait queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FutexKey {
    Private { mem_id: u64, addr: u64 },
    Shared { object_id: u64, offset: u64 },
}

impl FutexKey {
    #[must_use]
    pub const fn private(mem_id: u64, addr: u64) -> Self {
        Self::Private { mem_id, addr }
    }

    #[must_use]
    pub const fn shared(object_id: u64, offset: u64) -> Self {
        Self::Shared { object_id, offset }
    }
}

/// Sleeping thread entry inside a per-key non-PI futex wait queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FutexWaiter {
    pub tid: i32,
    pub bitset: u32,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct FutexWaitQueue {
    pub(crate) fifo: BTreeMap<u64, FutexWaiter>,
    pub(crate) by_tid: BTreeMap<i32, u64>,
    pub(crate) requeue_pi_target: Option<FutexKey>,
}

impl FutexWaitQueue {
    fn is_empty(&self) -> bool {
        self.fifo.is_empty()
    }

    fn insert_or_update(&mut self, next_seq: &mut u64, tid: i32, bitset: u32) {
        if let Some(&seq) = self.by_tid.get(&tid) {
            if let Some(w) = self.fifo.get_mut(&seq) {
                w.bitset = bitset;
                return;
            }
        }
        let seq = *next_seq;
        *next_seq = next_seq.saturating_add(1);
        self.fifo.insert(seq, FutexWaiter { tid, bitset });
        self.by_tid.insert(tid, seq);
    }

    pub(crate) fn remove_tid(&mut self, tid: i32) -> bool {
        let Some(seq) = self.by_tid.remove(&tid) else {
            return false;
        };
        self.fifo.remove(&seq).is_some()
    }

    pub(crate) fn pop_front(&mut self) -> Option<FutexWaiter> {
        let (_, w) = self.fifo.pop_first()?;
        self.by_tid.remove(&w.tid);
        Some(w)
    }
}

/// Per-key futex wait-queue and PI-futex state table (`docs/arch.md` §4.3, §9.4; M5-02).
#[derive(Clone, Debug, Default)]
pub struct FutexTable {
    pub(crate) next_seq: u64,
    pub(crate) queues: BTreeMap<FutexKey, FutexWaitQueue>,
    pub(crate) pi_states: BTreeMap<FutexKey, PiFutexState>,
    pub(crate) owner_pi_keys: BTreeMap<i32, BTreeSet<FutexKey>>,
}

impl FutexTable {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.queues.is_empty() && self.pi_states.is_empty() && self.owner_pi_keys.is_empty()
    }

    #[must_use]
    pub fn key_waiter_count(&self, key: FutexKey) -> usize {
        self.queues.get(&key).map_or(0, |q| q.fifo.len())
    }

    #[must_use]
    pub fn has_non_pi_waiters(&self, key: FutexKey) -> bool {
        self.queues.contains_key(&key)
    }

    #[must_use]
    pub fn requeue_pi_target(&self, key: FutexKey) -> Option<FutexKey> {
        self.queues.get(&key).and_then(|q| q.requeue_pi_target)
    }

    /// Returns `true` when `key` has no conflicting PI state or mismatched `FUTEX_WAIT_REQUEUE_PI` target.
    #[must_use]
    pub fn can_enqueue_wait(&self, key: FutexKey, requeue_pi_target: Option<FutexKey>) -> bool {
        if self.pi_states.contains_key(&key) {
            return false;
        }
        self.queues
            .get(&key)
            .is_none_or(|q| q.requeue_pi_target == requeue_pi_target)
    }

    #[must_use]
    pub fn contains_tid(&self, key: FutexKey, tid: i32) -> bool {
        self.queues
            .get(&key)
            .is_some_and(|q| q.by_tid.contains_key(&tid))
            || self
                .pi_states
                .get(&key)
                .is_some_and(|ps| ps.contains_tid(tid))
    }

    #[must_use]
    pub fn front_tid(&self, key: FutexKey) -> Option<i32> {
        self.queues
            .get(&key)
            .and_then(|q| q.fifo.first_key_value().map(|(_, w)| w.tid))
            .or_else(|| self.pi_states.get(&key).and_then(PiFutexState::front_tid))
    }

    pub fn enqueue(&mut self, key: FutexKey, tid: i32, bitset: u32) {
        let q = self.queues.entry(key).or_default();
        q.insert_or_update(&mut self.next_seq, tid, bitset);
    }

    pub fn enqueue_requeue_pi_source(&mut self, key1: FutexKey, key2: FutexKey, tid: i32) {
        let q = self.queues.entry(key1).or_default();
        q.requeue_pi_target = Some(key2);
        q.insert_or_update(&mut self.next_seq, tid, u32::MAX);
    }

    pub fn remove_tid(&mut self, key: FutexKey, tid: i32) -> bool {
        let mut removed = false;
        if let Some(q) = self.queues.get_mut(&key) {
            removed = q.remove_tid(tid);
            if q.is_empty() {
                self.queues.remove(&key);
            }
        }
        if self.remove_pi_waiter(key, tid) {
            removed = true;
        }
        removed
    }

    pub fn pop_matching(&mut self, key: FutexKey, bitset: u32, max_wake: u32) -> Vec<i32> {
        if max_wake == 0 || bitset == 0 {
            return Vec::new();
        }
        let Some(q) = self.queues.get_mut(&key) else {
            return Vec::new();
        };
        let mut woken = Vec::new();
        if bitset == u32::MAX {
            for _ in 0..max_wake {
                let Some(w) = q.pop_front() else {
                    break;
                };
                woken.push(w.tid);
            }
        } else {
            let mut matched_seqs = Vec::new();
            for (&seq, w) in &q.fifo {
                if (w.bitset & bitset) != 0 {
                    matched_seqs.push((seq, w.tid));
                    if u32::try_from(matched_seqs.len()).unwrap_or(u32::MAX) >= max_wake {
                        break;
                    }
                }
            }
            for (seq, tid) in matched_seqs {
                q.fifo.remove(&seq);
                q.by_tid.remove(&tid);
                woken.push(tid);
            }
        }
        if q.is_empty() {
            self.queues.remove(&key);
        }
        woken
    }

    pub fn requeue(&mut self, from: FutexKey, to: FutexKey, max_move: u32) -> Vec<i32> {
        if max_move == 0 || from == to {
            return Vec::new();
        }
        let mut to_move = Vec::new();
        if let Some(src) = self.queues.get_mut(&from) {
            for _ in 0..max_move {
                let Some(w) = src.pop_front() else {
                    break;
                };
                to_move.push(w);
            }
            if src.is_empty() {
                self.queues.remove(&from);
            }
        }
        if to_move.is_empty() {
            return Vec::new();
        }
        let mut moved = Vec::with_capacity(to_move.len());
        let mut seq_gen = self.next_seq;
        let dst = self.queues.entry(to).or_default();
        for w in to_move {
            moved.push(w.tid);
            if !dst.by_tid.contains_key(&w.tid) {
                let seq = seq_gen;
                seq_gen = seq_gen.saturating_add(1);
                dst.fifo.insert(seq, w);
                dst.by_tid.insert(w.tid, seq);
            }
        }
        self.next_seq = seq_gen;
        moved
    }
}

impl KernelState {
    /// Resolves a 4-byte-aligned guest address `addr` in process `pid` into a [`FutexKey`]
    /// (`docs/arch.md` §9.4; `docs/arch-plan.md` M6-07).
    pub fn resolve_futex_key_for_proc(
        &self,
        pid: i32,
        addr: u64,
        is_private: bool,
    ) -> Result<FutexKey, wasmos_abi::Errno> {
        let p = self.processes.get(&pid).ok_or(wasmos_abi::Errno::Esrch)?;
        p.mm.resolve_futex_key(p.mem_id, addr, is_private)
    }

    /// Maps `key` back to a guest virtual address in process `pid` with read (or write when
    /// `need_write` is `true`) permission, if currently mapped.
    #[must_use]
    pub fn resolve_futex_key_to_addr(
        &self,
        pid: i32,
        key: FutexKey,
        need_write: bool,
    ) -> Option<u64> {
        let p = self.processes.get(&pid)?;
        match key {
            FutexKey::Private { mem_id, addr } => (p.mem_id == mem_id).then_some(addr),
            FutexKey::Shared { object_id, offset } => {
                p.mm.find_shared_object_addr(object_id, offset, need_write)
            }
        }
    }

    pub fn futex_wake(&mut self, key: FutexKey, bitset: u32, max_wake: u32) -> u32 {
        let woken_tids = self.futex_queues.pop_matching(key, bitset, max_wake);
        let woken_cnt = u32::try_from(woken_tids.len()).unwrap_or(u32::MAX);
        for tid in woken_tids {
            if let Some(t) = self.threads.get_mut(&tid) {
                t.wait_futex_key = None;
                if let SyscallBlockState::FutexWaiting { woken, .. } = &mut t.block_state {
                    *woken = true;
                }
            }
            let _ = self.wake_thread(tid);
        }
        woken_cnt
    }

    pub fn futex_requeue(&mut self, from: FutexKey, to: FutexKey, max_move: u32) -> u32 {
        self.futex_requeue_with_val(from, to, max_move, None)
    }

    pub fn futex_requeue_with_val(
        &mut self,
        from: FutexKey,
        to: FutexKey,
        max_move: u32,
        target_expected_val: Option<u32>,
    ) -> u32 {
        let moved_tids = self.futex_queues.requeue(from, to, max_move);
        let moved_cnt = u32::try_from(moved_tids.len()).unwrap_or(u32::MAX);
        for tid in moved_tids {
            if let Some(t) = self.threads.get_mut(&tid) {
                if t.wait_futex_key == Some(from) {
                    t.wait_futex_key = Some(to);
                }
                if let SyscallBlockState::FutexWaiting {
                    key, expected_val, ..
                } = &mut t.block_state
                {
                    *key = to;
                    *expected_val = target_expected_val;
                }
            }
        }
        moved_cnt
    }
}

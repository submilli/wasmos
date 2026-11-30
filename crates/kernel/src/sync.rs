//! Synchronization primitives (`FutexKey`, per-key `FutexTable`, and robust list walking)
//! (`docs/arch.md` §4.3, §9.4; `docs/arch-plan.md` M2-01).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};

use wasmos_abi::linux::{FUTEX_OWNER_DIED, FUTEX_TID_MASK, FUTEX_WAITERS};

use crate::mem::GuestMemory;
use crate::state::KernelState;
use crate::syscall::seam::SyscallBlockState;

const MAX_ROBUST_LIST_NODES: usize = 1024;

/// Futex wait-queue key `(mem_id, guest_addr)`.
pub type FutexKey = (u64, u64);

/// Sleeping thread entry inside a per-key futex wait queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FutexWaiter {
    pub tid: i32,
    pub bitset: u32,
}

/// Per-key futex wait-queue table (`docs/arch.md` §4.3, §9.4), eliminating global waiter scans.
#[derive(Clone, Debug, Default)]
pub struct FutexTable {
    queues: BTreeMap<FutexKey, VecDeque<FutexWaiter>>,
}

impl FutexTable {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.queues.is_empty()
    }

    #[must_use]
    pub fn key_waiter_count(&self, key: FutexKey) -> usize {
        self.queues.get(&key).map_or(0, VecDeque::len)
    }

    #[must_use]
    pub fn contains_tid(&self, key: FutexKey, tid: i32) -> bool {
        self.queues
            .get(&key)
            .is_some_and(|q| q.iter().any(|w| w.tid == tid))
    }

    #[must_use]
    pub fn front_tid(&self, key: FutexKey) -> Option<i32> {
        self.queues.get(&key).and_then(|q| q.front().map(|w| w.tid))
    }

    pub fn enqueue(&mut self, key: FutexKey, tid: i32, bitset: u32) {
        let q = self.queues.entry(key).or_default();
        if let Some(existing) = q.iter_mut().find(|w| w.tid == tid) {
            existing.bitset = bitset;
        } else {
            q.push_back(FutexWaiter { tid, bitset });
        }
    }

    pub fn remove_tid(&mut self, key: FutexKey, tid: i32) -> bool {
        let Some(q) = self.queues.get_mut(&key) else {
            return false;
        };
        let before = q.len();
        q.retain(|w| w.tid != tid);
        let removed = q.len() != before;
        if q.is_empty() {
            self.queues.remove(&key);
        }
        removed
    }

    pub fn pop_matching(&mut self, key: FutexKey, bitset: u32, max_wake: u32) -> Vec<i32> {
        if max_wake == 0 || bitset == 0 {
            return Vec::new();
        }
        let Some(mut q) = self.queues.remove(&key) else {
            return Vec::new();
        };
        let mut woken = Vec::new();
        let mut woken_cnt = 0_u32;
        let mut kept = VecDeque::with_capacity(q.len());
        while let Some(w) = q.pop_front() {
            if woken_cnt < max_wake && (w.bitset & bitset) != 0 {
                woken_cnt = woken_cnt.saturating_add(1);
                woken.push(w.tid);
            } else {
                kept.push_back(w);
            }
        }
        if !kept.is_empty() {
            self.queues.insert(key, kept);
        }
        woken
    }

    pub fn requeue(&mut self, from: FutexKey, to: FutexKey, max_move: u32) -> Vec<i32> {
        if max_move == 0 || from == to {
            return Vec::new();
        }
        let Some(mut src) = self.queues.remove(&from) else {
            return Vec::new();
        };
        let mut moved = Vec::new();
        let mut moved_cnt = 0_u32;
        let mut to_move = Vec::new();
        while moved_cnt < max_move {
            let Some(w) = src.pop_front() else {
                break;
            };
            moved_cnt = moved_cnt.saturating_add(1);
            moved.push(w.tid);
            to_move.push(w);
        }
        if !src.is_empty() {
            self.queues.insert(from, src);
        }
        if !to_move.is_empty() {
            let dst = self.queues.entry(to).or_default();
            for w in to_move {
                if !dst.iter().any(|existing| existing.tid == w.tid) {
                    dst.push_back(w);
                }
            }
        }
        moved
    }
}

fn mark_robust_entry_dead(
    kernel: &mut KernelState,
    mem: &mut dyn GuestMemory,
    mem_id: u64,
    tid_u32: u32,
    futex_offset: i64,
    entry: u64,
) {
    let entry_addr = entry & !1_u64;
    if entry_addr == 0 {
        return;
    }
    let futex_addr = entry_addr.wrapping_add_signed(futex_offset);
    if (futex_addr & 3) != 0 {
        return;
    }
    let Ok(word) = mem.read_u32(futex_addr) else {
        return;
    };
    if (word & FUTEX_TID_MASK) == tid_u32 {
        let new_word = (word & FUTEX_WAITERS) | FUTEX_OWNER_DIED;
        if mem.write_u32(futex_addr, new_word).is_ok() {
            let _ = kernel.futex_wake((mem_id, futex_addr), u32::MAX, 1);
        }
    }
}

/// Walks a Linux `robust_list_head` (`SYS_set_robust_list`) on thread exit, setting
/// `FUTEX_OWNER_DIED` on futexes still owned by `tid` and waking one waiter per lock.
#[allow(dead_code)]
pub fn walk_robust_list(
    kernel: &mut KernelState,
    mem: &mut dyn GuestMemory,
    mem_id: u64,
    tid: i32,
    head: u64,
) {
    if head == 0 {
        return;
    }
    let Ok(first_entry) = mem.read_u64(head) else {
        return;
    };
    let Ok(off_u64) = mem.read_u64(head.saturating_add(8)) else {
        return;
    };
    let Ok(pending) = mem.read_u64(head.saturating_add(16)) else {
        return;
    };
    let futex_offset = i64::from_ne_bytes(off_u64.to_ne_bytes());
    let tid_u32 = u32::from_ne_bytes(tid.to_ne_bytes());

    if pending != 0 && (pending & !1_u64) != head {
        mark_robust_entry_dead(kernel, mem, mem_id, tid_u32, futex_offset, pending);
    }

    let mut cur = first_entry;
    for _ in 0..MAX_ROBUST_LIST_NODES {
        let cur_addr = cur & !1_u64;
        if cur_addr == 0 || cur_addr == head {
            break;
        }
        let next_opt = mem.read_u64(cur_addr).ok();
        if cur_addr != (pending & !1_u64) {
            mark_robust_entry_dead(kernel, mem, mem_id, tid_u32, futex_offset, cur);
        }
        let Some(next) = next_opt else {
            break;
        };
        cur = next;
    }
}

impl KernelState {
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
        let moved_tids = self.futex_queues.requeue(from, to, max_move);
        let moved_cnt = u32::try_from(moved_tids.len()).unwrap_or(u32::MAX);
        for tid in moved_tids {
            if let Some(t) = self.threads.get_mut(&tid) {
                if t.wait_futex_key == Some(from) {
                    t.wait_futex_key = Some(to);
                }
                if let SyscallBlockState::FutexWaiting { key, .. } = &mut t.block_state {
                    *key = to;
                }
            }
        }
        moved_cnt
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use wasmos_abi::linux::{FUTEX_OWNER_DIED, FUTEX_WAITERS};

    use super::*;
    use crate::mem::{GuestMemory, VecGuestMem};
    use crate::sched::ThreadState;
    use crate::state::tests::{insert_test_proc_and_thread, test_kernel_state};

    #[test]
    fn walk_robust_list_marks_owned_and_pending_futexes_dead_and_wakes_waiter() {
        let mut k = test_kernel_state();
        insert_test_proc_and_thread(&mut k, 1, 1, 0x1_0000);
        insert_test_proc_and_thread(&mut k, 1, 2, 0x1_0800);

        let mut mem = VecGuestMem::new(0x2_0000);
        let (head, node1, node2, pending_node, futex_off) = (0x2000, 0x2100, 0x2200, 0x2300, 8);

        assert_eq!(mem.write_u64(head, node1 | 1), Ok(()));
        assert_eq!(mem.write_u64(head.saturating_add(8), futex_off), Ok(()));
        assert_eq!(mem.write_u64(head.saturating_add(16), pending_node), Ok(()));

        assert_eq!(mem.write_u64(node1, node2), Ok(()));
        assert_eq!(mem.write_u32(node1.saturating_add(futex_off), 2 | FUTEX_WAITERS), Ok(()));
        assert_eq!(mem.write_u64(node2, head), Ok(()));
        assert_eq!(mem.write_u32(node2.saturating_add(futex_off), 1), Ok(()));
        assert_eq!(mem.write_u64(pending_node, head), Ok(()));
        assert_eq!(mem.write_u32(pending_node.saturating_add(futex_off), 2), Ok(()));

        let key1 = (1_u64, node1.saturating_add(futex_off));
        k.block_thread_futex(1, key1, u32::MAX, None);
        assert_eq!(k.threads.get(&1).map(|t| t.state), Some(ThreadState::Blocked));

        walk_robust_list(&mut k, &mut mem, 1, 2, head);

        assert_eq!(
            mem.read_u32(node1.saturating_add(futex_off)),
            Ok(FUTEX_OWNER_DIED | FUTEX_WAITERS)
        );
        assert_eq!(mem.read_u32(node2.saturating_add(futex_off)), Ok(1));
        assert_eq!(mem.read_u32(pending_node.saturating_add(futex_off)), Ok(FUTEX_OWNER_DIED));
        assert_eq!(k.threads.get(&1).map(|t| t.state), Some(ThreadState::Runnable));
        assert!(k.is_thread_runnable(1));
    }
}

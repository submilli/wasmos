//! Synchronization primitives (`FutexKey`, `FutexWaiter`, futex queues, and robust list walking).

use std::collections::VecDeque;

use wasmos_abi::linux::{FUTEX_OWNER_DIED, FUTEX_TID_MASK, FUTEX_WAITERS};

use crate::mem::GuestMemory;
use crate::state::{KernelState, WaitReason};

const MAX_ROBUST_LIST_NODES: usize = 1024;

/// Futex wait-queue key `(mem_id, guest_addr)`.
pub type FutexKey = (u64, u64);

/// Sleeping thread queued on a futex word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FutexWaiter {
    pub tid: i32,
    pub key: FutexKey,
    pub bitset: u32,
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
        if max_wake == 0 || bitset == 0 {
            return 0;
        }
        let mut woken = 0_u32;
        let mut remaining = VecDeque::with_capacity(self.futex_waiters.len());
        let mut woken_tids = Vec::new();
        while let Some(w) = self.futex_waiters.pop_front() {
            if woken < max_wake && w.key == key && (w.bitset & bitset) != 0 {
                woken = woken.saturating_add(1);
                woken_tids.push(w.tid);
            } else {
                remaining.push_back(w);
            }
        }
        self.futex_waiters = remaining;
        for tid in woken_tids {
            let mut can_enqueue = false;
            if let Some(t) = self.threads.get_mut(&tid) {
                t.wait_reason = None;
                can_enqueue = self.processes.get(&t.pid).is_some_and(|p| !p.stopped);
            }
            if can_enqueue {
                self.enqueue_runnable(tid);
            }
        }
        woken
    }

    pub fn futex_requeue(&mut self, from: FutexKey, to: FutexKey, max_move: u32) -> u32 {
        if max_move == 0 || from == to {
            return 0;
        }
        let mut moved = 0_u32;
        for w in &mut self.futex_waiters {
            if moved >= max_move {
                break;
            }
            if w.key == from {
                w.key = to;
                moved = moved.saturating_add(1);
                if let Some(t) = self.threads.get_mut(&w.tid) {
                    if let Some(WaitReason::Futex { deadline, .. }) = t.wait_reason {
                        t.wait_reason = Some(WaitReason::Futex { key: to, deadline });
                    }
                }
            }
        }
        moved
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use wasmos_abi::linux::{FUTEX_OWNER_DIED, FUTEX_WAITERS};

    use super::*;
    use crate::mem::{GuestMemory, VecGuestMem};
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
        if let Some(t1) = k.threads.get_mut(&1) {
            t1.wait_reason = Some(WaitReason::Futex { key: key1, deadline: None });
        }
        k.futex_waiters.push_back(FutexWaiter { tid: 1, key: key1, bitset: u32::MAX });

        walk_robust_list(&mut k, &mut mem, 1, 2, head);

        assert_eq!(
            mem.read_u32(node1.saturating_add(futex_off)),
            Ok(FUTEX_OWNER_DIED | FUTEX_WAITERS)
        );
        assert_eq!(mem.read_u32(node2.saturating_add(futex_off)), Ok(1));
        assert_eq!(mem.read_u32(pending_node.saturating_add(futex_off)), Ok(FUTEX_OWNER_DIED));
        assert!(k.run_queue.contains(&1));
        assert_eq!(k.threads.get(&1).and_then(|t| t.wait_reason), None);
    }
}

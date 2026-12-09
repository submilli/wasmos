//! Unit tests for `FutexTable` O(log W) indexing, PI state handoff, and `walk_robust_list`.

#![forbid(unsafe_code)]
#![allow(clippy::panic)]

use wasmos_abi::linux::{FUTEX_OWNER_DIED, FUTEX_WAITERS, ROBUST_LIST_LIMIT};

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

    let key1 = FutexKey::private(1, node1.saturating_add(futex_off));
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

#[test]
fn walk_robust_list_terminates_cleanly_on_cyclic_guest_list() {
    let mut k = test_kernel_state();
    insert_test_proc_and_thread(&mut k, 1, 2, 0x1_0800);

    let mut mem = VecGuestMem::new(0x2_0000);
    let (head, node_a, node_b, futex_off) = (0x2000, 0x2100, 0x2200, 8);
    assert_eq!(mem.write_u64(head, node_a), Ok(()));
    assert_eq!(mem.write_u64(head.saturating_add(8), futex_off), Ok(()));
    assert_eq!(mem.write_u64(head.saturating_add(16), 0), Ok(()));

    // Cyclic guest list `node_a <-> node_b` that never returns to `head` must stop at ROBUST_LIST_LIMIT.
    assert_eq!(mem.write_u64(node_a, node_b), Ok(()));
    assert_eq!(mem.write_u32(node_a.saturating_add(futex_off), 2), Ok(()));
    assert_eq!(mem.write_u64(node_b, node_a), Ok(()));
    assert_eq!(mem.write_u32(node_b.saturating_add(futex_off), 2), Ok(()));

    assert_eq!(ROBUST_LIST_LIMIT, 2048);
    walk_robust_list(&mut k, &mut mem, 1, 2, head);
    assert_eq!(mem.read_u32(node_a.saturating_add(futex_off)), Ok(FUTEX_OWNER_DIED));
    assert_eq!(mem.read_u32(node_b.saturating_add(futex_off)), Ok(FUTEX_OWNER_DIED));
}

#[test]
fn futex_table_fifo_bitset_remove_requeue_and_pi_handoff_preserve_order_and_clean_up() {
    let mut tbl = FutexTable::new();
    let k1 = FutexKey::private(1, 0x1000);
    let k2 = FutexKey::private(1, 0x2000);

    for tid in 10..=15 {
        let bitset = if tid % 2 == 0 { 0b01 } else { 0b10 };
        tbl.enqueue(k1, tid, bitset);
    }
    assert_eq!(tbl.key_waiter_count(k1), 6);
    assert_eq!(tbl.front_tid(k1), Some(10));

    // Updating bitset of existing tid keeps FIFO order.
    tbl.enqueue(k1, 10, 0b11);
    assert_eq!(tbl.key_waiter_count(k1), 6);
    assert_eq!(tbl.front_tid(k1), Some(10));

    // O(log Q) middle removal.
    assert!(tbl.remove_tid(k1, 12));
    assert!(!tbl.contains_tid(k1, 12));
    assert_eq!(tbl.key_waiter_count(k1), 5);

    // Bitset wake pops first two odd-bit matches (`10` has `0b11`, `11` has `0b10`).
    assert_eq!(tbl.pop_matching(k1, 0b10, 2), vec![10, 11]);
    assert_eq!(tbl.front_tid(k1), Some(13));

    // Requeue 2 waiters (`13`, `14`) to `k2`, leaving `15` on `k1`.
    assert_eq!(tbl.requeue(k1, k2, 2), vec![13, 14]);
    assert_eq!(tbl.key_waiter_count(k1), 1);
    assert_eq!(tbl.key_waiter_count(k2), 2);
    assert_eq!(tbl.pop_matching(k1, u32::MAX, 10), vec![15]);
    assert_eq!(tbl.pop_matching(k2, u32::MAX, 10), vec![13, 14]);
    assert!(tbl.is_empty());

    // PI queue ownership and handoff chain `owner 1 -> waiter 2 -> waiter 3 -> empty`.
    let k_pi = FutexKey::private(1, 0x3000);
    tbl.enqueue_pi(k_pi, 1, 2);
    tbl.enqueue_pi(k_pi, 1, 3);
    assert_eq!(tbl.pi_owner(k_pi), Some(1));
    assert_eq!(tbl.peek_pi_waiter(k_pi), Some((2, true)));
    assert_eq!(tbl.transfer_pi_to_front(k_pi), Some((2, true)));
    assert_eq!(tbl.pi_owner(k_pi), Some(2));
    assert_eq!(tbl.take_owner_pi_keys(1), Vec::<FutexKey>::new());
    assert_eq!(tbl.peek_pi_waiter(k_pi), Some((3, false)));
    assert_eq!(tbl.transfer_pi_to_front(k_pi), Some((3, false)));
    assert!(!tbl.has_pi_state(k_pi));
    assert!(tbl.is_empty());
}

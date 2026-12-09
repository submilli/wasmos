//! Linux `robust_list_head` (`exit_robust_list`) and PI state (`exit_pi_state_list`) cleanup on
//! thread and process termination (`docs/arch.md` §9.4; `docs/arch-plan.md` M5-02).

#![forbid(unsafe_code)]

use wasmos_abi::linux::{FUTEX_OWNER_DIED, FUTEX_TID_MASK, FUTEX_WAITERS, ROBUST_LIST_LIMIT};

use super::FutexKey;
use crate::mem::GuestMemory;
use crate::state::KernelState;

const MAX_CAS_RETRIES: usize = 32;

/// Releases or transfers ownership of a PI futex at `key` (`uaddr` in the exiting owner's address
/// space) whose owner `dead_tid` is exiting.
pub(crate) fn release_dead_pi_futex(
    kernel: &mut KernelState,
    mem: &mut dyn GuestMemory,
    key: FutexKey,
    uaddr: u64,
    dead_tid: i32,
) {
    let dead_u32 = u32::from_ne_bytes(dead_tid.to_ne_bytes()) & FUTEX_TID_MASK;

    for _ in 0..MAX_CAS_RETRIES {
        let Ok(cur) = mem.atomic_load_u32(uaddr) else {
            kernel.futex_queues.clear_pi_state(key);
            return;
        };
        let cur_owner = cur & FUTEX_TID_MASK;

        if let Some((next_tid, has_more)) = kernel.futex_queues.peek_pi_waiter(key) {
            if cur_owner != 0 && cur_owner != dead_u32 {
                let other_tid = i32::try_from(cur_owner).unwrap_or(-1);
                if other_tid != dead_tid && kernel.threads.contains_key(&other_tid) {
                    // Another live thread snatched an orphaned robust word in userspace between
                    // `a_swap(&m->_m_lock, FUTEX_OWNER_DIED)` and `SYS_exit`; attach remaining
                    // waiters to that new owner with `FUTEX_WAITERS` set.
                    if (cur & FUTEX_WAITERS) == 0 {
                        match mem.atomic_cmpxchg_u32(uaddr, cur, cur | FUTEX_WAITERS) {
                            Ok(Ok(_)) => {}
                            Ok(Err(_)) => continue,
                            Err(_) => {
                                kernel.futex_queues.clear_pi_state(key);
                                return;
                            }
                        }
                    }
                    kernel.futex_queues.reparent_pi_owner(key, other_tid);
                    return;
                }
            }

            let next_u32 = u32::from_ne_bytes(next_tid.to_ne_bytes()) & FUTEX_TID_MASK;
            let waiters_bit = if has_more { FUTEX_WAITERS } else { 0 };
            let new_word = next_u32 | FUTEX_OWNER_DIED | waiters_bit;
            match mem.atomic_cmpxchg_u32(uaddr, cur, new_word) {
                Ok(Ok(_)) => {
                    let _ = kernel.futex_queues.transfer_pi_to_front(key);
                    kernel.wake_pi_waiter_acquired(next_tid, key);
                    return;
                }
                Ok(Err(_)) => continue,
                Err(_) => {
                    kernel.futex_queues.clear_pi_state(key);
                    return;
                }
            }
        }

        kernel.futex_queues.clear_pi_state(key);
        if cur_owner != dead_u32 {
            return;
        }
        match mem.atomic_cmpxchg_u32(uaddr, cur, FUTEX_OWNER_DIED) {
            Ok(Err(_)) => continue,
            _ => return,
        }
    }
}

fn mark_robust_entry_dead(
    kernel: &mut KernelState,
    mem: &mut dyn GuestMemory,
    mem_id: u64,
    tid: i32,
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
    let private_key = FutexKey::private(mem_id, futex_addr);
    let key = kernel
        .threads
        .get(&tid)
        .and_then(|t| kernel.resolve_futex_key_for_proc(t.pid, futex_addr, false).ok())
        .unwrap_or(private_key);
    if kernel.futex_queues.has_pi_state(key) {
        release_dead_pi_futex(kernel, mem, key, futex_addr, tid);
        return;
    }
    if key != private_key && kernel.futex_queues.has_pi_state(private_key) {
        release_dead_pi_futex(kernel, mem, private_key, futex_addr, tid);
        return;
    }

    for _ in 0..MAX_CAS_RETRIES {
        let Ok(word) = mem.atomic_load_u32(futex_addr) else {
            return;
        };
        if (word & FUTEX_TID_MASK) != tid_u32 {
            return;
        }
        let new_word = (word & FUTEX_WAITERS) | FUTEX_OWNER_DIED;
        match mem.atomic_cmpxchg_u32(futex_addr, word, new_word) {
            Ok(Ok(_)) => {
                let woken = kernel.futex_wake(key, u32::MAX, 1);
                if woken == 0 && key != private_key {
                    let _ = kernel.futex_wake(private_key, u32::MAX, 1);
                }
                return;
            }
            Ok(Err(_)) => continue,
            Err(_) => return,
        }
    }
}

/// Walks a Linux `robust_list_head` (`SYS_set_robust_list`) on thread exit, setting
/// `FUTEX_OWNER_DIED` on futexes still owned by `tid` and waking/transferring one waiter per lock.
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
    let tid_u32 = u32::from_ne_bytes(tid.to_ne_bytes()) & FUTEX_TID_MASK;
    let pending_addr = pending & !1_u64;

    let mut cur = first_entry;
    for _ in 0..ROBUST_LIST_LIMIT {
        let cur_addr = cur & !1_u64;
        if cur_addr == 0 || cur_addr == head {
            break;
        }
        let next_opt = mem.read_u64(cur_addr).ok();
        if cur_addr != pending_addr {
            mark_robust_entry_dead(kernel, mem, mem_id, tid, tid_u32, futex_offset, cur);
        }
        let Some(next) = next_opt else {
            break;
        };
        cur = next;
    }

    if pending_addr != 0 && pending_addr != head {
        mark_robust_entry_dead(kernel, mem, mem_id, tid, tid_u32, futex_offset, pending);
    }
}

/// Releases all kernel-tracked PI futexes still owned by `tid` (`exit_pi_state_list`), handing
/// ownership + `FUTEX_OWNER_DIED` to the next queued PI waiter.
pub fn exit_pi_state_list(
    kernel: &mut KernelState,
    mem: &mut dyn GuestMemory,
    mem_id: u64,
    tid: i32,
) {
    let pid = kernel.threads.get(&tid).map(|t| t.pid);
    let keys = kernel.futex_queues.take_owner_pi_keys(tid);
    for key in keys {
        let uaddr_opt = match key {
            FutexKey::Private { mem_id: key_mem_id, addr } => {
                (key_mem_id == mem_id).then_some(addr)
            }
            FutexKey::Shared { object_id, offset } => pid.and_then(|p| {
                kernel
                    .processes
                    .get(&p)
                    .and_then(|proc| proc.mm.find_shared_object_addr(object_id, offset, true))
            }),
        };
        if let Some(uaddr) = uaddr_opt {
            release_dead_pi_futex(kernel, mem, key, uaddr, tid);
        } else {
            // Exiting owner no longer has this shared futex mapped writable: clear PI state and
            // wake waiters (`acquired = false`) so they re-evaluate instead of hanging forever.
            let waiters = kernel.futex_queues.take_pi_waiters_and_clear(key);
            for waiter_tid in waiters {
                if let Some(t) = kernel.threads.get_mut(&waiter_tid) {
                    t.wait_futex_key = None;
                }
                let _ = kernel.wake_thread(waiter_tid);
            }
        }
    }
}

impl KernelState {
    /// Performs full Linux `exit_robust_list` + `exit_pi_state_list` cleanup for `tid`.
    pub fn exit_thread_futex_state(
        &mut self,
        mem: &mut dyn GuestMemory,
        mem_id: u64,
        tid: i32,
        robust_list_head: u64,
    ) {
        walk_robust_list(self, mem, mem_id, tid, robust_list_head);
        exit_pi_state_list(self, mem, mem_id, tid);
    }
}

//! Engine-free unit tests for priority-inheritance futex syscalls (`FUTEX_LOCK_PI`,
//! `FUTEX_LOCK_PI2`, `FUTEX_TRYLOCK_PI`, `FUTEX_UNLOCK_PI`, `FUTEX_WAIT_REQUEUE_PI`,
//! `FUTEX_CMP_REQUEUE_PI`) and `exit_thread_futex_state` owner-death handoff (`M5-02`).

#![forbid(unsafe_code)]
#![allow(clippy::panic)]

use std::time::Duration;

use wasmos_abi::linux::{FUTEX_OWNER_DIED, FUTEX_WAITERS};

use super::*;
use crate::mem::{GuestMem, GuestMemExt, PagePerm};
use crate::state::tests::insert_test_proc_and_thread;
use crate::syscall::SyscallHarness;

fn i32_op(cmd: u32) -> i32 {
    i32::from_ne_bytes(cmd.to_ne_bytes())
}

fn switch_to(h: &mut SyscallHarness, pid: i32, tid: i32) {
    h.pid = pid;
    h.tid = tid;
    h.kernel.current_pid = pid;
    h.kernel.current_tid = tid;
}

#[test]
fn pi_futex_lock_trylock_unlock_fifo_handoff_and_error_checks() {
    let mut h = SyscallHarness::new();
    let kb2 = h.alloc(64);
    let kb3 = h.alloc(64);
    let kb_other_proc = h.alloc(64);
    insert_test_proc_and_thread(&mut h.kernel, 1, 2, kb2);
    insert_test_proc_and_thread(&mut h.kernel, 1, 3, kb3);
    insert_test_proc_and_thread(&mut h.kernel, 2, 20, kb_other_proc);

    let lock = h.alloc(16);

    // Uncontended `FUTEX_LOCK_PI` acquires `0 -> tid 1`; self-relock returns `EDEADLK`.
    assert_eq!(
        h.call(|c| sys_futex(c, lock, i32_op(FUTEX_LOCK_PI), 0, 0, 0, 0)),
        SyscallOutcome::ok(0)
    );
    assert_eq!(h.mem.read_u32(lock), Ok(1));
    assert_eq!(
        h.call(|c| sys_futex(c, lock, i32_op(FUTEX_LOCK_PI), 0, 0, 0, 0)),
        SyscallOutcome::err(Errno::Edeadlk)
    );

    // Non-owner `FUTEX_UNLOCK_PI` returns `EPERM`; `FUTEX_TRYLOCK_PI` while held returns `EAGAIN`.
    switch_to(&mut h, 1, 2);
    assert_eq!(
        h.call(|c| sys_futex(c, lock, i32_op(FUTEX_UNLOCK_PI), 0, 0, 0, 0)),
        SyscallOutcome::err(Errno::Eperm)
    );
    assert_eq!(
        h.call(|c| sys_futex(c, lock, i32_op(FUTEX_TRYLOCK_PI), 0, 0, 0, 0)),
        SyscallOutcome::err(Errno::Eagain)
    );

    // Cross-process `FUTEX_LOCK_PI | FUTEX_PRIVATE_FLAG` rejects foreign owner TID with `EINVAL`.
    switch_to(&mut h, 2, 20);
    if let Some(p2) = h.kernel.processes.get_mut(&2) {
        p2.mem_id = 1;
    }
    assert_eq!(
        h.call(|c| sys_futex(c, lock, i32_op(FUTEX_LOCK_PI | FUTEX_PRIVATE_FLAG), 0, 0, 0, 0)),
        SyscallOutcome::err(Errno::Einval)
    );

    // Contended `FUTEX_LOCK_PI`: tid 2 then tid 3 block in FIFO order and set `FUTEX_WAITERS`.
    switch_to(&mut h, 1, 2);
    h.begin();
    assert_eq!(
        h.step_fn(|c| sys_futex(c, lock, i32_op(FUTEX_LOCK_PI), 0, 0, 0, 0)),
        SyscallOutcome::Block
    );
    assert_eq!(h.mem.read_u32(lock), Ok(1 | FUTEX_WAITERS));

    switch_to(&mut h, 1, 3);
    h.begin();
    assert_eq!(
        h.step_fn(|c| sys_futex(c, lock, i32_op(FUTEX_LOCK_PI2), 0, 0, 0, 0)),
        SyscallOutcome::Block
    );
    assert_eq!(h.kernel.futex_queues.pi_owner(FutexKey::private(1, lock)), Some(1));
    assert_eq!(h.kernel.futex_queues.pi_waiter_count(FutexKey::private(1, lock)), 2);

    // Mixing non-PI ops (`FUTEX_WAIT`, `FUTEX_WAKE`) onto an active PI futex returns `EINVAL`.
    switch_to(&mut h, 1, 1);
    assert_eq!(
        h.call(|c| sys_futex(c, lock, i32_op(FUTEX_WAKE), 1, 0, 0, 0)),
        SyscallOutcome::err(Errno::Einval)
    );
    assert_eq!(
        h.call(|c| sys_futex(c, lock, i32_op(FUTEX_WAIT), i32_op(1 | FUTEX_WAITERS), 0, 0, 0)),
        SyscallOutcome::err(Errno::Einval)
    );

    // Owner tid 1 unlocks -> hands lock (`2 | FUTEX_WAITERS`) and `pi_state` ownership to tid 2!
    assert_eq!(
        h.call(|c| sys_futex(c, lock, i32_op(FUTEX_UNLOCK_PI), 0, 0, 0, 0)),
        SyscallOutcome::ok(0)
    );
    assert_eq!(h.mem.read_u32(lock), Ok(2 | FUTEX_WAITERS));
    assert_eq!(h.kernel.futex_queues.pi_owner(FutexKey::private(1, lock)), Some(2));
    assert!(h.kernel.is_thread_runnable(2));
    assert!(!h.kernel.is_thread_runnable(3));

    switch_to(&mut h, 1, 2);
    assert_eq!(
        h.step_fn(|c| sys_futex(c, lock, i32_op(FUTEX_LOCK_PI), 0, 0, 0, 0)),
        SyscallOutcome::ok(0)
    );

    // Owner tid 2 unlocks -> hands lock (`3`, clearing `FUTEX_WAITERS`) to last waiter tid 3!
    assert_eq!(
        h.call(|c| sys_futex(c, lock, i32_op(FUTEX_UNLOCK_PI), 0, 0, 0, 0)),
        SyscallOutcome::ok(0)
    );
    assert_eq!(h.mem.read_u32(lock), Ok(3));
    assert!(!h.kernel.futex_queues.has_pi_state(FutexKey::private(1, lock)));
    assert!(h.kernel.is_thread_runnable(3));

    switch_to(&mut h, 1, 3);
    assert_eq!(
        h.step_fn(|c| sys_futex(c, lock, i32_op(FUTEX_LOCK_PI2), 0, 0, 0, 0)),
        SyscallOutcome::ok(0)
    );
    assert_eq!(
        h.call(|c| sys_futex(c, lock, i32_op(FUTEX_UNLOCK_PI), 0, 0, 0, 0)),
        SyscallOutcome::ok(0)
    );
    assert_eq!(h.mem.read_u32(lock), Ok(0));
    assert!(h.kernel.futex_queues.is_empty());

    // Dead non-existent owner TID in `*lock` returns `ESRCH`; read-only page returns `EFAULT`.
    assert_eq!(h.mem.write_u32(lock, 999), Ok(()));
    assert_eq!(
        h.call(|c| sys_futex(c, lock, i32_op(FUTEX_LOCK_PI), 0, 0, 0, 0)),
        SyscallOutcome::err(Errno::Esrch)
    );
    assert_eq!(h.mem.protect_pages(0x3_0000, 0x1_0000, PagePerm::RO), Ok(()));
    assert_eq!(
        h.call(|c| sys_futex(c, 0x3_0000, i32_op(FUTEX_TRYLOCK_PI), 0, 0, 0, 0)),
        SyscallOutcome::err(Errno::Efault)
    );
}

#[test]
fn pi_futex_timeout_cleans_up_waiter_and_allows_clean_owner_unlock() {
    let mut h = SyscallHarness::new();
    let kb2 = h.alloc(64);
    insert_test_proc_and_thread(&mut h.kernel, 1, 2, kb2);
    let lock = h.alloc(16);
    let ts_ptr = h.alloc(16);

    // Tid 1 holds `lock`.
    assert_eq!(
        h.call(|c| sys_futex(c, lock, i32_op(FUTEX_TRYLOCK_PI), 0, 0, 0, 0)),
        SyscallOutcome::ok(0)
    );

    // Pre-epoch `secs < 0` on `FUTEX_LOCK_PI` returns `ETIMEDOUT` immediately without queueing.
    switch_to(&mut h, 1, 2);
    assert_eq!(
        h.mem.write_struct(ts_ptr, &Timespec { secs: -1, nsecs: 0 }),
        Ok(())
    );
    assert_eq!(
        h.call(|c| sys_futex(c, lock, i32_op(FUTEX_LOCK_PI), 0, ts_ptr, 0, 0)),
        SyscallOutcome::err(Errno::Etimedout)
    );
    assert!(!h.kernel.futex_queues.has_pi_state(FutexKey::private(1, lock)));

    // Monotonic timeout on `FUTEX_LOCK_PI2` blocks, sets `FUTEX_WAITERS`, then times out cleanly.
    assert_eq!(
        h.mem
            .write_struct(ts_ptr, &Timespec { secs: 0, nsecs: 50_000_000 }),
        Ok(())
    );
    h.begin();
    assert_eq!(
        h.step_fn(|c| sys_futex(c, lock, i32_op(FUTEX_LOCK_PI2), 0, ts_ptr, 0, 0)),
        SyscallOutcome::Block
    );
    assert_eq!(h.mem.read_u32(lock), Ok(1 | FUTEX_WAITERS));
    assert!(h.kernel.futex_queues.has_pi_state(FutexKey::private(1, lock)));

    h.fake_clock.advance(Duration::from_millis(60));
    let now = h.kernel.clock.now_instant();
    assert_eq!(h.kernel.wake_expired_timers(now), 1);
    assert!(!h.kernel.futex_queues.has_pi_state(FutexKey::private(1, lock)));
    assert_eq!(
        h.step_fn(|c| sys_futex(c, lock, i32_op(FUTEX_LOCK_PI2), 0, ts_ptr, 0, 0)),
        SyscallOutcome::err(Errno::Etimedout)
    );

    // Owner tid 1 sees `FUTEX_WAITERS` in userspace and calls `FUTEX_UNLOCK_PI`, resetting `lock` to `0`.
    switch_to(&mut h, 1, 1);
    assert_eq!(
        h.call(|c| sys_futex(c, lock, i32_op(FUTEX_UNLOCK_PI), 0, 0, 0, 0)),
        SyscallOutcome::ok(0)
    );
    assert_eq!(h.mem.read_u32(lock), Ok(0));
    assert!(h.kernel.futex_queues.is_empty());
}

#[test]
fn pi_owner_death_handles_direct_exit_musl_userspace_swap_and_snatch_race() {
    let mut h = SyscallHarness::new();
    for tid in [2, 3, 4] {
        let kb = h.alloc(64);
        insert_test_proc_and_thread(&mut h.kernel, 1, tid, kb);
    }

    // 1. Direct exit (`exit_pi_state_list`) with two queued PI waiters (tid 3, tid 4):
    //    tid 2 dies -> `lock1` becomes `3 | FUTEX_OWNER_DIED | FUTEX_WAITERS`, tid 3 wakes,
    //    and tid 4 remains queued under new owner tid 3!
    let lock1 = h.alloc(16);
    switch_to(&mut h, 1, 2);
    assert_eq!(
        h.call(|c| sys_futex(c, lock1, i32_op(FUTEX_LOCK_PI), 0, 0, 0, 0)),
        SyscallOutcome::ok(0)
    );
    for waiter in [3, 4] {
        switch_to(&mut h, 1, waiter);
        h.begin();
        assert_eq!(
            h.step_fn(|c| sys_futex(c, lock1, i32_op(FUTEX_LOCK_PI), 0, 0, 0, 0)),
            SyscallOutcome::Block
        );
    }
    h.kernel.exit_thread_futex_state(&mut h.mem, 1, 2, 0);
    h.kernel.mark_thread_dead(2);

    assert_eq!(
        h.mem.read_u32(lock1),
        Ok(3 | FUTEX_OWNER_DIED | FUTEX_WAITERS)
    );
    assert_eq!(h.kernel.futex_queues.pi_owner(FutexKey::private(1, lock1)), Some(3));
    switch_to(&mut h, 1, 3);
    assert_eq!(
        h.step_fn(|c| sys_futex(c, lock1, i32_op(FUTEX_LOCK_PI), 0, 0, 0, 0)),
        SyscallOutcome::ok(0)
    );
    assert_eq!(
        h.call(|c| sys_futex(c, lock1, i32_op(FUTEX_UNLOCK_PI), 0, 0, 0, 0)),
        SyscallOutcome::ok(0)
    );
    // Notice `FUTEX_UNLOCK_PI` preserves `FUTEX_OWNER_DIED` when transferring or clears to 0 when empty;
    // here tid 4 was queued so tid 4 receives `4 | FUTEX_OWNER_DIED`!
    assert_eq!(h.mem.read_u32(lock1), Ok(4 | FUTEX_OWNER_DIED));
    switch_to(&mut h, 1, 4);
    assert_eq!(
        h.step_fn(|c| sys_futex(c, lock1, i32_op(FUTEX_LOCK_PI), 0, 0, 0, 0)),
        SyscallOutcome::ok(0)
    );
    assert_eq!(
        h.call(|c| sys_futex(c, lock1, i32_op(FUTEX_UNLOCK_PI), 0, 0, 0, 0)),
        SyscallOutcome::ok(0)
    );
    assert_eq!(h.mem.read_u32(lock1), Ok(0));

    // 2. Snatch race: tid 3 holds `lock2`, tid 4 waits in `FUTEX_LOCK_PI`; musl `__pthread_exit`
    //    writes `FUTEX_OWNER_DIED`, and live tid 1 snatches `1 | FUTEX_OWNER_DIED` in userspace
    //    before tid 3 calls `SYS_exit`. `exit_thread_futex_state` must set `FUTEX_WAITERS` and
    //    reparent tid 4's PI wait onto live owner tid 1!
    let lock2 = h.alloc(16);
    switch_to(&mut h, 1, 3);
    assert_eq!(
        h.call(|c| sys_futex(c, lock2, i32_op(FUTEX_LOCK_PI), 0, 0, 0, 0)),
        SyscallOutcome::ok(0)
    );
    switch_to(&mut h, 1, 4);
    h.begin();
    assert_eq!(
        h.step_fn(|c| sys_futex(c, lock2, i32_op(FUTEX_LOCK_PI), 0, 0, 0, 0)),
        SyscallOutcome::Block
    );
    // Simulate userspace `a_swap(&lock2, FUTEX_OWNER_DIED)` followed by tid 1 snatching it.
    assert_eq!(h.mem.write_u32(lock2, 1 | FUTEX_OWNER_DIED), Ok(()));
    h.kernel.exit_thread_futex_state(&mut h.mem, 1, 3, 0);
    h.kernel.mark_thread_dead(3);

    assert_eq!(
        h.mem.read_u32(lock2),
        Ok(1 | FUTEX_OWNER_DIED | FUTEX_WAITERS)
    );
    assert_eq!(h.kernel.futex_queues.pi_owner(FutexKey::private(1, lock2)), Some(1));
    assert!(!h.kernel.is_thread_runnable(4));

    // Now when snatching owner tid 1 unlocks, tid 4 acquires `lock2` cleanly!
    switch_to(&mut h, 1, 1);
    assert_eq!(
        h.call(|c| sys_futex(c, lock2, i32_op(FUTEX_UNLOCK_PI), 0, 0, 0, 0)),
        SyscallOutcome::ok(0)
    );
    switch_to(&mut h, 1, 4);
    assert_eq!(
        h.step_fn(|c| sys_futex(c, lock2, i32_op(FUTEX_LOCK_PI), 0, 0, 0, 0)),
        SyscallOutcome::ok(0)
    );
}

#[test]
fn futex_wait_requeue_pi_and_cmp_requeue_pi_cover_unlocked_and_locked_handoff() {
    let mut h = SyscallHarness::new();
    for tid in [2, 3] {
        let kb = h.alloc(64);
        insert_test_proc_and_thread(&mut h.kernel, 1, tid, kb);
    }
    let cond = h.alloc(16);
    let pi_mtx = h.alloc(16);
    let other_mtx = h.alloc(16);
    assert_eq!(h.mem.write_u32(cond, 100), Ok(()));

    // Validation: `uaddr1 == uaddr2` -> `EINVAL`, `val != 1` -> `EINVAL`.
    assert_eq!(
        h.call(|c| sys_futex(c, cond, i32_op(FUTEX_WAIT_REQUEUE_PI), 100, 0, cond, 0)),
        SyscallOutcome::err(Errno::Einval)
    );
    assert_eq!(
        h.call(|c| sys_futex(c, cond, i32_op(FUTEX_CMP_REQUEUE_PI), 2, 1, pi_mtx, 100)),
        SyscallOutcome::err(Errno::Einval)
    );

    // 1. Unlocked `pi_mtx`: tid 2 and tid 3 wait on `cond -> pi_mtx`.
    for waiter in [2, 3] {
        switch_to(&mut h, 1, waiter);
        h.begin();
        assert_eq!(
            h.step_fn(|c| sys_futex(c, cond, i32_op(FUTEX_WAIT_REQUEUE_PI), 100, 0, pi_mtx, 0)),
            SyscallOutcome::Block
        );
    }
    // Mismatched `uaddr2` (`other_mtx`) on `CMP_REQUEUE_PI` is rejected with `EINVAL`.
    switch_to(&mut h, 1, 1);
    assert_eq!(
        h.call(|c| sys_futex(c, cond, i32_op(FUTEX_CMP_REQUEUE_PI), 1, 2, other_mtx, 100)),
        SyscallOutcome::err(Errno::Einval)
    );
    // `CMP_REQUEUE_PI(val=1, val2=2)` proxy-acquires `pi_mtx` for tid 2 (`2 | FUTEX_WAITERS`)
    // and requeues tid 3 onto `pi_mtx` owned by tid 2!
    assert_eq!(
        h.call(|c| sys_futex(c, cond, i32_op(FUTEX_CMP_REQUEUE_PI), 1, 2, pi_mtx, 100)),
        SyscallOutcome::ok(2)
    );
    assert_eq!(h.mem.read_u32(pi_mtx), Ok(2 | FUTEX_WAITERS));
    assert!(h.kernel.is_thread_runnable(2));
    assert!(!h.kernel.is_thread_runnable(3));

    switch_to(&mut h, 1, 2);
    assert_eq!(
        h.step_fn(|c| sys_futex(c, cond, i32_op(FUTEX_WAIT_REQUEUE_PI), 100, 0, pi_mtx, 0)),
        SyscallOutcome::ok(0)
    );
    assert_eq!(
        h.call(|c| sys_futex(c, pi_mtx, i32_op(FUTEX_UNLOCK_PI), 0, 0, 0, 0)),
        SyscallOutcome::ok(0)
    );
    assert_eq!(h.mem.read_u32(pi_mtx), Ok(3));
    switch_to(&mut h, 1, 3);
    assert_eq!(
        h.step_fn(|c| sys_futex(c, cond, i32_op(FUTEX_WAIT_REQUEUE_PI), 100, 0, pi_mtx, 0)),
        SyscallOutcome::ok(0)
    );
    assert_eq!(
        h.call(|c| sys_futex(c, pi_mtx, i32_op(FUTEX_UNLOCK_PI), 0, 0, 0, 0)),
        SyscallOutcome::ok(0)
    );

    // 2. Locked `pi_mtx` (`pthread_cond_signal` while holding mutex: `val=1, val2=0`):
    switch_to(&mut h, 1, 1);
    assert_eq!(
        h.call(|c| sys_futex(c, pi_mtx, i32_op(FUTEX_LOCK_PI), 0, 0, 0, 0)),
        SyscallOutcome::ok(0)
    );
    assert_eq!(h.mem.write_u32(cond, 200), Ok(()));
    switch_to(&mut h, 1, 2);
    h.begin();
    assert_eq!(
        h.step_fn(|c| sys_futex(c, cond, i32_op(FUTEX_WAIT_REQUEUE_PI), 200, 0, pi_mtx, 0)),
        SyscallOutcome::Block
    );
    switch_to(&mut h, 1, 1);
    assert_eq!(
        h.call(|c| sys_futex(c, cond, i32_op(FUTEX_CMP_REQUEUE_PI), 1, 0, pi_mtx, 200)),
        SyscallOutcome::ok(1)
    );
    assert_eq!(h.mem.read_u32(pi_mtx), Ok(1 | FUTEX_WAITERS));
    assert!(!h.kernel.is_thread_runnable(2));
    assert_eq!(
        h.call(|c| sys_futex(c, pi_mtx, i32_op(FUTEX_UNLOCK_PI), 0, 0, 0, 0)),
        SyscallOutcome::ok(0)
    );
    assert_eq!(h.mem.read_u32(pi_mtx), Ok(2));
    switch_to(&mut h, 1, 2);
    assert_eq!(
        h.step_fn(|c| sys_futex(c, cond, i32_op(FUTEX_WAIT_REQUEUE_PI), 200, 0, pi_mtx, 0)),
        SyscallOutcome::ok(0)
    );
    assert_eq!(
        h.call(|c| sys_futex(c, pi_mtx, i32_op(FUTEX_UNLOCK_PI), 0, 0, 0, 0)),
        SyscallOutcome::ok(0)
    );
    assert!(h.kernel.futex_queues.is_empty());
}

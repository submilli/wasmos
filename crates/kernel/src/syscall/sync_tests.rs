//! Engine-free unit tests for non-PI `futex` (`WAIT`, `WAIT_BITSET`, `WAKE`, `WAKE_BITSET`,
//! `REQUEUE`, `CMP_REQUEUE`, `WAKE_OP`), `set_robust_list`/`get_robust_list`, and CPU scheduler
//! syscalls (`docs/arch-plan.md` M5-02).

#![forbid(unsafe_code)]
#![allow(clippy::panic)]

use std::sync::Arc;
use std::time::Duration;

use super::*;
use crate::mem::{GuestMem, GuestMemExt};
use crate::state::tests::insert_test_proc_and_thread;
use crate::syscall::{SyscallControl, SyscallHarness};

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
fn futex_wait_mismatch_wake_and_fake_clock_timeout() {
    let mut h = SyscallHarness::new();
    let uaddr = h.alloc(16);
    assert_eq!(h.mem.write_u32(uaddr, 7), Ok(()));
    assert_eq!(
        h.call(|c| sys_futex(c, uaddr, i32_op(FUTEX_WAIT), 8, 0, 0, 0)),
        SyscallOutcome::err(Errno::Eagain)
    );

    let out = h.run_fn_with_wakeup(
        |c| sys_futex(c, uaddr, i32_op(FUTEX_WAIT), 7, 0, 0, 0),
        move |k, mem| {
            // Waker updates word before waking; re-entry must NOT fail with EAGAIN.
            assert_eq!(mem.write_u32(uaddr, 99), Ok(()));
            assert_eq!(k.futex_wake(FutexKey::private(1, uaddr), u32::MAX, 1), 1);
        },
    );
    assert_eq!(out, SyscallOutcome::ok(0));

    assert_eq!(h.mem.write_u32(uaddr, 7), Ok(()));
    let ts_ptr = h.alloc(16);
    assert_eq!(
        h.mem.write_struct(ts_ptr, &Timespec { secs: 0, nsecs: 25_000_000 }),
        Ok(())
    );
    let clk = Arc::clone(&h.fake_clock);
    let tmo_out = h.run_fn_with_wakeup(
        |c| sys_futex(c, uaddr, i32_op(FUTEX_WAIT), 7, ts_ptr, 0, 0),
        move |_k, _m| clk.advance(Duration::from_millis(30)),
    );
    assert_eq!(tmo_out, SyscallOutcome::err(Errno::Etimedout));
    assert!(h.kernel.futex_queues.is_empty());
}

#[test]
fn a_futex_wait_resumed_without_a_wake_returns_if_the_word_changed() {
    // Whatever resumed the thread (a signal another thread took) left it without the
    // `FUTEX_WAKE` that came with the change: blocking again would wait forever.
    let mut h = SyscallHarness::new();
    let uaddr = h.alloc(16);
    assert_eq!(h.mem.write_u32(uaddr, 7), Ok(()));
    let out = h.run_fn_with_wakeup(
        |c| sys_futex(c, uaddr, i32_op(FUTEX_WAIT), 7, 0, 0, 0),
        move |_k, mem| assert_eq!(mem.write_u32(uaddr, 8), Ok(())),
    );
    assert_eq!(out, SyscallOutcome::ok(0));
}

#[test]
fn futex_clock_realtime_flag_and_bitset_deadlines_validate_and_expire() {
    let mut h = SyscallHarness::new();
    let uaddr = h.alloc(16);
    let ts_ptr = h.alloc(16);
    assert_eq!(h.mem.write_u32(uaddr, 1), Ok(()));

    // `FUTEX_CLOCK_REALTIME` is invalid on `FUTEX_WAIT` and `FUTEX_WAKE`.
    assert_eq!(
        h.call(|c| sys_futex(c, uaddr, i32_op(FUTEX_WAIT | FUTEX_CLOCK_REALTIME), 1, 0, 0, 0)),
        SyscallOutcome::err(Errno::Enosys)
    );
    assert_eq!(
        h.call(|c| sys_futex(c, uaddr, i32_op(FUTEX_WAKE | FUTEX_CLOCK_REALTIME), 1, 0, 0, 0)),
        SyscallOutcome::err(Errno::Enosys)
    );

    // Zero bitset is rejected with `EINVAL`.
    assert_eq!(
        h.call(|c| sys_futex(c, uaddr, i32_op(FUTEX_WAIT_BITSET), 1, 0, 0, 0)),
        SyscallOutcome::err(Errno::Einval)
    );
    assert_eq!(
        h.call(|c| sys_futex(c, uaddr, i32_op(FUTEX_WAKE_BITSET), 1, 0, 0, 0)),
        SyscallOutcome::err(Errno::Einval)
    );

    // Negative `tv_sec` on absolute `FUTEX_WAIT_BITSET | FUTEX_CLOCK_REALTIME` is pre-epoch -> `ETIMEDOUT`.
    assert_eq!(
        h.mem.write_struct(ts_ptr, &Timespec { secs: -5, nsecs: 0 }),
        Ok(())
    );
    assert_eq!(
        h.call(|c| sys_futex(
            c,
            uaddr,
            i32_op(FUTEX_WAIT_BITSET | FUTEX_CLOCK_REALTIME),
            1,
            ts_ptr,
            0,
            -1
        )),
        SyscallOutcome::err(Errno::Etimedout)
    );

    // Future `CLOCK_REALTIME` absolute deadline expires once `FakeClock` advances past it.
    assert_eq!(
        h.mem
            .write_struct(ts_ptr, &Timespec { secs: 1_700_000_001, nsecs: 0 }),
        Ok(())
    );
    let clk = Arc::clone(&h.fake_clock);
    let out = h.run_fn_with_wakeup(
        |c| sys_futex(c, uaddr, i32_op(FUTEX_WAIT_BITSET | FUTEX_CLOCK_REALTIME), 1, ts_ptr, 0, 0b10),
        move |_k, _m| clk.advance(Duration::from_millis(1_100)),
    );
    assert_eq!(out, SyscallOutcome::err(Errno::Etimedout));
    assert!(h.kernel.futex_queues.is_empty());
}

#[test]
fn futex_requeue_cmp_requeue_and_signed_wake_op_cover_edge_cases() {
    let mut h = SyscallHarness::new();
    let u2 = h.alloc(64);
    let u3 = h.alloc(64);
    insert_test_proc_and_thread(&mut h.kernel, 1, 2, u2);
    insert_test_proc_and_thread(&mut h.kernel, 1, 3, u3);

    let uaddr1 = h.alloc(16);
    let uaddr2 = h.alloc(16);
    assert_eq!(h.mem.write_u32(uaddr1, 42), Ok(()));
    assert_eq!(h.mem.write_u32(uaddr2, 10), Ok(()));

    // Negative `val` or `val2` on requeue must return `EINVAL`.
    assert_eq!(
        h.call(|c| sys_futex(c, uaddr1, i32_op(FUTEX_REQUEUE), -1, 1, uaddr2, 0)),
        SyscallOutcome::err(Errno::Einval)
    );
    assert_eq!(
        h.call(|c| sys_futex(c, uaddr1, i32_op(FUTEX_CMP_REQUEUE), 1, u64::from(u32::MAX), uaddr2, 42)),
        SyscallOutcome::err(Errno::Einval)
    );

    // Block tid 2 and tid 3 via `sys_futex(FUTEX_WAIT)` on `uaddr1`.
    switch_to(&mut h, 1, 2);
    h.begin();
    assert_eq!(
        h.step_fn(|c| sys_futex(c, uaddr1, i32_op(FUTEX_WAIT), 42, 0, 0, 0)),
        SyscallOutcome::Block
    );
    switch_to(&mut h, 1, 3);
    h.begin();
    assert_eq!(
        h.step_fn(|c| sys_futex(c, uaddr1, i32_op(FUTEX_WAIT), 42, 0, 0, 0)),
        SyscallOutcome::Block
    );

    // `FUTEX_REQUEUE` returns ONLY woken count (`1`), while moving tid 3 onto `uaddr2`.
    switch_to(&mut h, 1, 1);
    assert_eq!(
        h.call(|c| sys_futex(c, uaddr1, i32_op(FUTEX_REQUEUE), 1, 1, uaddr2, 0)),
        SyscallOutcome::ok(1)
    );
    assert!(h.kernel.is_thread_runnable(2));
    assert_eq!(h.kernel.futex_queues.front_tid(FutexKey::private(1, uaddr2)), Some(3));

    // Spurious wakeup of requeued tid 3 while `*uaddr2` is still `10` must re-block on `uaddr2`
    // rather than comparing `10` against `uaddr1`'s old expected value `42`!
    let _ = h.kernel.wake_thread(3);
    switch_to(&mut h, 1, 3);
    assert_eq!(
        h.step_fn(|c| sys_futex(c, uaddr1, i32_op(FUTEX_WAIT), 42, 0, 0, 0)),
        SyscallOutcome::Block
    );
    assert_eq!(h.kernel.futex_queues.front_tid(FutexKey::private(1, uaddr2)), Some(3));

    // `FUTEX_WAKE_OP` with 12-bit signed `oparg = -1` (`0xfff`) and `cmparg = 10` (`FUTEX_OP_ADD` + `CMP_EQ`):
    // updates `*uaddr2` from `10 -> 9`, compares `old_s (10) == 10`, and wakes tid 3!
    switch_to(&mut h, 1, 1);
    let dec_op = i32_op((FUTEX_OP_ADD << 28) | (FUTEX_OP_CMP_EQ << 24) | (0xfff << 12) | 10);
    assert_eq!(
        h.call(|c| sys_futex(c, uaddr1, i32_op(FUTEX_WAKE_OP), 0, 1, uaddr2, dec_op)),
        SyscallOutcome::ok(1)
    );
    assert_eq!(h.mem.read_u32(uaddr2), Ok(9));
    assert!(h.kernel.is_thread_runnable(3));
    switch_to(&mut h, 1, 3);
    assert_eq!(
        h.step_fn(|c| sys_futex(c, uaddr1, i32_op(FUTEX_WAIT), 42, 0, 0, 0)),
        SyscallOutcome::ok(0)
    );

    // `FUTEX_WAKE_OP` shift validation + negative `cmparg`:
    switch_to(&mut h, 1, 1);
    let bad_shift = i32_op(((FUTEX_OP_OPARG_SHIFT | FUTEX_OP_OR) << 28) | (32 << 12));
    assert_eq!(
        h.call(|c| sys_futex(c, uaddr1, i32_op(FUTEX_WAKE_OP), 0, 1, uaddr2, bad_shift)),
        SyscallOutcome::err(Errno::Einval)
    );
    assert_eq!(h.mem.write_u32(uaddr2, u32::from_ne_bytes((-7_i32).to_ne_bytes())), Ok(()));
    // `FUTEX_OP_SET` with `1 << 3 = 8`, `FUTEX_OP_CMP_LT` against `-5` (`0xffb`): `-7 < -5` -> true.
    let shift_set = i32_op(
        ((FUTEX_OP_OPARG_SHIFT | FUTEX_OP_SET) << 28)
            | (FUTEX_OP_CMP_LT << 24)
            | (3 << 12)
            | 0xffb,
    );
    h.kernel.block_thread_futex(2, FutexKey::private(1, uaddr2), u32::MAX, None);
    assert_eq!(
        h.call(|c| sys_futex(c, uaddr1, i32_op(FUTEX_WAKE_OP), 0, 1, uaddr2, shift_set)),
        SyscallOutcome::ok(1)
    );
    assert_eq!(h.mem.read_u32(uaddr2), Ok(8));
    assert!(h.kernel.is_thread_runnable(2));
}

#[test]
fn indexed_futex_table_handles_hundreds_of_waiters_and_mid_queue_cancels_in_fifo_order() {
    let mut h = SyscallHarness::new();
    assert_eq!(h.grow_scratch(4), Ok(()));
    let key_a = FutexKey::private(1, h.alloc(16));
    let key_b = FutexKey::private(1, h.alloc(16));
    for tid in 10..210 {
        let kb = h.alloc(64);
        insert_test_proc_and_thread(&mut h.kernel, 1, tid, kb);
        let bitset = if tid % 2 == 0 { 0b01 } else { 0b10 };
        h.kernel.block_thread_futex(tid, key_a, bitset, None);
    }
    assert_eq!(h.kernel.futex_queues.key_waiter_count(key_a), 200);

    // Cancel every 5th waiter via `wake_thread` (`O(log Q)` indexed removal, no queue scan).
    for tid in (10..210).step_by(5) {
        assert!(h.kernel.wake_thread(tid));
    }
    assert_eq!(h.kernel.futex_queues.key_waiter_count(key_a), 160);

    // Wake first 3 odd-bitset (`0b10`) waiters: 11, 13, 17 (`15` was cancelled above).
    assert_eq!(h.kernel.futex_wake(key_a, 0b10, 3), 3);
    for woken in [11, 13, 17] {
        assert!(h.kernel.is_thread_runnable(woken));
    }

    // Requeue 50 remaining waiters to `key_b`, then drain both keys completely.
    assert_eq!(h.kernel.futex_requeue(key_a, key_b, 50), 50);
    assert_eq!(h.kernel.futex_queues.key_waiter_count(key_b), 50);
    assert_eq!(h.kernel.futex_wake(key_a, u32::MAX, u32::MAX), 107);
    assert_eq!(h.kernel.futex_wake(key_b, u32::MAX, u32::MAX), 50);
    assert!(h.kernel.futex_queues.is_empty());
}

#[test]
fn robust_list_and_sched_helpers_round_trip() {
    let mut h = SyscallHarness::new();
    let head_out = h.alloc(16);
    let len_out = h.alloc(16);
    let mask_out = h.alloc(16);
    let param_out = h.alloc(16);
    let rr_out = h.alloc(16);

    assert_eq!(h.call(|c| sys_set_robust_list(c, 0x4_0000, 16)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_set_robust_list(c, 0x4_0000, 24)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_get_robust_list(c, 0, head_out, len_out)), SyscallOutcome::ok(0));
    assert_eq!(h.mem.read_u64(head_out), Ok(0x4_0000));
    assert_eq!(h.mem.read_u64(len_out), Ok(24));

    assert_eq!(h.call(|c| sys_sched_getaffinity(c, 0, 8, mask_out)), SyscallOutcome::ok(8));
    assert_eq!(h.mem.read_u64(mask_out), Ok(1));
    assert_eq!(h.call(|c| sys_sched_getparam(c, 0, param_out)), SyscallOutcome::ok(0));
    assert_eq!(h.mem.read_i32(param_out), Ok(0));
    assert_eq!(h.call(|c| sys_sched_rr_get_interval(c, rr_out)), SyscallOutcome::ok(0));
    assert_eq!(h.mem.read_struct::<Timespec>(rr_out), Ok(Timespec { secs: 0, nsecs: 2_000_000 }));
    assert_eq!(h.call(sys_sched_yield), SyscallOutcome::Control(SyscallControl::Yield));
}

#[test]
fn sched_affinity_reports_configured_vcpus_and_validates_masks() {
    let mut h = SyscallHarness::new();
    let mask_out = h.alloc(32);

    h.kernel.vcpu_count = 4;
    assert_eq!(h.call(|c| sys_sched_getaffinity(c, 0, 128, mask_out)), SyscallOutcome::ok(8));
    assert_eq!(h.mem.read_u64(mask_out), Ok(0x0f));
    assert_eq!(h.call(|c| sys_sched_getaffinity(c, 1, 8, mask_out)), SyscallOutcome::ok(8));
    assert_eq!(h.call(|c| sys_sched_getaffinity(c, 0, 12, mask_out)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_sched_getaffinity(c, 0, 8, 0)), SyscallOutcome::err(Errno::Efault));
    assert_eq!(h.call(|c| sys_sched_getaffinity(c, -1, 8, mask_out)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_sched_getaffinity(c, 999, 8, mask_out)), SyscallOutcome::err(Errno::Esrch));

    h.kernel.vcpu_count = 64;
    assert_eq!(h.call(|c| sys_sched_getaffinity(c, 0, 8, mask_out)), SyscallOutcome::ok(8));
    assert_eq!(h.mem.read_u64(mask_out), Ok(u64::MAX));

    h.kernel.vcpu_count = 65;
    assert_eq!(h.call(|c| sys_sched_getaffinity(c, 0, 8, mask_out)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_sched_getaffinity(c, 0, 16, mask_out)), SyscallOutcome::ok(16));
    assert_eq!(h.mem.read_u64(mask_out), Ok(u64::MAX));
    assert_eq!(h.mem.read_u64(mask_out.saturating_add(8)), Ok(1));

    h.kernel.vcpu_count = 128;
    assert_eq!(h.call(|c| sys_sched_getaffinity(c, 0, 128, mask_out)), SyscallOutcome::ok(16));
    assert_eq!(h.mem.read_u64(mask_out), Ok(u64::MAX));
    assert_eq!(h.mem.read_u64(mask_out.saturating_add(8)), Ok(u64::MAX));

    h.kernel.vcpu_count = 4;
    assert_eq!(h.mem.write_u64(mask_out, 0b1000), Ok(()));
    assert_eq!(h.call(|c| sys_sched_setaffinity(c, 0, 8, mask_out)), SyscallOutcome::ok(0));
    assert_eq!(h.mem.write_u64(mask_out, 0b1_0000), Ok(()));
    assert_eq!(h.call(|c| sys_sched_setaffinity(c, 0, 8, mask_out)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.mem.write_u64(mask_out, 0), Ok(()));
    assert_eq!(h.call(|c| sys_sched_setaffinity(c, 0, 8, mask_out)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_sched_setaffinity(c, 0, 0, mask_out)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_sched_setaffinity(c, 0, 8, 0)), SyscallOutcome::err(Errno::Efault));
    assert_eq!(h.call(|c| sys_sched_setaffinity(c, 999, 8, mask_out)), SyscallOutcome::err(Errno::Esrch));
}

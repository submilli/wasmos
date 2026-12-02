//! Engine-free unit tests for futex, robust list, and CPU scheduler/affinity syscalls.

#![forbid(unsafe_code)]
#![allow(clippy::panic)]

use std::sync::Arc;
use std::time::Duration;

use super::*;
use crate::mem::{GuestMem, GuestMemExt};
use crate::state::tests::insert_test_proc_and_thread;
use crate::syscall::SyscallHarness;

fn i32_op(cmd: u32) -> i32 {
    i32::from_ne_bytes(cmd.to_ne_bytes())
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
            assert_eq!(k.futex_wake((1, uaddr), u32::MAX, 1), 1);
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
fn futex_cmp_requeue_and_wake_op_update_memory_and_waiters() {
    let mut h = SyscallHarness::new();
    insert_test_proc_and_thread(&mut h.kernel, 1, 2, 0x2_0000);
    insert_test_proc_and_thread(&mut h.kernel, 1, 3, 0x2_1000);

    let uaddr1 = h.alloc(16);
    let uaddr2 = h.alloc(16);
    assert_eq!(h.mem.write_u32(uaddr1, 42), Ok(()));
    assert_eq!(h.mem.write_u32(uaddr2, 5), Ok(()));
    h.kernel.block_thread_futex(2, (1, uaddr1), u32::MAX, None);
    h.kernel.block_thread_futex(3, (1, uaddr1), u32::MAX, None);

    assert_eq!(
        h.call(|c| sys_futex(c, uaddr1, i32_op(FUTEX_CMP_REQUEUE), 1, 1, uaddr2, 99)),
        SyscallOutcome::err(Errno::Eagain)
    );
    assert_eq!(
        h.call(|c| sys_futex(c, uaddr1, i32_op(FUTEX_CMP_REQUEUE), 1, 1, uaddr2, 42)),
        SyscallOutcome::ok(2)
    );
    assert!(h.kernel.is_thread_runnable(2));
    assert_eq!(h.kernel.futex_queues.front_tid((1, uaddr2)), Some(3));
    // `FUTEX_WAKE_OP`: add 1 to `*uaddr2` (`5 -> 6`), compare `old == 5` -> wakes tid 3.
    let op_enc = i32_op((1 << 28) | (1 << 12) | 5);
    assert_eq!(
        h.call(|c| sys_futex(c, uaddr1, i32_op(FUTEX_WAKE_OP), 0, 1, uaddr2, op_enc)),
        SyscallOutcome::ok(1)
    );
    assert_eq!(h.mem.read_u32(uaddr2), Ok(6));
    assert!(h.kernel.is_thread_runnable(3));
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

    // 4 vCPUs -> bits 0..3 set (0x0f) in 8 bytes.
    h.kernel.vcpu_count = 4;
    assert_eq!(h.call(|c| sys_sched_getaffinity(c, 0, 128, mask_out)), SyscallOutcome::ok(8));
    assert_eq!(h.mem.read_u64(mask_out), Ok(0x0f));
    assert_eq!(h.call(|c| sys_sched_getaffinity(c, 1, 8, mask_out)), SyscallOutcome::ok(8));
    assert_eq!(h.call(|c| sys_sched_getaffinity(c, 0, 12, mask_out)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_sched_getaffinity(c, 0, 8, 0)), SyscallOutcome::err(Errno::Efault));
    assert_eq!(h.call(|c| sys_sched_getaffinity(c, -1, 8, mask_out)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_sched_getaffinity(c, 999, 8, mask_out)), SyscallOutcome::err(Errno::Esrch));

    // 64 vCPUs -> full u64::MAX in 8 bytes.
    h.kernel.vcpu_count = 64;
    assert_eq!(h.call(|c| sys_sched_getaffinity(c, 0, 8, mask_out)), SyscallOutcome::ok(8));
    assert_eq!(h.mem.read_u64(mask_out), Ok(u64::MAX));

    // 65 vCPUs -> requires 16 bytes; 8 bytes returns EINVAL.
    h.kernel.vcpu_count = 65;
    assert_eq!(h.call(|c| sys_sched_getaffinity(c, 0, 8, mask_out)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_sched_getaffinity(c, 0, 16, mask_out)), SyscallOutcome::ok(16));
    assert_eq!(h.mem.read_u64(mask_out), Ok(u64::MAX));
    assert_eq!(h.mem.read_u64(mask_out.saturating_add(8)), Ok(1));

    // 128 vCPUs -> two full u64::MAX words.
    h.kernel.vcpu_count = 128;
    assert_eq!(h.call(|c| sys_sched_getaffinity(c, 0, 128, mask_out)), SyscallOutcome::ok(16));
    assert_eq!(h.mem.read_u64(mask_out), Ok(u64::MAX));
    assert_eq!(h.mem.read_u64(mask_out.saturating_add(8)), Ok(u64::MAX));

    // `sched_setaffinity`: validates online intersection, bounds, pid, and null pointer.
    h.kernel.vcpu_count = 4;
    assert_eq!(h.mem.write_u64(mask_out, 0b1000), Ok(())); // CPU 3 is online
    assert_eq!(h.call(|c| sys_sched_setaffinity(c, 0, 8, mask_out)), SyscallOutcome::ok(0));
    assert_eq!(h.mem.write_u64(mask_out, 0b1_0000), Ok(())); // only CPU 4 (offline)
    assert_eq!(h.call(|c| sys_sched_setaffinity(c, 0, 8, mask_out)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.mem.write_u64(mask_out, 0), Ok(()));
    assert_eq!(h.call(|c| sys_sched_setaffinity(c, 0, 8, mask_out)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_sched_setaffinity(c, 0, 0, mask_out)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_sched_setaffinity(c, 0, 8, 0)), SyscallOutcome::err(Errno::Efault));
    assert_eq!(h.call(|c| sys_sched_setaffinity(c, 999, 8, mask_out)), SyscallOutcome::err(Errno::Esrch));
}

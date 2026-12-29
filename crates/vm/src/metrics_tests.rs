//! Unit tests for per-OS scheduler and sampled kernel-lock metrics (`metrics.rs`).

#![allow(clippy::panic)]

use std::sync::{Arc, Barrier, Mutex};
use std::time::Duration;

use wasmos_kernel::fault::FaultLatch;
use wasmos_kernel::syscall::SyscallHarness;

use super::*;

#[test]
fn metrics_record_lock_hold_wait_switches_and_averages() {
    let m = SchedulerMetricsInner::default();
    let empty = m.snapshot(0, 0, 0, 0, 0);
    assert_eq!(empty.avg_kernel_lock_hold(), Duration::ZERO);
    assert_eq!(empty.avg_kernel_lock_wait(), Duration::ZERO);
    assert_eq!(empty.avg_contended_lock_wait(), Duration::ZERO);

    m.record_lock_acquire(0, false);
    m.record_lock_hold(1_000);
    m.record_lock_acquire(5_000, true);
    m.record_lock_hold(3_000);

    m.record_context_switch(None, 1, 1);
    m.record_context_switch(Some((1, 1)), 1, 1);
    m.record_context_switch(Some((1, 1)), 1, 2);
    m.record_context_switch(Some((1, 2)), 2, 3);

    {
        let _parked = ParkedVcpuGuard::enter(&m);
        assert_eq!(m.parked_vcpus(), 1);
    }
    assert_eq!(m.parked_vcpus(), 0);

    let snap = m.snapshot(2, 4, 1, 3, 2);
    assert_eq!(snap.kernel_lock_acquisitions, 2);
    assert_eq!(snap.kernel_lock_contentions, 1);
    assert_eq!(snap.kernel_lock_wait_total, Duration::from_nanos(5_000));
    assert_eq!(snap.kernel_lock_wait_max, Duration::from_nanos(5_000));
    assert_eq!(snap.kernel_lock_hold_total, Duration::from_nanos(4_000));
    assert_eq!(snap.kernel_lock_hold_max, Duration::from_nanos(3_000));
    assert_eq!(snap.avg_kernel_lock_hold(), Duration::from_nanos(2_000));
    assert_eq!(snap.avg_kernel_lock_wait(), Duration::from_nanos(2_500));
    assert_eq!(snap.avg_contended_lock_wait(), Duration::from_nanos(5_000));
    assert_eq!(snap.run_queue_len, 2);
    assert_eq!(snap.run_queue_max_len, 4);
    assert_eq!(snap.running_vms, 1);
    assert_eq!(snap.parked_vms, 3);
    assert_eq!(snap.context_switches, 4);
    assert_eq!(snap.thread_switches, 2);
    assert_eq!(snap.process_switches, 1);
    assert_eq!(snap.vcpu_parks, 1);
    assert_eq!(snap.parked_vcpus, 0);
    assert_eq!(snap.active_vcpus, 2);
}

#[test]
fn sampled_uncontended_locks_read_host_clock_far_less_than_once_per_acquire() {
    let mutex = Mutex::new(SyscallHarness::new().kernel);
    let metrics = SchedulerMetricsInner::default();
    let fault = FaultLatch::default();

    let mut prev_hold_total = Duration::ZERO;
    for i in 0..1_000_u64 {
        let guard = acquire_kernel_lock(&mutex, &metrics, &fault)
            .unwrap_or_else(|e| panic!("acquire {i}: {e}"));
        if i == 0 {
            // Ensure the initial sampled hold crosses at least one host timer tick.
            std::thread::sleep(Duration::from_micros(50));
        }
        drop(guard);
        let snap = metrics.snapshot(0, 0, 0, 0, 0);
        assert!(
            snap.kernel_lock_hold_total >= prev_hold_total,
            "kernel_lock_hold_total regressed: {:?} < {:?}",
            snap.kernel_lock_hold_total,
            prev_hold_total
        );
        prev_hold_total = snap.kernel_lock_hold_total;
    }

    let snap = metrics.snapshot(0, 0, 0, 0, 0);
    assert_eq!(snap.kernel_lock_acquisitions, 1_000);
    assert_eq!(snap.kernel_lock_contentions, 0);
    assert!(snap.kernel_lock_hold_total > Duration::ZERO);
    assert!(snap.kernel_lock_hold_max > Duration::ZERO);
    assert!(snap.avg_kernel_lock_hold() > Duration::ZERO);
    let clock_reads = metrics.lock_clock_reads();
    // 1 in 32 acquisitions is timed (2 reads each -> ~64 reads per 1,000 locks).
    assert!(
        clock_reads <= 128,
        "expected sampled uncontended locks to read host clock <= 128 times for 1000 locks, got {clock_reads}"
    );
}

#[test]
fn unsampled_hold_that_blocks_a_waiter_still_records_hold_max() {
    let mutex = Arc::new(Mutex::new(SyscallHarness::new().kernel));
    let metrics = Arc::new(SchedulerMetricsInner::default());
    let fault = Arc::new(FaultLatch::default());

    // Burn seq == 0 (always sampled) with a non-zero hold so seq == 1 is unsampled.
    {
        let _g = acquire_kernel_lock(&mutex, &metrics, &fault)
            .unwrap_or_else(|e| panic!("init acquire: {e}"));
        std::thread::sleep(Duration::from_micros(50));
    }

    let held = Arc::new(Barrier::new(2));
    let m2 = Arc::clone(&mutex);
    let met2 = Arc::clone(&metrics);
    let f2 = Arc::clone(&fault);
    let h2 = Arc::clone(&held);

    // Acquire seq == 1 (unsampled), let waiter block on it, and hold for 15 ms.
    let g = acquire_kernel_lock(&mutex, &metrics, &fault)
        .unwrap_or_else(|e| panic!("unsampled acquire: {e}"));
    let waiter = std::thread::spawn(move || {
        h2.wait();
        let _wg = acquire_kernel_lock(&m2, &met2, &f2)
            .unwrap_or_else(|e| panic!("waiter acquire: {e}"));
    });
    held.wait();
    std::thread::sleep(Duration::from_millis(15));
    drop(g);
    waiter.join().unwrap_or_else(|_| panic!("waiter panicked"));

    let snap = metrics.snapshot(0, 0, 0, 0, 0);
    assert_eq!(snap.kernel_lock_contentions, 1);
    assert!(
        snap.kernel_lock_hold_max >= Duration::from_millis(10),
        "expected unsampled contended hold to record hold_max >= 10ms, got {:?}",
        snap.kernel_lock_hold_max
    );
    assert!(
        snap.kernel_lock_wait_total >= Duration::from_millis(2),
        "expected measurable wait_total, got {:?}",
        snap.kernel_lock_wait_total
    );
}

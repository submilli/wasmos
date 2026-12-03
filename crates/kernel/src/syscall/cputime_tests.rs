//! Engine-free unit tests for M5-06 CPU time accounting:
//! per-thread and per-process CPU clocks, negative dynamic CPU clock IDs
//! (`clock_getcpuclockid` / `pthread_getcpuclockid`), `clock_getres`, `clock_nanosleep`
//! clock validation, `times(2)`, `getrusage(2)` (`RUSAGE_SELF`/`RUSAGE_CHILDREN`/`RUSAGE_THREAD`),
//! `wait4`/`waitid` child usage accumulation, `ru_maxrss` high-water tracking, and
//! `/proc/<pid>/stat` tick reporting (`docs/arch-plan.md` M5-06).

#![allow(clippy::panic)]

use std::time::Duration;

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    CLOCK_MONOTONIC, CLOCK_PROCESS_CPUTIME_ID, CLOCK_REALTIME, CLOCK_TAI, CLOCK_THREAD_CPUTIME_ID,
    CPUCLOCK_PROF, CPUCLOCK_SCHED, CPUCLOCK_VIRT, MAP_ANONYMOUS, MAP_PRIVATE, P_PID, PROT_READ,
    PROT_WRITE, RUSAGE_CHILDREN, RUSAGE_SELF, RUSAGE_THREAD, WEXITED, WNOWAIT,
};
use wasmos_abi::signal::{SA_NOCLDWAIT, SIGCHLD};
use wasmos_abi::syscalls::nr;
use wasmos_abi::wire::{KSigAction, RUsage, Timespec, Timeval, Tms};

use crate::cputime::{
    exit_usage_for_proc, make_process_cpu_clock_id, make_thread_cpu_clock_id,
};
use crate::mem::GuestMemExt;
use crate::mm::{MmapBackingReq, MmapRequest};
use crate::state::tests::insert_test_proc_and_thread;
use crate::syscall::{SyscallHarness, SyscallOutcome};

fn u64_i32(v: i32) -> u64 {
    u64::from_ne_bytes(i64::from(v).to_ne_bytes())
}

fn read_ts_ns(h: &SyscallHarness, ptr: u64) -> u64 {
    let ts = h
        .mem
        .read_struct::<Timespec>(ptr)
        .unwrap_or_else(|e| panic!("read Timespec failed: {e:?}"));
    u64::try_from(ts.secs.max(0))
        .unwrap_or(0)
        .saturating_mul(1_000_000_000)
        .saturating_add(u64::try_from(ts.nsecs.max(0)).unwrap_or(0))
}

#[test]
fn cpu_clocks_advance_only_while_running_and_split_user_and_sys() {
    let mut h = SyscallHarness::new();
    let ts_ptr = h.alloc(16);
    let tms_ptr = h.alloc(32);
    let ru_ptr = h.alloc(144);
    let sleep_req = h.alloc(16);

    // 100 ms passes while thread 1 is NOT in an active vCPU slice: CPU clocks stay at 0.
    h.fake_clock.advance(Duration::from_millis(100));
    assert_eq!(
        h.step_nr(nr::CLOCK_GETTIME, &[u64_i32(CLOCK_THREAD_CPUTIME_ID), ts_ptr]),
        SyscallOutcome::ok(0)
    );
    assert_eq!(read_ts_ns(&h, ts_ptr), 0);
    assert_eq!(
        h.step_nr(nr::CLOCK_GETTIME, &[u64_i32(CLOCK_PROCESS_CPUTIME_ID), ts_ptr]),
        SyscallOutcome::ok(0)
    );
    assert_eq!(read_ts_ns(&h, ts_ptr), 0);
    assert_eq!(h.step_nr(nr::TIMES, &[tms_ptr]), SyscallOutcome::ok(100_010));
    assert_eq!(h.mem.read_struct::<Tms>(tms_ptr), Ok(Tms::default()));

    // Enter active slice, run 35 ms of user time -> live mid-slice read sees 35 ms.
    h.kernel.begin_thread_cpu_slice(1);
    h.fake_clock.advance(Duration::from_millis(35));
    assert_eq!(
        h.step_nr(nr::CLOCK_GETTIME, &[u64_i32(CLOCK_THREAD_CPUTIME_ID), ts_ptr]),
        SyscallOutcome::ok(0)
    );
    assert_eq!(read_ts_ns(&h, ts_ptr), 35_000_000);

    // Account 12 ms of syscall (sys) time explicitly.
    assert!(h.kernel.enter_syscall_cpu_if_active(1));
    h.fake_clock.advance(Duration::from_millis(12));
    h.kernel.leave_syscall_cpu(1, false);
    // Run another 15 ms user time, then end slice.
    h.fake_clock.advance(Duration::from_millis(15));
    h.kernel.end_thread_cpu_slice(1);

    // Advance 500 ms while not running (blocked/queued/stopped): CPU times must stay frozen.
    h.fake_clock.advance(Duration::from_millis(500));

    assert_eq!(
        h.step_nr(nr::CLOCK_GETTIME, &[u64_i32(CLOCK_THREAD_CPUTIME_ID), ts_ptr]),
        SyscallOutcome::ok(0)
    );
    assert_eq!(read_ts_ns(&h, ts_ptr), 62_000_000);
    assert_eq!(
        h.step_nr(nr::CLOCK_GETTIME, &[u64_i32(CLOCK_PROCESS_CPUTIME_ID), ts_ptr]),
        SyscallOutcome::ok(0)
    );
    assert_eq!(read_ts_ns(&h, ts_ptr), 62_000_000);

    assert_eq!(
        h.step_nr(nr::GETRUSAGE, &[u64_i32(RUSAGE_THREAD), ru_ptr]),
        SyscallOutcome::ok(0)
    );
    let ru = h
        .mem
        .read_struct::<RUsage>(ru_ptr)
        .unwrap_or_else(|e| panic!("read RUsage failed: {e:?}"));
    assert_eq!(ru.utime, Timeval { secs: 0, usecs: 50_000 });
    assert_eq!(ru.stime, Timeval { secs: 0, usecs: 12_000 });
    assert!(ru.maxrss > 0);

    // `times(2)` reports 50 ms user = 5 ticks, 12 ms sys = 1 tick.
    assert_eq!(h.step_nr(nr::TIMES, &[tms_ptr]), SyscallOutcome::ok(100_066));
    assert_eq!(
        h.mem.read_struct::<Tms>(tms_ptr),
        Ok(Tms {
            utime: 5,
            stime: 1,
            cutime: 0,
            cstime: 0,
        })
    );

    // Blocking syscall (`nanosleep`) automatically pauses CPU accounting on `SyscallOutcome::Block`.
    assert_eq!(
        h.mem
            .write_struct(sleep_req, &Timespec { secs: 0, nsecs: 80_000_000 }),
        Ok(())
    );
    h.kernel.begin_thread_cpu_slice(1);
    h.fake_clock.advance(Duration::from_millis(3));
    h.begin();
    assert_eq!(h.step_nr(nr::NANOSLEEP, &[sleep_req, 0]), SyscallOutcome::Block);
    assert!(h.kernel.threads.get(&1).is_some_and(|t| t.cpu.slice_start.is_none()));
    h.fake_clock.advance(Duration::from_millis(80));
    assert_eq!(h.step_nr(nr::NANOSLEEP, &[sleep_req, 0]), SyscallOutcome::ok(0));
    // Only the 3 ms before blocking were added, NOT the 80 ms spent sleeping.
    assert_eq!(
        h.step_nr(nr::CLOCK_GETTIME, &[u64_i32(CLOCK_THREAD_CPUTIME_ID), ts_ptr]),
        SyscallOutcome::ok(0)
    );
    assert_eq!(read_ts_ns(&h, ts_ptr), 65_000_000);
}

#[test]
fn multi_thread_process_clock_sums_live_and_exited_threads_and_validates_dynamic_ids() {
    let mut h = SyscallHarness::new();
    let ts_ptr = h.alloc(16);
    let res_ptr = h.alloc(16);
    let ru_ptr = h.alloc(144);

    // Add sibling thread tid=2 in PID 1, and separate process PID 2 (tid=20).
    insert_test_proc_and_thread(&mut h.kernel, 1, 2, 0x3_0000);
    insert_test_proc_and_thread(&mut h.kernel, 2, 20, 0x3_0000);

    // Thread 1 runs 25 ms user + 5 ms sys.
    h.kernel.begin_thread_cpu_slice(1);
    h.fake_clock.advance(Duration::from_millis(25));
    assert!(h.kernel.enter_syscall_cpu_if_active(1));
    h.fake_clock.advance(Duration::from_millis(5));
    h.kernel.end_thread_cpu_slice(1);

    // Sibling thread 2 runs 40 ms user + 10 ms sys.
    h.kernel.begin_thread_cpu_slice(2);
    h.fake_clock.advance(Duration::from_millis(40));
    assert!(h.kernel.enter_syscall_cpu_if_active(2));
    h.fake_clock.advance(Duration::from_millis(10));
    h.kernel.end_thread_cpu_slice(2);

    // Other process PID 2 runs 70 ms user.
    h.kernel.begin_thread_cpu_slice(20);
    h.fake_clock.advance(Duration::from_millis(70));
    h.kernel.end_thread_cpu_slice(20);

    // Dynamic per-thread clocks from tid 1 querying sibling tid 2 (`SCHED`, `PROF`, `VIRT`).
    let t2_sched = make_thread_cpu_clock_id(2, CPUCLOCK_SCHED);
    let t2_prof = make_thread_cpu_clock_id(2, CPUCLOCK_PROF);
    let t2_virt = make_thread_cpu_clock_id(2, CPUCLOCK_VIRT);
    assert_eq!(h.step_nr(nr::CLOCK_GETTIME, &[u64_i32(t2_sched), ts_ptr]), SyscallOutcome::ok(0));
    assert_eq!(read_ts_ns(&h, ts_ptr), 50_000_000);
    assert_eq!(h.step_nr(nr::CLOCK_GETTIME, &[u64_i32(t2_prof), ts_ptr]), SyscallOutcome::ok(0));
    assert_eq!(read_ts_ns(&h, ts_ptr), 50_000_000);
    assert_eq!(h.step_nr(nr::CLOCK_GETTIME, &[u64_i32(t2_virt), ts_ptr]), SyscallOutcome::ok(0));
    assert_eq!(read_ts_ns(&h, ts_ptr), 40_000_000);

    // Dynamic per-process clock querying self (pid=0) and another live process (pid=2).
    let self_proc = make_process_cpu_clock_id(0, CPUCLOCK_SCHED);
    let p2_proc = make_process_cpu_clock_id(2, CPUCLOCK_SCHED);
    assert_eq!(h.step_nr(nr::CLOCK_GETTIME, &[u64_i32(self_proc), ts_ptr]), SyscallOutcome::ok(0));
    assert_eq!(read_ts_ns(&h, ts_ptr), 80_000_000);
    assert_eq!(h.step_nr(nr::CLOCK_GETTIME, &[u64_i32(p2_proc), ts_ptr]), SyscallOutcome::ok(0));
    assert_eq!(read_ts_ns(&h, ts_ptr), 70_000_000);

    // Cross-process thread clock ID (tid 20 belongs to pid 2) is rejected with EINVAL.
    let cross_tid = make_thread_cpu_clock_id(20, CPUCLOCK_SCHED);
    assert_eq!(
        h.step_nr(nr::CLOCK_GETTIME, &[u64_i32(cross_tid), ts_ptr]),
        SyscallOutcome::err(Errno::Einval)
    );
    assert_eq!(
        h.step_nr(nr::CLOCK_GETRES, &[u64_i32(cross_tid), 0]),
        SyscallOutcome::err(Errno::Einval)
    );

    // Sibling thread 2 exits: its clock ID becomes invalid, while PID 1's process clock retains 80 ms.
    let _ = h.kernel.mark_thread_dead(2);
    if let Some(p) = h.kernel.processes.get_mut(&1) {
        p.threads.retain(|&t| t != 2);
    }
    assert_eq!(
        h.step_nr(nr::CLOCK_GETTIME, &[u64_i32(t2_sched), ts_ptr]),
        SyscallOutcome::err(Errno::Einval)
    );
    assert_eq!(
        h.step_nr(nr::CLOCK_GETRES, &[u64_i32(t2_sched), 0]),
        SyscallOutcome::err(Errno::Einval)
    );
    assert_eq!(
        h.step_nr(nr::CLOCK_GETTIME, &[u64_i32(CLOCK_PROCESS_CPUTIME_ID), ts_ptr]),
        SyscallOutcome::ok(0)
    );
    assert_eq!(read_ts_ns(&h, ts_ptr), 80_000_000);

    // `RUSAGE_SELF` (80 ms) vs `RUSAGE_THREAD` (tid 1 only: 30 ms).
    assert_eq!(h.step_nr(nr::GETRUSAGE, &[u64_i32(RUSAGE_SELF), ru_ptr]), SyscallOutcome::ok(0));
    let ru_self = h.mem.read_struct::<RUsage>(ru_ptr).unwrap_or_default();
    assert_eq!(
        (ru_self.utime, ru_self.stime),
        (Timeval { secs: 0, usecs: 65_000 }, Timeval { secs: 0, usecs: 15_000 })
    );
    assert_eq!(h.step_nr(nr::GETRUSAGE, &[u64_i32(RUSAGE_THREAD), ru_ptr]), SyscallOutcome::ok(0));
    let ru_thr = h.mem.read_struct::<RUsage>(ru_ptr).unwrap_or_default();
    assert_eq!(
        (ru_thr.utime, ru_thr.stime),
        (Timeval { secs: 0, usecs: 25_000 }, Timeval { secs: 0, usecs: 5_000 })
    );

    // Clock validation: `clock_getres`, `clock_gettime`, `clock_nanosleep`, `getrusage`.
    assert_eq!(h.step_nr(nr::CLOCK_GETRES, &[u64_i32(CLOCK_TAI), res_ptr]), SyscallOutcome::ok(0));
    assert_eq!(h.step_nr(nr::CLOCK_GETRES, &[u64_i32(p2_proc), 0]), SyscallOutcome::ok(0));
    assert_eq!(
        h.step_nr(nr::CLOCK_GETRES, &[u64_i32(make_process_cpu_clock_id(999, CPUCLOCK_SCHED)), 0]),
        SyscallOutcome::err(Errno::Einval)
    );
    assert_eq!(h.step_nr(nr::CLOCK_GETTIME, &[u64_i32(-1), ts_ptr]), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.step_nr(nr::CLOCK_GETTIME, &[10, ts_ptr]), SyscallOutcome::err(Errno::Einval));
    assert_eq!(
        h.step_nr(nr::CLOCK_NANOSLEEP, &[u64_i32(CLOCK_THREAD_CPUTIME_ID), 0, ts_ptr, 0]),
        SyscallOutcome::err(Errno::Einval)
    );
    assert_eq!(
        h.step_nr(nr::CLOCK_NANOSLEEP, &[u64_i32(CLOCK_PROCESS_CPUTIME_ID), 0, ts_ptr, 0]),
        SyscallOutcome::err(Errno::Eopnotsupp)
    );
    assert_eq!(
        h.step_nr(nr::CLOCK_NANOSLEEP, &[u64_i32(p2_proc), 0, ts_ptr, 0]),
        SyscallOutcome::err(Errno::Eopnotsupp)
    );
    assert_eq!(
        h.step_nr(nr::CLOCK_NANOSLEEP, &[u64_i32(CLOCK_MONOTONIC), 0x80, ts_ptr, 0]),
        SyscallOutcome::err(Errno::Einval)
    );
    assert_eq!(
        h.step_nr(nr::CLOCK_GETTIME, &[u64_i32(CLOCK_REALTIME), 0]),
        SyscallOutcome::err(Errno::Efault)
    );
    assert_eq!(h.step_nr(nr::GETRUSAGE, &[2, ru_ptr]), SyscallOutcome::err(Errno::Einval));
    assert_eq!(
        h.step_nr(nr::GETRUSAGE, &[u64_i32(RUSAGE_SELF), 0]),
        SyscallOutcome::err(Errno::Efault)
    );
}

#[test]
fn wait4_waitid_children_rusage_peak_rss_and_proc_stat_accumulate_transitively() {
    let mut h = SyscallHarness::new();
    let ru_ptr = h.alloc(144);
    let tms_ptr = h.alloc(32);
    let info_ptr = h.alloc(128);
    let status_ptr = h.alloc(8);

    // Parent PID 1 runs 10 ms user.
    h.kernel.begin_thread_cpu_slice(1);
    h.fake_clock.advance(Duration::from_millis(10));
    h.kernel.end_thread_cpu_slice(1);

    // Child PID 2 (ppid=1) and Grandchild PID 3 (ppid=2).
    insert_test_proc_and_thread(&mut h.kernel, 2, 2, 0x3_0000);
    insert_test_proc_and_thread(&mut h.kernel, 3, 3, 0x3_0000);
    if let Some(p) = h.kernel.processes.get_mut(&2) {
        p.ppid = 1;
    }
    if let Some(p) = h.kernel.processes.get_mut(&3) {
        p.ppid = 2;
    }

    // Grandchild runs 30 ms user + 10 ms sys, commits 512 KiB via mmap, then unmaps it:
    // `peak_committed_bytes` must still remember the peak!
    h.kernel.begin_thread_cpu_slice(3);
    h.fake_clock.advance(Duration::from_millis(30));
    assert!(h.kernel.enter_syscall_cpu_if_active(3));
    h.fake_clock.advance(Duration::from_millis(10));
    h.kernel.end_thread_cpu_slice(3);
    let gc_peak = {
        let p3 = h
            .kernel
            .processes
            .get_mut(&3)
            .unwrap_or_else(|| panic!("missing pid 3"));
        let addr = p3
            .mm
            .mmap(MmapRequest {
                addr: 0,
                len: 512 * 1024,
                prot: PROT_READ | PROT_WRITE,
                flags: MAP_PRIVATE | MAP_ANONYMOUS,
                backing: MmapBackingReq::Anonymous,
            })
            .unwrap_or_else(|e| panic!("gc mmap failed: {e:?}"));
        let peak_before_unmap = p3.mm.peak_committed_bytes();
        let _ = p3.mm.munmap(addr, 512 * 1024);
        assert_eq!(p3.mm.peak_committed_bytes(), peak_before_unmap);
        peak_before_unmap
    };

    // Grandchild exits and is reaped by PID 2.
    let gc_entry = h
        .kernel
        .processes
        .remove(&3)
        .unwrap_or_else(|| panic!("missing pid 3"));
    let gc_usage = exit_usage_for_proc(&gc_entry);
    let _ = h.kernel.mark_thread_dead(3);
    h.kernel
        .record_child_exit_with_usage(3, 2, 3, 0, gc_usage, false);
    h.pid = 2;
    h.tid = 2;
    assert_eq!(
        h.step_nr(nr::WAIT4, &[u64_i32(3), status_ptr, 0, ru_ptr]),
        SyscallOutcome::ok(3)
    );
    let gc_ru = h.mem.read_struct::<RUsage>(ru_ptr).unwrap_or_default();
    assert_eq!(gc_ru.utime, Timeval { secs: 0, usecs: 30_000 });
    assert_eq!(gc_ru.stime, Timeval { secs: 0, usecs: 10_000 });
    assert_eq!(gc_ru.maxrss, i64::try_from(gc_peak >> 10).unwrap_or(0));

    // Child PID 2 runs 20 ms user + 10 ms sys, then exits -> total usage = 50 ms user, 20 ms sys.
    h.kernel.begin_thread_cpu_slice(2);
    h.fake_clock.advance(Duration::from_millis(20));
    assert!(h.kernel.enter_syscall_cpu_if_active(2));
    h.fake_clock.advance(Duration::from_millis(10));
    h.kernel.end_thread_cpu_slice(2);
    let c2_entry = h
        .kernel
        .processes
        .remove(&2)
        .unwrap_or_else(|| panic!("missing pid 2"));
    let c2_usage = exit_usage_for_proc(&c2_entry);
    let _ = h.kernel.mark_thread_dead(2);
    h.kernel
        .record_child_exit_with_usage(2, 1, 2, 0, c2_usage, false);

    // Back to parent PID 1: before reaping, `RUSAGE_CHILDREN` is still zero.
    h.pid = 1;
    h.tid = 1;
    assert_eq!(
        h.step_nr(nr::GETRUSAGE, &[u64_i32(RUSAGE_CHILDREN), ru_ptr]),
        SyscallOutcome::ok(0)
    );
    assert_eq!(h.mem.read_struct::<RUsage>(ru_ptr), Ok(RUsage::default()));

    // `waitid(WNOWAIT)` reports child's `rusage` without accumulating into `RUSAGE_CHILDREN`.
    assert_eq!(
        h.step_nr(
            nr::WAITID,
            &[u64_i32(P_PID), 2, info_ptr, u64_i32(WEXITED | WNOWAIT), ru_ptr],
        ),
        SyscallOutcome::ok(0)
    );
    let peek_ru = h.mem.read_struct::<RUsage>(ru_ptr).unwrap_or_default();
    assert_eq!(peek_ru.utime, Timeval { secs: 0, usecs: 50_000 });
    assert_eq!(peek_ru.stime, Timeval { secs: 0, usecs: 20_000 });
    assert_eq!(
        h.step_nr(nr::GETRUSAGE, &[u64_i32(RUSAGE_CHILDREN), ru_ptr]),
        SyscallOutcome::ok(0)
    );
    assert_eq!(h.mem.read_struct::<RUsage>(ru_ptr), Ok(RUsage::default()));

    // Real `waitid` reap accumulates into parent's `RUSAGE_CHILDREN` and `tms_cutime`/`tms_cstime`.
    assert_eq!(
        h.step_nr(nr::WAITID, &[u64_i32(P_PID), 2, info_ptr, u64_i32(WEXITED), ru_ptr]),
        SyscallOutcome::ok(0)
    );
    assert_eq!(
        h.step_nr(nr::GETRUSAGE, &[u64_i32(RUSAGE_CHILDREN), ru_ptr]),
        SyscallOutcome::ok(0)
    );
    let ch_ru = h.mem.read_struct::<RUsage>(ru_ptr).unwrap_or_default();
    assert_eq!(ch_ru.utime, Timeval { secs: 0, usecs: 50_000 });
    assert_eq!(ch_ru.stime, Timeval { secs: 0, usecs: 20_000 });
    assert_eq!(ch_ru.maxrss, i64::try_from(gc_peak >> 10).unwrap_or(0));

    assert_eq!(h.step_nr(nr::TIMES, &[tms_ptr]), SyscallOutcome::ok(100_008));
    assert_eq!(
        h.mem.read_struct::<Tms>(tms_ptr),
        Ok(Tms {
            utime: 1,
            stime: 0,
            cutime: 5,
            cstime: 2,
        })
    );

    // `/proc/1/stat` fields 14..=17 (0-indexed 13..=16) report real `utime stime cutime cstime`.
    let view = h.kernel.build_proc_view();
    let stat_bytes = h
        .kernel
        .vfs
        .read_all("/proc/1/stat", &view)
        .unwrap_or_else(|e| panic!("/proc/1/stat failed: {e:?}"));
    let stat_str = String::from_utf8_lossy(&stat_bytes);
    let fields: Vec<&str> = stat_str.split_whitespace().collect();
    assert_eq!(fields.get(13..17), Some(["1", "0", "5", "2"].as_slice()));

    // Auto-reaped child (`SA_NOCLDWAIT`) is NOT waited for, so `RUSAGE_CHILDREN` is unchanged.
    assert_eq!(
        h.kernel.set_sigaction(
            1,
            SIGCHLD,
            KSigAction { handler: 0, flags: SA_NOCLDWAIT, restorer: 0, mask: 0 },
        ),
        Ok(())
    );
    h.kernel.record_child_exit_with_usage(
        4,
        1,
        4,
        0,
        crate::cputime::ChildExitUsage {
            cpu_user_ns: 90_000_000,
            cpu_sys_ns: 10_000_000,
            max_rss_bytes: 10 << 20,
        },
        false,
    );
    assert!(!h.kernel.zombies.contains_key(&4));
    assert_eq!(
        h.step_nr(nr::GETRUSAGE, &[u64_i32(RUSAGE_CHILDREN), ru_ptr]),
        SyscallOutcome::ok(0)
    );
    assert_eq!(h.mem.read_struct::<RUsage>(ru_ptr), Ok(ch_ru));
}

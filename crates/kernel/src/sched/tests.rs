//! Unit tests for `ThreadState`, `ProcRunState`, per-object `WaitQueue` isolation, and every
//! wait/wake ordering of `docs/arch.md` §4.3 (`M2-01`).

use std::sync::Arc;
use std::time::Duration;

use wasmos_abi::Errno;
use wasmos_abi::linux::{AF_UNIX, F_WRLCK, O_NONBLOCK, POLLIN, POLLOUT, SOCK_STREAM};

use super::{ProcRunState, ThreadState};
use crate::clock::Clock;
use crate::event::WaitQueue;
use crate::mem::GuestMem;
use crate::signal::{SIGCONT, SIGKILL, SIGSTOP};
use crate::state::tests::{insert_test_proc_and_thread, test_kernel_state};
use crate::state::ZombieChild;
use crate::syscall::io::{sys_pipe2, sys_read, sys_write};
use crate::syscall::net::{sys_recvfrom, sys_sendto, sys_socketpair};
use crate::syscall::process::sys_wait4;
use crate::syscall::seam::{SyscallCtx, SyscallOutcome, begin_syscall, run_handler_step};
use crate::syscall::SyscallHarness;

fn step_as(
    h: &mut SyscallHarness,
    pid: i32,
    tid: i32,
    f: impl FnOnce(&mut SyscallCtx<'_>) -> SyscallOutcome,
) -> SyscallOutcome {
    begin_syscall(&mut h.kernel, tid);
    let mut ctx = SyscallCtx::new(&mut h.kernel, pid, tid, SyscallHarness::DEFAULT_SP, &mut h.mem);
    run_handler_step(&mut ctx, f)
}

fn share_fd(h: &mut SyscallHarness, dst_pid: i32, fd: i32) {
    let entry = h
        .kernel
        .processes
        .get(&1)
        .and_then(|p| p.fds.get(&fd))
        .copied();
    if let Some(e) = entry {
        assert_eq!(h.kernel.retain_ofd(e.ofd_id), Ok(()));
        if let Some(p) = h.kernel.processes.get_mut(&dst_pid) {
            p.fds.insert(fd, e);
        }
    }
}

#[test]
fn ordering_1_wake_before_wait_returns_immediately_without_blocking() {
    let mut h = SyscallHarness::new();
    let pair = h.alloc(16);
    assert_eq!(h.call(|c| sys_pipe2(c, pair, 0)), SyscallOutcome::ok(0));
    let rfd = h.mem.read_i32(pair).unwrap_or(-1);
    let wfd = h.mem.read_i32(pair.saturating_add(4)).unwrap_or(-1);
    let wbuf = h.alloc(8);
    let rbuf = h.alloc(8);
    assert_eq!(h.mem.write_bytes(wbuf, b"ok"), Ok(()));

    if let Some(t) = h.kernel.threads.get_mut(&1) {
        t.state = ThreadState::Running;
    }

    // Wake happens BEFORE the reader enters `sys_read`.
    assert_eq!(h.call(|c| sys_write(c, wfd, wbuf, 2)), SyscallOutcome::ok(2));
    let out = step_as(&mut h, 1, 1, |c| sys_read(c, rfd, rbuf, 2));
    assert_eq!(out, SyscallOutcome::ok(2));
    assert_eq!(h.mem.read_bytes(rbuf, 2), Ok(b"ok".to_vec()));
    assert_eq!(
        h.kernel.threads.get(&1).map(|t| (t.state, t.wait_queues.is_empty())),
        Some((ThreadState::Running, true))
    );
}

#[test]
fn ordering_2_wait_parks_vm_then_wake_transitions_blocked_to_runnable_and_queued() {
    let mut k = test_kernel_state();
    insert_test_proc_and_thread(&mut k, 1, 1, 0x1_0000);
    k.enqueue_runnable(1);
    let wq = WaitQueue::new();

    assert_eq!(k.pop_next_runnable_step(), Some((1, 1)));
    assert_eq!(
        k.processes.get(&1).map(|p| p.run_state),
        Some(ProcRunState::Running { woken_while_running: false })
    );

    // Syscall blocks `tid = 1` under the kernel lock, then the vCPU parks the VM.
    k.block_thread(1, &[(wq.clone(), POLLIN)], None);
    assert_eq!(k.threads.get(&1).map(|t| t.state), Some(ThreadState::Blocked));
    assert_eq!(wq.waiter_count(), 1);

    k.finish_process_step(1, 1);
    assert_eq!(k.processes.get(&1).map(|p| p.run_state), Some(ProcRunState::Parked));
    assert_eq!(k.pop_next_runnable_step(), None);

    // Producer notifies `wq`: `tid = 1` becomes `Runnable` and `pid = 1` becomes `Queued`.
    assert_eq!(k.notify_wq(&wq, POLLIN), 1);
    assert_eq!(wq.waiter_count(), 0);
    assert_eq!(k.threads.get(&1).map(|t| t.state), Some(ThreadState::Runnable));
    assert_eq!(k.processes.get(&1).map(|p| p.run_state), Some(ProcRunState::Queued));
    assert_eq!(k.pop_next_runnable_step(), Some((1, 1)));
    assert_eq!(k.threads.get(&1).map(|t| t.state), Some(ThreadState::Running));
}

#[test]
fn ordering_3_wake_between_handler_unlock_and_fiber_suspend_sets_woken_while_running() {
    let mut k = test_kernel_state();
    insert_test_proc_and_thread(&mut k, 1, 1, 0x1_0000);
    k.enqueue_runnable(1);
    let wq = WaitQueue::new();

    assert_eq!(k.pop_next_runnable_step(), Some((1, 1)));

    // 1. Syscall handler marks `tid = 1` `Blocked` and releases the kernel lock while the vCPU
    //    still holds `ProcessVm` (`ProcRunState::Running { woken_while_running: false }`).
    k.block_thread(1, &[(wq.clone(), POLLIN)], None);
    assert_eq!(k.threads.get(&1).map(|t| t.state), Some(ThreadState::Blocked));

    // 2. Wake arrives BEFORE `finish_process_step` runs (`docs/arch.md` §4.3 step 3).
    assert_eq!(k.notify_wq(&wq, POLLIN), 1);
    assert_eq!(k.threads.get(&1).map(|t| t.state), Some(ThreadState::Runnable));
    assert_eq!(
        k.processes.get(&1).map(|p| p.run_state),
        Some(ProcRunState::Running {
            woken_while_running: true
        })
    );
    assert!(
        !k.proc_run_queue.contains(&1),
        "running ProcessVm must not be pushed onto proc_run_queue before checkin"
    );

    // 3. vCPU finishes fiber suspension, checks in `ProcessVm`, and calls `finish_process_step`:
    //    `pid = 1` transitions directly from `Running { woken_while_running: true }` to `Queued`
    //    without parking or losing the wakeup.
    k.finish_process_step(1, 1);
    assert_eq!(k.threads.get(&1).map(|t| t.state), Some(ThreadState::Runnable));
    assert_eq!(
        k.processes.get(&1).map(|p| p.run_state),
        Some(ProcRunState::Queued)
    );
    assert_eq!(k.pop_next_runnable_step(), Some((1, 1)));
}

#[test]
fn ordering_4_two_phase_prepare_wake_while_thread_running_aborts_commit() {
    let mut h = SyscallHarness::new();
    let wq = WaitQueue::new();
    let dl = h
        .fake_clock
        .now_instant()
        .checked_add(Duration::from_millis(50))
        .unwrap_or_else(|| h.fake_clock.now_instant());

    if let Some(t) = h.kernel.threads.get_mut(&1) {
        t.state = ThreadState::Running;
    }

    // Phase 1: register on `wq` + `dl` while still `ThreadState::Running`.
    h.kernel.prepare_thread_wait(1, &[(wq.clone(), POLLIN)], Some(dl));
    assert_eq!(
        h.kernel.threads.get(&1).map(|t| t.state),
        Some(ThreadState::Running)
    );
    assert_eq!(wq.waiter_count(), 1);
    assert_eq!(h.kernel.earliest_deadline(), Some(dl));

    // Wake arrives BEFORE `commit_thread_wait`: sets `woken_while_running = true` on both thread
    // and process and cleans up wait registrations.
    assert_eq!(h.kernel.notify_wq(&wq, POLLIN), 1);
    assert_eq!(
        h.kernel
            .threads
            .get(&1)
            .map(|t| (t.state, t.woken_while_running)),
        Some((ThreadState::Running, true))
    );
    assert_eq!(
        h.kernel.processes.get(&1).map(|p| p.run_state),
        Some(ProcRunState::Running {
            woken_while_running: true
        })
    );
    assert_eq!(wq.waiter_count(), 0);
    assert_eq!(h.kernel.earliest_deadline(), None);

    // Phase 2: `commit_thread_wait` consumes `woken_while_running` and refuses to block!
    assert!(!h.kernel.commit_thread_wait(1));
    assert_eq!(
        h.kernel
            .threads
            .get(&1)
            .map(|t| (t.state, t.woken_while_running)),
        Some((ThreadState::Running, false))
    );

    // Contrast: without an intervening wake, `commit_thread_wait` succeeds and transitions to `Blocked`.
    h.kernel.prepare_thread_wait(1, &[(wq.clone(), POLLIN)], None);
    assert!(h.kernel.commit_thread_wait(1));
    assert_eq!(
        h.kernel.threads.get(&1).map(|t| t.state),
        Some(ThreadState::Blocked)
    );
}

#[test]
fn ordering_5_multi_wq_deadline_futex_and_dead_cleanup_leave_no_stale_waiters() {
    let mut h = SyscallHarness::new();
    insert_test_proc_and_thread(&mut h.kernel, 2, 2, 0x2_0000);
    insert_test_proc_and_thread(&mut h.kernel, 3, 3, 0x3_0000);
    h.kernel.enqueue_runnable(2);
    h.kernel.enqueue_runnable(3);

    let wq1 = WaitQueue::new();
    let wq2 = WaitQueue::new();
    let base = h.fake_clock.now_instant();
    let dl1 = base.checked_add(Duration::from_millis(20)).unwrap_or(base);
    let dl2 = base.checked_add(Duration::from_millis(40)).unwrap_or(base);
    let fkey = crate::state::FutexKey::private(2, 0x2_0100);

    assert_eq!(h.kernel.pop_next_runnable_step(), Some((2, 2)));
    assert_eq!(h.kernel.pop_next_runnable_step(), Some((3, 3)));

    // Thread 1 waits on `[wq1, wq2]` + `dl1`; waking `wq2` purges `wq1` and `dl1`.
    h.kernel
        .block_thread(1, &[(wq1.clone(), POLLIN), (wq2.clone(), POLLOUT)], Some(dl1));
    h.kernel.finish_process_step(1, 1);
    // Thread 2 waits on futex `fkey` + `dl2`; timer expiry purges `fkey`.
    h.kernel.block_thread_futex(2, fkey, u32::MAX, Some(dl2));
    h.kernel.finish_process_step(2, 2);
    // Thread 3 waits on `wq1` + `dl2`; `mark_thread_dead` transitions to `Dead` and purges both.
    h.kernel.block_thread(3, &[(wq1.clone(), POLLIN)], Some(dl2));
    h.kernel.finish_process_step(3, 3);

    assert_eq!(wq1.waiter_count(), 2);
    assert_eq!(wq2.waiter_count(), 1);
    assert_eq!(h.kernel.futex_queues.key_waiter_count(fkey), 1);
    assert_eq!(h.kernel.earliest_deadline(), Some(dl1));

    // Non-matching event bit (`POLLIN` on `wq2` watching `POLLOUT`) must NOT wake thread 1.
    assert_eq!(h.kernel.notify_wq(&wq2, POLLIN), 0);
    assert_eq!(
        h.kernel.threads.get(&1).map(|t| t.state),
        Some(ThreadState::Blocked)
    );

    // Matching `POLLOUT` on `wq2` wakes thread 1 and purges its `wq1` + `dl1` registrations.
    assert_eq!(h.kernel.notify_wq(&wq2, POLLOUT), 1);
    assert_eq!(wq1.waiter_count(), 1);
    assert_eq!(wq2.waiter_count(), 0);
    assert_eq!(h.kernel.earliest_deadline(), Some(dl2));

    // Killing thread 3 transitions its removed entry to `Dead` and purges `wq1` + timer entry.
    let dead_entry = h.kernel.mark_thread_dead(3);
    assert_eq!(dead_entry.map(|e| e.state), Some(ThreadState::Dead));
    assert_eq!(wq1.waiter_count(), 0);

    // Advancing clock past `dl2` wakes futex waiter thread 2 and purges `fkey`.
    let clk = Arc::clone(&h.fake_clock);
    clk.advance(Duration::from_millis(45));
    assert_eq!(h.kernel.wake_expired_timers(clk.now_instant()), 1);
    assert_eq!(
        h.kernel.threads.get(&2).map(|t| t.state),
        Some(ThreadState::Runnable)
    );
    assert_eq!(h.kernel.futex_queues.key_waiter_count(fkey), 0);
    assert_eq!(h.kernel.earliest_deadline(), None);
}

#[test]
fn ordering_6_sigstop_preserves_wakes_for_sigcont_and_sigkill_wakes_stopped() {
    let mut h = SyscallHarness::new();
    insert_test_proc_and_thread(&mut h.kernel, 2, 20, 0x2_0000);
    insert_test_proc_and_thread(&mut h.kernel, 2, 21, 0x2_1000);
    insert_test_proc_and_thread(&mut h.kernel, 2, 22, 0x2_2000);
    if let Some(p2) = h.kernel.processes.get_mut(&2) {
        p2.ppid = 1;
    }
    h.kernel.enqueue_runnable(20);

    let wq_a = WaitQueue::new();
    let wq_b = WaitQueue::new();
    let base = h.fake_clock.now_instant();
    let dl = base.checked_add(Duration::from_secs(3600)).unwrap_or(base);

    // Park PID 1 on `child_wq`, run `tid = 20`, block `tid = 21` on `wq_a`, block `tid = 22` on `wq_b` + `dl`.
    let child_wq = h
        .kernel
        .processes
        .get(&1)
        .map(|p| p.child_wq.clone())
        .unwrap_or_default();
    h.kernel.block_thread(1, &[(child_wq, POLLIN)], None);
    h.kernel.finish_process_step(1, 1);

    assert_eq!(h.kernel.pop_next_runnable_step(), Some((2, 20)));
    h.kernel.block_thread(21, &[(wq_a.clone(), POLLIN)], None);
    h.kernel
        .block_thread(22, &[(wq_b.clone(), POLLIN)], Some(dl));

    // Stop PID 2: `tid = 20` -> `Stopped`, `tid = 21` & `22` stay `Blocked`, parent PID 1 wakes,
    // and `earliest_deadline()` ignores stopped PID 2's 1-hour timer!
    h.kernel.stop_process(2, SIGSTOP);
    h.kernel.finish_process_step(2, 20);
    assert_eq!(h.kernel.threads.get(&20).map(|t| t.state), Some(ThreadState::Stopped));
    assert_eq!(h.kernel.threads.get(&21).map(|t| t.state), Some(ThreadState::Blocked));
    assert_eq!(h.kernel.threads.get(&22).map(|t| t.state), Some(ThreadState::Blocked));
    assert_eq!(h.kernel.threads.get(&1).map(|t| t.state), Some(ThreadState::Runnable));
    assert_eq!(h.kernel.earliest_deadline(), None);

    // While PID 2 is stopped, `wq_a` fires: `tid = 21` transitions `Blocked -> Stopped` so the
    // wakeup is preserved until `SIGCONT`, without queueing stopped PID 2!
    assert_eq!(h.kernel.notify_wq(&wq_a, POLLIN), 0);
    assert_eq!(h.kernel.threads.get(&21).map(|t| t.state), Some(ThreadState::Stopped));
    assert_eq!(h.kernel.processes.get(&2).map(|p| p.run_state), Some(ProcRunState::Parked));

    // `SIGCONT` resumes `tid = 20` and `tid = 21` (`Runnable`), while un-woken `tid = 22` stays `Blocked`!
    h.kernel.send_signal_to_pid(2, SIGCONT);
    assert_eq!(h.kernel.threads.get(&20).map(|t| t.state), Some(ThreadState::Runnable));
    assert_eq!(h.kernel.threads.get(&21).map(|t| t.state), Some(ThreadState::Runnable));
    assert_eq!(h.kernel.threads.get(&22).map(|t| t.state), Some(ThreadState::Blocked));
    assert_eq!(h.kernel.earliest_deadline(), Some(dl));

    // Re-stop PID 2, then deliver `SIGKILL`: target thread is forced `Runnable` immediately.
    h.kernel.stop_process(2, SIGSTOP);
    h.kernel.send_signal_to_tid(20, SIGKILL);
    assert_eq!(h.kernel.threads.get(&20).map(|t| t.state), Some(ThreadState::Runnable));
}

#[test]
fn per_object_wait_queues_wake_only_target_waiter_across_pipes_sockets_wait4_futex_and_locks() {
    let mut h = SyscallHarness::new();
    for id in [2_i32, 3, 4, 5, 6, 7, 8, 9] {
        let kb = h.alloc(0x100);
        insert_test_proc_and_thread(&mut h.kernel, id, id, kb);
    }

    // 1. Two independent pipes: writing to pipe A leaves pipe B's reader `Blocked`.
    let p_a = h.alloc(16);
    let p_b = h.alloc(16);
    let buf = h.alloc(16);
    assert_eq!(h.mem.write_bytes(buf, b"x"), Ok(()));
    assert_eq!(h.call(|c| sys_pipe2(c, p_a, 0)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_pipe2(c, p_b, 0)), SyscallOutcome::ok(0));
    let (ra, wa) = (
        h.mem.read_i32(p_a).unwrap_or(-1),
        h.mem.read_i32(p_a.saturating_add(4)).unwrap_or(-1),
    );
    let rb = h.mem.read_i32(p_b).unwrap_or(-1);
    for (dst, fd) in [(2_i32, ra), (3_i32, rb)] {
        share_fd(&mut h, dst, fd);
        assert_eq!(
            step_as(&mut h, dst, dst, |c| sys_read(c, fd, buf, 1)),
            SyscallOutcome::Block
        );
    }
    assert_eq!(h.call(|c| sys_write(c, wa, buf, 1)), SyscallOutcome::ok(1));
    assert_eq!(
        h.kernel.threads.get(&2).map(|t| t.state),
        Some(ThreadState::Runnable)
    );
    assert_eq!(
        h.kernel.threads.get(&3).map(|t| t.state),
        Some(ThreadState::Blocked)
    );

    // 2. Two independent UNIX socketpairs: sending on pair A leaves pair B's reader `Blocked`.
    let sv_a = h.alloc(16);
    let sv_b = h.alloc(16);
    assert_eq!(
        h.call(|c| sys_socketpair(c, i32::from(AF_UNIX), SOCK_STREAM, 0, sv_a)),
        SyscallOutcome::ok(0)
    );
    assert_eq!(
        h.call(|c| sys_socketpair(c, i32::from(AF_UNIX), SOCK_STREAM, 0, sv_b)),
        SyscallOutcome::ok(0)
    );
    let (sa0, sa1) = (
        h.mem.read_i32(sv_a).unwrap_or(-1),
        h.mem.read_i32(sv_a.saturating_add(4)).unwrap_or(-1),
    );
    let sb0 = h.mem.read_i32(sv_b).unwrap_or(-1);
    for (dst, fd) in [(4_i32, sa0), (5_i32, sb0)] {
        share_fd(&mut h, dst, fd);
        assert_eq!(
            step_as(&mut h, dst, dst, |c| sys_recvfrom(c, fd, buf, 1, 0, 0, 0)),
            SyscallOutcome::Block
        );
    }
    assert_eq!(
        step_as(&mut h, 1, 1, |c| sys_sendto(c, sa1, buf, 1, O_NONBLOCK, 0, 0)),
        SyscallOutcome::ok(1)
    );
    assert_eq!(
        h.kernel.threads.get(&4).map(|t| t.state),
        Some(ThreadState::Runnable)
    );
    assert_eq!(
        h.kernel.threads.get(&5).map(|t| t.state),
        Some(ThreadState::Blocked)
    );

    // 3. Two independent `wait4` parents (PID 6 and PID 7): child exit of PID 8 (ppid=6) wakes ONLY PID 6.
    if let Some(c8) = h.kernel.processes.get_mut(&8) {
        c8.ppid = 6;
    }
    if let Some(c9) = h.kernel.processes.get_mut(&9) {
        c9.ppid = 7;
    }
    for parent in [6_i32, 7] {
        assert_eq!(
            step_as(&mut h, parent, parent, |c| sys_wait4(c, -1, 0, 0, 0)),
            SyscallOutcome::Block
        );
    }
    h.kernel.processes.remove(&8);
    h.kernel.zombies.insert(
        8,
        ZombieChild {
            ppid: 6,
            pgid: 8,
            wait_status: 0,
            usage: crate::cputime::ChildExitUsage::default(),
            shown: crate::state::ExitedProc::default(),
        },
    );
    h.kernel.wake_wait4_parent(6);
    assert_eq!(
        h.kernel.threads.get(&6).map(|t| t.state),
        Some(ThreadState::Runnable)
    );
    assert_eq!(
        h.kernel.threads.get(&7).map(|t| t.state),
        Some(ThreadState::Blocked)
    );

    // 4. Two futex keys & two file-lock inodes: waking key A / inode A leaves key B / inode B `Blocked`.
    let (fk_a, fk_b) = (
        crate::state::FutexKey::private(1, 0x9000),
        crate::state::FutexKey::private(1, 0x9004),
    );
    h.kernel.block_thread_futex(8, fk_a, u32::MAX, None);
    h.kernel.block_thread_futex(9, fk_b, u32::MAX, None);
    assert_eq!(h.kernel.futex_wake(fk_a, u32::MAX, 1), 1);
    assert_eq!(
        h.kernel.threads.get(&8).map(|t| t.state),
        Some(ThreadState::Runnable)
    );
    assert_eq!(
        h.kernel.threads.get(&9).map(|t| t.state),
        Some(ThreadState::Blocked)
    );

    let (ino_a, ino_b) = (
        crate::vfs::VfsLockKey::External((1_u64, 101_u64)),
        crate::vfs::VfsLockKey::External((1_u64, 202_u64)),
    );
    assert_eq!(
        h.kernel.vfs.set_lock(ino_a, 1, F_WRLCK, 0, u64::MAX),
        Ok(false)
    );
    assert_eq!(
        h.kernel.vfs.set_lock(ino_b, 1, F_WRLCK, 0, u64::MAX),
        Ok(false)
    );
    assert_eq!(
        h.kernel.vfs.set_lock(ino_a, 8, F_WRLCK, 0, u64::MAX),
        Err(Errno::Eagain)
    );
    let wq_la = h.kernel.vfs.lock_wait_queue(ino_a);
    let wq_lb = h.kernel.vfs.lock_wait_queue(ino_b);
    h.kernel.block_thread(8, &[(wq_la, POLLIN)], None);
    h.kernel.block_thread(9, &[(wq_lb, POLLIN)], None);
    if let Some(wq) = h.kernel.vfs.release_locks_for_key(ino_a, 1) {
        let _ = h.kernel.notify_wq(&wq, POLLIN);
    }
    assert_eq!(
        h.kernel.threads.get(&8).map(|t| t.state),
        Some(ThreadState::Runnable)
    );
    assert_eq!(
        h.kernel.threads.get(&9).map(|t| t.state),
        Some(ThreadState::Blocked)
    );
}

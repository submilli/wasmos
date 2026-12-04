//! Exhaustive explicit-state model checker and concurrency race regression tests for the
//! kernel scheduler core (`docs/arch.md` §4.2, §4.3, §4.8; `docs/arch-plan.md` M2-10).

#[path = "model_harness.rs"]
mod model_harness;
#[path = "model_lifecycle_tests.rs"]
mod model_lifecycle_tests;
#[path = "model_wait_tests.rs"]
mod model_wait_tests;

use wasmos_abi::Errno;
use wasmos_abi::linux::{POLLIN, WUNTRACED};

use super::{ProcRunState, ThreadState};
use crate::event::WaitQueue;
use crate::mem::GuestMem;
use crate::signal::{SIGSTOP, SIGTSTP, sig_bit};
use crate::state::tests::{insert_test_proc_and_thread, test_kernel_state};
use crate::syscall::SyscallHarness;
use crate::syscall::process::{sys_setpgid, sys_setsid, sys_wait4};
use crate::syscall::seam::{SyscallCtx, SyscallOutcome, begin_syscall, run_handler_step};

fn call_as(
    h: &mut SyscallHarness,
    pid: i32,
    tid: i32,
    f: impl FnOnce(&mut SyscallCtx<'_>) -> SyscallOutcome,
) -> SyscallOutcome {
    begin_syscall(&mut h.kernel, tid);
    let mut ctx = SyscallCtx::new(&mut h.kernel, pid, tid, SyscallHarness::DEFAULT_SP, &mut h.mem);
    run_handler_step(&mut ctx, f)
}

#[test]
fn sigstop_and_sigtstp_between_block_and_finish_step_stop_process_and_wake_wait4() {
    // 1. Single-threaded child blocks in a syscall handler on vCPU 0; before vCPU 0 runs
    //    `finish_process_step`, vCPU 1 delivers `SIGSTOP`.
    let mut h = SyscallHarness::new();
    insert_test_proc_and_thread(&mut h.kernel, 2, 20, 0x2_0000);
    if let Some(p2) = h.kernel.processes.get_mut(&2) {
        p2.ppid = 1;
    }
    let child_wq = h
        .kernel
        .processes
        .get(&1)
        .map(|p| p.child_wq.clone())
        .unwrap_or_default();
    h.kernel.block_thread(1, &[(child_wq, POLLIN)], None);
    h.kernel.finish_process_step(1, 1);

    assert_eq!(h.kernel.pop_next_runnable_step(), Some((2, 20)));
    let pipe_wq = WaitQueue::new();
    h.kernel.block_thread(20, &[(pipe_wq, POLLIN)], None);
    assert_eq!(
        h.kernel.processes.get(&2).map(|p| p.run_state),
        Some(ProcRunState::Running {
            woken_while_running: false
        })
    );

    // `SIGSTOP` arrives while `p2.run_state == Running` and `t20.state == Blocked`!
    h.kernel.send_signal_to_pid(2, SIGSTOP);
    h.kernel.finish_process_step(2, 20);

    assert_eq!(h.kernel.processes.get(&2).map(|p| p.stopped), Some(true));
    assert_eq!(
        h.kernel.processes.get(&2).and_then(|p| p.stop_report),
        Some(SIGSTOP)
    );
    assert_eq!(
        h.kernel.threads.get(&1).map(|t| t.state),
        Some(ThreadState::Runnable),
        "parent blocked in wait4(WUNTRACED) must be woken when child stops at step checkin"
    );
    let status_ptr = h.alloc(8);
    assert_eq!(
        call_as(&mut h, 1, 1, |c| sys_wait4(c, 2, status_ptr, WUNTRACED, 0)),
        SyscallOutcome::ok(2)
    );
    assert_eq!(
        h.mem.read_i32(status_ptr),
        Ok((i32::from(SIGSTOP) << 8) | 0x7f)
    );

    // 2. Multi-threaded child: `tid = 30` masks `SIGTSTP` and blocks, while sibling `tid = 31`
    //    has `SIGTSTP` unmasked and is already `Blocked`; `SIGTSTP` arrives before checkin.
    insert_test_proc_and_thread(&mut h.kernel, 3, 30, 0x3_0000);
    insert_test_proc_and_thread(&mut h.kernel, 3, 31, 0x3_1000);
    if let Some(p3) = h.kernel.processes.get_mut(&3) {
        p3.ppid = 1;
    }
    if let Some(t30) = h.kernel.threads.get_mut(&30) {
        t30.sig_blocked = sig_bit(SIGTSTP);
    }
    let wq_b = WaitQueue::new();
    h.kernel.block_thread(31, &[(wq_b, POLLIN)], None);
    let _ = h.kernel.pop_next_runnable_step(); // pop (1, 1) if queued
    h.kernel.finish_process_step(1, 1);
    assert_eq!(h.kernel.pop_next_runnable_step(), Some((3, 30)));
    let wq_a = WaitQueue::new();
    h.kernel.block_thread(30, &[(wq_a, POLLIN)], None);
    h.kernel.send_signal_to_pid(3, SIGTSTP);
    h.kernel.finish_process_step(3, 30);

    assert_eq!(h.kernel.processes.get(&3).map(|p| p.stopped), Some(true));
    assert_eq!(
        h.kernel.processes.get(&3).and_then(|p| p.stop_report),
        Some(SIGTSTP)
    );
}

#[test]
fn sigstop_on_group_exiting_process_never_emits_spurious_cld_stopped() {
    let mut h = SyscallHarness::new();
    insert_test_proc_and_thread(&mut h.kernel, 2, 20, 0x2_0000);
    // Simulate `offload_process_exit_teardown`: threads dead, `Parked`, `group_exit_status` latched.
    let _ = h.kernel.mark_thread_dead(20);
    h.kernel.proc_run_queue.retain(|&p| p != 2);
    if let Some(p2) = h.kernel.processes.get_mut(&2) {
        p2.ppid = 1;
        p2.threads.clear();
        p2.runnable_threads.clear();
        p2.run_state = ProcRunState::Parked;
        let _ = p2.latch_group_exit(42 << 8);
    }

    h.kernel.send_signal_to_pid(2, SIGSTOP);
    assert_eq!(h.kernel.processes.get(&2).map(|p| p.stopped), Some(false));
    assert_eq!(h.kernel.processes.get(&2).and_then(|p| p.stop_report), None);
    let status_ptr = h.alloc(8);
    assert_eq!(
        call_as(&mut h, 1, 1, |c| sys_wait4(c, 2, status_ptr, WUNTRACED | 1, 0)),
        SyscallOutcome::ok(0),
        "dying process with latched group_exit_status must not report WIFSTOPPED before zombie commit"
    );
}

#[test]
fn setpgid_and_setsid_wake_parent_blocked_in_process_group_wait4() {
    let mut h = SyscallHarness::new();
    insert_test_proc_and_thread(&mut h.kernel, 2, 2, 0x2_0000);
    if let Some(p2) = h.kernel.processes.get_mut(&2) {
        p2.ppid = 1;
        p2.pgid = 1;
    }

    // Parent PID 1 (`pgid = 1`) blocks in `wait4(0, ...)` waiting for children in `pgid == 1`.
    assert_eq!(
        call_as(&mut h, 1, 1, |c| sys_wait4(c, 0, 0, 0, 0)),
        SyscallOutcome::Block
    );
    assert_eq!(
        h.kernel.threads.get(&1).map(|t| t.state),
        Some(ThreadState::Blocked)
    );

    // Child PID 2 calls `setpgid(0, 0)` on another vCPU, leaving `pgid == 1`.
    assert_eq!(
        call_as(&mut h, 2, 2, |c| sys_setpgid(c, 0, 0)),
        SyscallOutcome::ok(0)
    );
    assert_eq!(
        h.kernel.threads.get(&1).map(|t| t.state),
        Some(ThreadState::Runnable),
        "setpgid leaving parent's waited process group must wake parent's child_wq"
    );
    assert_eq!(
        call_as(&mut h, 1, 1, |c| sys_wait4(c, 0, 0, 0, 0)),
        SyscallOutcome::err(Errno::Echild)
    );

    // Same race with `setsid()` when parent waits on `-old_pgid` (`-2`).
    assert_eq!(
        call_as(&mut h, 1, 1, |c| sys_wait4(c, -2, 0, 0, 0)),
        SyscallOutcome::Block
    );
    insert_test_proc_and_thread(&mut h.kernel, 3, 3, 0x3_0000);
    if let Some(p3) = h.kernel.processes.get_mut(&3) {
        p3.ppid = 1;
        p3.pgid = 2;
    }
    let _ = h.kernel.processes.remove(&2);
    assert_eq!(
        call_as(&mut h, 3, 3, sys_setsid),
        SyscallOutcome::ok(3)
    );
    assert_eq!(
        h.kernel.threads.get(&1).map(|t| t.state),
        Some(ThreadState::Runnable),
        "setsid leaving waited process group must wake parent's child_wq"
    );
    assert_eq!(
        call_as(&mut h, 1, 1, |c| sys_wait4(c, -2, 0, 0, 0)),
        SyscallOutcome::err(Errno::Echild)
    );

    let _ = test_kernel_state();
}

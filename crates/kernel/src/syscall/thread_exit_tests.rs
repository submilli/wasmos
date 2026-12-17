//! Engine-free unit tests for M5-05 thread exit paths: first-writer-wins `exit_group` latching,
//! `set_tid_address`, process-directed signal retargeting on non-last thread exit, and
//! cancellation-signal priority in `FUTEX_WAIT` (`docs/arch-plan.md` M5-05).

#![allow(clippy::panic)]

use wasmos_abi::linux::{
    CLONE_CHILD_CLEARTID, CLONE_CHILD_SETTID, CLONE_FILES, CLONE_FS, CLONE_SIGHAND, CLONE_THREAD,
    CLONE_VM, FUTEX_WAIT,
};
use wasmos_abi::signal::{SIGKILL, SIGSTOP, SIGTERM, SIGUSR1};
use wasmos_abi::{Errno, kernel_block};

use crate::mem::{GuestMem, GuestMemExt};
use crate::sched::ThreadState;
use crate::signal::{KSigAction, sig_bit};
use crate::state::ThreadEntry;
use crate::syscall::process::{sys_exit, sys_exit_group, sys_set_tid_address, sys_thread_clone};
use crate::syscall::seam::{SyscallControl, SyscallOutcome};
use crate::syscall::signal::{sys_rt_sigaction, sys_tkill};
use crate::syscall::sync::sys_futex;
use crate::syscall::SyscallHarness;

const SIGCANCEL: i32 = 33;

fn spawn_sibling_thread(h: &mut SyscallHarness, tid: i32) {
    let kb = h.alloc(64);
    let _ = h.mem.write_u32(kb.saturating_add(kernel_block::STATE_OFFSET), kernel_block::STATE_RUNNING);
    let mut entry = ThreadEntry::new(tid, h.pid, kb);
    entry.fd_table = h.kernel.share_thread_fd_table(h.pid).unwrap_or_default();
    entry.state = ThreadState::Runnable;
    h.kernel.threads.insert(tid, entry);
    if let Some(p) = h.kernel.processes.get_mut(&h.pid) {
        p.threads.push(tid);
    }
}

#[test]
fn exit_group_latch_is_first_writer_wins_against_races() {
    let mut h = SyscallHarness::new();
    spawn_sibling_thread(&mut h, 10);

    // Single-thread `SYS_exit` records per-thread exit code without latching group exit.
    h.tid = 10;
    assert_eq!(
        h.call(|c| sys_exit(c, 5)),
        SyscallOutcome::Control(SyscallControl::ExitThread { code: 5 })
    );
    assert_eq!(h.kernel.threads.get(&10).and_then(|t| t.thread_exit_code), Some(5));
    assert_eq!(h.kernel.processes.get(&h.pid).and_then(|p| p.group_exit_status), None);

    // First `exit_group(7)` latches `(7 << 8)`.
    h.tid = h.pid;
    assert_eq!(
        h.call(|c| sys_exit_group(c, 7)),
        SyscallOutcome::Control(SyscallControl::ExitGroup { code: 7 })
    );
    assert_eq!(h.kernel.processes.get(&h.pid).and_then(|p| p.group_exit_status), Some(7 << 8));

    // A racing second `exit_group(99)` or subsequent fatal signal must NOT overwrite `(7 << 8)`.
    h.tid = 10;
    assert_eq!(
        h.call(|c| sys_exit_group(c, 99)),
        SyscallOutcome::Control(SyscallControl::ExitGroup { code: 99 })
    );
    assert_eq!(h.kernel.processes.get(&h.pid).and_then(|p| p.group_exit_status), Some(7 << 8));

    h.kernel.send_signal_to_pid(h.pid, SIGKILL);
    assert_eq!(
        h.step_fn(|c| sys_exit(c, 1)),
        SyscallOutcome::Control(SyscallControl::TerminateSignal { sig: SIGKILL })
    );
    assert_eq!(h.kernel.processes.get(&h.pid).and_then(|p| p.group_exit_status), Some(7 << 8));
}

#[test]
fn fatal_signal_latch_is_not_overwritten_by_late_exit_group() {
    let mut h = SyscallHarness::new();
    h.kernel.send_signal_to_pid(h.pid, SIGTERM);
    assert_eq!(
        h.step_fn(|c| sys_exit_group(c, 42)),
        SyscallOutcome::Control(SyscallControl::TerminateSignal { sig: SIGTERM })
    );
    assert_eq!(
        h.kernel.processes.get(&h.pid).and_then(|p| p.group_exit_status),
        Some(i32::from(SIGTERM))
    );
    if let Some(p) = h.kernel.processes.get_mut(&h.pid) {
        assert_eq!(p.latch_group_exit(42 << 8), i32::from(SIGTERM));
    }
}

#[test]
fn set_tid_address_returns_caller_tid_and_overrides_clear_child_tid() {
    let mut h = SyscallHarness::new();
    let ctid1 = h.alloc(16);
    let ctid2 = h.alloc(16);
    let flags = CLONE_VM
        | CLONE_FS
        | CLONE_FILES
        | CLONE_SIGHAND
        | CLONE_THREAD
        | CLONE_CHILD_SETTID
        | CLONE_CHILD_CLEARTID;

    let SyscallOutcome::Control(SyscallControl::CloneThread(req)) =
        h.call(|c| sys_thread_clone(c, flags, 0x2_0000, 0, 0x3_0000, ctid1))
    else {
        panic!("expected CloneThread control outcome");
    };
    assert_eq!(req.clear_child_tid, ctid1);
    assert_eq!(h.mem.read_i32(ctid1), Ok(req.child_tid));

    spawn_sibling_thread(&mut h, req.child_tid);
    if let Some(t) = h.kernel.threads.get_mut(&req.child_tid) {
        t.clear_child_tid = req.clear_child_tid;
    }

    // Secondary thread returns its own `tid` (not `pid`), updates `clear_child_tid`, and accepts
    // zero, unaligned, or unmapped pointers without failing.
    h.tid = req.child_tid;
    assert_eq!(h.call(|c| sys_set_tid_address(c, ctid2)), SyscallOutcome::ok(i64::from(req.child_tid)));
    assert_eq!(h.kernel.threads.get(&req.child_tid).map(|t| t.clear_child_tid), Some(ctid2));

    assert_eq!(h.call(|c| sys_set_tid_address(c, 0)), SyscallOutcome::ok(i64::from(req.child_tid)));
    assert_eq!(h.kernel.threads.get(&req.child_tid).map(|t| t.clear_child_tid), Some(0));

    let unmapped_unaligned = 0xdead_beef_u64;
    assert_eq!(
        h.call(|c| sys_set_tid_address(c, unmapped_unaligned)),
        SyscallOutcome::ok(i64::from(req.child_tid))
    );
    assert_eq!(
        h.kernel.threads.get(&req.child_tid).map(|t| t.clear_child_tid),
        Some(unmapped_unaligned)
    );
}

#[test]
fn retarget_process_signals_wakes_surviving_blocked_sibling_on_thread_exit() {
    let mut h = SyscallHarness::new();
    let pid = h.pid;
    let act_ptr = h.alloc(32);
    let act = KSigAction {
        handler: 7,
        flags: 0,
        restorer: 0,
        mask: 0,
    };
    assert_eq!(h.mem.write_struct(act_ptr, &act), Ok(()));
    assert_eq!(
        h.call(|c| sys_rt_sigaction(c, i32::from(SIGUSR1), act_ptr, 0, 8)),
        SyscallOutcome::ok(0)
    );

    spawn_sibling_thread(&mut h, 20);
    // Main thread blocks; sibling 20 is running and gets chosen when SIGUSR1 arrives.
    h.kernel.block_thread(pid, &[], None);
    if let Some(t) = h.kernel.threads.get_mut(&20) {
        t.state = ThreadState::Running;
    }
    // Queue process-directed SIGUSR1 directly while main thread stays blocked.
    let budget = h.kernel.budget.clone();
    if let Some(p) = h.kernel.processes.get_mut(&pid) {
        p.sig_pending
            .push_standard_or_rt(SIGUSR1, crate::signal::default_siginfo(SIGUSR1), &budget, 0, 1024);
    }
    assert_eq!(h.kernel.threads.get(&pid).map(|t| t.state), Some(ThreadState::Blocked));

    // Sibling 20 exits without consuming SIGUSR1; retargeting must wake surviving main thread.
    let _ = h.kernel.mark_thread_dead(20);
    if let Some(p) = h.kernel.processes.get_mut(&pid) {
        p.threads.retain(|&t| t != 20);
    }
    assert!(h.kernel.retarget_process_signals_on_thread_exit(pid));
    assert_eq!(h.kernel.threads.get(&pid).map(|t| t.state), Some(ThreadState::Runnable));
}

#[test]
fn retarget_process_signals_respects_masks_and_handles_sigstop() {
    let mut h = SyscallHarness::new();
    let pid = h.pid;
    spawn_sibling_thread(&mut h, 21);

    // Main thread masks SIGUSR1 and blocks; sibling exits -> must NOT spuriously wake main thread.
    if let Some(t) = h.kernel.threads.get_mut(&pid) {
        t.sig_blocked = sig_bit(SIGUSR1);
    }
    h.kernel.block_thread(pid, &[], None);
    let budget = h.kernel.budget.clone();
    if let Some(p) = h.kernel.processes.get_mut(&pid) {
        p.sig_pending
            .push_standard_or_rt(SIGUSR1, crate::signal::default_siginfo(SIGUSR1), &budget, 0, 1024);
    }
    let _ = h.kernel.mark_thread_dead(21);
    if let Some(p) = h.kernel.processes.get_mut(&pid) {
        p.threads.retain(|&t| t != 21);
    }
    assert!(!h.kernel.retarget_process_signals_on_thread_exit(pid));
    assert_eq!(h.kernel.threads.get(&pid).map(|t| t.state), Some(ThreadState::Blocked));

    // Pending SIGSTOP retargeting stops the process immediately.
    if let Some(p) = h.kernel.processes.get_mut(&pid) {
        p.sig_pending.insert_bit(SIGSTOP);
    }
    assert!(h.kernel.retarget_process_signals_on_thread_exit(pid));
    assert!(h.kernel.processes.get(&pid).is_some_and(|p| p.stopped));
}

#[test]
fn futex_wait_returns_eintr_for_pending_sigcancel_even_if_word_changed() {
    let mut h = SyscallHarness::new();
    let act_ptr = h.alloc(32);
    let fut_word = h.alloc(16);
    assert_eq!(h.mem.write_u32(fut_word, 1), Ok(()));
    let act = KSigAction {
        handler: 9,
        flags: 0,
        restorer: 0,
        mask: 0,
    };
    assert_eq!(h.mem.write_struct(act_ptr, &act), Ok(()));
    assert_eq!(
        h.call(|c| sys_rt_sigaction(c, SIGCANCEL, act_ptr, 0, 8)),
        SyscallOutcome::ok(0)
    );

    // 1. Thread blocks on FUTEX_WAIT(fut_word, 1).
    let op = i32::from_ne_bytes(FUTEX_WAIT.to_ne_bytes());
    let first = h.call(|c| sys_futex(c, fut_word, op, 1, 0, 0, 0));
    assert_eq!(first, SyscallOutcome::Block);

    // 2. Concurrent cancellation (tkill SIGCANCEL) AND futex word update before wakeup runs.
    let target_tid = h.tid;
    assert_eq!(h.call(|c| sys_tkill(c, target_tid, SIGCANCEL)), SyscallOutcome::ok(0));
    assert_eq!(h.mem.write_u32(fut_word, 2), Ok(()));

    // 3. Re-evaluating FUTEX_WAIT must return `-EINTR` (not `0`) so cancellation is never swallowed.
    let second = h.step_fn(|c| sys_futex(c, fut_word, op, 1, 0, 0, 0));
    assert_eq!(second, SyscallOutcome::err(Errno::Eintr));
    let kb = h.kernel.threads.get(&target_tid).map_or(0, |t| t.kb_addr);
    assert_eq!(
        h.mem.read_u32(kb.saturating_add(kernel_block::SIGNAL_PENDING_OFFSET)),
        Ok(1)
    );
}

#[test]
fn futex_wait_spurious_signal_wake_still_observes_word_change_without_lost_wake() {
    let mut h = SyscallHarness::new();
    let fut_word = h.alloc(16);
    assert_eq!(h.mem.write_u32(fut_word, 1), Ok(()));

    let op = i32::from_ne_bytes(FUTEX_WAIT.to_ne_bytes());
    assert_eq!(h.call(|c| sys_futex(c, fut_word, op, 1, 0, 0, 0)), SyscallOutcome::Block);

    // Simulate wake from a process signal taken by another thread (no deliverable signal remains),
    // followed by another thread changing the futex word before we re-enter `futex_wait`.
    let tid = h.tid;
    let _ = h.kernel.wake_thread(tid);
    assert_eq!(h.mem.write_u32(fut_word, 2), Ok(()));

    assert_eq!(h.call(|c| sys_futex(c, fut_word, op, 1, 0, 0, 0)), SyscallOutcome::ok(0));
}

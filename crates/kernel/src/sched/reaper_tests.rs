//! Retiring an exited process: re-parenting its children to the nearest living subreaper or to
//! PID 1, and announcing adopted zombies to their new parent (`docs/arch.md` §12.4).

use wasmos_abi::Errno;
use wasmos_abi::linux::{PR_SET_CHILD_SUBREAPER, WNOHANG};
use wasmos_abi::signal::{CLD_EXITED, CLD_KILLED, SA_NOCLDWAIT, SIG_IGN, SigInfo};
use wasmos_abi::syscalls::nr;
use wasmos_abi::wire::KSigAction;

use super::ThreadState;
use crate::mem::{GuestMem, GuestMemExt};
use crate::signal::{SIGCHLD, SIGKILL, sig_bit};
use crate::state::tests::insert_test_proc_and_thread;
use crate::syscall::process::{sys_getppid, sys_wait4};
use crate::syscall::seam::{SyscallCtx, SyscallOutcome, begin_syscall, run_handler_step};
use crate::syscall::signal_ext::sys_rt_sigtimedwait;
use crate::syscall::{SyscallHarness, lookup_nr_handler};

fn step_as(
    h: &mut SyscallHarness,
    pid: i32,
    f: impl FnOnce(&mut SyscallCtx<'_>) -> SyscallOutcome,
) -> SyscallOutcome {
    begin_syscall(&mut h.kernel, pid);
    let mut ctx = SyscallCtx::new(&mut h.kernel, pid, pid, SyscallHarness::DEFAULT_SP, &mut h.mem);
    run_handler_step(&mut ctx, f)
}

/// Adds single-threaded processes `(pid, ppid)` under the harness's PID 1, each with SIGCHLD
/// blocked so a `SIGCHLD` it is sent stays pending for `rt_sigtimedwait`.
fn tree(h: &mut SyscallHarness, procs: &[(i32, i32)]) {
    for &(pid, ppid) in procs {
        let kb = 0x10_0000_u64.saturating_add(u64::try_from(pid).unwrap_or(0).saturating_mul(0x1000));
        insert_test_proc_and_thread(&mut h.kernel, pid, pid, kb);
        if let Some(p) = h.kernel.processes.get_mut(&pid) {
            p.ppid = ppid;
        }
        if let Some(t) = h.kernel.threads.get_mut(&pid) {
            t.sig_blocked = sig_bit(SIGCHLD);
        }
    }
}

fn prctl_as(h: &mut SyscallHarness, pid: i32, option: i32, arg2: u64) -> SyscallOutcome {
    let handler = lookup_nr_handler(nr::PRCTL);
    let opt = u64::from(u32::from_ne_bytes(option.to_ne_bytes()));
    step_as(h, pid, |c| handler(c, &[opt, arg2, 0, 0, 0]))
}

fn ppid_of(h: &SyscallHarness, pid: i32) -> Option<i32> {
    h.kernel.processes.get(&pid).map(|p| p.ppid)
}

fn zombie_ppid(h: &SyscallHarness, pid: i32) -> Option<i32> {
    h.kernel.zombies.get(&pid).map(|z| z.ppid)
}

/// Takes a pending `SIGCHLD` of `pid` without blocking: `(si_code, si_pid, si_status)`.
fn take_sigchld(h: &mut SyscallHarness, pid: i32) -> Option<(i32, i32, i32)> {
    let (mask_ptr, info_ptr, ts_ptr) = (h.alloc(8), h.alloc(128), h.alloc(16));
    let _ = h.mem.write_u64(mask_ptr, sig_bit(SIGCHLD));
    let _ = h.mem.write_u64(ts_ptr, 0);
    let _ = h.mem.write_u64(ts_ptr.saturating_add(8), 0);
    let got = step_as(h, pid, |c| sys_rt_sigtimedwait(c, mask_ptr, info_ptr, ts_ptr, 8));
    (got == SyscallOutcome::ok(i64::from(SIGCHLD))).then(|| {
        let si = h.mem.read_struct::<SigInfo>(info_ptr).unwrap_or_default();
        (si.si_code, si.si_pid, si.si_status)
    })
}

#[test]
fn orphans_go_to_the_nearest_subreaper_and_getppid_shows_it() {
    let mut h = SyscallHarness::new();
    // 1 -> 2 (subreaper) -> 3 (subreaper) -> 4 -> 5 -> 6
    tree(&mut h, &[(2, 1), (3, 2), (4, 3), (5, 4), (6, 5)]);
    for pid in [2, 3] {
        assert_eq!(prctl_as(&mut h, pid, PR_SET_CHILD_SUBREAPER, 1), SyscallOutcome::ok(0));
    }

    assert!(h.kernel.retire_process(5, 0));
    assert_eq!(ppid_of(&h, 6), Some(3), "the nearest subreaper adopts, not a farther one");
    assert_eq!(step_as(&mut h, 6, |c| sys_getppid(c)), SyscallOutcome::ok(3));
    assert_eq!(zombie_ppid(&h, 5), Some(4), "the exiting process is still its own parent's zombie");
    // Only zombies are announced: the adopted live child sent nothing to its new parent.
    assert_eq!(take_sigchld(&mut h, 3), None);

    // The subreaper's own child exiting hands its children to the subreaper itself.
    assert!(h.kernel.retire_process(4, 0));
    assert_eq!(zombie_ppid(&h, 5), Some(3));
    assert_eq!(ppid_of(&h, 6), Some(3));

    // A subreaper exiting passes its children to the next subreaper up.
    assert!(h.kernel.retire_process(3, 0));
    assert_eq!(ppid_of(&h, 6), Some(2));
    assert_eq!(zombie_ppid(&h, 5), Some(2));
    assert_eq!(zombie_ppid(&h, 4), Some(2));
    assert!(!h.kernel.retire_process(3, 0), "a retired process cannot be retired twice");
}

#[test]
fn exiting_or_cleared_subreapers_are_skipped_and_orphans_fall_back_to_init() {
    let mut h = SyscallHarness::new();
    // 1 -> 2 (subreaper) -> 3 (subreaper, exiting) -> 4 -> 5
    tree(&mut h, &[(2, 1), (3, 2), (4, 3), (5, 4)]);
    for pid in [2, 3] {
        assert_eq!(prctl_as(&mut h, pid, PR_SET_CHILD_SUBREAPER, 1), SyscallOutcome::ok(0));
    }
    if let Some(p) = h.kernel.processes.get_mut(&3) {
        let _ = p.latch_group_exit(i32::from(SIGKILL));
    }
    assert_eq!(h.kernel.find_new_reaper(4), 2, "an exiting subreaper does not adopt (PF_EXITING)");
    assert!(h.kernel.retire_process(4, 0));
    assert_eq!(ppid_of(&h, 5), Some(2));

    // Clearing the mark with arg2 == 0: orphans go to PID 1.
    assert_eq!(prctl_as(&mut h, 2, PR_SET_CHILD_SUBREAPER, 0), SyscallOutcome::ok(0));
    tree(&mut h, &[(6, 2), (7, 6)]);
    assert!(h.kernel.retire_process(6, 0));
    assert_eq!(ppid_of(&h, 7), Some(1));

    // No subreaper anywhere: PID 1.
    tree(&mut h, &[(8, 1), (9, 8), (10, 9)]);
    assert!(h.kernel.retire_process(9, 0));
    assert_eq!(ppid_of(&h, 10), Some(1));
    assert_eq!(h.kernel.find_new_reaper(42), 1, "an unknown parent ends the walk at PID 1");
}

#[test]
fn an_adopted_zombie_is_announced_to_and_waitable_by_the_subreaper() {
    let mut h = SyscallHarness::new();
    // 1 -> 2 (subreaper) -> 3 -> {4, 5}
    tree(&mut h, &[(2, 1), (3, 2), (4, 3), (5, 3)]);
    assert_eq!(prctl_as(&mut h, 2, PR_SET_CHILD_SUBREAPER, 1), SyscallOutcome::ok(0));

    // 4 exits with status 7 and 5 is killed, while 3 does not wait: they are 3's zombies.
    assert!(h.kernel.retire_process(4, 7 << 8));
    assert!(h.kernel.retire_process(5, i32::from(SIGKILL)));
    assert_eq!(take_sigchld(&mut h, 3), Some((CLD_EXITED, 4, 7)));
    let _ = take_sigchld(&mut h, 3);

    // Until 3 exits, 4 is not 2's to wait for; then the zombies move to 2 with 3.
    assert_eq!(step_as(&mut h, 2, |c| sys_wait4(c, 4, 0, 0, 0)), SyscallOutcome::err(Errno::Echild));
    assert!(h.kernel.retire_process(3, 0));
    assert_eq!(zombie_ppid(&h, 4), Some(2));
    assert_eq!(zombie_ppid(&h, 5), Some(2));
    assert_eq!(zombie_ppid(&h, 3), Some(2));

    // Each adopted zombie is announced as if it had just exited (`reparent_leader`). Standard
    // signals do not queue, so the pending `SIGCHLD` carries the first announcement's info.
    assert!(take_sigchld(&mut h, 2).is_some());

    let status_ptr = h.alloc(8);
    assert_eq!(step_as(&mut h, 2, |c| sys_wait4(c, 4, status_ptr, 0, 0)), SyscallOutcome::ok(4));
    assert_eq!(h.mem.read_u32(status_ptr), Ok(7 << 8));
    assert_eq!(step_as(&mut h, 2, |c| sys_wait4(c, -1, status_ptr, 0, 0)), SyscallOutcome::ok(3));
    assert_eq!(step_as(&mut h, 2, |c| sys_wait4(c, -1, status_ptr, 0, 0)), SyscallOutcome::ok(5));
    assert_eq!(h.mem.read_u32(status_ptr), Ok(u32::from(SIGKILL)));
    assert_eq!(
        step_as(&mut h, 2, |c| sys_wait4(c, -1, status_ptr, WNOHANG, 0)),
        SyscallOutcome::err(Errno::Echild)
    );
}

#[test]
fn adoption_announces_each_zombie_with_its_pid_and_wakes_a_waiting_subreaper() {
    let mut h = SyscallHarness::new();
    // 1 -> 2 (subreaper) -> {3 -> 4, 5}
    tree(&mut h, &[(2, 1), (3, 2), (4, 3), (5, 2)]);
    assert_eq!(prctl_as(&mut h, 2, PR_SET_CHILD_SUBREAPER, 1), SyscallOutcome::ok(0));
    assert!(h.kernel.retire_process(4, i32::from(SIGKILL)));
    let _ = take_sigchld(&mut h, 3);

    // 2 blocks in `wait4(5)`; adopting 4 only must not be mistaken for 5's exit, but 2 is woken.
    assert_eq!(step_as(&mut h, 2, |c| sys_wait4(c, 5, 0, 0, 0)), SyscallOutcome::Block);
    assert_eq!(h.kernel.reparent_children(3, 2), 2);
    assert_eq!(h.kernel.threads.get(&2).map(|t| t.state), Some(ThreadState::Runnable));
    assert_eq!(take_sigchld(&mut h, 2), Some((CLD_KILLED, 4, i32::from(SIGKILL))));
    assert_eq!(zombie_ppid(&h, 4), Some(2));
}

#[test]
fn a_subreaper_that_ignores_sigchld_reaps_adopted_zombies_at_once() {
    for (what, act) in [
        ("SIG_IGN", KSigAction { handler: SIG_IGN, ..KSigAction::default() }),
        ("SA_NOCLDWAIT", KSigAction { handler: 0, flags: SA_NOCLDWAIT, ..KSigAction::default() }),
    ] {
        let mut h = SyscallHarness::new();
        tree(&mut h, &[(2, 1), (3, 2), (4, 3)]);
        assert_eq!(prctl_as(&mut h, 2, PR_SET_CHILD_SUBREAPER, 1), SyscallOutcome::ok(0));
        assert!(h.kernel.retire_process(4, 0));
        assert_eq!(h.kernel.set_sigaction(2, SIGCHLD, act), Ok(()));
        assert!(h.kernel.retire_process(3, 0));
        assert!(!h.kernel.zombies.contains_key(&4), "{what}");
        assert!(!h.kernel.zombies.contains_key(&3), "{what}");
    }
}

#[test]
fn orphans_of_the_init_fallback_are_announced_to_init_only_when_zombies() {
    let mut h = SyscallHarness::new();
    if let Some(t) = h.kernel.threads.get_mut(&1) {
        t.sig_blocked = sig_bit(SIGCHLD);
    }
    tree(&mut h, &[(2, 1), (3, 2), (4, 2)]);
    assert!(h.kernel.retire_process(4, 3 << 8));
    let _ = take_sigchld(&mut h, 2);
    assert!(h.kernel.retire_process(2, 0));
    assert_eq!(ppid_of(&h, 3), Some(1));
    assert_eq!(zombie_ppid(&h, 4), Some(1));
    // Init hears of 2's exit and of adopted zombie 4; the pending signal holds the first.
    assert!(take_sigchld(&mut h, 1).is_some());
    assert_eq!(h.call(|c| sys_wait4(c, 4, 0, 0, 0)), SyscallOutcome::ok(4));
    assert_eq!(h.call(|c| sys_wait4(c, 2, 0, 0, 0)), SyscallOutcome::ok(2));
}

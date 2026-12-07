//! The built-in init (`init.rs`): PID 1 with no threads reaps what it adopts at once, leaves
//! subreapers first, passes signals on to PID 2, and drops `SIGKILL` and `SIGSTOP` sent from
//! inside (`docs/arch.md` §12.4).

use wasmos_abi::Errno;
use wasmos_abi::linux::PR_SET_CHILD_SUBREAPER;
use wasmos_abi::syscalls::nr;

use super::{INIT_PID, MAIN_PID_UNDER_INIT};
use crate::signal::{SIGCHLD, SIGINT, SIGKILL, SIGSEGV, SIGSTOP, SIGTERM, SIGUSR1, sig_bit};
use crate::state::ProcessEntry;
use crate::state::tests::insert_test_proc_and_thread;
use crate::syscall::process::{sys_getpid, sys_getppid, sys_getsid};
use crate::syscall::seam::{SyscallCtx, SyscallOutcome, begin_syscall, run_handler_step};
use crate::syscall::signal::sys_kill;
use crate::syscall::{SyscallHarness, lookup_nr_handler};

const MAIN: i32 = MAIN_PID_UNDER_INIT;

/// A harness whose PID 1 is the built-in init and whose own process is PID 2, its child.
fn harness_with_init() -> SyscallHarness {
    let mut h = SyscallHarness::new();
    let (Some(mut p), Some(mut t)) = (h.kernel.processes.remove(&1), h.kernel.threads.remove(&1))
    else {
        panic!("the harness has no PID 1");
    };
    assert_eq!(h.kernel.install_builtin_init(&["/bin/test".to_string()]), Ok(()));
    (p.pid, p.ppid, p.pgid, p.sid, p.threads) = (MAIN, INIT_PID, MAIN, MAIN, vec![MAIN]);
    (t.pid, t.tid) = (MAIN, MAIN);
    h.kernel.processes.insert(MAIN, p);
    h.kernel.threads.insert(MAIN, t);
    (h.pid, h.tid) = (MAIN, MAIN);
    h
}

fn step_as(
    h: &mut SyscallHarness,
    pid: i32,
    f: impl FnOnce(&mut SyscallCtx<'_>) -> SyscallOutcome,
) -> SyscallOutcome {
    begin_syscall(&mut h.kernel, pid);
    let mut ctx = SyscallCtx::new(&mut h.kernel, pid, pid, SyscallHarness::DEFAULT_SP, &mut h.mem);
    run_handler_step(&mut ctx, f)
}

/// Adds single-threaded processes `(pid, ppid)`.
fn tree(h: &mut SyscallHarness, procs: &[(i32, i32)]) {
    for &(pid, ppid) in procs {
        let slot = u64::try_from(pid).unwrap_or(0).saturating_mul(0x1000);
        let kb = 0x10_0000_u64.saturating_add(slot);
        insert_test_proc_and_thread(&mut h.kernel, pid, pid, kb);
        if let Some(p) = h.kernel.processes.get_mut(&pid) {
            p.ppid = ppid;
        }
    }
}

fn ppid_of(h: &SyscallHarness, pid: i32) -> Option<i32> {
    h.kernel.processes.get(&pid).map(|p| p.ppid)
}

/// Takes `sig` pending on process `pid`: the sender's pid.
fn take_pending(h: &mut SyscallHarness, pid: i32, sig: u8) -> Option<i32> {
    let p = h.kernel.processes.get_mut(&pid)?;
    p.sig_pending.take_sig(sig).map(|info| info.si_pid)
}

#[test]
fn pid1_is_a_thread_less_init_and_the_command_is_its_child_leading_a_session() {
    let mut h = harness_with_init();
    assert!(h.kernel.has_builtin_init());
    assert_eq!(h.kernel.main_pid, MAIN);
    assert_eq!(h.call(|c| sys_getpid(c)), SyscallOutcome::ok(i64::from(MAIN)));
    assert_eq!(h.call(|c| sys_getppid(c)), SyscallOutcome::ok(1));
    assert_eq!(h.call(|c| sys_getsid(c, 0)), SyscallOutcome::ok(i64::from(MAIN)));
    assert_eq!(h.call(|c| sys_getsid(c, 1)), SyscallOutcome::ok(1));
    assert_eq!((h.kernel.tty.session_sid, h.kernel.tty.fg_pgid), (MAIN, MAIN));
    assert_eq!(h.kernel.alloc_task_id(), 3, "the next process is PID 3");
    assert_eq!(
        h.kernel.install_builtin_init(&[]),
        Err(Errno::Eexist),
        "there is one init"
    );

    let view = h.kernel.build_proc_view();
    let Some(init) = view.procs.get(&1) else {
        panic!("/proc has no PID 1");
    };
    assert_eq!((init.ppid, init.pgid, init.sid, init.state), (0, 1, 1, 'S'));
    assert_eq!(init.comm, "init");
    assert_eq!(init.argv, ["/sbin/init", "--", "/bin/test"]);
    assert!(init.tasks.is_empty(), "init has no threads");
    assert_eq!(view.procs.get(&MAIN).map(|p| p.ppid), Some(1));
}

#[test]
fn orphans_adopted_by_the_builtin_init_are_reaped_with_no_zombie_left() {
    let mut h = harness_with_init();
    // 2 -> 3 -> {4, 5}: 4 exits unwaited, then 3 exits, orphaning 5 and zombie 4.
    tree(&mut h, &[(3, MAIN), (4, 3), (5, 3)]);
    assert!(h.kernel.retire_process(4, 0));
    assert_eq!(h.kernel.zombies.get(&4).map(|z| z.ppid), Some(3));
    assert!(h.kernel.retire_process(3, 0));
    assert_eq!(h.kernel.zombies.get(&3).map(|z| z.ppid), Some(MAIN), "2 waits for its own child");
    assert!(!h.kernel.zombies.contains_key(&4), "init reaps the adopted zombie at once");
    assert_eq!(ppid_of(&h, 5), Some(1));
    assert_eq!(step_as(&mut h, 5, |c| sys_getppid(c)), SyscallOutcome::ok(1));

    // The adopted live child exits: no zombie, and init hears of it without a signal.
    assert!(h.kernel.retire_process(5, 9 << 8));
    assert!(!h.kernel.zombies.contains_key(&5));
    assert!(h.kernel.zombies.values().all(|z| z.ppid != INIT_PID));
    assert_eq!(take_pending(&mut h, 1, SIGCHLD), None);
    let view = h.kernel.build_proc_view();
    assert!(!view.procs.values().any(|p| p.state == 'Z' && p.ppid == 1), "no zombie under init");
}

#[test]
fn the_main_process_stays_a_zombie_and_its_children_go_to_init() {
    let mut h = harness_with_init();
    tree(&mut h, &[(3, MAIN), (4, MAIN)]);
    assert!(h.kernel.retire_process(4, 0));
    assert!(h.kernel.retire_process(MAIN, 7 << 8));
    assert_eq!(
        h.kernel.zombies.get(&MAIN).map(|z| (z.ppid, z.wait_status)),
        Some((1, 7 << 8)),
        "the main process's status is the run's outcome"
    );
    assert!(!h.kernel.zombies.contains_key(&4));
    assert_eq!(ppid_of(&h, 3), Some(1));
}

#[test]
fn a_subreaper_still_adopts_before_the_builtin_init() {
    let mut h = harness_with_init();
    tree(&mut h, &[(3, MAIN), (4, 3)]);
    let prctl = lookup_nr_handler(nr::PRCTL);
    let opt = u64::from(u32::from_ne_bytes(PR_SET_CHILD_SUBREAPER.to_ne_bytes()));
    assert_eq!(step_as(&mut h, MAIN, |c| prctl(c, &[opt, 1, 0, 0, 0])), SyscallOutcome::ok(0));
    assert!(h.kernel.retire_process(3, 0));
    assert_eq!(ppid_of(&h, 4), Some(MAIN));
    assert!(h.kernel.retire_process(4, 0));
    assert_eq!(h.kernel.zombies.get(&4).map(|z| z.ppid), Some(MAIN), "the subreaper waits for it");
}

#[test]
fn signals_sent_to_init_go_on_to_the_main_process() {
    let mut h = harness_with_init();
    tree(&mut h, &[(3, MAIN)]);
    for sig in [SIGTERM, SIGUSR1, SIGINT] {
        let sig_arg = i32::from(sig);
        assert_eq!(step_as(&mut h, 3, |c| sys_kill(c, 1, sig_arg)), SyscallOutcome::ok(0));
        assert_eq!(take_pending(&mut h, MAIN, sig), Some(1), "signal {sig}: sent on by init");
        assert_eq!(take_pending(&mut h, 1, sig), None);
    }
    // A signal to init's process group takes the same path.
    h.kernel.send_signal_to_pgid(1, SIGTERM);
    assert_eq!(take_pending(&mut h, MAIN, SIGTERM), Some(1));
    // `kill(1, 0)` probes init, which exists.
    assert_eq!(step_as(&mut h, 3, |c| sys_kill(c, 1, 0)), SyscallOutcome::ok(0));
}

#[test]
fn sigkill_sigstop_and_synchronous_signals_sent_to_init_from_inside_do_nothing() {
    let mut h = harness_with_init();
    tree(&mut h, &[(3, MAIN)]);
    for sig in [SIGKILL, SIGSTOP, SIGSEGV, SIGCHLD] {
        let sig_arg = i32::from(sig);
        assert_eq!(step_as(&mut h, 3, |c| sys_kill(c, 1, sig_arg)), SyscallOutcome::ok(0));
        for pid in [1, MAIN] {
            let p = h.kernel.processes.get(&pid);
            let untouched = |p: &ProcessEntry| !p.stopped && (p.sig_pending.mask() & sig_bit(sig)) == 0;
            assert!(p.is_some_and(untouched), "signal {sig} to init reached PID {pid}");
        }
    }
    assert!(!h.kernel.has_pending_sigkill(MAIN, MAIN));
    assert!(h.kernel.processes.get(&1).is_some_and(|p| p.group_exit_status.is_none()));
}

#[test]
fn embedder_signals_go_to_the_main_process_and_may_kill_it_through_pid1() {
    let mut h = harness_with_init();
    assert!(h.kernel.apply_embedder_signal(SIGTERM));
    assert_eq!(take_pending(&mut h, MAIN, SIGTERM), Some(0));
    assert!(h.kernel.apply_embedder_signal_to_pid(1, SIGKILL), "from outside, init can be killed");
    assert!(h.kernel.has_pending_sigkill(MAIN, MAIN));
}

#[test]
fn without_the_builtin_init_pid1_is_the_main_process() {
    let mut h = SyscallHarness::new();
    assert!(!h.kernel.has_builtin_init());
    assert_eq!(h.kernel.main_pid, 1);
    tree(&mut h, &[(2, 1), (3, 2)]);
    assert!(h.kernel.retire_process(2, 0));
    assert_eq!(ppid_of(&h, 3), Some(1));
    assert!(h.kernel.retire_process(3, 0));
    assert_eq!(h.kernel.zombies.get(&3).map(|z| z.ppid), Some(1), "PID 1 must wait for it");
}

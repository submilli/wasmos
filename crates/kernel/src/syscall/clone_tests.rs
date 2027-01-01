//! Unit tests for `clone` flag combinations, `F_DUPFD` rlimit errors, and `execve` execute
//! permission checks (`docs/abi.md` §5.4; `docs/arch-plan.md` M3-09).

#![forbid(unsafe_code)]

use wasmos_abi::linux::{
    CLONE_CHILD_CLEARTID, CLONE_CHILD_SETTID, CLONE_DETACHED, CLONE_FILES, CLONE_FS,
    CLONE_PARENT_SETTID, CLONE_PIDFD, CLONE_SETTLS, CLONE_SIGHAND, CLONE_SYSVSEM, CLONE_THREAD,
    CLONE_VFORK, CLONE_VM, F_DUPFD, F_DUPFD_CLOEXEC, WNOHANG,
};
use wasmos_abi::signal::SIGCHLD;
use wasmos_abi::syscalls::nr;
use wasmos_abi::wire::RUsage;
use wasmos_abi::{Errno, kernel_block};

use crate::mem::{GuestMem, GuestMemExt};
use crate::state::tests::insert_test_proc_and_thread;
use crate::state::{ForkRequest, ZombieChild};
use crate::syscall::harness::SyscallHarness;
use crate::syscall::io::sys_fcntl;
use crate::syscall::process::{
    sys_exit, sys_exit_group, sys_fork, sys_getpgid, sys_getsid, sys_setpgid, sys_setsid,
    sys_wait4,
};
use crate::syscall::seam::{SyscallControl, SyscallOutcome};

const CLONE_NEWTIME: u64 = 0x0000_0080;
const CLONE_PTRACE: u64 = 0x0000_2000;
const CLONE_PARENT: u64 = 0x0000_8000;
const CLONE_NEWNS: u64 = 0x0002_0000;
const CLONE_NEWCGROUP: u64 = 0x0200_0000;
const CLONE_NEWUTS: u64 = 0x0400_0000;
const CLONE_NEWIPC: u64 = 0x0800_0000;
const CLONE_NEWUSER: u64 = 0x1000_0000;
const CLONE_NEWPID: u64 = 0x2000_0000;
const CLONE_NEWNET: u64 = 0x4000_0000;
const SIGUSR1: u64 = 10;

fn forks(outcome: &SyscallOutcome) -> Option<ForkRequest> {
    match outcome {
        SyscallOutcome::Control(SyscallControl::Fork(req)) => Some(*req),
        _ => None,
    }
}

#[test]
fn clone_accepts_fork_vfork_and_tid_flag_combinations_on_null_stack() {
    let sigchld = u64::from(SIGCHLD);
    for (label, flags) in [
        ("plain SIGCHLD", sigchld),
        ("CLONE_VFORK | SIGCHLD", CLONE_VFORK | sigchld),
        ("CLONE_VM | CLONE_VFORK | SIGCHLD", CLONE_VM | CLONE_VFORK | sigchld),
    ] {
        let mut h = SyscallHarness::new();
        assert_eq!(
            forks(&h.step_nr(nr::CLONE, &[flags, 0, 0, 0, 0])),
            Some(ForkRequest::default()),
            "SYS_clone {label}"
        );
        let mut h2 = SyscallHarness::new();
        assert_eq!(
            forks(&h2.step_import("SYS__syscall", None, &[u64::from(nr::CLONE), flags, 0, 0, 0, 0, 0])),
            Some(ForkRequest::default()),
            "SYS__syscall(CLONE) {label}"
        );
    }

    // TID flags are honoured only when set.
    let mut h = SyscallHarness::new();
    let ptid = 0x2_1000_u64;
    let ctid = 0x2_2000_u64;
    assert_eq!(
        forks(&h.step_nr(nr::CLONE, &[sigchld, 0, ptid, 0, ctid])),
        Some(ForkRequest::default())
    );
    let tid_flags = CLONE_VM | CLONE_VFORK | CLONE_PARENT_SETTID | CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID | sigchld;
    assert_eq!(
        forks(&h.step_nr(nr::CLONE, &[tid_flags, 0, ptid, 0, ctid])),
        Some(ForkRequest {
            parent_tid_ptr: Some(ptid),
            child_tid_ptr: Some(ctid),
            clear_child_tid: ctid,
            pidfd_ptr: None,
        })
    );

    // `CLONE_PIDFD` writes the pidfd to `ptid_ptr`, refuses `CLONE_PARENT_SETTID` (`EINVAL`),
    // and validates `ptid_ptr` writability before unwinding (`EFAULT` on null).
    let pidfd_addr = h.alloc(8);
    assert_eq!(
        forks(&h.step_nr(nr::CLONE, &[CLONE_PIDFD | sigchld, 0, pidfd_addr, 0, 0])),
        Some(ForkRequest { pidfd_ptr: Some(pidfd_addr), ..ForkRequest::default() })
    );
    assert_eq!(
        h.step_nr(nr::CLONE, &[CLONE_PIDFD | sigchld, 0, 0, 0, 0]),
        SyscallOutcome::err(Errno::Efault)
    );
    assert_eq!(
        h.step_nr(nr::CLONE, &[CLONE_PIDFD | CLONE_PARENT_SETTID | sigchld, 0, pidfd_addr, 0, 0]),
        SyscallOutcome::err(Errno::Einval)
    );
}

#[test]
fn clone_refuses_unsupported_flags_exit_signals_and_non_null_stacks() {
    let sigchld = u64::from(SIGCHLD);
    let enosys = SyscallOutcome::err(Errno::Enosys);
    let cases = [
        ("CLONE_VM without CLONE_VFORK", CLONE_VM | sigchld, 0),
        ("non-null stack on plain fork", sigchld, 0x4_0000),
        ("CLONE_VM | CLONE_VFORK with own stack", CLONE_VM | CLONE_VFORK | sigchld, 0x4_0000),
        ("CLONE_VFORK with own stack", CLONE_VFORK | sigchld, 0x4_0000),
        ("no exit signal", 0, 0),
        ("CLONE_VM | CLONE_VFORK without SIGCHLD", CLONE_VM | CLONE_VFORK, 0),
        ("SIGUSR1 exit signal", SIGUSR1, 0),
        ("CLONE_FS", CLONE_FS | sigchld, 0),
        ("CLONE_FILES", CLONE_FILES | sigchld, 0),
        ("CLONE_SIGHAND", CLONE_SIGHAND | sigchld, 0),
        ("CLONE_PTRACE", CLONE_PTRACE | sigchld, 0),
        ("CLONE_PARENT", CLONE_PARENT | sigchld, 0),
        ("CLONE_THREAD", CLONE_VM | CLONE_SIGHAND | CLONE_THREAD, 0),
        ("CLONE_SYSVSEM", CLONE_SYSVSEM | sigchld, 0),
        ("CLONE_SETTLS", CLONE_SETTLS | sigchld, 0),
        ("CLONE_DETACHED", CLONE_DETACHED | sigchld, 0),
        ("CLONE_NEWTIME", CLONE_NEWTIME | sigchld, 0),
        ("CLONE_NEWNS", CLONE_NEWNS | sigchld, 0),
        ("CLONE_NEWCGROUP", CLONE_NEWCGROUP | sigchld, 0),
        ("CLONE_NEWUTS", CLONE_NEWUTS | sigchld, 0),
        ("CLONE_NEWIPC", CLONE_NEWIPC | sigchld, 0),
        ("CLONE_NEWUSER", CLONE_NEWUSER | sigchld, 0),
        ("CLONE_NEWPID", CLONE_NEWPID | sigchld, 0),
        ("CLONE_NEWNET", CLONE_NEWNET | sigchld, 0),
        ("unknown high bit", (1_u64 << 40) | sigchld, 0),
    ];

    for (label, flags, stack) in cases {
        let mut h = SyscallHarness::new();
        assert_eq!(h.step_nr(nr::CLONE, &[flags, stack, 0, 0, 0]), enosys, "SYS_clone: {label}");
        assert_eq!(
            h.mem.read_u32(SyscallHarness::KB_ADDR.saturating_add(kernel_block::STATE_OFFSET)),
            Ok(kernel_block::STATE_RUNNING),
            "state must stay running on refusal: {label}"
        );
        assert_eq!(
            h.kernel.threads.get(&1).and_then(|t| t.frame_buf_addr),
            None,
            "refused clone must not allocate frame buffer: {label}"
        );
        assert_eq!(
            h.step_import("SYS__syscall", None, &[u64::from(nr::CLONE), flags, stack, 0, 0, 0, 0]),
            enosys,
            "SYS__syscall(CLONE): {label}"
        );
    }
}

#[test]
fn fcntl_dupfd_returns_einval_at_or_above_rlimit_nofile() {
    let mut h = SyscallHarness::new();
    if let Some(p) = h.kernel.processes.get_mut(&1) {
        p.rlimits = p.rlimits.with(wasmos_abi::linux::RLIMIT_NOFILE, (6, 6));
    }
    assert_eq!(h.call(|c| sys_fcntl(c, 0, F_DUPFD, 6)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_fcntl(c, 0, F_DUPFD_CLOEXEC, 10)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_fcntl(c, 99, F_DUPFD, 10)), SyscallOutcome::err(Errno::Ebadf));
    assert_eq!(h.call(|c| sys_fcntl(c, 0, F_DUPFD_CLOEXEC, 5)), SyscallOutcome::ok(5));
    // Now fd 5 is occupied and min_fd=5 < RLIMIT_NOFILE=6, so no slot remains -> EMFILE.
    assert_eq!(h.call(|c| sys_fcntl(c, 0, F_DUPFD_CLOEXEC, 5)), SyscallOutcome::err(Errno::Emfile));
}

#[test]
fn wait4_reaps_zombie_respects_wnohang_and_wakes_on_child_exit() {
    let mut h = SyscallHarness::new();
    assert_eq!(h.call(|c| sys_wait4(c, -1, 0, 0, 0)), SyscallOutcome::err(Errno::Echild));

    insert_test_proc_and_thread(&mut h.kernel, 2, 2, 0x2_0000);
    if let Some(c) = h.kernel.processes.get_mut(&2) {
        c.ppid = 1;
    }
    let status_ptr = h.alloc(16);
    let ru_ptr = h.alloc(144);
    assert_eq!(h.call(|c| sys_wait4(c, -1, status_ptr, WNOHANG, 0)), SyscallOutcome::ok(0));

    let out = h.run_fn_with_wakeup(
        |c| sys_wait4(c, -1, status_ptr, 0, ru_ptr),
        |k, _m| {
            k.processes.remove(&2);
            k.zombies.insert(
                2,
                ZombieChild {
                    ppid: 1,
                    pgid: 2,
                    wait_status: 7 << 8,
                    usage: crate::cputime::ChildExitUsage::default(),
                    shown: crate::state::ExitedProc::default(),
                },
            );
        },
    );
    assert_eq!(out, SyscallOutcome::ok(2));
    assert_eq!(h.mem.read_i32(status_ptr), Ok(7 << 8));
    assert_eq!(h.mem.read_struct::<RUsage>(ru_ptr), Ok(RUsage::default()));
    assert!(!h.kernel.zombies.contains_key(&2));
}

#[test]
fn setpgid_setsid_and_exit_codes_behave_per_linux() {
    let mut h = SyscallHarness::new();
    insert_test_proc_and_thread(&mut h.kernel, 5, 5, 0x2_0000);
    h.pid = 5;
    h.tid = 5;
    if let Some(p) = h.kernel.processes.get_mut(&5) {
        p.pgid = 1;
        p.sid = 1;
    }
    assert_eq!(h.call(|c| sys_setpgid(c, 0, 5)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_getpgid(c, 0)), SyscallOutcome::ok(5));
    assert_eq!(h.call(sys_setsid), SyscallOutcome::ok(5));
    assert_eq!(h.call(|c| sys_getsid(c, 0)), SyscallOutcome::ok(5));

    assert_eq!(h.call(|c| sys_exit(c, 9)), SyscallOutcome::Control(SyscallControl::ExitThread { code: 9 }));
    assert_eq!(h.kernel.threads.get(&5).and_then(|t| t.thread_exit_code), Some(9));
    assert_eq!(
        h.call(|c| sys_exit_group(c, 3)),
        SyscallOutcome::Control(SyscallControl::ExitGroup { code: 3 })
    );
    assert_eq!(h.kernel.processes.get(&5).and_then(|p| p.group_exit_status), Some(3 << 8));
}

#[test]
fn fork_sets_unwinding_and_refuses_inside_signal_handler() {
    let mut h = SyscallHarness::new();
    assert_eq!(
        h.call(|c| sys_fork(c, ForkRequest::default())),
        SyscallOutcome::Control(SyscallControl::Fork(ForkRequest::default()))
    );
    assert_eq!(
        h.mem.read_u32(SyscallHarness::KB_ADDR.saturating_add(kernel_block::STATE_OFFSET)),
        Ok(kernel_block::STATE_UNWINDING)
    );

    let _ = h.mem.write_u32(SyscallHarness::KB_ADDR.saturating_add(kernel_block::SIG_DEPTH_OFFSET), 1);
    assert_eq!(h.call(|c| sys_fork(c, ForkRequest::default())), SyscallOutcome::err(Errno::Enosys));
}

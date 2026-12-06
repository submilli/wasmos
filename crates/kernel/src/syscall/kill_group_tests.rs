//! `kill(-pgid, sig)` on a process group whose members have exited but are not yet reaped.

use wasmos_abi::Errno;
use wasmos_abi::signal::SIGTERM;

use crate::cputime::ChildExitUsage;
use crate::state::{ExitedProc, ZombieChild};
use crate::syscall::seam::SyscallOutcome;
use crate::syscall::signal::sys_kill;
use crate::syscall::SyscallHarness;

fn zombie(ppid: i32, pgid: i32) -> ZombieChild {
    let shown = ExitedProc { comm: "gone".to_string(), sid: 1, started_ns: 0 };
    ZombieChild { ppid, pgid, wait_status: 0, usage: ChildExitUsage::default(), shown }
}

#[test]
fn a_group_of_only_zombies_still_exists() {
    let mut h = SyscallHarness::new();
    h.kernel.zombies.insert(9, zombie(1, 9));
    h.kernel.zombies.insert(10, zombie(1, 9));
    assert_eq!(h.call(|c| sys_kill(c, -9, 0)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_kill(c, -9, i32::from(SIGTERM))), SyscallOutcome::ok(0));
    assert!(h.kernel.zombies.contains_key(&9) && h.kernel.zombies.contains_key(&10));
}

#[test]
fn a_group_without_members_does_not_exist() {
    let mut h = SyscallHarness::new();
    h.kernel.zombies.insert(9, zombie(1, 9));
    assert_eq!(h.call(|c| sys_kill(c, -11, 0)), SyscallOutcome::err(Errno::Esrch));
}

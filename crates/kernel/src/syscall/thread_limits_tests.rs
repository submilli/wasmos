//! Engine-free unit tests for M5-07 thread limits: `pids.max` counting processes, threads, and
//! unreaped zombies, `/sys/fs/cgroup/pids.{max,current,events}`, and `RLIMIT_NPROC` persistence
//! and enforcement on `fork`, `clone`, `clone3`, `SYS_thread_clone`, and `SYS_spawn`.

#![allow(clippy::panic)]

use wasmos_abi::linux::{
    CLONE_CHILD_CLEARTID, CLONE_CHILD_SETTID, CLONE_FILES, CLONE_FS, CLONE_PARENT_SETTID,
    CLONE_SIGHAND, CLONE_THREAD, CLONE_VM, RLIMIT_NPROC,
};
use wasmos_abi::signal::SIGCHLD;
use wasmos_abi::syscalls::nr;
use wasmos_abi::wire::Rlimit64;
use wasmos_abi::{Errno, kernel_block};

use super::SyscallHarness;
use super::process::{sys_fork, sys_thread_clone};
use super::seam::{SyscallControl, SyscallOutcome};
use super::spawn_async::sys_spawn_async;
use crate::cputime::ChildExitUsage;
use crate::mem::{GuestMemExt, GuestMemory};
use crate::state::{DEFAULT_PIDS_MAX, ForkRequest, ThreadEntry, ZombieChild};

const THREAD_CLONE_REQ_FLAGS: u64 = CLONE_VM
    | CLONE_FS
    | CLONE_FILES
    | CLONE_SIGHAND
    | CLONE_THREAD
    | CLONE_PARENT_SETTID
    | CLONE_CHILD_SETTID
    | CLONE_CHILD_CLEARTID;

fn write_rlimit(h: &mut SyscallHarness, ptr: u64, cur: u64, max: u64) {
    assert_eq!(h.mem.write_struct(ptr, &Rlimit64 { cur, max }), Ok(()));
}

#[test]
fn rlimit_nproc_persists_validates_and_enforces_fork_clone_thread_and_spawn() {
    let mut h = SyscallHarness::new();
    let new_lim = h.alloc(16);
    let old_lim = h.alloc(16);
    let ptid = h.alloc(8);
    let ctid = h.alloc(8);
    let boot = h.alloc(32);
    let clone_args = h.alloc(88);
    let spawn_path = h.alloc_cstr("/bin/app");
    let argv_ptr = h.alloc(16);
    let envp_ptr = h.alloc(8);
    assert_eq!(h.mem.write_u64(argv_ptr, spawn_path), Ok(()));
    assert_eq!(h.mem.write_u64(argv_ptr.saturating_add(8), 0), Ok(()));
    assert_eq!(h.mem.write_u64(envp_ptr, 0), Ok(()));
    assert_eq!(h.mem.write_u64(clone_args.saturating_add(32), u64::from(SIGCHLD)), Ok(()));
    assert_eq!(h.mem.write_i32(ptid, 0x5555), Ok(()));
    assert_eq!(h.mem.write_i32(ctid, 0x6666), Ok(()));

    // Default RLIMIT_NPROC matches DEFAULT_PIDS_MAX; cur > max fails with EINVAL.
    assert_eq!(
        h.step_nr(nr::PRLIMIT64, &[0, u64::try_from(RLIMIT_NPROC).unwrap_or(6), 0, old_lim]),
        SyscallOutcome::ok(0)
    );
    assert_eq!(
        h.mem.read_struct::<Rlimit64>(old_lim),
        Ok(Rlimit64 { cur: DEFAULT_PIDS_MAX, max: DEFAULT_PIDS_MAX })
    );
    write_rlimit(&mut h, new_lim, 10, 5);
    assert_eq!(
        h.step_nr(nr::SETRLIMIT, &[u64::try_from(RLIMIT_NPROC).unwrap_or(6), new_lim]),
        SyscallOutcome::err(Errno::Einval)
    );

    // Lower RLIMIT_NPROC to {0, 4}: fork, clone, clone3, thread_clone, and spawn all fail EAGAIN
    // without allocating a fork frame buffer, mutating kernel-block state, or writing ptid/ctid.
    write_rlimit(&mut h, new_lim, 0, 4);
    assert_eq!(
        h.step_nr(nr::PRLIMIT64, &[0, u64::try_from(RLIMIT_NPROC).unwrap_or(6), new_lim, old_lim]),
        SyscallOutcome::ok(0)
    );
    assert_eq!(
        h.mem.read_struct::<Rlimit64>(old_lim),
        Ok(Rlimit64 { cur: DEFAULT_PIDS_MAX, max: DEFAULT_PIDS_MAX })
    );

    let next_pid_before = h.kernel.next_pid;
    let ofds_before = h.kernel.open_files.len();
    assert_eq!(h.call(|c| sys_fork(c, ForkRequest::default())), SyscallOutcome::err(Errno::Eagain));
    assert_eq!(
        h.kernel.threads.get(&1).and_then(|t| t.frame_buf_addr),
        None,
        "EAGAIN on fork must not lazily allocate a fork frame buffer"
    );
    assert_eq!(
        h.mem.read_u32(SyscallHarness::KB_ADDR.saturating_add(kernel_block::STATE_OFFSET)),
        Ok(kernel_block::STATE_RUNNING)
    );
    assert_eq!(
        h.step_nr(nr::CLONE, &[u64::from(SIGCHLD), 0, 0, 0, 0]),
        SyscallOutcome::err(Errno::Eagain)
    );
    assert_eq!(
        h.step_nr(nr::CLONE3, &[clone_args, 88]),
        SyscallOutcome::err(Errno::Eagain)
    );
    assert_eq!(
        h.call(|c| sys_thread_clone(c, THREAD_CLONE_REQ_FLAGS, 0x3_0000, ptid, boot, ctid)),
        SyscallOutcome::err(Errno::Eagain)
    );
    assert_eq!(h.kernel.next_pid, next_pid_before, "EAGAIN must not allocate a tid");
    assert_eq!(h.mem.read_i32(ptid), Ok(0x5555), "EAGAIN must not overwrite ptid");
    assert_eq!(h.mem.read_i32(ctid), Ok(0x6666), "EAGAIN must not overwrite ctid");
    assert_eq!(
        h.call(|c| sys_spawn_async(c, spawn_path, argv_ptr, envp_ptr, 0)),
        SyscallOutcome::err(Errno::Eagain)
    );
    assert_eq!(h.kernel.open_files.len(), ofds_before);
    assert_eq!(h.kernel.pids_max_events, 0, "RLIMIT_NPROC refusal must not bump pids.events");

    // Raise RLIMIT_NPROC to {2, 4}: 1 live thread -> thread_clone succeeds; at 2 tasks -> EAGAIN;
    // unreaped zombie also counts until reaped.
    write_rlimit(&mut h, new_lim, 2, 4);
    assert_eq!(
        h.step_nr(nr::SETRLIMIT, &[u64::try_from(RLIMIT_NPROC).unwrap_or(6), new_lim]),
        SyscallOutcome::ok(0)
    );
    assert!(matches!(
        h.call(|c| sys_thread_clone(c, THREAD_CLONE_REQ_FLAGS, 0x3_0000, ptid, boot, ctid)),
        SyscallOutcome::Control(SyscallControl::CloneThread(_))
    ));

    // Add a live sibling thread (task_count == 2 >= 2) -> EAGAIN.
    h.kernel.threads.insert(2, ThreadEntry::new(2, 1, 0x2_0000));
    if let Some(p) = h.kernel.processes.get_mut(&1) {
        p.threads.push(2);
    }
    assert_eq!(
        h.call(|c| sys_thread_clone(c, THREAD_CLONE_REQ_FLAGS, 0x3_0000, ptid, boot, ctid)),
        SyscallOutcome::err(Errno::Eagain)
    );
    assert_eq!(h.call(|c| sys_fork(c, ForkRequest::default())), SyscallOutcome::err(Errno::Eagain));

    // Remove thread 2, add an unreaped zombie (task_count == 2) -> still EAGAIN until reaped.
    h.kernel.threads.remove(&2);
    if let Some(p) = h.kernel.processes.get_mut(&1) {
        p.threads.retain(|&t| t != 2);
    }
    h.kernel.zombies.insert(
        9,
        ZombieChild { ppid: 1, pgid: 1, wait_status: 0, usage: ChildExitUsage::default(), shown: crate::state::ExitedProc::default() },
    );
    assert_eq!(h.call(|c| sys_fork(c, ForkRequest::default())), SyscallOutcome::err(Errno::Eagain));
    h.kernel.zombies.remove(&9);
    assert!(matches!(
        h.call(|c| sys_thread_clone(c, THREAD_CLONE_REQ_FLAGS, 0x3_0000, ptid, boot, ctid)),
        SyscallOutcome::Control(SyscallControl::CloneThread(_))
    ));
}

#[test]
fn pids_max_counts_threads_overrides_unlimited_rlimit_nproc_and_updates_cgroup() {
    let mut h = SyscallHarness::new();
    h.kernel.pids_max = 3;
    let new_lim = h.alloc(16);
    let boot = h.alloc(32);
    let spawn_path = h.alloc_cstr("/bin/app");
    let argv_ptr = h.alloc(16);
    let envp_ptr = h.alloc(8);
    assert_eq!(h.mem.write_u64(argv_ptr, spawn_path), Ok(()));
    assert_eq!(h.mem.write_u64(argv_ptr.saturating_add(8), 0), Ok(()));
    assert_eq!(h.mem.write_u64(envp_ptr, 0), Ok(()));

    // Guest raises RLIMIT_NPROC to RLIM_INFINITY; pids.max must still enforce the OS ceiling.
    write_rlimit(&mut h, new_lim, u64::MAX, u64::MAX);
    assert_eq!(
        h.step_nr(nr::SETRLIMIT, &[u64::try_from(RLIMIT_NPROC).unwrap_or(6), new_lim]),
        SyscallOutcome::ok(0)
    );

    let view1 = h.kernel.build_proc_view();
    assert_eq!(h.kernel.vfs.read_all("/sys/fs/cgroup/pids.max", &view1), Ok(b"3\n".to_vec()));
    assert_eq!(h.kernel.vfs.read_all("/sys/fs/cgroup/pids.current", &view1), Ok(b"1\n".to_vec()));
    assert_eq!(h.kernel.vfs.read_all("/sys/fs/cgroup/pids.events", &view1), Ok(b"max 0\n".to_vec()));

    // Add 2 sibling threads so PID 1 holds all 3 slots in pids.max.
    for tid in [2, 3] {
        h.kernel.threads.insert(tid, ThreadEntry::new(tid, 1, 0x2_0000));
        if let Some(p) = h.kernel.processes.get_mut(&1) {
            p.threads.push(tid);
        }
    }
    let view3 = h.kernel.build_proc_view();
    assert_eq!(h.kernel.vfs.read_all("/sys/fs/cgroup/pids.current", &view3), Ok(b"3\n".to_vec()));

    assert_eq!(
        h.call(|c| sys_thread_clone(c, THREAD_CLONE_REQ_FLAGS, 0x3_0000, 0, boot, 0)),
        SyscallOutcome::err(Errno::Eagain)
    );
    assert_eq!(h.call(|c| sys_fork(c, ForkRequest::default())), SyscallOutcome::err(Errno::Eagain));
    assert_eq!(
        h.call(|c| sys_spawn_async(c, spawn_path, argv_ptr, envp_ptr, 0)),
        SyscallOutcome::err(Errno::Eagain)
    );

    let view_after = h.kernel.build_proc_view();
    assert_eq!(
        h.kernel.vfs.read_all("/sys/fs/cgroup/pids.events", &view_after),
        Ok(b"max 3\n".to_vec())
    );
}

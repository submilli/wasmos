//! Engine-free process lifecycle, `fork`/`clone`, `dl*`, session/pgid, and `wait4` syscalls.

#[path = "spawn_exec.rs"]
mod spawn_exec;
pub use spawn_exec::*;

use wasmos_abi::linux::{
    CLONE_CHILD_CLEARTID, CLONE_CHILD_SETTID, CLONE_FILES, CLONE_FS, CLONE_PARENT_SETTID,
    CLONE_SIGHAND, CLONE_THREAD, CLONE_VFORK, CLONE_VM, CSIGNAL, THREAD_CLONE_FLAGS, WCONTINUED,
    WNOHANG, WUNTRACED,
};
use wasmos_abi::{Errno, kernel_block};

use super::{SuspendError, SyscallEnv, check_and_deliver_signals};
use crate::dylink::DlopenRequest;
use crate::signal::{SA_NOCLDSTOP, SIGCHLD, fork_refused_in_handler_mem};
use crate::state::{ForkRequest, ThreadCloneRequest, WaitReason};

/// `SYS_fork`: marks the calling thread's kernel block `STATE_UNWINDING` (`docs/abi.md` §8).
pub fn sys_fork(env: &mut dyn SyscallEnv, req: ForkRequest) -> Result<i64, Errno> {
    if fork_refused_in_handler_mem(env.kernel(), env) {
        return Err(Errno::Enosys);
    }
    let kb_addr = env.kernel().active_thread()?.kb_addr;
    if kb_addr == 0 {
        return Err(Errno::Efault);
    }
    env.write_u32(kb_addr.saturating_add(kernel_block::STATE_OFFSET), kernel_block::STATE_UNWINDING)?;
    env.kernel_mut().active_thread_mut()?.fork_requested = Some(req);
    Ok(0)
}

/// `SYS_clone(flags, child_stack, ptid_ptr, tls, ctid_ptr)` process-fork path.
pub fn sys_clone(
    env: &mut dyn SyscallEnv,
    flags: u64,
    child_stack: u64,
    ptid_ptr: u64,
    _tls: u64,
    ctid_ptr: u64,
) -> Result<i64, Errno> {
    let is_vfork = (flags & (CLONE_VM | CLONE_VFORK)) == (CLONE_VM | CLONE_VFORK);
    if ((flags & CLONE_VM) == 0 || is_vfork) && child_stack == 0 {
        let fork_req = ForkRequest {
            parent_tid_ptr: ((flags & CLONE_PARENT_SETTID) != 0 && ptid_ptr != 0).then_some(ptid_ptr),
            child_tid_ptr: ((flags & CLONE_CHILD_SETTID) != 0 && ctid_ptr != 0).then_some(ctid_ptr),
            clear_child_tid: if (flags & CLONE_CHILD_CLEARTID) != 0 { ctid_ptr } else { 0 },
        };
        return sys_fork(env, fork_req);
    }
    Err(Errno::Enosys)
}

/// `SYS_thread_clone(flags, sp, ptid_ptr, boot_u64, ctid_ptr)`.
pub fn sys_thread_clone(
    env: &mut dyn SyscallEnv,
    flags: u64,
    sp: u64,
    ptid_ptr: u64,
    boot_u64: u64,
    ctid_ptr: u64,
) -> Result<Result<i64, Errno>, SuspendError> {
    let required = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
    if (flags & required) != required || (flags & !(THREAD_CLONE_FLAGS | CSIGNAL)) != 0 || sp == 0 || boot_u64 == 0 {
        return Ok(Err(Errno::Einval));
    }
    let child_tid = env.kernel_mut().alloc_task_id();
    if (flags & CLONE_PARENT_SETTID) != 0 && ptid_ptr != 0 {
        if let Err(e) = env.write_i32(ptid_ptr, child_tid) {
            return Ok(Err(e));
        }
    }
    if (flags & CLONE_CHILD_SETTID) != 0 && ctid_ptr != 0 {
        if let Err(e) = env.write_i32(ctid_ptr, child_tid) {
            return Ok(Err(e));
        }
    }
    let clear_child_tid = if (flags & CLONE_CHILD_CLEARTID) != 0 { ctid_ptr } else { 0 };
    let boot_ptr = i64::from_ne_bytes(boot_u64.to_ne_bytes());
    if let Ok(t) = env.kernel_mut().active_thread_mut() {
        t.clone_thread_requested = Some(ThreadCloneRequest { child_tid, sp, boot_ptr, clear_child_tid });
    }
    env.suspend()?;
    Ok(Ok(i64::from(child_tid)))
}

fn write_dl_err(env: &mut dyn SyscallEnv, err_buf: u64, err_cap: u64, msg: &str) {
    if err_buf == 0 || err_cap == 0 {
        return;
    }
    let max_bytes = usize::try_from(err_cap.saturating_sub(1)).unwrap_or(0).min(512);
    let take = msg.len().min(max_bytes);
    let mut out = Vec::with_capacity(take.saturating_add(1));
    if let Some(s) = msg.as_bytes().get(..take) {
        out.extend_from_slice(s);
    }
    out.push(0);
    let _ = env.write_bytes(err_buf, &out);
}

/// `SYS_dlopen(path, flags, ctors_buf, ctors_cap, err_buf, err_cap)`.
#[allow(clippy::too_many_arguments)]
pub fn sys_dlopen(
    env: &mut dyn SyscallEnv,
    path_ptr: u64,
    flags: i32,
    ctors_buf: u64,
    ctors_cap: u64,
    err_buf: u64,
    err_cap: u64,
) -> Result<i64, SuspendError> {
    let has_dyn = match env.kernel().active_proc() {
        Ok(p) => p.is_dynamic || env.is_dynamic_with_modules(),
        Err(e) => return Ok(e.to_syscall_ret()),
    };
    if !has_dyn {
        if err_buf != 0 && err_cap > 0 {
            let msg = b"Dynamic loading not supported in static binary\0";
            let take = msg.len().min(usize::try_from(err_cap).unwrap_or(0));
            if let Some(slice) = msg.get(..take) {
                let _ = env.write_bytes(err_buf, slice);
            }
        }
        return Ok(Errno::Enosys.to_syscall_ret());
    }
    let path = if path_ptr == 0 {
        None
    } else {
        match env.read_cstr(path_ptr) {
            Ok(s) => Some(s),
            Err(e) => return Ok(e.to_syscall_ret()),
        }
    };
    if let Ok(t) = env.kernel_mut().active_thread_mut() {
        t.dlopen_requested = Some(DlopenRequest { path, flags, ctors_buf, ctors_cap, err_buf, err_cap });
    }
    env.suspend()?;
    Ok(env.kernel_mut().active_thread_mut().ok().and_then(|t| t.dlopen_result.take()).unwrap_or(-1))
}

/// `SYS_dlsym(handle, name_ptr, out_addr, err_buf, err_cap)`.
pub fn sys_dlsym(
    env: &mut dyn SyscallEnv,
    handle: i64,
    name_ptr: u64,
    out_addr: u64,
    err_buf: u64,
    err_cap: u64,
) -> i64 {
    if env.read_cstr(name_ptr).is_err() {
        return Errno::Efault.to_syscall_ret();
    }
    let has_dyn = match env.kernel().active_proc() {
        Ok(p) => p.is_dynamic || env.is_dynamic_with_modules(),
        Err(e) => return e.to_syscall_ret(),
    };
    if !has_dyn {
        write_dl_err(env, err_buf, err_cap, "Dynamic loading not supported in static binary");
        return -1;
    }
    env.dl_sym(handle, name_ptr, out_addr, err_buf, err_cap)
}

/// `SYS_dlclose(handle)`.
pub fn sys_dlclose(env: &mut dyn SyscallEnv, handle: i64) -> i64 {
    if handle <= 0 { -1 } else { env.dl_close(handle) }
}

/// `SYS_dladdr(addr, info_ptr)`.
pub fn sys_dladdr(env: &mut dyn SyscallEnv, addr: u64, info_ptr: u64) -> i64 {
    if addr == 0 || info_ptr == 0 { 0 } else { env.dl_addr(addr, info_ptr) }
}

/// `SYS_exit(code)`: exits the calling thread (`Terminated("thread_exit")`).
pub fn sys_exit(env: &mut dyn SyscallEnv, code: i32) -> Result<Result<i64, Errno>, SuspendError> {
    if let Ok(t) = env.kernel_mut().active_thread_mut() {
        t.thread_exit_code = Some(code);
    }
    Err(SuspendError::Terminated("thread_exit"))
}

/// `SYS_exit_group(code)`: exits all threads in the calling process (`Terminated("process_exit_group")`).
pub fn sys_exit_group(env: &mut dyn SyscallEnv, code: i32) -> Result<Result<i64, Errno>, SuspendError> {
    if let Ok(p) = env.kernel_mut().active_proc_mut() {
        p.group_exit_status = Some((code & 0xff) << 8);
    }
    Err(SuspendError::Terminated("process_exit_group"))
}

/// `SYS_set_tid_address(tidptr)`.
pub fn sys_set_tid_address(env: &mut dyn SyscallEnv, tidptr: u64) -> Result<i64, Errno> {
    let t = env.kernel_mut().active_thread_mut()?;
    t.clear_child_tid = tidptr;
    Ok(i64::from(t.tid))
}

/// `SYS_umask(mask)`.
pub fn sys_umask(env: &mut dyn SyscallEnv, mask_raw: i32) -> Result<i64, Errno> {
    let mask = u32::try_from(mask_raw & 0o777).unwrap_or(0o022);
    let p = env.kernel_mut().active_proc_mut()?;
    let prev = p.umask;
    p.umask = mask;
    Ok(i64::from(prev))
}

/// `SYS_getpid()`.
pub fn sys_getpid(env: &mut dyn SyscallEnv) -> Result<i64, Errno> {
    env.kernel().active_proc().map(|p| i64::from(p.pid))
}

/// `SYS_getppid()`.
pub fn sys_getppid(env: &mut dyn SyscallEnv) -> Result<i64, Errno> {
    env.kernel().active_proc().map(|p| i64::from(p.ppid))
}

/// `SYS_gettid()`.
pub fn sys_gettid(env: &mut dyn SyscallEnv) -> Result<i64, Errno> {
    env.kernel().active_thread().map(|t| i64::from(t.tid))
}

/// `SYS_getuid` / `SYS_geteuid` / `SYS_getgid` / `SYS_getegid`.
pub fn sys_getugid(_env: &mut dyn SyscallEnv) -> Result<i64, Errno> {
    Ok(0)
}

/// `SYS_getresuid` / `SYS_getresgid`.
pub fn sys_getresugid(env: &mut dyn SyscallEnv, r_ptr: u64, e_ptr: u64, s_ptr: u64) -> Result<i64, Errno> {
    for ptr in [r_ptr, e_ptr, s_ptr] {
        if ptr != 0 {
            env.write_u32(ptr, 0)?;
        }
    }
    Ok(0)
}

/// `SYS_setpgid(target_pid, pgid)`.
pub fn sys_setpgid(env: &mut dyn SyscallEnv, target_pid: i32, pgid: i32) -> Result<i64, Errno> {
    if pgid < 0 {
        return Err(Errno::Einval);
    }
    let cur_pid = env.kernel().current_pid;
    let pid_key = if target_pid == 0 { cur_pid } else { target_pid };
    let new_pg = if pgid == 0 { pid_key } else { pgid };
    env.kernel_mut().processes.get_mut(&pid_key).ok_or(Errno::Esrch)?.pgid = new_pg;
    Ok(0)
}

/// `SYS_getpgid(target_pid)`.
pub fn sys_getpgid(env: &mut dyn SyscallEnv, target_pid: i32) -> Result<i64, Errno> {
    let pid_key = if target_pid == 0 { env.kernel().current_pid } else { target_pid };
    env.kernel().processes.get(&pid_key).map(|p| i64::from(p.pgid)).ok_or(Errno::Esrch)
}

/// `SYS_getsid(target_pid)`.
pub fn sys_getsid(env: &mut dyn SyscallEnv, target_pid: i32) -> Result<i64, Errno> {
    let pid_key = if target_pid == 0 { env.kernel().current_pid } else { target_pid };
    env.kernel().processes.get(&pid_key).map(|p| i64::from(p.sid)).ok_or(Errno::Esrch)
}

/// `SYS_setsid()`.
pub fn sys_setsid(env: &mut dyn SyscallEnv) -> Result<i64, Errno> {
    let p = env.kernel_mut().active_proc_mut()?;
    p.sid = p.pid;
    p.pgid = p.pid;
    Ok(i64::from(p.sid))
}

fn child_matches_wait(pid_arg: i32, caller_pgid: i32, cpid: i32, cpgid: i32) -> bool {
    match pid_arg {
        -1 => true,
        0 => cpgid == caller_pgid,
        p if p > 0 => cpid == p,
        p => cpgid == p.saturating_neg(),
    }
}

fn write_opt_i32(env: &mut dyn SyscallEnv, ptr: u64, val: i32) -> Result<(), Errno> {
    if ptr != 0 {
        env.write_i32(ptr, val)?;
    }
    Ok(())
}

/// `SYS_wait4(pid, status_ptr, options, rusage_ptr)`.
pub fn sys_wait4(
    env: &mut dyn SyscallEnv,
    pid: i32,
    status_ptr: u64,
    options: i32,
    rusage_ptr: u64,
) -> Result<Result<i64, Errno>, SuspendError> {
    loop {
        if check_and_deliver_signals(env, true, false)? {
            return Ok(Err(Errno::Eintr));
        }
        let (cur_pid, cur_pgid, nocldstop) = {
            let Ok(p) = env.kernel().active_proc() else {
                return Ok(Err(Errno::Esrch));
            };
            let chld_flags = p.sig_actions.get(SIGCHLD).map_or(0, |a| a.flags);
            (p.pid, p.pgid, (chld_flags & SA_NOCLDSTOP) != 0)
        };

        let found_zombie = env
            .kernel()
            .zombies
            .iter()
            .find(|(&cpid, z)| z.ppid == cur_pid && child_matches_wait(pid, cur_pgid, cpid, z.pgid))
            .map(|(&cpid, z)| (cpid, z.wait_status));
        if let Some((child_pid, wstatus)) = found_zombie {
            env.kernel_mut().zombies.remove(&child_pid);
            if let Err(e) = write_opt_i32(env, status_ptr, wstatus) {
                return Ok(Err(e));
            }
            if rusage_ptr != 0 {
                if let Err(e) = env.write_bytes(rusage_ptr, &[0_u8; 144]) {
                    return Ok(Err(e));
                }
            }
            return Ok(Ok(i64::from(child_pid)));
        }

        if (options & WUNTRACED) != 0 && !nocldstop {
            let stopped_child = env
                .kernel_mut()
                .processes
                .values_mut()
                .find(|c| c.ppid == cur_pid && child_matches_wait(pid, cur_pgid, c.pid, c.pgid) && c.stop_report.is_some())
                .and_then(|c| c.stop_report.take().map(|sig| (c.pid, (i32::from(sig) << 8) | 0x7f)));
            if let Some((cpid, wstatus)) = stopped_child {
                if let Err(e) = write_opt_i32(env, status_ptr, wstatus) {
                    return Ok(Err(e));
                }
                return Ok(Ok(i64::from(cpid)));
            }
        }

        if (options & WCONTINUED) != 0 {
            let cont_child = env
                .kernel_mut()
                .processes
                .values_mut()
                .find(|c| c.ppid == cur_pid && child_matches_wait(pid, cur_pgid, c.pid, c.pgid) && c.continue_report)
                .map(|c| {
                    c.continue_report = false;
                    (c.pid, 0xffff_i32)
                });
            if let Some((cpid, wstatus)) = cont_child {
                if let Err(e) = write_opt_i32(env, status_ptr, wstatus) {
                    return Ok(Err(e));
                }
                return Ok(Ok(i64::from(cpid)));
            }
        }

        let has_live_matching = env
            .kernel()
            .processes
            .values()
            .any(|c| c.ppid == cur_pid && child_matches_wait(pid, cur_pgid, c.pid, c.pgid));
        if !has_live_matching {
            return Ok(Err(Errno::Echild));
        }
        if (options & WNOHANG) != 0 {
            return Ok(Ok(0));
        }

        env.kernel_mut().set_active_wait(WaitReason::WaitChild);
        env.suspend()?;
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use wasmos_abi::linux::O_CREAT;
    use wasmos_abi::spawn::{SPAWN_ACTION_CLOSE, SPAWN_ACTION_DUP2, SPAWN_ACTION_OPEN, SpawnAction, SpawnArgs};

    use super::*;
    use crate::mem::GuestMemory;
    use crate::state::ZombieChild;
    use crate::state::tests::insert_test_proc_and_thread;
    use crate::syscall::TestSyscallEnv;

    #[test]
    fn wait4_reaps_zombie_respects_wnohang_and_wakes_on_child_exit() {
        let mut env = TestSyscallEnv::new();
        assert_eq!(sys_wait4(&mut env, -1, 0, 0, 0), Ok(Err(Errno::Echild)));

        insert_test_proc_and_thread(&mut env.kernel, 2, 2, 0x2_0000);
        if let Some(c) = env.kernel.processes.get_mut(&2) {
            c.ppid = 1;
        }
        assert_eq!(sys_wait4(&mut env, -1, 0x2000, WNOHANG, 0), Ok(Ok(0)));

        env.set_on_suspend(|k, _mem| {
            k.processes.remove(&2);
            k.zombies.insert(2, ZombieChild { ppid: 1, pgid: 2, wait_status: 7 << 8 });
            Ok(())
        });
        assert_eq!(sys_wait4(&mut env, -1, 0x2000, 0, 0x2100), Ok(Ok(2)));
        assert_eq!(env.mem.read_i32(0x2000), Ok(7 << 8));
        assert!(!env.kernel.zombies.contains_key(&2));
    }

    #[test]
    fn setpgid_setsid_and_exit_codes_behave_per_linux() {
        let mut env = TestSyscallEnv::new();
        insert_test_proc_and_thread(&mut env.kernel, 5, 5, 0x2_0000);
        env.kernel.current_pid = 5;
        env.kernel.current_tid = 5;
        if let Some(p) = env.kernel.processes.get_mut(&5) {
            p.pgid = 1;
            p.sid = 1;
        }
        assert_eq!(sys_setpgid(&mut env, 0, 5), Ok(0));
        assert_eq!(sys_getpgid(&mut env, 0), Ok(5));
        assert_eq!(sys_setsid(&mut env), Ok(5));
        assert_eq!(sys_getsid(&mut env, 0), Ok(5));

        assert_eq!(sys_exit(&mut env, 9), Err(SuspendError::Terminated("thread_exit")));
        assert_eq!(env.kernel.threads.get(&5).and_then(|t| t.thread_exit_code), Some(9));
        assert_eq!(sys_exit_group(&mut env, 3), Err(SuspendError::Terminated("process_exit_group")));
        assert_eq!(env.kernel.processes.get(&5).and_then(|p| p.group_exit_status), Some(3 << 8));
    }

    #[test]
    fn fork_sets_unwinding_and_refuses_inside_signal_handler() {
        let mut env = TestSyscallEnv::new();
        assert_eq!(sys_fork(&mut env, ForkRequest::default()), Ok(0));
        assert_eq!(
            env.mem.read_u32(TestSyscallEnv::KB_ADDR.saturating_add(kernel_block::STATE_OFFSET)),
            Ok(kernel_block::STATE_UNWINDING)
        );
        assert!(env.kernel.threads.get(&1).is_some_and(|t| t.fork_requested.is_some()));

        let _ = env.mem.write_u32(TestSyscallEnv::KB_ADDR.saturating_add(kernel_block::SIG_DEPTH_OFFSET), 1);
        assert_eq!(sys_fork(&mut env, ForkRequest::default()), Err(Errno::Enosys));
    }

    #[test]
    fn prepare_spawn_resolves_shebang_and_applies_file_actions_without_mutating_parent() {
        let mut env = TestSyscallEnv::new();
        let _ = env.kernel.vfs.mkdir("/bin", 0o755);
        let _ = env.kernel.vfs.ensure_file("/bin/interp", 0o755, true, false);
        let _ = env.kernel.vfs.write_at("/bin/interp", 0, b"\0asm\x01\0\0\0", false);
        let _ = env.kernel.vfs.ensure_file("/script.sh", 0o755, true, false);
        let _ = env.kernel.vfs.write_at("/script.sh", 0, b"#!/bin/interp -x\n", false);

        let _ = env.mem.put_cstr(0x2000, "/script.sh");
        let _ = env.mem.put_cstr(0x2100, "/out.txt");
        let acts = [
            SpawnAction { op: SPAWN_ACTION_OPEN, fd: 4, newfd: 0, oflag: O_CREAT | 1, mode: 0o644, path: 0x2100 },
            SpawnAction { op: SPAWN_ACTION_DUP2, fd: 4, newfd: 1, oflag: 0, mode: 0, path: 0 },
            SpawnAction { op: SPAWN_ACTION_CLOSE, fd: 4, newfd: 0, oflag: 0, mode: 0, path: 0 },
        ];
        let mut raw_acts = Vec::new();
        for a in &acts {
            raw_acts.extend_from_slice(&a.encode());
        }
        let _ = env.mem.write_bytes(0x3000, &raw_acts);
        let sargs = SpawnArgs { actions: 0x3000, actions_len: 3, ..SpawnArgs::default() };
        let _ = env.mem.write_bytes(0x4000, &sargs.encode());

        let req = prepare_spawn(&mut env, 0x2000, 0, 0, 0x4000);
        assert!(req.is_ok());
        if let Ok(mut r) = req {
            assert_eq!(r.image.exe_path, "/bin/interp");
            assert_eq!(r.image.argv, vec!["/bin/interp", "-x", "/script.sh"]);
            assert!(!r.fds.contains_key(&4));
            assert!(r.fds.contains_key(&1));
            assert!(!env.kernel.processes.get(&1).is_some_and(|p| p.fds.contains_key(&4)));
            env.kernel.release_fd_table(std::mem::take(&mut r.fds));
        }
    }
}

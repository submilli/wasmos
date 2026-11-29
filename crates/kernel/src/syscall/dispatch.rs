//! Canonical `wasmos_abi::syscalls::nr`-keyed syscall dispatcher (`dispatch_syscall`).
//!
//! Routes both synthetic ABI v2 named imports (`SYS_fork`, `SYS_spawn`, `SYS_sigdeliver`,
//! `SYS_dl*`, `SYS__syscall`) and `asm-generic` syscall numbers (`nr::*`) to domain handlers
//! with zero engine dependencies and zero raw magic syscall numbers.

#[path = "dispatch_ext.rs"]
mod ext;

use wasmos_abi::Errno;
use wasmos_abi::syscalls::nr;

use super::{
    SuspendError, SyscallEnv, arg_i32, arg_i64, arg_u64, check_and_deliver_signals, fs, io, poll,
    process, seam, signal,
};
use crate::signal::SIGKILL;
use crate::state::ForkRequest;

fn apply_env_control(
    env: &mut dyn SyscallEnv,
    ctrl: seam::SyscallControl,
) -> Result<i64, SuspendError> {
    use seam::SyscallControl;
    match ctrl {
        SyscallControl::Fork(req) => {
            if let Ok(t) = env.kernel_mut().active_thread_mut() {
                t.fork_requested = Some(req);
            }
            Ok(signal::syscall_exit(env, 0))
        }
        SyscallControl::Spawn(req) => {
            match env.kernel_mut().active_thread_mut() {
                Ok(t) => t.spawn_requested = Some(*req),
                Err(e) => {
                    env.kernel_mut().release_fd_table(req.fds);
                    return Ok(signal::syscall_exit(env, e.to_syscall_ret()));
                }
            }
            env.suspend()?;
            let res = env
                .kernel_mut()
                .active_thread_mut()
                .ok()
                .and_then(|t| t.spawn_result.take())
                .unwrap_or_else(|| Errno::Eagain.to_syscall_ret());
            Ok(signal::syscall_exit(env, res))
        }
        SyscallControl::CloneThread(req) => {
            let child_tid = i64::from(req.child_tid);
            if let Ok(t) = env.kernel_mut().active_thread_mut() {
                t.clone_thread_requested = Some(req);
            }
            env.suspend()?;
            Ok(signal::syscall_exit(env, child_tid))
        }
        SyscallControl::Dlopen(req) => {
            if let Ok(t) = env.kernel_mut().active_thread_mut() {
                t.dlopen_requested = Some(req);
            }
            env.suspend()?;
            let res = env
                .kernel_mut()
                .active_thread_mut()
                .ok()
                .and_then(|t| t.dlopen_result.take())
                .unwrap_or(-1);
            Ok(signal::syscall_exit(env, res))
        }
        SyscallControl::Yield => {
            env.suspend()?;
            Ok(signal::syscall_exit(env, 0))
        }
        SyscallControl::Exec(req) => {
            if let Ok(p) = env.kernel_mut().active_proc_mut() {
                p.exec_requested = Some(req);
            }
            Err(SuspendError::Terminated("process_exec"))
        }
        SyscallControl::ExitThread { code } => {
            if let Ok(t) = env.kernel_mut().active_thread_mut() {
                t.thread_exit_code = Some(code);
            }
            Err(SuspendError::Terminated("thread_exit"))
        }
        SyscallControl::ExitGroup { code } => {
            if let Ok(p) = env.kernel_mut().active_proc_mut() {
                p.group_exit_status = Some((code & 0xff) << 8);
            }
            Err(SuspendError::Terminated("process_exit_group"))
        }
        SyscallControl::TerminateSignal { sig } => {
            if let Ok(p) = env.kernel_mut().active_proc_mut() {
                p.group_exit_status = Some(i32::from(sig));
            }
            let reason = if sig == SIGKILL { "process_killed" } else { "process_signal_terminated" };
            Err(SuspendError::Terminated(reason))
        }
    }
}

fn run_ported_on_env(
    env: &mut dyn SyscallEnv,
    sys_nr: u32,
    args: &[u64],
) -> Result<i64, SuspendError> {
    let sp = if sys_nr == nr::SIGALTSTACK { env.current_stack_pointer().unwrap_or(0) } else { 0 };
    let tid = env.kernel().current_tid;
    seam::begin_syscall(env.kernel_mut(), tid);
    loop {
        let mut out = seam::SyscallOutcome::err(Errno::Enosys);
        env.with_kernel_and_mem(&mut |kernel, mem| {
            let mut ctx = seam::SyscallCtx::from_active(kernel, sp, mem);
            out = seam::run_syscall_step(&mut ctx, sys_nr, args);
        });
        match out {
            seam::SyscallOutcome::Done(v) => return Ok(v),
            seam::SyscallOutcome::Block => env.suspend()?,
            seam::SyscallOutcome::Control(ctrl) => return apply_env_control(env, ctrl),
        }
    }
}

/// Top-level entry point invoked by `wasmos-vm` (for legacy handlers) and `TestSyscallEnv`.
pub fn dispatch_syscall(
    env: &mut dyn SyscallEnv,
    import_name: &str,
    nr_opt: Option<u32>,
    args: &[u64],
) -> Result<i64, SuspendError> {
    if let Some((sys_nr, call_args)) = seam::resolve_ported_call(import_name, nr_opt, args) {
        return run_ported_on_env(env, sys_nr, call_args);
    }
    let ret = dispatch_syscall_inner(env, import_name, nr_opt, args)?;
    Ok(signal::syscall_exit(env, ret))
}

fn finish_errno(res: Result<i64, Errno>) -> i64 {
    match res {
        Ok(v) => v,
        Err(errno) => errno.to_syscall_ret(),
    }
}

fn dispatch_syscall_inner(
    env: &mut dyn SyscallEnv,
    import_name: &str,
    nr_opt: Option<u32>,
    args: &[u64],
) -> Result<i64, SuspendError> {
    let _ = check_and_deliver_signals(env, false, false)?;

    if let Some(handled) = dispatch_named_import(env, import_name, args)? {
        return Ok(handled);
    }

    let Some(sys_nr) = nr_opt else {
        return Ok(Errno::Enosys.to_syscall_ret());
    };
    let out = finish_errno(dispatch_by_nr(env, sys_nr, args)?);
    let _ = check_and_deliver_signals(env, false, false)?;
    Ok(out)
}

fn dispatch_named_import(
    env: &mut dyn SyscallEnv,
    import_name: &str,
    args: &[u64],
) -> Result<Option<i64>, SuspendError> {
    match import_name {
        "SYS_sigdeliver" => signal::sys_sigdeliver(env, arg_u64(args, 0)).map(Some),
        "SYS_rt_sigreturn" => signal::sys_rt_sigreturn(env, arg_u64(args, 0)).map(Some),
        "SYS_fork" => Ok(Some(finish_errno(process::sys_fork(
            env,
            ForkRequest::default(),
        )))),
        "SYS_spawn" => process::sys_spawn(
            env,
            arg_u64(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
            arg_u64(args, 3),
        )
        .map(Some),
        "SYS_clone" => Ok(Some(finish_errno(process::sys_clone(
            env,
            arg_u64(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
            arg_u64(args, 3),
            arg_u64(args, 4),
        )))),
        "SYS_thread_clone" => process::sys_thread_clone(
            env,
            arg_u64(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
            arg_u64(args, 3),
            arg_u64(args, 4),
        )
        .map(|r| Some(finish_errno(r))),
        "SYS_dlopen" => process::sys_dlopen(
            env,
            arg_u64(args, 0),
            arg_i32(args, 1),
            arg_u64(args, 2),
            arg_u64(args, 3),
            arg_u64(args, 4),
            arg_u64(args, 5),
        )
        .map(Some),
        "SYS_dlsym" => Ok(Some(process::sys_dlsym(
            env,
            arg_i64(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
            arg_u64(args, 3),
            arg_u64(args, 4),
        ))),
        "SYS_dlclose" => Ok(Some(process::sys_dlclose(env, arg_i64(args, 0)))),
        "SYS_dladdr" => Ok(Some(process::sys_dladdr(
            env,
            arg_u64(args, 0),
            arg_u64(args, 1),
        ))),
        "SYS__syscall" => {
            let dyn_nr = u32::try_from(arg_u64(args, 0)).unwrap_or(u32::MAX);
            let sub_args = args.get(1..).unwrap_or(&[]);
            dispatch_by_nr(env, dyn_nr, sub_args).map(|r| Some(finish_errno(r)))
        }
        _ => Ok(None),
    }
}

/// Dispatches a Linux `asm-generic` syscall number (`wasmos_abi::syscalls::nr::*`).
pub fn dispatch_by_nr(
    env: &mut dyn SyscallEnv,
    sys_nr: u32,
    args: &[u64],
) -> Result<Result<i64, Errno>, SuspendError> {
    if seam::is_ported_nr(sys_nr) {
        let v = run_ported_on_env(env, sys_nr, args)?;
        let res = if v < 0 {
            i32::try_from(v.saturating_neg())
                .ok()
                .and_then(Errno::from_raw)
                .map_or(Ok(v), Err)
        } else {
            Ok(v)
        };
        return Ok(res);
    }
    if let Some(res) = dispatch_fs_io_poll(env, sys_nr, args)? {
        return Ok(res);
    }
    if let Some(res) = ext::dispatch_task_sync_sig(env, sys_nr, args)? {
        return Ok(res);
    }
    if let Some(res) = ext::dispatch_net_mm_misc(env, sys_nr, args)? {
        return Ok(res);
    }
    Ok(Err(Errno::Enosys))
}

fn dispatch_fs_io_poll(
    env: &mut dyn SyscallEnv,
    sys_nr: u32,
    args: &[u64],
) -> Result<Option<Result<i64, Errno>>, SuspendError> {
    let out = match sys_nr {
        nr::SETXATTR..=nr::FREMOVEXATTR => Ok(fs::sys_xattr(env)),
        nr::GETCWD => Ok(fs::sys_getcwd(env, arg_u64(args, 0), arg_u64(args, 1))),
        nr::EVENTFD2 => Ok(poll::sys_eventfd2(env, arg_i32(args, 0), arg_i32(args, 1))),
        nr::EPOLL_CREATE1 => Ok(poll::sys_epoll_create1(env, arg_i32(args, 0))),
        nr::EPOLL_CTL => Ok(poll::sys_epoll_ctl(
            env,
            arg_i32(args, 0),
            arg_i32(args, 1),
            arg_i32(args, 2),
            arg_u64(args, 3),
        )),
        nr::EPOLL_PWAIT => poll::sys_epoll_pwait(
            env,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_i32(args, 2),
            Some(arg_i32(args, 3)),
            None,
        ),
        nr::EPOLL_PWAIT2 => poll::sys_epoll_pwait(
            env,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_i32(args, 2),
            None,
            Some(arg_u64(args, 3)),
        ),
        nr::DUP => Ok(io::sys_dup(env, arg_i32(args, 0), 0, false)),
        nr::DUP3 => Ok(io::sys_dup3(
            env,
            arg_i32(args, 0),
            arg_i32(args, 1),
            arg_i32(args, 2),
        )),
        nr::FCNTL => Ok(io::sys_fcntl(
            env,
            arg_i32(args, 0),
            arg_i32(args, 1),
            arg_i32(args, 2),
        )),
        nr::IOCTL => Ok(io::sys_ioctl(
            env,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
        )),
        nr::FLOCK => Ok(fs::sys_flock(env, arg_i32(args, 0), arg_i32(args, 1))),
        nr::MKDIRAT => Ok(fs::sys_mkdirat(
            env,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_i32(args, 2),
        )),
        nr::UNLINKAT => Ok(fs::sys_unlinkat(
            env,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_i32(args, 2),
        )),
        nr::SYMLINKAT => Ok(fs::sys_symlinkat(
            env,
            arg_u64(args, 0),
            arg_i32(args, 1),
            arg_u64(args, 2),
        )),
        nr::RENAMEAT | nr::RENAMEAT2 => Ok(fs::sys_renameat(
            env,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_i32(args, 2),
            arg_u64(args, 3),
        )),
        nr::STATFS | nr::FSTATFS => Ok(fs::sys_statfs(env, arg_u64(args, 1))),
        nr::TRUNCATE => Ok(fs::sys_truncate(env, arg_u64(args, 0), arg_u64(args, 1))),
        nr::FTRUNCATE => Ok(fs::sys_ftruncate(env, arg_i32(args, 0), arg_u64(args, 1))),
        nr::FACCESSAT | nr::FACCESSAT2 => Ok(fs::sys_faccessat(
            env,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_i32(args, 2),
            arg_i32(args, 3),
        )),
        nr::CHDIR => Ok(fs::sys_chdir(env, arg_u64(args, 0))),
        nr::FCHDIR => Ok(fs::sys_fchdir(env, arg_i32(args, 0))),
        nr::FCHMOD => Ok(fs::sys_fchmod(env, arg_i32(args, 0), arg_i32(args, 1))),
        nr::FCHMODAT | nr::FCHMODAT2 => Ok(fs::sys_fchmodat(
            env,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_i32(args, 2),
        )),
        nr::FCHOWNAT => Ok(fs::sys_fchownat(
            env,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_i32(args, 2),
            arg_i32(args, 3),
            arg_i32(args, 4),
        )),
        nr::FCHOWN => Ok(fs::sys_fchown(
            env,
            arg_i32(args, 0),
            arg_i32(args, 1),
            arg_i32(args, 2),
        )),
        nr::OPENAT => Ok(fs::sys_openat(
            env,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_i32(args, 2),
            arg_i32(args, 3),
        )),
        nr::CLOSE => Ok(io::sys_close(env, arg_i32(args, 0))),
        nr::PIPE2 => Ok(io::sys_pipe2(env, arg_u64(args, 0), arg_i32(args, 1))),
        nr::GETDENTS64 => Ok(fs::sys_getdents64(
            env,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
        )),
        nr::LSEEK => Ok(io::sys_lseek(
            env,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_i32(args, 2),
        )),
        nr::READ => io::sys_read(env, arg_i32(args, 0), arg_u64(args, 1), arg_u64(args, 2)),
        nr::WRITE => io::sys_write(env, arg_i32(args, 0), arg_u64(args, 1), arg_u64(args, 2)),
        nr::READV => io::sys_readv(env, arg_i32(args, 0), arg_u64(args, 1), arg_i32(args, 2)),
        nr::WRITEV => io::sys_writev(env, arg_i32(args, 0), arg_u64(args, 1), arg_i32(args, 2)),
        nr::PREAD64 => Ok(io::sys_pread64(
            env,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
            arg_u64(args, 3),
        )),
        nr::PWRITE64 => Ok(io::sys_pwrite64(
            env,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
            arg_u64(args, 3),
        )),
        nr::PSELECT6 => poll::sys_pselect6(
            env,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
            arg_u64(args, 3),
            arg_u64(args, 4),
        ),
        nr::PPOLL => poll::sys_ppoll(env, arg_u64(args, 0), arg_u64(args, 1), arg_u64(args, 2)),
        nr::READLINKAT => Ok(fs::sys_readlinkat(
            env,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
            arg_u64(args, 3),
        )),
        nr::NEWFSTATAT => Ok(fs::sys_newfstatat(
            env,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
            arg_i32(args, 3),
        )),
        nr::FSTAT => Ok(fs::sys_fstat(env, arg_i32(args, 0), arg_u64(args, 1))),
        nr::SYNC => Ok(fs::sys_sync(env)),
        nr::FSYNC | nr::FDATASYNC => Ok(fs::sys_fsync(env, arg_i32(args, 0))),
        nr::UTIMENSAT => Ok(fs::sys_utimensat(
            env,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
            arg_i32(args, 3),
        )),
        nr::STATX => Ok(fs::sys_statx(
            env,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_i32(args, 2),
            arg_u64(args, 4),
        )),
        nr::CLOSE_RANGE => Ok(io::sys_close_range(
            env,
            arg_i32(args, 0),
            arg_i32(args, 1),
            arg_i32(args, 2),
        )),
        _ => return Ok(None),
    };
    out.map(Some)
}

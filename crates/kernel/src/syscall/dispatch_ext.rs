//! Task/sync/signal and network/memory/misc numeric syscall sub-dispatchers.

use wasmos_abi::Errno;
use wasmos_abi::syscalls::nr;

use crate::syscall::{
    SuspendError, SyscallEnv, arg_i32, arg_u64, mm, net, process, signal, sync, time_sys,
};

pub(super) fn dispatch_task_sync_sig(
    env: &mut dyn SyscallEnv,
    sys_nr: u32,
    args: &[u64],
) -> Result<Option<Result<i64, Errno>>, SuspendError> {
    let out = match sys_nr {
        nr::EXIT => process::sys_exit(env, arg_i32(args, 0)),
        nr::EXIT_GROUP => process::sys_exit_group(env, arg_i32(args, 0)),
        nr::SET_TID_ADDRESS => Ok(process::sys_set_tid_address(env, arg_u64(args, 0))),
        nr::FUTEX => sync::sys_futex(
            env,
            arg_u64(args, 0),
            arg_i32(args, 1),
            arg_i32(args, 2),
            arg_u64(args, 3),
            arg_u64(args, 4),
            arg_i32(args, 5),
        ),
        nr::SET_ROBUST_LIST => Ok(sync::sys_set_robust_list(
            env,
            arg_u64(args, 0),
            arg_u64(args, 1),
        )),
        nr::GET_ROBUST_LIST => Ok(sync::sys_get_robust_list(
            env,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
        )),
        nr::NANOSLEEP => time_sys::sys_nanosleep(env, arg_u64(args, 0)),
        nr::SETITIMER => Ok(time_sys::sys_setitimer(env, arg_u64(args, 2))),
        nr::CLOCK_GETTIME => Ok(time_sys::sys_clock_gettime(
            env,
            arg_i32(args, 0),
            arg_u64(args, 1),
        )),
        nr::CLOCK_GETRES => Ok(time_sys::sys_clock_getres(env, arg_u64(args, 1))),
        nr::CLOCK_NANOSLEEP => time_sys::sys_clock_nanosleep(
            env,
            arg_i32(args, 0),
            arg_i32(args, 1),
            arg_u64(args, 2),
        ),
        nr::SCHED_SETPARAM..=nr::SCHED_GETSCHEDULER
        | nr::SCHED_SETAFFINITY
        | nr::SCHED_GET_PRIORITY_MAX
        | nr::SCHED_GET_PRIORITY_MIN => Ok(sync::sys_sched_noop(env)),
        nr::SCHED_GETPARAM => Ok(sync::sys_sched_getparam(
            env,
            arg_i32(args, 0),
            arg_u64(args, 1),
        )),
        nr::SCHED_GETAFFINITY => Ok(sync::sys_sched_getaffinity(
            env,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
        )),
        nr::SCHED_YIELD => sync::sys_sched_yield(env),
        nr::SCHED_RR_GET_INTERVAL => Ok(sync::sys_sched_rr_get_interval(env, arg_u64(args, 1))),
        nr::KILL => Ok(signal::sys_kill(env, arg_i32(args, 0), arg_i32(args, 1))),
        nr::TKILL => Ok(signal::sys_tkill(env, arg_i32(args, 0), arg_i32(args, 1))),
        nr::TGKILL => Ok(signal::sys_tgkill(
            env,
            arg_i32(args, 0),
            arg_i32(args, 1),
            arg_i32(args, 2),
        )),
        nr::SIGALTSTACK => Ok(signal::sys_sigaltstack(
            env,
            arg_u64(args, 0),
            arg_u64(args, 1),
        )),
        nr::RT_SIGSUSPEND => signal::sys_rt_sigsuspend(env, arg_u64(args, 0), arg_u64(args, 1)),
        nr::RT_SIGACTION => Ok(signal::sys_rt_sigaction(
            env,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
            arg_u64(args, 3),
        )),
        nr::RT_SIGPROCMASK => Ok(signal::sys_rt_sigprocmask(
            env,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
            arg_u64(args, 3),
        )),
        nr::RT_SIGPENDING => Ok(signal::sys_rt_sigpending(
            env,
            arg_u64(args, 0),
            arg_u64(args, 1),
        )),
        nr::RT_SIGRETURN => signal::sys_rt_sigreturn(env, arg_u64(args, 0)).map(Ok),
        nr::SETREGID..=nr::SETRESUID
        | nr::SETRESGID
        | nr::SETFSUID
        | nr::SETFSGID
        | nr::GETGROUPS
        | nr::SETGROUPS => Ok(Ok(0)),
        nr::GETRESUID | nr::GETRESGID => Ok(process::sys_getresugid(
            env,
            arg_u64(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
        )),
        nr::TIMES => Ok(time_sys::sys_times(env, arg_u64(args, 0))),
        nr::SETPGID => Ok(process::sys_setpgid(
            env,
            arg_i32(args, 0),
            arg_i32(args, 1),
        )),
        nr::GETPGID => Ok(process::sys_getpgid(env, arg_i32(args, 0))),
        nr::GETSID => Ok(process::sys_getsid(env, arg_i32(args, 0))),
        nr::SETSID => Ok(process::sys_setsid(env)),
        nr::UNAME => Ok(time_sys::sys_uname(env, arg_u64(args, 0))),
        nr::GETRLIMIT => Ok(time_sys::sys_prlimit64(
            env,
            arg_i32(args, 0),
            arg_u64(args, 1),
        )),
        nr::SETRLIMIT | nr::PRCTL => Ok(Ok(0)),
        nr::GETRUSAGE => Ok(time_sys::sys_getrusage(env, arg_u64(args, 1))),
        nr::PRLIMIT64 => Ok(time_sys::sys_prlimit64(
            env,
            arg_i32(args, 1),
            arg_u64(args, 3),
        )),
        nr::UMASK => Ok(process::sys_umask(env, arg_i32(args, 0))),
        nr::GETCPU => Ok(time_sys::sys_getcpu(
            env,
            arg_u64(args, 0),
            arg_u64(args, 1),
        )),
        nr::GETTIMEOFDAY => Ok(time_sys::sys_gettimeofday(env, arg_u64(args, 0))),
        nr::GETPID => Ok(process::sys_getpid(env)),
        nr::GETPPID => Ok(process::sys_getppid(env)),
        nr::GETUID..=nr::GETEGID => Ok(process::sys_getugid(env)),
        nr::GETTID => Ok(process::sys_gettid(env)),
        nr::SYSINFO => Ok(time_sys::sys_sysinfo(env, arg_u64(args, 0))),
        nr::WAIT4 => process::sys_wait4(
            env,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_i32(args, 2),
            arg_u64(args, 3),
        ),
        _ => return Ok(None),
    };
    out.map(Some)
}

pub(super) fn dispatch_net_mm_misc(
    env: &mut dyn SyscallEnv,
    sys_nr: u32,
    args: &[u64],
) -> Result<Option<Result<i64, Errno>>, SuspendError> {
    let out = match sys_nr {
        nr::SOCKET => Ok(net::sys_socket(
            env,
            arg_i32(args, 0),
            arg_i32(args, 1),
            arg_i32(args, 2),
        )),
        nr::SOCKETPAIR => Ok(net::sys_socketpair(
            env,
            arg_i32(args, 0),
            arg_i32(args, 1),
            arg_i32(args, 2),
            arg_u64(args, 3),
        )),
        nr::BIND => Ok(net::sys_bind(
            env,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_i32(args, 2),
        )),
        nr::LISTEN => Ok(net::sys_listen(env, arg_i32(args, 0), arg_i32(args, 1))),
        nr::ACCEPT => net::sys_accept(
            env,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
        ),
        nr::ACCEPT4 => net::sys_accept4(
            env,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
            arg_i32(args, 3),
        ),
        nr::CONNECT => net::sys_connect(
            env,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_i32(args, 2),
        ),
        nr::GETSOCKNAME => Ok(net::sys_getsockname(
            env,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
        )),
        nr::GETPEERNAME => Ok(net::sys_getpeername(
            env,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
        )),
        nr::SENDTO => net::sys_sendto(
            env,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
            arg_i32(args, 3),
            arg_u64(args, 4),
            arg_i32(args, 5),
        ),
        nr::RECVFROM => net::sys_recvfrom(
            env,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
            arg_i32(args, 3),
            arg_u64(args, 4),
            arg_u64(args, 5),
        ),
        nr::SETSOCKOPT => Ok(net::sys_setsockopt(
            env,
            arg_i32(args, 0),
            arg_i32(args, 1),
            arg_i32(args, 2),
            arg_u64(args, 3),
            arg_i32(args, 4),
        )),
        nr::GETSOCKOPT => Ok(net::sys_getsockopt(
            env,
            arg_i32(args, 0),
            arg_i32(args, 1),
            arg_i32(args, 2),
            arg_u64(args, 3),
            arg_u64(args, 4),
        )),
        nr::SHUTDOWN => Ok(net::sys_shutdown(env, arg_i32(args, 0), arg_i32(args, 1))),
        nr::SENDMSG => net::sys_sendmsg(env, arg_i32(args, 0), arg_u64(args, 1), arg_i32(args, 2)),
        nr::RECVMSG => net::sys_recvmsg(env, arg_i32(args, 0), arg_u64(args, 1), arg_i32(args, 2)),
        nr::RECVMMSG => net::sys_recvmmsg(
            env,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_i32(args, 2),
            arg_i32(args, 3),
        ),
        nr::SENDMMSG => net::sys_sendmmsg(
            env,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_i32(args, 2),
            arg_i32(args, 3),
        ),
        nr::BRK => Ok(mm::sys_brk(env, arg_u64(args, 0))),
        nr::MUNMAP => Ok(mm::sys_munmap(env, arg_u64(args, 0), arg_u64(args, 1))),
        nr::MREMAP => Ok(mm::sys_mremap(
            env,
            arg_u64(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
            arg_i32(args, 3),
            arg_u64(args, 4),
        )),
        nr::EXECVE => process::sys_execve(env, arg_u64(args, 0), arg_u64(args, 1), arg_u64(args, 2)),
        nr::MMAP => Ok(mm::sys_mmap(
            env,
            arg_u64(args, 0),
            arg_u64(args, 1),
            arg_i32(args, 2),
            arg_i32(args, 3),
            arg_i32(args, 4),
            arg_u64(args, 5),
        )),
        nr::MPROTECT => Ok(mm::sys_mprotect(
            env,
            arg_u64(args, 0),
            arg_u64(args, 1),
            arg_i32(args, 2),
        )),
        nr::MSYNC => Ok(mm::sys_msync(env, arg_u64(args, 0), arg_u64(args, 1))),
        nr::MADVISE => Ok(mm::sys_madvise(
            env,
            arg_u64(args, 0),
            arg_u64(args, 1),
            arg_i32(args, 2),
        )),
        nr::RISCV_HWPROBE => Ok(time_sys::sys_riscv_hwprobe(
            env,
            arg_u64(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
            arg_u64(args, 3),
            arg_i32(args, 4),
        )),
        nr::RISCV_FLUSH_ICACHE => Ok(time_sys::sys_riscv_flush_icache(
            env,
            arg_u64(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
        )),
        nr::GETRANDOM => Ok(time_sys::sys_getrandom(
            env,
            arg_u64(args, 0),
            arg_u64(args, 1),
            arg_i32(args, 2),
        )),
        _ => return Ok(None),
    };
    out.map(Some)
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use wasmos_abi::Errno;
    use wasmos_abi::syscalls::nr;

    use crate::syscall::TestSyscallEnv;
    use crate::syscall::dispatch::dispatch_syscall;

    #[test]
    fn dispatches_named_synthetic_and_numbered_syscalls_without_engine() {
        let mut env = TestSyscallEnv::new();
        assert_eq!(
            dispatch_syscall(&mut env, "SYS_getpid", Some(nr::GETPID), &[]),
            Ok(1)
        );
        assert_eq!(
            dispatch_syscall(
                &mut env,
                "SYS__syscall",
                None,
                &[u64::from(nr::GETTID), 0, 0, 0, 0, 0]
            ),
            Ok(1)
        );
        assert_eq!(dispatch_syscall(&mut env, "SYS_fork", None, &[]), Ok(0));
        assert!(env.kernel.threads.get(&1).is_some_and(|t| t.fork_requested.is_some()));
        assert_eq!(
            dispatch_syscall(&mut env, "SYS_unknown", None, &[]),
            Ok(Errno::Enosys.to_syscall_ret())
        );
    }
}

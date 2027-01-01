//! ABI-driven syscall dispatch table built from `wasmos_abi::syscalls::SYSCALL_SPECS`.
//!
//! Replaces numeric `match` dispatch with an O(1) handler table indexed by `asm-generic`
//! syscall number (`nr::*`) plus a synthetic-import table for ABI v2 named imports
//! (`SYS_fork`, `SYS_spawn`, `SYS_thread_clone`, `SYS_sigdeliver`, `SYS_dl*`, `SYS__syscall`).

#![forbid(unsafe_code)]

use std::sync::LazyLock;

use wasmos_abi::Errno;
use wasmos_abi::syscalls::{SYSCALL_SPECS, nr};

use super::seam::{SyscallCtx, SyscallOutcome};
use super::{
    arg_i32, arg_i64, arg_u64, clone3, copy, fs, inotify, io, memfd, mm, net, pidfd, poll, prctl,
    process, signal, signal_ext, small_pages, sync, sysinfo, time_sys, timerfd, timers, unshare,
};
use crate::state::ForkRequest;

/// Uniform synchronous syscall handler signature behind the `docs/arch.md` §5.2 seam.
pub type SyscallHandler = fn(&mut SyscallCtx<'_>, &[u64]) -> SyscallOutcome;

fn sys_enosys(_ctx: &mut SyscallCtx<'_>, _args: &[u64]) -> SyscallOutcome {
    SyscallOutcome::err(Errno::Enosys)
}

fn sys_ok_zero(_ctx: &mut SyscallCtx<'_>, _args: &[u64]) -> SyscallOutcome {
    SyscallOutcome::ok(0)
}

const SYNTHETIC_HANDLERS: &[(&str, SyscallHandler)] = &[
    ("SYS_fork", |c, _| process::sys_fork(c, ForkRequest::default())),
    ("SYS_spawn", |c, a| process::sys_spawn(c, arg_u64(a, 0), arg_u64(a, 1), arg_u64(a, 2), arg_u64(a, 3))),
    ("SYS_thread_clone", |c, a| process::sys_thread_clone(c, arg_u64(a, 0), arg_u64(a, 1), arg_u64(a, 2), arg_u64(a, 3), arg_u64(a, 4))),
    ("SYS_sigdeliver", |c, a| signal::sys_sigdeliver(c, arg_u64(a, 0))),
    ("SYS_sigfault", |c, a| signal::sys_sigfault(c, arg_i32(a, 0), arg_i32(a, 1), arg_u64(a, 2))),
    ("SYS_dlopen", |c, a| process::sys_dlopen(c, arg_u64(a, 0), arg_i32(a, 1), arg_u64(a, 2), arg_u64(a, 3), arg_u64(a, 4), arg_u64(a, 5))),
    ("SYS_dlsym", |c, a| process::sys_dlsym(c, arg_i64(a, 0), arg_u64(a, 1), arg_u64(a, 2), arg_u64(a, 3), arg_u64(a, 4))),
    ("SYS_dlclose", |c, a| process::sys_dlclose(c, arg_i64(a, 0))),
    ("SYS_dladdr", |c, a| process::sys_dladdr(c, arg_u64(a, 0), arg_u64(a, 1))),
    ("SYS_backtrace", sys_enosys),
    ("SYS_backtrace_symbolize", sys_enosys),
];

const FS_IO_POLL_ENTRIES: &[(u32, SyscallHandler)] = &[
    (nr::SETXATTR, |c, _| fs::sys_xattr(c)),
    (nr::LSETXATTR, |c, _| fs::sys_xattr(c)),
    (nr::FSETXATTR, |c, _| fs::sys_xattr(c)),
    (nr::GETXATTR, |c, _| fs::sys_xattr(c)),
    (nr::LGETXATTR, |c, _| fs::sys_xattr(c)),
    (nr::FGETXATTR, |c, _| fs::sys_xattr(c)),
    (nr::LISTXATTR, |c, _| fs::sys_xattr(c)),
    (nr::LLISTXATTR, |c, _| fs::sys_xattr(c)),
    (nr::FLISTXATTR, |c, _| fs::sys_xattr(c)),
    (nr::REMOVEXATTR, |c, _| fs::sys_xattr(c)),
    (nr::LREMOVEXATTR, |c, _| fs::sys_xattr(c)),
    (nr::FREMOVEXATTR, |c, _| fs::sys_xattr(c)),
    (nr::GETCWD, |c, a| fs::sys_getcwd(c, arg_u64(a, 0), arg_u64(a, 1))),
    (nr::EVENTFD2, |c, a| poll::sys_eventfd2(c, arg_i32(a, 0), arg_i32(a, 1))),
    (nr::INOTIFY_INIT1, |c, a| inotify::sys_inotify_init1(c, arg_i32(a, 0))),
    (nr::INOTIFY_ADD_WATCH, |c, a| inotify::sys_inotify_add_watch(c, arg_i32(a, 0), arg_u64(a, 1), arg_i32(a, 2))),
    (nr::INOTIFY_RM_WATCH, |c, a| inotify::sys_inotify_rm_watch(c, arg_i32(a, 0), arg_i32(a, 1))),
    (nr::EPOLL_CREATE1, |c, a| poll::sys_epoll_create1(c, arg_i32(a, 0))),
    (nr::EPOLL_CTL, |c, a| poll::sys_epoll_ctl(c, arg_i32(a, 0), arg_i32(a, 1), arg_i32(a, 2), arg_u64(a, 3))),
    (nr::EPOLL_PWAIT, |c, a| poll::sys_epoll_pwait(c, arg_i32(a, 0), arg_u64(a, 1), arg_i32(a, 2), poll::EpollTimeout::Millis(arg_i32(a, 3)), arg_u64(a, 4), arg_u64(a, 5))),
    (nr::EPOLL_PWAIT2, |c, a| poll::sys_epoll_pwait(c, arg_i32(a, 0), arg_u64(a, 1), arg_i32(a, 2), poll::EpollTimeout::TimespecPtr(arg_u64(a, 3)), arg_u64(a, 4), arg_u64(a, 5))),
    (nr::DUP, |c, a| io::sys_dup(c, arg_i32(a, 0), 0, false)),
    (nr::DUP3, |c, a| io::sys_dup3(c, arg_i32(a, 0), arg_i32(a, 1), arg_i32(a, 2))),
    (nr::FCNTL, |c, a| io::sys_fcntl(c, arg_i32(a, 0), arg_i32(a, 1), arg_u64(a, 2))),
    (nr::IOCTL, |c, a| io::sys_ioctl(c, arg_i32(a, 0), arg_u64(a, 1), arg_u64(a, 2))),
    (nr::FLOCK, |c, a| fs::sys_flock(c, arg_i32(a, 0), arg_i32(a, 1))),
    (nr::MKDIRAT, |c, a| fs::sys_mkdirat(c, arg_i32(a, 0), arg_u64(a, 1), arg_i32(a, 2))),
    (nr::MKNODAT, |c, a| fs::sys_mknodat(c, arg_i32(a, 0), arg_u64(a, 1), arg_i32(a, 2), arg_u64(a, 3))),
    (nr::UNLINKAT, |c, a| fs::sys_unlinkat(c, arg_i32(a, 0), arg_u64(a, 1), arg_i32(a, 2))),
    (nr::SYMLINKAT, |c, a| fs::sys_symlinkat(c, arg_u64(a, 0), arg_i32(a, 1), arg_u64(a, 2))),
    (nr::LINKAT, |c, a| fs::sys_linkat(c, arg_i32(a, 0), arg_u64(a, 1), arg_i32(a, 2), arg_u64(a, 3), arg_i32(a, 4))),
    (nr::RENAMEAT, |c, a| fs::sys_renameat(c, arg_i32(a, 0), arg_u64(a, 1), arg_i32(a, 2), arg_u64(a, 3))),
    (nr::RENAMEAT2, |c, a| fs::sys_renameat2(c, arg_i32(a, 0), arg_u64(a, 1), arg_i32(a, 2), arg_u64(a, 3), arg_i32(a, 4))),
    (nr::STATFS, |c, a| fs::sys_statfs(c, arg_u64(a, 1))),
    (nr::FSTATFS, |c, a| fs::sys_statfs(c, arg_u64(a, 1))),
    (nr::TRUNCATE, |c, a| fs::sys_truncate(c, arg_u64(a, 0), arg_u64(a, 1))),
    (nr::FTRUNCATE, |c, a| fs::sys_ftruncate(c, arg_i32(a, 0), arg_u64(a, 1))),
    (nr::FALLOCATE, |c, a| fs::sys_fallocate(c, arg_i32(a, 0), arg_i32(a, 1), arg_i64(a, 2), arg_i64(a, 3))),
    (nr::FACCESSAT, |c, a| fs::sys_faccessat(c, arg_i32(a, 0), arg_u64(a, 1), arg_i32(a, 2), arg_i32(a, 3))),
    (nr::FACCESSAT2, |c, a| fs::sys_faccessat(c, arg_i32(a, 0), arg_u64(a, 1), arg_i32(a, 2), arg_i32(a, 3))),
    (nr::CHDIR, |c, a| fs::sys_chdir(c, arg_u64(a, 0))),
    (nr::FCHDIR, |c, a| fs::sys_fchdir(c, arg_i32(a, 0))),
    (nr::FCHMOD, |c, a| fs::sys_fchmod(c, arg_i32(a, 0), arg_i32(a, 1))),
    (nr::FCHMODAT, |c, a| fs::sys_fchmodat(c, arg_i32(a, 0), arg_u64(a, 1), arg_i32(a, 2), 0)),
    (nr::FCHMODAT2, |c, a| fs::sys_fchmodat(c, arg_i32(a, 0), arg_u64(a, 1), arg_i32(a, 2), arg_i32(a, 3))),
    (nr::FCHOWNAT, |c, a| fs::sys_fchownat(c, arg_i32(a, 0), arg_u64(a, 1), arg_i32(a, 2), arg_i32(a, 3), arg_i32(a, 4))),
    (nr::FCHOWN, |c, a| fs::sys_fchown(c, arg_i32(a, 0), arg_i32(a, 1), arg_i32(a, 2))),
    (nr::OPENAT, |c, a| fs::sys_openat(c, arg_i32(a, 0), arg_u64(a, 1), arg_i32(a, 2), arg_i32(a, 3))),
    (nr::OPENAT2, |c, a| fs::sys_openat2(c, arg_i32(a, 0), arg_u64(a, 1), arg_u64(a, 2), arg_u64(a, 3))),
    (nr::CLOSE, |c, a| io::sys_close(c, arg_i32(a, 0))),
    (nr::PIPE2, |c, a| io::sys_pipe2(c, arg_u64(a, 0), arg_i32(a, 1))),
    (nr::GETDENTS64, |c, a| fs::sys_getdents64(c, arg_i32(a, 0), arg_u64(a, 1), arg_u64(a, 2))),
    (nr::LSEEK, |c, a| io::sys_lseek(c, arg_i32(a, 0), arg_u64(a, 1), arg_i32(a, 2))),
    (nr::READ, |c, a| io::sys_read(c, arg_i32(a, 0), arg_u64(a, 1), arg_u64(a, 2))),
    (nr::WRITE, |c, a| io::sys_write(c, arg_i32(a, 0), arg_u64(a, 1), arg_u64(a, 2))),
    (nr::READV, |c, a| io::sys_readv(c, arg_i32(a, 0), arg_u64(a, 1), arg_i32(a, 2))),
    (nr::WRITEV, |c, a| io::sys_writev(c, arg_i32(a, 0), arg_u64(a, 1), arg_i32(a, 2))),
    (nr::SENDFILE, |c, a| copy::sys_sendfile(c, arg_i32(a, 0), arg_i32(a, 1), arg_u64(a, 2), arg_u64(a, 3))),
    (nr::COPY_FILE_RANGE, |c, a| copy::sys_copy_file_range(c, arg_i32(a, 0), arg_u64(a, 1), arg_i32(a, 2), arg_u64(a, 3), arg_u64(a, 4), arg_i32(a, 5))),
    (nr::PREAD64, |c, a| io::sys_pread64(c, arg_i32(a, 0), arg_u64(a, 1), arg_u64(a, 2), arg_u64(a, 3))),
    (nr::PWRITE64, |c, a| io::sys_pwrite64(c, arg_i32(a, 0), arg_u64(a, 1), arg_u64(a, 2), arg_u64(a, 3))),
    (nr::PREADV, |c, a| io::sys_preadv(c, arg_i32(a, 0), arg_u64(a, 1), arg_i32(a, 2), arg_i64(a, 3))),
    (nr::PWRITEV, |c, a| io::sys_pwritev(c, arg_i32(a, 0), arg_u64(a, 1), arg_i32(a, 2), arg_i64(a, 3))),
    (nr::PREADV2, |c, a| io::sys_preadv2(c, arg_i32(a, 0), arg_u64(a, 1), arg_i32(a, 2), arg_i64(a, 3), arg_i32(a, 5))),
    (nr::PWRITEV2, |c, a| io::sys_pwritev2(c, arg_i32(a, 0), arg_u64(a, 1), arg_i32(a, 2), arg_i64(a, 3), arg_i32(a, 5))),
    (nr::PSELECT6, |c, a| poll::sys_pselect6(c, arg_i32(a, 0), arg_u64(a, 1), arg_u64(a, 2), arg_u64(a, 3), arg_u64(a, 4), arg_u64(a, 5))),
    (nr::PPOLL, |c, a| poll::sys_ppoll(c, arg_u64(a, 0), arg_u64(a, 1), arg_u64(a, 2), arg_u64(a, 3), arg_u64(a, 4))),
    (nr::SIGNALFD4, |c, a| signal_ext::sys_signalfd4(c, arg_i32(a, 0), arg_u64(a, 1), arg_u64(a, 2), arg_i32(a, 3))),
    (nr::READLINKAT, |c, a| fs::sys_readlinkat(c, arg_i32(a, 0), arg_u64(a, 1), arg_u64(a, 2), arg_u64(a, 3))),
    (nr::NEWFSTATAT, |c, a| fs::sys_newfstatat(c, arg_i32(a, 0), arg_u64(a, 1), arg_u64(a, 2), arg_i32(a, 3))),
    (nr::FSTAT, |c, a| fs::sys_fstat(c, arg_i32(a, 0), arg_u64(a, 1))),
    (nr::SYNC, |c, _| fs::sys_sync(c)),
    (nr::FSYNC, |c, a| fs::sys_fsync(c, arg_i32(a, 0))),
    (nr::FDATASYNC, |c, a| fs::sys_fsync(c, arg_i32(a, 0))),
    (nr::SYNC_FILE_RANGE, |c, a| fs::sys_sync_file_range(c, arg_i32(a, 0), arg_i64(a, 1), arg_i64(a, 2), u32::from_ne_bytes(arg_i32(a, 3).to_ne_bytes()))),
    (nr::FADVISE64, |c, a| fs::sys_fadvise64(c, arg_i32(a, 0), arg_i64(a, 1), arg_i64(a, 2), arg_i32(a, 3))),
    (nr::TIMERFD_CREATE, |c, a| timerfd::sys_timerfd_create(c, arg_i32(a, 0), arg_i32(a, 1))),
    (nr::TIMERFD_SETTIME, |c, a| timerfd::sys_timerfd_settime(c, arg_i32(a, 0), arg_i32(a, 1), arg_u64(a, 2), arg_u64(a, 3))),
    (nr::TIMERFD_GETTIME, |c, a| timerfd::sys_timerfd_gettime(c, arg_i32(a, 0), arg_u64(a, 1))),
    (nr::UTIMENSAT, |c, a| fs::sys_utimensat(c, arg_i32(a, 0), arg_u64(a, 1), arg_u64(a, 2), arg_i32(a, 3))),
    (nr::STATX, |c, a| fs::sys_statx(c, arg_i32(a, 0), arg_u64(a, 1), arg_i32(a, 2), arg_u64(a, 4))),
    (nr::MEMFD_CREATE, |c, a| memfd::sys_memfd_create(c, arg_u64(a, 0), u32::from_ne_bytes(arg_i32(a, 1).to_ne_bytes()))),
    (nr::CLOSE_RANGE, |c, a| io::sys_close_range(c, arg_i32(a, 0), arg_i32(a, 1), arg_i32(a, 2))),
];

const TASK_SYNC_SIG_TIME_ENTRIES: &[(u32, SyscallHandler)] = &[
    (nr::EXIT, |c, a| process::sys_exit(c, arg_i32(a, 0))),
    (nr::EXIT_GROUP, |c, a| process::sys_exit_group(c, arg_i32(a, 0))),
    (nr::WAITID, |c, a| signal_ext::sys_waitid(c, arg_i32(a, 0), arg_i32(a, 1), arg_u64(a, 2), arg_i32(a, 3), arg_u64(a, 4))),
    (nr::SET_TID_ADDRESS, |c, a| process::sys_set_tid_address(c, arg_u64(a, 0))),
    (nr::UNSHARE, |c, a| unshare::sys_unshare(c, arg_u64(a, 0))),
    (nr::FUTEX, |c, a| sync::sys_futex(c, arg_u64(a, 0), arg_i32(a, 1), arg_i32(a, 2), arg_u64(a, 3), arg_u64(a, 4), arg_i32(a, 5))),
    (nr::SET_ROBUST_LIST, |c, a| sync::sys_set_robust_list(c, arg_u64(a, 0), arg_u64(a, 1))),
    (nr::GET_ROBUST_LIST, |c, a| sync::sys_get_robust_list(c, arg_i32(a, 0), arg_u64(a, 1), arg_u64(a, 2))),
    (nr::NANOSLEEP, |c, a| time_sys::sys_nanosleep(c, arg_u64(a, 0))),
    (nr::GETITIMER, |c, a| timers::sys_getitimer(c, arg_i32(a, 0), arg_u64(a, 1))),
    (nr::SETITIMER, |c, a| timers::sys_setitimer(c, arg_i32(a, 0), arg_u64(a, 1), arg_u64(a, 2))),
    (nr::TIMER_CREATE, |c, a| timers::sys_timer_create(c, arg_i32(a, 0), arg_u64(a, 1), arg_u64(a, 2))),
    (nr::TIMER_GETTIME, |c, a| timers::sys_timer_gettime(c, arg_i64(a, 0), arg_u64(a, 1))),
    (nr::TIMER_GETOVERRUN, |c, a| timers::sys_timer_getoverrun(c, arg_i64(a, 0))),
    (nr::TIMER_SETTIME, |c, a| timers::sys_timer_settime(c, arg_i64(a, 0), arg_i32(a, 1), arg_u64(a, 2), arg_u64(a, 3))),
    (nr::TIMER_DELETE, |c, a| timers::sys_timer_delete(c, arg_i64(a, 0))),
    (nr::CLOCK_GETTIME, |c, a| time_sys::sys_clock_gettime(c, arg_i32(a, 0), arg_u64(a, 1))),
    (nr::CLOCK_GETRES, |c, a| time_sys::sys_clock_getres(c, arg_i32(a, 0), arg_u64(a, 1))),
    (nr::CLOCK_NANOSLEEP, |c, a| time_sys::sys_clock_nanosleep(c, arg_i32(a, 0), arg_i32(a, 1), arg_u64(a, 2))),
    (nr::SCHED_SETPARAM, |c, _| sync::sys_sched_noop(c)),
    (nr::SCHED_SETSCHEDULER, |c, _| sync::sys_sched_noop(c)),
    (nr::SCHED_GETSCHEDULER, |c, _| sync::sys_sched_noop(c)),
    (nr::SCHED_GETPARAM, |c, a| sync::sys_sched_getparam(c, arg_i32(a, 0), arg_u64(a, 1))),
    (nr::SCHED_SETAFFINITY, |c, a| sync::sys_sched_setaffinity(c, arg_i32(a, 0), arg_u64(a, 1), arg_u64(a, 2))),
    (nr::SCHED_GETAFFINITY, |c, a| sync::sys_sched_getaffinity(c, arg_i32(a, 0), arg_u64(a, 1), arg_u64(a, 2))),
    (nr::SCHED_YIELD, |c, _| sync::sys_sched_yield(c)),
    (nr::SCHED_GET_PRIORITY_MAX, |c, _| sync::sys_sched_noop(c)),
    (nr::SCHED_GET_PRIORITY_MIN, |c, _| sync::sys_sched_noop(c)),
    (nr::SCHED_RR_GET_INTERVAL, |c, a| sync::sys_sched_rr_get_interval(c, arg_u64(a, 1))),
    (nr::KILL, |c, a| signal::sys_kill(c, arg_i32(a, 0), arg_i32(a, 1))),
    (nr::TKILL, |c, a| signal::sys_tkill(c, arg_i32(a, 0), arg_i32(a, 1))),
    (nr::TGKILL, |c, a| signal::sys_tgkill(c, arg_i32(a, 0), arg_i32(a, 1), arg_i32(a, 2))),
    (nr::SIGALTSTACK, |c, a| signal::sys_sigaltstack(c, arg_u64(a, 0), arg_u64(a, 1))),
    (nr::RT_SIGSUSPEND, |c, a| signal::sys_rt_sigsuspend(c, arg_u64(a, 0), arg_u64(a, 1))),
    (nr::RT_SIGACTION, |c, a| signal::sys_rt_sigaction(c, arg_i32(a, 0), arg_u64(a, 1), arg_u64(a, 2), arg_u64(a, 3))),
    (nr::RT_SIGPROCMASK, |c, a| signal::sys_rt_sigprocmask(c, arg_i32(a, 0), arg_u64(a, 1), arg_u64(a, 2), arg_u64(a, 3))),
    (nr::RT_SIGPENDING, |c, a| signal::sys_rt_sigpending(c, arg_u64(a, 0), arg_u64(a, 1))),
    (nr::RT_SIGTIMEDWAIT, |c, a| signal_ext::sys_rt_sigtimedwait(c, arg_u64(a, 0), arg_u64(a, 1), arg_u64(a, 2), arg_u64(a, 3))),
    (nr::RT_SIGQUEUEINFO, |c, a| signal_ext::sys_rt_sigqueueinfo(c, arg_i32(a, 0), arg_i32(a, 1), arg_u64(a, 2))),
    (nr::RT_TGSIGQUEUEINFO, |c, a| signal_ext::sys_rt_tgsigqueueinfo(c, arg_i32(a, 0), arg_i32(a, 1), arg_i32(a, 2), arg_u64(a, 3))),
    (nr::RT_SIGRETURN, |c, a| signal::sys_rt_sigreturn(c, arg_u64(a, 0))),
    (nr::SETREGID, sys_ok_zero),
    (nr::SETGID, sys_ok_zero),
    (nr::SETREUID, sys_ok_zero),
    (nr::SETUID, sys_ok_zero),
    (nr::SETRESUID, sys_ok_zero),
    (nr::GETRESUID, |c, a| process::sys_getresugid(c, arg_u64(a, 0), arg_u64(a, 1), arg_u64(a, 2))),
    (nr::SETRESGID, sys_ok_zero),
    (nr::GETRESGID, |c, a| process::sys_getresugid(c, arg_u64(a, 0), arg_u64(a, 1), arg_u64(a, 2))),
    (nr::SETFSUID, sys_ok_zero),
    (nr::SETFSGID, sys_ok_zero),
    (nr::TIMES, |c, a| time_sys::sys_times(c, arg_u64(a, 0))),
    (nr::SETPGID, |c, a| process::sys_setpgid(c, arg_i32(a, 0), arg_i32(a, 1))),
    (nr::GETPGID, |c, a| process::sys_getpgid(c, arg_i32(a, 0))),
    (nr::GETSID, |c, a| process::sys_getsid(c, arg_i32(a, 0))),
    (nr::SETSID, |c, _| process::sys_setsid(c)),
    (nr::GETGROUPS, sys_ok_zero),
    (nr::SETGROUPS, sys_ok_zero),
    (nr::UNAME, |c, a| sysinfo::sys_uname(c, arg_u64(a, 0))),
    (nr::SETHOSTNAME, |c, a| sysinfo::sys_sethostname(c, arg_u64(a, 0), arg_i32(a, 1))),
    (nr::SETDOMAINNAME, |c, a| sysinfo::sys_setdomainname(c, arg_u64(a, 0), arg_i32(a, 1))),
    (nr::GETRLIMIT, |c, a| time_sys::sys_prlimit64(c, 0, arg_i32(a, 0), 0, arg_u64(a, 1))),
    (nr::SETRLIMIT, |c, a| time_sys::sys_prlimit64(c, 0, arg_i32(a, 0), arg_u64(a, 1), 0)),
    (nr::GETRUSAGE, |c, a| time_sys::sys_getrusage(c, arg_i32(a, 0), arg_u64(a, 1))),
    (nr::UMASK, |c, a| process::sys_umask(c, arg_i32(a, 0))),
    (nr::PRCTL, |c, a| prctl::sys_prctl(c, arg_i32(a, 0), arg_u64(a, 1))),
    (nr::GETCPU, |c, a| time_sys::sys_getcpu(c, arg_u64(a, 0), arg_u64(a, 1))),
    (nr::GETTIMEOFDAY, |c, a| time_sys::sys_gettimeofday(c, arg_u64(a, 0))),
    (nr::GETPID, |c, _| process::sys_getpid(c)),
    (nr::GETPPID, |c, _| process::sys_getppid(c)),
    (nr::GETUID, |c, _| process::sys_getugid(c)),
    (nr::GETEUID, |c, _| process::sys_getugid(c)),
    (nr::GETGID, |c, _| process::sys_getugid(c)),
    (nr::GETEGID, |c, _| process::sys_getugid(c)),
    (nr::GETTID, |c, _| process::sys_gettid(c)),
    (nr::SYSINFO, |c, a| sysinfo::sys_sysinfo(c, arg_u64(a, 0))),
    (nr::CLONE, |c, a| process::sys_clone(c, arg_u64(a, 0), arg_u64(a, 1), arg_u64(a, 2), arg_u64(a, 3), arg_u64(a, 4))),
    (nr::PIDFD_SEND_SIGNAL, |c, a| pidfd::sys_pidfd_send_signal(c, arg_i32(a, 0), arg_i32(a, 1), arg_u64(a, 2), arg_i32(a, 3))),
    (nr::PIDFD_OPEN, |c, a| pidfd::sys_pidfd_open(c, arg_i32(a, 0), arg_i32(a, 1))),
    (nr::CLONE3, |c, a| clone3::sys_clone3(c, arg_u64(a, 0), arg_u64(a, 1))),
    (nr::PIDFD_GETFD, |c, a| pidfd::sys_pidfd_getfd(c, arg_i32(a, 0), arg_i32(a, 1), arg_i32(a, 2))),
    (nr::EXECVE, |c, a| process::sys_execve(c, arg_u64(a, 0), arg_u64(a, 1), arg_u64(a, 2))),
    (nr::WAIT4, |c, a| process::sys_wait4(c, arg_i32(a, 0), arg_u64(a, 1), arg_i32(a, 2), arg_u64(a, 3))),
    (nr::PRLIMIT64, |c, a| time_sys::sys_prlimit64(c, arg_i32(a, 0), arg_i32(a, 1), arg_u64(a, 2), arg_u64(a, 3))),
    (nr::GETRANDOM, |c, a| time_sys::sys_getrandom(c, arg_u64(a, 0), arg_u64(a, 1), arg_i32(a, 2))),
];

const NET_MM_ENTRIES: &[(u32, SyscallHandler)] = &[
    (nr::SOCKET, |c, a| net::sys_socket(c, arg_i32(a, 0), arg_i32(a, 1), arg_i32(a, 2))),
    (nr::SOCKETPAIR, |c, a| net::sys_socketpair(c, arg_i32(a, 0), arg_i32(a, 1), arg_i32(a, 2), arg_u64(a, 3))),
    (nr::BIND, |c, a| net::sys_bind(c, arg_i32(a, 0), arg_u64(a, 1), arg_i32(a, 2))),
    (nr::LISTEN, |c, a| net::sys_listen(c, arg_i32(a, 0), arg_i32(a, 1))),
    (nr::ACCEPT, |c, a| net::sys_accept(c, arg_i32(a, 0), arg_u64(a, 1), arg_u64(a, 2))),
    (nr::ACCEPT4, |c, a| net::sys_accept4(c, arg_i32(a, 0), arg_u64(a, 1), arg_u64(a, 2), arg_i32(a, 3))),
    (nr::CONNECT, |c, a| net::sys_connect(c, arg_i32(a, 0), arg_u64(a, 1), arg_i32(a, 2))),
    (nr::GETSOCKNAME, |c, a| net::sys_getsockname(c, arg_i32(a, 0), arg_u64(a, 1), arg_u64(a, 2))),
    (nr::GETPEERNAME, |c, a| net::sys_getpeername(c, arg_i32(a, 0), arg_u64(a, 1), arg_u64(a, 2))),
    (nr::SENDTO, |c, a| net::sys_sendto(c, arg_i32(a, 0), arg_u64(a, 1), arg_u64(a, 2), arg_i32(a, 3), arg_u64(a, 4), arg_i32(a, 5))),
    (nr::RECVFROM, |c, a| net::sys_recvfrom(c, arg_i32(a, 0), arg_u64(a, 1), arg_u64(a, 2), arg_i32(a, 3), arg_u64(a, 4), arg_u64(a, 5))),
    (nr::SETSOCKOPT, |c, a| net::sys_setsockopt(c, arg_i32(a, 0), arg_i32(a, 1), arg_i32(a, 2), arg_u64(a, 3), arg_i32(a, 4))),
    (nr::GETSOCKOPT, |c, a| net::sys_getsockopt(c, arg_i32(a, 0), arg_i32(a, 1), arg_i32(a, 2), arg_u64(a, 3), arg_u64(a, 4))),
    (nr::SHUTDOWN, |c, a| net::sys_shutdown(c, arg_i32(a, 0), arg_i32(a, 1))),
    (nr::SENDMSG, |c, a| net::sys_sendmsg(c, arg_i32(a, 0), arg_u64(a, 1), arg_i32(a, 2))),
    (nr::RECVMSG, |c, a| net::sys_recvmsg(c, arg_i32(a, 0), arg_u64(a, 1), arg_i32(a, 2))),
    (nr::RECVMMSG, |c, a| net::sys_recvmmsg(c, arg_i32(a, 0), arg_u64(a, 1), arg_i32(a, 2), arg_i32(a, 3))),
    (nr::SENDMMSG, |c, a| net::sys_sendmmsg(c, arg_i32(a, 0), arg_u64(a, 1), arg_i32(a, 2), arg_i32(a, 3))),
    (nr::BRK, |c, a| mm::sys_brk(c, arg_u64(a, 0))),
    (nr::MUNMAP, |c, a| small_pages::sys_munmap(c, arg_u64(a, 0), arg_u64(a, 1))),
    (nr::MREMAP, |c, a| small_pages::sys_mremap(c, arg_u64(a, 0), arg_u64(a, 1), arg_u64(a, 2), arg_i32(a, 3), arg_u64(a, 4))),
    (nr::MMAP, |c, a| small_pages::sys_mmap(c, arg_u64(a, 0), arg_u64(a, 1), arg_i32(a, 2), arg_i32(a, 3), arg_i32(a, 4), arg_u64(a, 5))),
    (nr::MPROTECT, |c, a| small_pages::sys_mprotect(c, arg_u64(a, 0), arg_u64(a, 1), arg_i32(a, 2))),
    (nr::MSYNC, |c, a| small_pages::sys_msync(c, arg_u64(a, 0), arg_u64(a, 1), arg_i32(a, 2))),
    (nr::MADVISE, |c, a| small_pages::sys_madvise(c, arg_u64(a, 0), arg_u64(a, 1), arg_i32(a, 2))),
];

const ALL_NR_TABLES: &[&[(u32, SyscallHandler)]] = &[
    FS_IO_POLL_ENTRIES,
    TASK_SYNC_SIG_TIME_ENTRIES,
    NET_MM_ENTRIES,
    super::ipc::IPC_ENTRIES,
];

fn build_nr_table() -> Box<[SyscallHandler]> {
    let max_nr = SYSCALL_SPECS
        .iter()
        .filter_map(|spec| spec.nr)
        .max()
        .unwrap_or(0);
    let len = usize::try_from(max_nr).unwrap_or(0).saturating_add(1);
    let mut table = vec![sys_enosys as SyscallHandler; len];
    for group in ALL_NR_TABLES {
        for &(num, handler) in *group {
            if let Some(slot) = usize::try_from(num).ok().and_then(|idx| table.get_mut(idx)) {
                *slot = handler;
            }
        }
    }
    table.into_boxed_slice()
}

static NR_TABLE: LazyLock<Box<[SyscallHandler]>> = LazyLock::new(build_nr_table);

/// O(1) lookup of a numbered Linux `asm-generic` syscall handler in the ABI-driven table.
#[must_use]
pub fn lookup_nr_handler(sys_nr: u32) -> SyscallHandler {
    usize::try_from(sys_nr)
        .ok()
        .and_then(|idx| NR_TABLE.get(idx).copied())
        .unwrap_or(sys_enosys)
}

/// Resolves any `linux.SYS_*` import (other than `SYS__syscall`) to its [`SyscallHandler`].
#[must_use]
pub fn lookup_import_handler(import_name: &str, nr_opt: Option<u32>) -> SyscallHandler {
    if let Some(&(_, handler)) = SYNTHETIC_HANDLERS
        .iter()
        .find(|&&(name, _)| name == import_name)
    {
        return handler;
    }
    nr_opt.map_or(sys_enosys, lookup_nr_handler)
}

/// Resolves `(import_name, nr_opt, args)` — including `SYS__syscall` — to `(effective_nr, handler, call_args)`.
#[must_use]
pub fn resolve_syscall<'a>(
    import_name: &str,
    nr_opt: Option<u32>,
    args: &'a [u64],
) -> (Option<u32>, SyscallHandler, &'a [u64]) {
    if import_name == "SYS__syscall" {
        let dyn_nr = u32::try_from(arg_u64(args, 0)).unwrap_or(u32::MAX);
        let sub_args = args.get(1..).unwrap_or(&[]);
        return (Some(dyn_nr), lookup_nr_handler(dyn_nr), sub_args);
    }
    (nr_opt, lookup_import_handler(import_name, nr_opt), args)
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use std::collections::BTreeSet;

    use wasmos_abi::Errno;
    use wasmos_abi::syscalls::{SYSCALL_SPECS, lookup_by_nr, nr};

    use super::*;
    use crate::mem::GuestMem;
    use crate::syscall::{SyscallControl, SyscallHarness, SyscallOutcome};

    #[test]
    fn table_registrations_match_abi_specs_with_no_duplicates() {
        let mut seen = BTreeSet::new();
        for group in ALL_NR_TABLES {
            for &(num, _) in *group {
                assert!(
                    lookup_by_nr(num).is_some(),
                    "registered syscall nr {num} missing from wasmos_abi::syscalls::SYSCALL_SPECS"
                );
                assert!(seen.insert(num), "duplicate syscall registration for nr {num}");
            }
        }
        // Every synthetic ABI v2 import except dynamic fallback `SYS__syscall` must be registered.
        for spec in SYSCALL_SPECS.iter().filter(|s| s.nr.is_none() && s.import_name != "SYS__syscall") {
            assert!(
                SYNTHETIC_HANDLERS.iter().any(|&(name, _)| name == spec.import_name),
                "missing synthetic handler for {}",
                spec.import_name
            );
        }
    }

    #[test]
    fn table_dispatches_numbered_synthetic_fallback_and_misc_syscalls() {
        let mut h = SyscallHarness::new();
        assert_eq!(h.step_import("SYS_getpid", Some(nr::GETPID), &[]), SyscallOutcome::ok(1));
        assert_eq!(
            h.step_import("SYS__syscall", None, &[u64::from(nr::GETTID), 0, 0, 0, 0, 0]),
            SyscallOutcome::ok(1)
        );
        assert_eq!(
            h.step_import("SYS_fork", None, &[]),
            SyscallOutcome::Control(SyscallControl::Fork(ForkRequest::default()))
        );
        assert_eq!(
            h.step_import("SYS_unknown", None, &[]),
            SyscallOutcome::err(Errno::Enosys)
        );
        // `clone(SIGCHLD, 0)` creates a process through the generic import as through its own
        // (abi §5.4). Callers of either unwind: the ABI marks both as able to fork (abi §8.2).
        let sigchld = 17_u64;
        for (import, number, args) in [
            ("SYS_clone", Some(nr::CLONE), &[sigchld, 0, 0, 0, 0, 0, 0][..]),
            ("SYS__syscall", None, &[u64::from(nr::CLONE), sigchld, 0, 0, 0, 0, 0][..]),
        ] {
            assert!(
                matches!(h.step_import(import, number, args), SyscallOutcome::Control(SyscallControl::Fork(_))),
                "{import}"
            );
            assert!(wasmos_abi::syscalls::lookup_by_import_name(import).is_some_and(|spec| spec.is_process_fork));
        }
        assert_eq!(h.step_nr(999_999, &[]), SyscallOutcome::err(Errno::Enosys));

        // Miscellaneous identity, capability, and resource no-op syscalls through the table.
        for num in [
            nr::GETUID,
            nr::GETEUID,
            nr::GETGID,
            nr::GETEGID,
            nr::SETREGID,
            nr::SETGID,
            nr::SETREUID,
            nr::SETUID,
            nr::SETRESUID,
            nr::SETRESGID,
            nr::SETFSUID,
            nr::SETFSGID,
            nr::GETGROUPS,
            nr::SETGROUPS,
            nr::SETRLIMIT,
            nr::PRCTL,
        ] {
            assert_eq!(h.step_nr(num, &[0, 0, 0, 0, 0]), SyscallOutcome::ok(0));
        }

        let r_ptr = h.alloc(16);
        let e_ptr = h.alloc(16);
        let s_ptr = h.alloc(16);
        assert_eq!(h.mem.write_u32(r_ptr, 99), Ok(()));
        assert_eq!(h.step_nr(nr::GETRESUID, &[r_ptr, e_ptr, s_ptr]), SyscallOutcome::ok(0));
        assert_eq!(h.mem.read_u32(r_ptr), Ok(0));
        assert_eq!(h.step_nr(nr::GETRESGID, &[r_ptr, e_ptr, s_ptr]), SyscallOutcome::ok(0));
        assert_eq!(h.mem.read_u32(s_ptr), Ok(0));
    }
}

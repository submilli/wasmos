//! Linux `asm-generic` (`aarch64` / `wasm64-submilli-linux-musl`) UAPI constants.
//!
//! Single source of truth for constants shared across the kernel and toolchain.

#[path = "linux_ipc.rs"]
mod ipc;
pub use self::ipc::*;
#[path = "linux_memfd.rs"]
mod memfd;
pub use self::memfd::*;

// Open / fcntl flags (`asm-generic/fcntl.h`)
pub const O_RDONLY: i32 = 0o0;
pub const O_WRONLY: i32 = 0o1;
pub const O_RDWR: i32 = 0o2;
pub const O_ACCMODE: i32 = 0o3;
pub const O_CREAT: i32 = 0o100;
pub const O_EXCL: i32 = 0o200;
pub const O_NOCTTY: i32 = 0o400;
pub const O_TRUNC: i32 = 0o1_000;
pub const O_APPEND: i32 = 0o2_000;
pub const O_NONBLOCK: i32 = 0o4_000;
pub const O_DIRECTORY: i32 = 0o40_000;
pub const O_NOFOLLOW: i32 = 0o100_000;
pub const O_CLOEXEC: i32 = 0o2_000_000;
pub const O_DSYNC: i32 = 0o10_000;
pub const FASYNC: i32 = 0o20_000;
pub const O_DIRECT: i32 = 0o200_000;
pub const O_LARGEFILE: i32 = 0o400_000;
pub const O_NOATIME: i32 = 0o1_000_000;
pub const O_SYNC: i32 = 0o4_010_000;
pub const O_PATH: i32 = 0o10_000_000;
/// `__O_TMPFILE | O_DIRECTORY`.
pub const O_TMPFILE: i32 = 0o20_040_000;

// `openat2` (`linux/openat2.h`): `struct open_how { u64 flags; u64 mode; u64 resolve; }`.
pub const OPEN_HOW_SIZE_VER0: u64 = 24;
pub const RESOLVE_NO_XDEV: u64 = 0x01;
pub const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
pub const RESOLVE_NO_SYMLINKS: u64 = 0x04;
pub const RESOLVE_BENEATH: u64 = 0x08;
pub const RESOLVE_IN_ROOT: u64 = 0x10;
pub const RESOLVE_CACHED: u64 = 0x20;

pub const FD_CLOEXEC: i32 = 1;
pub const F_DUPFD: i32 = 0;
pub const F_GETFD: i32 = 1;
pub const F_SETFD: i32 = 2;
pub const F_GETFL: i32 = 3;
pub const F_SETFL: i32 = 4;
pub const F_GETLK: i32 = 5;
pub const F_SETLK: i32 = 6;
pub const F_SETLKW: i32 = 7;
pub const F_DUPFD_CLOEXEC: i32 = 1030;

pub const F_RDLCK: i16 = 0;
pub const F_WRLCK: i16 = 1;
pub const F_UNLCK: i16 = 2;

pub const SEEK_SET: i16 = 0;
pub const SEEK_CUR: i16 = 1;
pub const SEEK_END: i16 = 2;

pub const CLOSE_RANGE_CLOEXEC: i32 = 4;

// `*at` directory descriptor and flags
pub const AT_FDCWD: i32 = -100;
pub const AT_SYMLINK_NOFOLLOW: i32 = 0x100;
pub const AT_REMOVEDIR: i32 = 0x200;
pub const AT_SYMLINK_FOLLOW: i32 = 0x400;
pub const AT_EMPTY_PATH: i32 = 0x1000;

// `renameat2(2)` flags (`linux/fs.h`)
pub const RENAME_NOREPLACE: u32 = 1;
pub const RENAME_EXCHANGE: u32 = 2;
pub const RENAME_WHITEOUT: u32 = 4;

// `utimensat(2)` special `tv_nsec` values
pub const UTIME_NOW: i64 = 0x3fff_ffff;
pub const UTIME_OMIT: i64 = 0x3fff_fffe;

// `wait4` / `waitpid` / `waitid` options and id types
pub const WNOHANG: i32 = 1;
pub const WUNTRACED: i32 = 2;
pub const WSTOPPED: i32 = 2;
pub const WEXITED: i32 = 4;
pub const WCONTINUED: i32 = 8;
pub const WNOWAIT: i32 = 0x0100_0000;
pub const __WNOTHREAD: i32 = 0x2000_0000;
pub const __WALL: i32 = 0x4000_0000;
pub const __WCLONE: i32 = i32::MIN;

pub const P_ALL: i32 = 0;
pub const P_PID: i32 = 1;
pub const P_PGID: i32 = 2;
pub const P_PIDFD: i32 = 3;

// `prlimit64` resource numbers (`asm-generic/resource.h`)
pub const RLIMIT_CPU: i32 = 0;
pub const RLIMIT_FSIZE: i32 = 1;
pub const RLIMIT_DATA: i32 = 2;
pub const RLIMIT_STACK: i32 = 3;
pub const RLIMIT_CORE: i32 = 4;
pub const RLIMIT_RSS: i32 = 5;
pub const RLIMIT_NPROC: i32 = 6;
pub const RLIMIT_NOFILE: i32 = 7;
pub const RLIMIT_MEMLOCK: i32 = 8;
pub const RLIMIT_AS: i32 = 9;
pub const RLIMIT_LOCKS: i32 = 10;
pub const RLIMIT_SIGPENDING: i32 = 11;
pub const RLIMIT_MSGQUEUE: i32 = 12;
pub const RLIMIT_NICE: i32 = 13;
pub const RLIMIT_RTPRIO: i32 = 14;
pub const RLIMIT_RTTIME: i32 = 15;

// `prctl(2)` options (`linux/prctl.h`)
pub const PR_SET_CHILD_SUBREAPER: i32 = 36;
pub const PR_GET_CHILD_SUBREAPER: i32 = 37;
/// WasmOS only (`docs/abi.md` §12.9): which instruction set the code is that the process
/// writes into executable memory. `arg2` is an ELF machine number, [`EM_RISCV`] or
/// [`EM_AARCH64`].
pub const PR_SET_DYNCODE_ARCH: i32 = 0x534d_4c01;
/// Returns the machine number [`PR_SET_DYNCODE_ARCH`] last set, or [`EM_RISCV`].
pub const PR_GET_DYNCODE_ARCH: i32 = 0x534d_4c02;
pub const EM_AARCH64: u64 = 183;
pub const EM_RISCV: u64 = 243;

// `clone(2)` flags (`linux/sched.h`)
pub const CLONE_VM: u64 = 0x0000_0100;
pub const CLONE_FS: u64 = 0x0000_0200;
pub const CLONE_FILES: u64 = 0x0000_0400;
pub const CLONE_SIGHAND: u64 = 0x0000_0800;
pub const CLONE_VFORK: u64 = 0x0000_4000;
pub const CLONE_THREAD: u64 = 0x0001_0000;
pub const CLONE_SYSVSEM: u64 = 0x0004_0000;
pub const CLONE_SETTLS: u64 = 0x0008_0000;
pub const CLONE_PARENT_SETTID: u64 = 0x0010_0000;
pub const CLONE_CHILD_CLEARTID: u64 = 0x0020_0000;
pub const CLONE_DETACHED: u64 = 0x0040_0000;
pub const CLONE_CHILD_SETTID: u64 = 0x0100_0000;
pub const CSIGNAL: u64 = 0x0000_00ff;
pub const THREAD_CLONE_FLAGS: u64 = CLONE_VM
    | CLONE_FS
    | CLONE_FILES
    | CLONE_SIGHAND
    | CLONE_THREAD
    | CLONE_SYSVSEM
    | CLONE_SETTLS
    | CLONE_PARENT_SETTID
    | CLONE_CHILD_CLEARTID
    | CLONE_DETACHED
    | CLONE_CHILD_SETTID;

// `futex(2)` operations and masks (`linux/futex.h`)
pub const FUTEX_WAIT: u32 = 0;
pub const FUTEX_WAKE: u32 = 1;
pub const FUTEX_FD: u32 = 2;
pub const FUTEX_REQUEUE: u32 = 3;
pub const FUTEX_CMP_REQUEUE: u32 = 4;
pub const FUTEX_WAKE_OP: u32 = 5;
pub const FUTEX_LOCK_PI: u32 = 6;
pub const FUTEX_UNLOCK_PI: u32 = 7;
pub const FUTEX_TRYLOCK_PI: u32 = 8;
pub const FUTEX_WAIT_BITSET: u32 = 9;
pub const FUTEX_WAKE_BITSET: u32 = 10;
pub const FUTEX_WAIT_REQUEUE_PI: u32 = 11;
pub const FUTEX_CMP_REQUEUE_PI: u32 = 12;
pub const FUTEX_LOCK_PI2: u32 = 13;
pub const FUTEX_PRIVATE_FLAG: u32 = 128;
pub const FUTEX_CLOCK_REALTIME: u32 = 256;
pub const FUTEX_CMD_MASK: u32 = !(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME);
pub const FUTEX_OWNER_DIED: u32 = 0x4000_0000;
pub const FUTEX_WAITERS: u32 = 0x8000_0000;
pub const FUTEX_TID_MASK: u32 = 0x3fff_ffff;
pub const FUTEX_BITSET_MATCH_ANY: u32 = u32::MAX;

pub const FUTEX_OP_SET: u32 = 0;
pub const FUTEX_OP_ADD: u32 = 1;
pub const FUTEX_OP_OR: u32 = 2;
pub const FUTEX_OP_ANDN: u32 = 3;
pub const FUTEX_OP_XOR: u32 = 4;
pub const FUTEX_OP_OPARG_SHIFT: u32 = 8;

pub const FUTEX_OP_CMP_EQ: u32 = 0;
pub const FUTEX_OP_CMP_NE: u32 = 1;
pub const FUTEX_OP_CMP_LT: u32 = 2;
pub const FUTEX_OP_CMP_LE: u32 = 3;
pub const FUTEX_OP_CMP_GT: u32 = 4;
pub const FUTEX_OP_CMP_GE: u32 = 5;

pub const ROBUST_LIST_HEAD_LEN: u64 = 24;
pub const ROBUST_LIST_LIMIT: usize = 2048;

// Auxiliary vector tags (`linux/auxvec.h`)
pub const AT_NULL: u64 = 0;
pub const AT_PAGESZ: u64 = 6;
pub const AT_BASE: u64 = 7;
pub const AT_UID: u64 = 11;
pub const AT_EUID: u64 = 12;
pub const AT_GID: u64 = 13;
pub const AT_EGID: u64 = 14;
pub const AT_HWCAP: u64 = 16;
pub const AT_SECURE: u64 = 23;
pub const AT_RANDOM: u64 = 25;

// `riscv_hwprobe(2)` keys and values (`asm/hwprobe.h`). A pair is `{ __s64 key; __u64 value; }`.
pub const RISCV_HWPROBE_PAIR_BYTES: u64 = 16;
pub const RISCV_HWPROBE_KEY_MVENDORID: i64 = 0;
pub const RISCV_HWPROBE_KEY_MARCHID: i64 = 1;
pub const RISCV_HWPROBE_KEY_MIMPID: i64 = 2;
pub const RISCV_HWPROBE_KEY_BASE_BEHAVIOR: i64 = 3;
pub const RISCV_HWPROBE_BASE_BEHAVIOR_IMA: u64 = 1 << 0;
pub const RISCV_HWPROBE_KEY_IMA_EXT_0: i64 = 4;
pub const RISCV_HWPROBE_IMA_FD: u64 = 1 << 0;
pub const RISCV_HWPROBE_IMA_C: u64 = 1 << 1;
pub const RISCV_HWPROBE_IMA_V: u64 = 1 << 2;
pub const RISCV_HWPROBE_EXT_ZBA: u64 = 1 << 3;
pub const RISCV_HWPROBE_EXT_ZBB: u64 = 1 << 4;
pub const RISCV_HWPROBE_EXT_ZBS: u64 = 1 << 5;
pub const RISCV_HWPROBE_KEY_CPUPERF_0: i64 = 5;
pub const RISCV_HWPROBE_MISALIGNED_UNKNOWN: u64 = 0;
pub const RISCV_HWPROBE_MISALIGNED_FAST: u64 = 3;
pub const RISCV_HWPROBE_KEY_ZICBOZ_BLOCK_SIZE: i64 = 6;
pub const RISCV_HWPROBE_KEY_HIGHEST_VIRT_ADDRESS: i64 = 7;
pub const RISCV_HWPROBE_KEY_TIME_CSR_FREQ: i64 = 8;
pub const RISCV_HWPROBE_KEY_MISALIGNED_SCALAR_PERF: i64 = 9;
pub const RISCV_HWPROBE_WHICH_CPUS: u32 = 1 << 0;

// `getrandom(2)` flags (`linux/random.h`)
pub const GRND_NONBLOCK: u32 = 0x0001;
pub const GRND_RANDOM: u32 = 0x0002;
pub const GRND_INSECURE: u32 = 0x0004;

// `mmap(2)` / `mprotect(2)` / `mremap(2)` / `msync(2)` / `madvise(2)` flags (`asm-generic/mman-common.h`)
pub const PROT_NONE: i32 = 0x0;
pub const PROT_READ: i32 = 0x1;
pub const PROT_WRITE: i32 = 0x2;
pub const PROT_EXEC: i32 = 0x4;

pub const MAP_SHARED: i32 = 0x01;
pub const MAP_PRIVATE: i32 = 0x02;
pub const MAP_SHARED_VALIDATE: i32 = 0x03;
pub const MAP_TYPE: i32 = 0x0f;
pub const MAP_FIXED: i32 = 0x10;
pub const MAP_ANONYMOUS: i32 = 0x20;
pub const MAP_NORESERVE: i32 = 0x4000;
pub const MAP_POPULATE: i32 = 0x8000;
pub const MAP_NONBLOCK: i32 = 0x0001_0000;
pub const MAP_STACK: i32 = 0x0002_0000;
pub const MAP_FIXED_NOREPLACE: i32 = 0x0010_0000;

pub const MREMAP_MAYMOVE: i32 = 0x1;
pub const MREMAP_FIXED: i32 = 0x2;
pub const MREMAP_DONTUNMAP: i32 = 0x4;

pub const MS_ASYNC: i32 = 0x1;
pub const MS_INVALIDATE: i32 = 0x2;
pub const MS_SYNC: i32 = 0x4;

pub const MADV_NORMAL: i32 = 0;
pub const MADV_RANDOM: i32 = 1;
pub const MADV_SEQUENTIAL: i32 = 2;
pub const MADV_WILLNEED: i32 = 3;
pub const MADV_DONTNEED: i32 = 4;
pub const MADV_FREE: i32 = 8;
pub const MADV_REMOVE: i32 = 9;
pub const MADV_DONTFORK: i32 = 10;
pub const MADV_DOFORK: i32 = 11;
pub const MADV_MERGEABLE: i32 = 12;
pub const MADV_UNMERGEABLE: i32 = 13;
pub const MADV_HUGEPAGE: i32 = 14;
pub const MADV_NOHUGEPAGE: i32 = 15;
pub const MADV_DONTDUMP: i32 = 16;
pub const MADV_DODUMP: i32 = 17;
pub const MADV_WIPEONFORK: i32 = 18;
pub const MADV_KEEPONFORK: i32 = 19;
pub const MADV_COLD: i32 = 20;
pub const MADV_PAGEOUT: i32 = 21;
pub const MADV_POPULATE_READ: i32 = 22;
pub const MADV_POPULATE_WRITE: i32 = 23;

// Clock IDs (`<linux/time.h>`)
pub const CLOCK_REALTIME: i32 = 0;
pub const CLOCK_MONOTONIC: i32 = 1;
pub const CLOCK_PROCESS_CPUTIME_ID: i32 = 2;
pub const CLOCK_THREAD_CPUTIME_ID: i32 = 3;
pub const CLOCK_MONOTONIC_RAW: i32 = 4;
pub const CLOCK_REALTIME_COARSE: i32 = 5;
pub const CLOCK_MONOTONIC_COARSE: i32 = 6;
pub const CLOCK_BOOTTIME: i32 = 7;
pub const CLOCK_REALTIME_ALARM: i32 = 8;
pub const CLOCK_BOOTTIME_ALARM: i32 = 9;
pub const CLOCK_TAI: i32 = 11;

// Dynamic CPU clock ID bitfields (`<linux/posix-timers.h>`)
pub const CPUCLOCK_PROF: i32 = 0;
pub const CPUCLOCK_VIRT: i32 = 1;
pub const CPUCLOCK_SCHED: i32 = 2;
pub const CPUCLOCK_CLOCK_MASK: i32 = 3;
pub const CPUCLOCK_PERTHREAD_MASK: i32 = 4;

// `getrusage(2)` `who` selectors (`<uapi/linux/resource.h>`)
pub const RUSAGE_SELF: i32 = 0;
pub const RUSAGE_CHILDREN: i32 = -1;
pub const RUSAGE_THREAD: i32 = 1;

// Interval timer types (`<sys/time.h>` / `<linux/time.h>`)
pub const ITIMER_REAL: i32 = 0;
pub const ITIMER_VIRTUAL: i32 = 1;
pub const ITIMER_PROF: i32 = 2;

// POSIX timer `sigevent` notification modes (`<asm-generic/siginfo.h>`)
pub const SIGEV_SIGNAL: i32 = 0;
pub const SIGEV_NONE: i32 = 1;
pub const SIGEV_THREAD: i32 = 2;
pub const SIGEV_THREAD_ID: i32 = 4;

// Timer, timerfd, eventfd, and signalfd flags
pub const TIMER_ABSTIME: i32 = 1;
pub const TFD_TIMER_ABSTIME: i32 = 1;
pub const TFD_TIMER_CANCEL_ON_SET: i32 = 2;
pub const TFD_NONBLOCK: i32 = O_NONBLOCK;
pub const TFD_CLOEXEC: i32 = O_CLOEXEC;
pub const EFD_SEMAPHORE: i32 = 1;
pub const EFD_NONBLOCK: i32 = 0o4_000;
pub const EFD_CLOEXEC: i32 = 0o2_000_000;
pub const SFD_NONBLOCK: i32 = 0o4_000;
pub const SFD_CLOEXEC: i32 = 0o2_000_000;

// `stat` file type bits (`st_mode`) and `getdents64` `d_type` values
pub const S_IFMT: u32 = 0o170_000;
pub const S_IFSOCK: u32 = 0o140_000;
pub const S_IFLNK: u32 = 0o120_000;
pub const S_IFREG: u32 = 0o100_000;
pub const S_IFBLK: u32 = 0o060_000;
pub const S_IFDIR: u32 = 0o040_000;
pub const S_IFCHR: u32 = 0o020_000;
pub const S_IFIFO: u32 = 0o010_000;

pub const DT_UNKNOWN: u8 = 0;
pub const DT_FIFO: u8 = 1;
pub const DT_CHR: u8 = 2;
pub const DT_DIR: u8 = 4;
pub const DT_REG: u8 = 8;
pub const DT_LNK: u8 = 10;
pub const DT_SOCK: u8 = 12;

// Socket address families, types, shutdown modes, levels, options, and message flags
pub const AF_UNSPEC: u16 = 0;
pub const AF_UNIX: u16 = 1;
pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 10;
pub const AF_NETLINK: u16 = 16;

pub const NETLINK_ROUTE: i32 = 0;

pub const SOCK_STREAM: i32 = 1;
pub const SOCK_DGRAM: i32 = 2;
pub const SOCK_RAW: i32 = 3;
pub const SOCK_SEQPACKET: i32 = 5;
pub const SOCK_NONBLOCK: i32 = 0o4_000;
pub const SOCK_CLOEXEC: i32 = 0o2_000_000;

pub const SHUT_RD: i32 = 0;
pub const SHUT_WR: i32 = 1;
pub const SHUT_RDWR: i32 = 2;

pub const SOL_SOCKET: i32 = 1;
pub const IPPROTO_IP: i32 = 0;
pub const IPPROTO_TCP: i32 = 6;
pub const IPPROTO_UDP: i32 = 17;
pub const IPPROTO_IPV6: i32 = 41;

pub const SO_REUSEADDR: i32 = 2;
pub const SO_TYPE: i32 = 3;
pub const SO_ERROR: i32 = 4;
pub const SO_SNDBUF: i32 = 7;
pub const SO_RCVBUF: i32 = 8;
pub const SO_KEEPALIVE: i32 = 9;
pub const SO_REUSEPORT: i32 = 15;
pub const SO_PEERCRED: i32 = 17;
pub const SO_ACCEPTCONN: i32 = 30;
pub const SO_PROTOCOL: i32 = 38;
pub const SO_DOMAIN: i32 = 39;

pub const TCP_NODELAY: i32 = 1;
pub const TCP_FASTOPEN: i32 = 23;
pub const TCP_FASTOPEN_CONNECT: i32 = 30;
pub const IPV6_V6ONLY: i32 = 26;

pub const MSG_PEEK: i32 = 0x0002;
pub const MSG_CTRUNC: i32 = 0x0008;
pub const MSG_TRUNC: i32 = 0x0020;
pub const MSG_DONTWAIT: i32 = 0x0040;
pub const MSG_WAITALL: i32 = 0x0100;
pub const MSG_NOSIGNAL: i32 = 0x4000;
pub const MSG_CMSG_CLOEXEC: i32 = 0x4000_0000;

pub const SCM_RIGHTS: i32 = 1;

// Poll and epoll event bits and `epoll_ctl` commands
pub const POLLIN: u32 = 0x0001;
pub const POLLPRI: u32 = 0x0002;
pub const POLLOUT: u32 = 0x0004;
pub const POLLERR: u32 = 0x0008;
pub const POLLHUP: u32 = 0x0010;
pub const POLLNVAL: u32 = 0x0020;
pub const EPOLLRDNORM: u32 = 0x0040;
pub const EPOLLWRNORM: u32 = 0x0100;
pub const EPOLLRDHUP: u32 = 0x2000;
pub const EPOLLONESHOT: u32 = 1 << 30;
pub const EPOLLET: u32 = 1 << 31;

pub const EPOLL_CTL_ADD: i32 = 1;
pub const EPOLL_CTL_DEL: i32 = 2;
pub const EPOLL_CTL_MOD: i32 = 3;

// Termios flags, `c_cc` indices, and TTY / network ioctl numbers
pub const IGNCR: u32 = 0o000_200;
pub const INLCR: u32 = 0o000_100;
pub const ICRNL: u32 = 0o000_400;
pub const IXON: u32 = 0o002_000;
pub const IUTF8: u32 = 0o040_000;

pub const OPOST: u32 = 0o000_001;
pub const ONLCR: u32 = 0o000_004;

pub const B38400: u32 = 0o000_017;
pub const CS8: u32 = 0o000_060;
pub const CREAD: u32 = 0o000_200;

pub const ISIG: u32 = 0o000_001;
pub const ICANON: u32 = 0o000_002;
pub const ECHO: u32 = 0o000_010;
pub const ECHOE: u32 = 0o000_020;
pub const ECHOK: u32 = 0o000_040;
pub const ECHONL: u32 = 0o000_100;
pub const NOFLSH: u32 = 0o000_200;
pub const TOSTOP: u32 = 0o000_400;
pub const ECHOCTL: u32 = 0o001_000;
pub const ECHOKE: u32 = 0o004_000;
pub const IEXTEN: u32 = 0o100_000;

pub const VINTR: usize = 0;
pub const VQUIT: usize = 1;
pub const VERASE: usize = 2;
pub const VKILL: usize = 3;
pub const VEOF: usize = 4;
pub const VTIME: usize = 5;
pub const VMIN: usize = 6;
pub const VSTART: usize = 8;
pub const VSTOP: usize = 9;
pub const VSUSP: usize = 10;
pub const VEOL: usize = 11;
pub const VWERASE: usize = 14;
pub const VLNEXT: usize = 15;

pub const TCGETS: u64 = 0x5401;
pub const TCSETS: u64 = 0x5402;
pub const TCSETSW: u64 = 0x5403;
pub const TCSETSF: u64 = 0x5404;
pub const TCSBRK: u64 = 0x5409;
pub const TCXONC: u64 = 0x540A;
pub const TCFLSH: u64 = 0x540B;
pub const TIOCSCTTY: u64 = 0x540E;
pub const TIOCGPGRP: u64 = 0x540F;
pub const TIOCSPGRP: u64 = 0x5410;
pub const TIOCOUTQ: u64 = 0x5411;
pub const TIOCGWINSZ: u64 = 0x5413;
pub const TIOCSWINSZ: u64 = 0x5414;
pub const FIONREAD: u64 = 0x541B;
pub const FIONBIO: u64 = 0x5421;
pub const TIOCGSID: u64 = 0x5429;
pub const TIOCNOTTY: u64 = 0x5422;
pub const TIOCGPTN: u64 = 0x8004_5430;
pub const TIOCSPTLCK: u64 = 0x4004_5431;
pub const TIOCGPTLCK: u64 = 0x8004_5439;
pub const TIOCGPTPEER: u64 = 0x5441;

pub const SIOCGIFCONF: u64 = 0x8912;
pub const SIOCGIFFLAGS: u64 = 0x8913;
pub const SIOCGIFADDR: u64 = 0x8915;
pub const SIOCGIFNETMASK: u64 = 0x891b;
pub const SIOCGIFINDEX: u64 = 0x8933;
pub const SIOCGIFTXQLEN: u64 = 0x8942;

// `preadv2` / `pwritev2` flags (`<linux/fs.h>`)
pub const RWF_HIPRI: i32 = 0x0000_0001;
pub const RWF_DSYNC: i32 = 0x0000_0002;
pub const RWF_SYNC: i32 = 0x0000_0004;
pub const RWF_NOWAIT: i32 = 0x0000_0008;
pub const RWF_APPEND: i32 = 0x0000_0010;

// Dynamic linking (`dylink.0` & musl `dlfcn.h`, `docs/abi.md` §13)
pub const DYLINK0_SECTION_NAME: &[u8] = b"dylink.0";
pub const WASM_SYM_BINDING_WEAK: u32 = 0x01;
pub const WASM_SYM_UNDEFINED: u32 = 0x10;
pub const WASM_SYM_TLS: u32 = 0x100;

pub const RTLD_LAZY: i32 = 1;
pub const RTLD_NOW: i32 = 2;
pub const RTLD_NOLOAD: i32 = 4;
pub const RTLD_GLOBAL: i32 = 256;
pub const RTLD_NODELETE: i32 = 4096;

pub const RTLD_DEFAULT_HANDLE: i64 = 0;
pub const RTLD_NEXT_HANDLE: i64 = -1;

/// Major number of a `dev_t`, split as glibc's and musl's `major()` do.
#[must_use]
pub fn dev_major(dev: u64) -> u32 {
    u32::try_from(((dev >> 32) & 0xffff_f000) | ((dev >> 8) & 0xfff)).unwrap_or(0)
}

/// Minor number of a `dev_t`, split as glibc's and musl's `minor()` do.
#[must_use]
pub fn dev_minor(dev: u64) -> u32 {
    u32::try_from(((dev >> 12) & 0xffff_ff00) | (dev & 0xff)).unwrap_or(0)
}

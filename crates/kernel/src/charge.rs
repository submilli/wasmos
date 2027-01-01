//! What a kernel object costs the OS's memory budget (`docs/arch.md` §6.3; invariant I7).
//!
//! A guest can make the kernel hold any number of these, so each takes a fixed estimate out of
//! the budget when it is made and gives it back when it goes. The estimate is of the host memory
//! behind the object, map nodes and wait queues included, rounded up; what an object holds
//! beyond its own size (a name, a path, queued data) is charged by length on top.
//!
//! A charge is a [`crate::budget::BudgetGuard`] the object owns, so dropping the object gives
//! the memory back and nothing has to remember to. Objects that were charged before this list
//! existed keep their constants beside their code: timers (`timers.rs`), queued signals
//! (`signal/queue.rs`), `inotify` (`inotify/mod.rs`), System V IPC (`syscall/ipc*.rs`), host
//! sockets (`net/host_notify.rs`), VMAs (`oom.rs`).

#![forbid(unsafe_code)]

/// A process: its entry, signal actions, limits, the maps it heads, and its paths (the
/// executable's and the working directory's, each at most `PATH_MAX`). Its arguments and
/// environment are charged by length on top.
pub const PROCESS_BYTES: u64 = 8192;

/// A thread's kernel entry. Its host stack is charged separately, by the VM layer.
pub const THREAD_BYTES: u64 = 1024;

/// An open file description, with its two wait queues. A description of a path also pays for
/// the path.
pub const OPEN_FILE_BYTES: u64 = 512;

/// One reference to an open file description: a descriptor in a descriptor table, or a
/// descriptor in flight in a `SCM_RIGHTS` message.
pub const FD_BYTES: u64 = 64;

/// What an open directory keeps to answer `telldir` / `seekdir`: the names of the entries it
/// last returned (`vfs/inode.rs`, at most [`DIR_STREAM_NAME_BYTES`] of them).
pub const DIR_STREAM_BYTES: u64 = 16_384;

/// The bytes of names an open directory remembers.
pub const DIR_STREAM_NAME_BYTES: usize = 8192;

/// A socket: its entry, wait queue, addresses, and for a stream inside the OS its half of the
/// pair. Buffered data is charged as it is queued.
pub const SOCKET_BYTES: u64 = 1024;

/// An `epoll` instance.
pub const EPOLL_BYTES: u64 = 512;

/// One descriptor registered with an `epoll` instance: the registration, its link in the
/// watched object's wait queue, and its place in the ready list.
pub const EPOLL_ENTRY_BYTES: u64 = 256;

/// An `eventfd`.
pub const EVENTFD_BYTES: u64 = 256;

/// A `signalfd`.
pub const SIGNALFD_BYTES: u64 = 256;

/// A `pidfd`.
pub const PIDFD_BYTES: u64 = 256;

/// A pipe or FIFO, beside its buffer.
pub const PIPE_BYTES: u64 = 512;

/// An inode the guest made in the in-memory filesystem. A symbolic link also pays for its
/// target; a file's content is charged as it grows.
pub const INODE_BYTES: u64 = 256;

/// A directory entry the guest made. It also pays for its name, twice: the entry holds it and
/// so does the directory's index.
pub const DENTRY_BYTES: u64 = 128;

/// One advisory record lock (`fcntl(F_SETLK)`).
pub const FILE_LOCK_BYTES: u64 = 64;

/// A queued message of a netlink socket, beside its bytes.
pub const NETLINK_MSG_BYTES: u64 = 64;

/// The bytes of a string as a charge.
#[must_use]
pub fn str_bytes(s: &str) -> u64 {
    u64::try_from(s.len()).unwrap_or(u64::MAX)
}

/// The bytes of a list of strings as a charge: each string, and the 24 bytes a `String` is.
#[must_use]
pub fn strs_bytes(list: &[String]) -> u64 {
    list.iter().fold(0_u64, |acc, s| acc.saturating_add(str_bytes(s)).saturating_add(24))
}

#[cfg(test)]
#[path = "charge_fd_tests.rs"]
mod fd_tests;
#[cfg(test)]
#[path = "charge_fs_tests.rs"]
mod fs_tests;
#[cfg(test)]
#[path = "charge_net_tests.rs"]
mod net_tests;
#[cfg(test)]
#[path = "charge_task_tests.rs"]
mod task_tests;

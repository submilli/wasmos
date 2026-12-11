//! `wasmos-kernel`: `#![forbid(unsafe_code)]`, zero-panic Linux-compatible WebAssembly OS kernel.

#![forbid(unsafe_code)]
#![deny(clippy::await_holding_lock)]

pub mod budget;
mod budgeted_vec;
pub mod charge;
pub mod clock;
pub mod console;
pub mod cputime;
pub mod crash;
pub mod dylink;
pub mod dyncall_counts;
pub mod entropy;
pub mod event;
pub mod fd;
pub mod fork_policy;
pub mod inotify;
pub mod ipc;
pub mod mem;
pub mod mm;
pub mod net;
pub mod oom;
pub mod rlimit;
mod rlimit_enforce;
pub mod sched;
pub mod signal;
pub mod state;
pub mod sync;
pub mod syscall;
pub mod timers;
pub mod tty;
pub mod vfs;

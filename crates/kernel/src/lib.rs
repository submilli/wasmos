//! `wasmos-kernel`: `#![forbid(unsafe_code)]`, zero-panic Linux-compatible WebAssembly OS kernel.

#![forbid(unsafe_code)]
#![deny(clippy::await_holding_lock)]
// No authority of the host: no host file, socket, process, environment, time or standard stream
// but through the capabilities the embedder gives (`clippy.toml` beside `Cargo.toml` lists what
// is banned; `docs/arch.md` §5.1). Tests may make a host file to map, or time themselves.
#![cfg_attr(not(test), deny(clippy::disallowed_methods, clippy::disallowed_types, clippy::disallowed_macros))]
#![cfg_attr(test, allow(clippy::disallowed_methods, clippy::disallowed_types, clippy::disallowed_macros))]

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
pub mod fault;
pub mod fd;
pub mod fork_policy;
pub mod inotify;
pub mod ipc;
pub mod mem;
pub mod mm;
pub mod net;
pub mod oom;
pub mod pidfd;
pub mod rlimit;
mod rlimit_enforce;
pub mod sched;
pub mod signal;
pub mod state;
pub mod sync;
pub mod syscall;
pub mod timers;
pub mod tty;
pub mod uts;
pub mod vfs;

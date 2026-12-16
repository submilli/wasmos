//! `wasmos-daemon`: Lightweight on-demand multi-OS daemon (`wasmosd`) and Unix-socket control API
//! (`docs/arch.md` §5.1, §13.1–§13.5; `docs/arch-plan.md` M8-06).
//!
//! - Owns one [`wasmos_vm::Host`] and shared OCI [`wasmos_oci::ImageStore`] per daemon process.
//! - Uses an exclusive advisory `flock` lockfile (`wasmosd.lock`) next to `wasmosd.sock` so
//!   on-demand startup from [`Client::connect_or_start`] is race-free without requiring `systemd`
//!   or `launchd`, and automatically exits after an idle period when zero OSes, networks, and
//!   client streams remain.
//! - Multiplexes control verbs (`create`, `start`, `stop`, `delete`, `list`, `get`, `signal`,
//!   `resize`, `wait`, virtual networks) via length-prefixed JSON frames and upgrades `attach`
//!   connections to binary-framed full-duplex console streams with 64 KiB back-pressure.

#![forbid(unsafe_code)]
#![deny(clippy::await_holding_lock)]

mod cache;
pub mod client;
mod client_attach;
pub mod console;
pub mod error;
pub mod image_cache;
pub mod lock;
mod net_cfg;
pub mod observability;
pub mod paths;
pub mod protocol;
mod rootfs;
pub mod server;
mod shutdown;
pub mod spawn;
pub mod table;
mod table_ops;
pub mod wire;

pub use client::Client;
#[cfg(unix)]
pub use client::{AttachedReader, AttachedStream, AttachedWriter};
pub use error::{DaemonError, ErrorCode};
pub use lock::{DaemonLock, LockMetadata, LockOutcome, is_lock_held, read_lock_metadata};
pub use observability::{OsEventInfo, OsEventKindInfo, OsStatsInfo, SchedulerStatsInfo};
pub use paths::{DEFAULT_IDLE_TIMEOUT, DaemonPaths, ensure_private_dir};
pub use protocol::{
    AttachExit, AttachFrame, CreateSpec, DaemonInfo, MountSpec, NetModeSpec, OomPolicySpec,
    OsLifecycleState, OsSummary, OutcomeInfo, PROTOCOL_VERSION, PreparedImageInfo, PullPolicy,
    Request, Response, RootfsSpec, SeedFile, WaitResult, WinSizeSpec,
};
pub use server::{DaemonConfig, DaemonServer, ServerExit};
pub use spawn::{SpawnConfig, spawn_daemon_serve_and_wait_ready};
pub use table::DaemonState;

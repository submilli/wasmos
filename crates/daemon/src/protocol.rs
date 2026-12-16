//! Wire protocol message definitions for `wasmosd` (`docs/arch.md` §13.5; `docs/arch-plan.md` M8-06).

#![forbid(unsafe_code)]

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use wasmos_kernel::oom::OomPolicy;
use wasmos_kernel::tty::WinSize;
use wasmos_vm::{
    DEFAULT_MAX_VMAS_PER_OS, DEFAULT_OS_MEMORY_MAX, DEFAULT_OS_VCPUS, DEFAULT_PIDS_MAX, OsOutcome,
    OsState,
};

use crate::error::ErrorCode;
use crate::observability::{OsEventInfo, OsStatsInfo};

/// Wire protocol version exchanged in `Ping` / `DaemonInfo`.
pub const PROTOCOL_VERSION: u32 = 1;

/// Terminal dimensions over the wire.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WinSizeSpec {
    pub rows: u16,
    pub cols: u16,
    pub xpixel: u16,
    pub ypixel: u16,
}

impl From<WinSize> for WinSizeSpec {
    fn from(ws: WinSize) -> Self {
        Self {
            rows: ws.rows,
            cols: ws.cols,
            xpixel: ws.xpixel,
            ypixel: ws.ypixel,
        }
    }
}

impl From<WinSizeSpec> for WinSize {
    fn from(ws: WinSizeSpec) -> Self {
        Self {
            rows: ws.rows,
            cols: ws.cols,
            xpixel: ws.xpixel,
            ypixel: ws.ypixel,
        }
    }
}

/// Image pull policy when creating an OS from an OCI reference.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PullPolicy {
    #[default]
    Missing,
    Always,
    Never,
}

/// One file seeded directly into a scratch rootfs (primarily for standalone binaries and tests).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeedFile {
    pub guest_path: String,
    /// Base64-encoded file content.
    pub data_base64: String,
    pub mode: u32,
}

/// Root filesystem source for `Request::Create`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RootfsSpec {
    /// Empty root skeleton.
    #[default]
    Empty,
    /// Image reference in the daemon's shared `ImageStore` (or `.tar`/`.tar.gz` archive path).
    Image {
        reference: String,
        #[serde(default)]
        pull_policy: PullPolicy,
    },
    /// Explicit seeded files and symlinks (`(link_path, target_path)`).
    Files {
        files: Vec<SeedFile>,
        #[serde(default)]
        symlinks: Vec<(String, String)>,
    },
    /// Previously unpacked image cached in the daemon via `Request::PrepareImage`.
    Prepared { key: String },
}

/// Metadata returned by `Request::PrepareImage`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparedImageInfo {
    pub key: String,
    pub reference: Option<String>,
    pub entrypoint: Vec<String>,
    pub cmd: Vec<String>,
    pub env: Vec<String>,
    pub working_dir: String,
}

/// Host directory or file bind mount specification (`-v /host:/guest[:ro]`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountSpec {
    pub host_path: PathBuf,
    pub guest_path: String,
    pub read_only: bool,
}

/// Network mode for an OS created in the daemon.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum NetModeSpec {
    /// Isolated 1-member virtual network with `NetPolicy::external()` (`--network bridge`).
    #[default]
    Bridge,
    /// Own namespace with `NetPolicy::deny_all()` (`--network none`).
    None,
    /// Host namespace with `NetPolicy::allow_all()` (`--network host`).
    Host,
    /// Member of a named multi-OS virtual network on this daemon (`docs/arch.md` §12.8).
    Named {
        network: String,
        #[serde(default)]
        aliases: Vec<String>,
    },
}

/// Serializable `OomPolicy` mirror.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OomPolicySpec {
    #[default]
    KillOs,
    Fail,
}

impl From<OomPolicy> for OomPolicySpec {
    fn from(p: OomPolicy) -> Self {
        match p {
            OomPolicy::KillOs => Self::KillOs,
            OomPolicy::Fail => Self::Fail,
        }
    }
}

impl From<OomPolicySpec> for OomPolicy {
    fn from(p: OomPolicySpec) -> Self {
        match p {
            OomPolicySpec::KillOs => Self::KillOs,
            OomPolicySpec::Fail => Self::Fail,
        }
    }
}

/// Configuration sent with `Request::Create`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateSpec {
    /// Optional human-readable OS name (must not be purely digits so it never collides with `OsId`).
    pub name: Option<String>,
    /// Automatically delete the OS entry once it finishes (`--rm`).
    pub rm: bool,
    pub rootfs: RootfsSpec,
    /// Additional files overlaid onto `rootfs` before boot (works with `Empty`, `Image`, `Files`, and `Prepared`).
    #[serde(default)]
    pub files: Vec<SeedFile>,
    /// Additional symlinks `(link_path, target_path)` overlaid onto `rootfs` before boot.
    #[serde(default)]
    pub symlinks: Vec<(String, String)>,
    pub mounts: Vec<MountSpec>,
    /// Command & arguments; if empty and `rootfs` is an OCI image, uses the image's `Entrypoint`+`Cmd`.
    pub argv: Vec<String>,
    /// Optional entrypoint override (`--entrypoint`).
    pub entrypoint: Option<String>,
    /// Environment overrides (`KEY=VAL`), merged over the image's `Env`.
    pub env: Vec<String>,
    /// Working directory override (`-w`), defaulting to the image's `WorkingDir` or `"/"`.
    pub cwd: Option<String>,
    pub init: bool,
    pub vcpus: usize,
    pub memory_max: u64,
    pub oom_policy: OomPolicySpec,
    pub max_vmas: u64,
    pub pids_max: u64,
    pub hostname: String,
    #[serde(default = "default_machine")]
    pub machine: String,
    pub net_mode: NetModeSpec,
    pub net_allow: Vec<String>,
    pub net_deny: Vec<String>,
    pub publish: Vec<String>,
    pub dns: Vec<String>,
    pub tty: bool,
    pub raw_tty: bool,
    pub open_stdin: bool,
    pub winsize: WinSizeSpec,
    pub stdin: Vec<u8>,
}

fn default_machine() -> String {
    wasmos_kernel::uts::MACHINE.to_string()
}

impl Default for CreateSpec {
    fn default() -> Self {
        Self {
            name: None,
            rm: false,
            rootfs: RootfsSpec::Empty,
            files: Vec::new(),
            symlinks: Vec::new(),
            mounts: Vec::new(),
            argv: Vec::new(),
            entrypoint: None,
            env: Vec::new(),
            cwd: None,
            init: false,
            vcpus: DEFAULT_OS_VCPUS,
            memory_max: DEFAULT_OS_MEMORY_MAX,
            oom_policy: OomPolicySpec::KillOs,
            max_vmas: DEFAULT_MAX_VMAS_PER_OS,
            pids_max: DEFAULT_PIDS_MAX,
            hostname: "wasmos".to_string(),
            machine: wasmos_kernel::uts::MACHINE.to_string(),
            net_mode: NetModeSpec::None,
            net_allow: Vec::new(),
            net_deny: Vec::new(),
            publish: Vec::new(),
            dns: Vec::new(),
            tty: false,
            raw_tty: false,
            open_stdin: false,
            winsize: WinSizeSpec::default(),
            stdin: Vec::new(),
        }
    }
}

/// Lifecycle state reported by the daemon for an OS.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OsLifecycleState {
    Created,
    Starting,
    Running,
    ShuttingDown,
    Ended,
}

impl From<OsState> for OsLifecycleState {
    fn from(s: OsState) -> Self {
        match s {
            OsState::Created => Self::Created,
            OsState::Running => Self::Running,
            OsState::ShuttingDown => Self::ShuttingDown,
            OsState::Ended => Self::Ended,
        }
    }
}

/// Serializable representation of [`OsOutcome`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OutcomeInfo {
    Exited { code: i32 },
    Signaled { signal: u8 },
    Deadlocked,
    OomKilled { diagnosis: String },
    Faulted { reason: String },
    Shutdown,
}

impl OutcomeInfo {
    #[must_use]
    pub fn from_os_outcome(outcome: &OsOutcome) -> Self {
        match outcome {
            OsOutcome::Exited(code) => Self::Exited { code: *code },
            OsOutcome::Signaled(signal) => Self::Signaled { signal: *signal },
            OsOutcome::Deadlocked => Self::Deadlocked,
            OsOutcome::OomKilled(diag) => Self::OomKilled {
                diagnosis: diag.to_string(),
            },
            OsOutcome::Faulted(reason) => Self::Faulted {
                reason: reason.clone(),
            },
            OsOutcome::Shutdown => Self::Shutdown,
        }
    }

    /// CLI-compatible note for stderr when exit status alone does not explain termination.
    #[must_use]
    pub fn note(&self) -> Option<String> {
        match self {
            Self::Exited { .. } | Self::Signaled { .. } | Self::Shutdown => None,
            Self::Deadlocked => Some("OS deadlocked".to_string()),
            Self::OomKilled { diagnosis } => Some(diagnosis.clone()),
            Self::Faulted { reason } => Some(format!("OS faulted: {reason}")),
        }
    }
}

/// Summary of an OS entry returned by `Create`, `Get`, and `List`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsSummary {
    pub id: u64,
    pub name: Option<String>,
    pub state: OsLifecycleState,
    pub vcpus: usize,
    pub memory_max: u64,
    pub memory_used: u64,
    pub hostname: String,
    pub argv: Vec<String>,
    pub exit_code: Option<i32>,
    pub outcome: Option<OutcomeInfo>,
}

/// Completion report returned by `Wait`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaitResult {
    pub id: u64,
    pub exit_code: i32,
    pub outcome: OutcomeInfo,
    pub main_pid: i32,
    pub crashes: Vec<String>,
    pub main_crash: Option<String>,
    pub fork_refusals: Vec<String>,
    pub oom_count: u64,
}

/// Daemon status returned by `Ping`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonInfo {
    pub protocol_version: u32,
    pub package_version: String,
    pub pid: u32,
    pub workers: usize,
    pub task_size: u64,
    pub admission_capacity: Option<u64>,
    pub admitted_memory: u64,
    pub os_count: usize,
    pub network_count: usize,
    pub warnings: Vec<String>,
}

/// Control request sent over the Unix domain socket.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    Ping,
    PrepareImage {
        rootfs: RootfsSpec,
    },
    ReleaseImage {
        key: String,
    },
    Create {
        spec: Box<CreateSpec>,
    },
    Start {
        target: String,
    },
    Stop {
        target: String,
        /// Grace period in milliseconds before forced kill (`None` kills immediately).
        grace_ms: Option<u64>,
    },
    Delete {
        target: String,
        force: bool,
    },
    Get {
        target: String,
    },
    List,
    Signal {
        target: String,
        signal: u8,
        pid: Option<i32>,
    },
    Resize {
        target: String,
        winsize: WinSizeSpec,
    },
    Wait {
        target: String,
    },
    /// Point-in-time CPU, memory, OOM, and scheduler statistics for an OS (`docs/arch.md` §13.5).
    Stats {
        target: String,
    },
    /// Lifecycle, signal, and OOM events for an OS (`since_seq` filters to `seq > since_seq`).
    Events {
        target: String,
        #[serde(default)]
        since_seq: Option<u64>,
    },
    /// Upgrades this socket connection to binary [`AttachFrame`] streaming after `Response::Attached`.
    Attach {
        target: String,
        /// Replay buffered recent output collected while no client was attached.
        replay: bool,
    },
    CreateNetwork {
        name: String,
    },
    DeleteNetwork {
        name: String,
    },
    ListNetworks,
    ShutdownDaemon,
}

/// Control response returned over the Unix domain socket.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Response {
    Pong {
        info: DaemonInfo,
    },
    ImagePrepared {
        image: Box<PreparedImageInfo>,
    },
    Os {
        os: Box<OsSummary>,
    },
    OsList {
        oses: Vec<OsSummary>,
    },
    Waited {
        result: WaitResult,
    },
    Stats {
        stats: Box<OsStatsInfo>,
    },
    Events {
        events: Vec<OsEventInfo>,
    },
    Attached {
        id: u64,
        tty: bool,
        stdin_open: bool,
    },
    SignalsDelivered {
        delivered: bool,
    },
    Networks {
        networks: Vec<String>,
    },
    Ok,
    Error {
        code: ErrorCode,
        message: String,
    },
}

/// Payload of `AttachFrame::Exit`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachExit {
    pub exit_code: i32,
    pub outcome: OutcomeInfo,
}

/// Binary stream frame exchanged after `Request::Attach` upgrades a connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AttachFrame {
    /// Client -> daemon: bytes for guest standard input.
    Stdin(Vec<u8>),
    /// Daemon -> client: bytes from guest standard output (or merged terminal output).
    Stdout(Vec<u8>),
    /// Daemon -> client: bytes from guest standard error (when `tty == false`).
    Stderr(Vec<u8>),
    /// Client -> daemon: close guest standard input (`EOF`), distinct from detaching.
    StdinEof,
    /// Client -> daemon: terminal window size update (`SIGWINCH`).
    Resize(WinSizeSpec),
    /// Client -> daemon: deliver signal to the OS.
    Signal(u8),
    /// Daemon -> client: OS ended and all buffered output has been flushed.
    Exit(AttachExit),
    /// Daemon -> client: stream-level error message.
    Error(String),
}

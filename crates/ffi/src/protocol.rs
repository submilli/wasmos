//! Serializable request and response schemas for `wasmos-ffi`.

#![forbid(unsafe_code)]

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use wasmos_daemon::{
    MountSpec, NetModeSpec, OomPolicySpec, OsEventInfo, OsStatsInfo, OsSummary, OutcomeInfo,
    PullPolicy, WinSizeSpec,
};
use wasmos_vm::{
    DEFAULT_DISK_CACHE_SOFT_LIMIT_BYTES, DEFAULT_FIBER_STACK_SIZE, DEFAULT_MAX_VMAS_PER_OS,
    DEFAULT_MODULE_CACHE_BYTES, DEFAULT_OS_MEMORY_MAX, DEFAULT_OS_VCPUS, DEFAULT_PIDS_MAX,
    DEFAULT_TASK_SIZE, MemoryAdmission, default_worker_count,
};

use crate::error::FfiError;

/// Memory admission policy configuration for `HostCreateSpec`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MemoryAdmissionSpec {
    #[default]
    Default,
    HostShare {
        percent: u32,
    },
    Bytes {
        bytes: u64,
    },
    Unlimited,
}

impl From<MemoryAdmissionSpec> for MemoryAdmission {
    fn from(spec: MemoryAdmissionSpec) -> Self {
        match spec {
            MemoryAdmissionSpec::Default => Self::default(),
            MemoryAdmissionSpec::HostShare { percent } => Self::HostShare(percent),
            MemoryAdmissionSpec::Bytes { bytes } => Self::Bytes(bytes),
            MemoryAdmissionSpec::Unlimited => Self::Unlimited,
        }
    }
}

/// Configuration for creating an in-process embedded [`wasmos_vm::Host`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HostCreateSpec {
    pub store_dir: Option<PathBuf>,
    pub cache_dir: Option<PathBuf>,
    pub no_cache: bool,
    pub disk_cache_max_bytes: u64,
    pub module_cache_bytes: usize,
    pub task_size: u64,
    pub workers: usize,
    pub fiber_stack_size: usize,
    pub memory_admission: MemoryAdmissionSpec,
}

impl Default for HostCreateSpec {
    fn default() -> Self {
        Self {
            store_dir: None,
            cache_dir: None,
            no_cache: false,
            disk_cache_max_bytes: DEFAULT_DISK_CACHE_SOFT_LIMIT_BYTES,
            module_cache_bytes: DEFAULT_MODULE_CACHE_BYTES,
            task_size: DEFAULT_TASK_SIZE,
            workers: default_worker_count(),
            fiber_stack_size: DEFAULT_FIBER_STACK_SIZE,
            memory_admission: MemoryAdmissionSpec::Default,
        }
    }
}

/// Live status snapshot of an embedded [`wasmos_vm::Host`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostStatusInfo {
    pub host_id: u64,
    pub package_version: String,
    pub workers: usize,
    pub task_size: u64,
    pub admission_capacity: Option<u64>,
    pub admitted_memory: u64,
    pub os_count: usize,
    pub network_count: usize,
    pub live_address_spaces: usize,
    pub committed_address_space_bytes: u64,
    pub module_cache_entries: usize,
    pub module_cache_bytes: usize,
    pub module_cache_hits: u64,
    pub module_cache_misses: u64,
    pub warnings: Vec<String>,
}

/// Seeded file referencing a raw binary blob slot in the FFI envelope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FfiSeedFile {
    pub guest_path: String,
    pub blob_index: usize,
    #[serde(default = "default_file_mode")]
    pub mode: u32,
}

const fn default_file_mode() -> u32 {
    0o644
}

/// Source used to build or load an immutable `PreparedImage` on an embedded Host.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ImageSourceSpec {
    #[default]
    Empty,
    Image {
        reference: String,
        #[serde(default)]
        pull_policy: PullPolicy,
    },
    Archive {
        path: PathBuf,
    },
    Files {
        #[serde(default)]
        files: Vec<FfiSeedFile>,
        #[serde(default)]
        symlinks: Vec<(String, String)>,
        #[serde(default)]
        entrypoint: Vec<String>,
        #[serde(default)]
        cmd: Vec<String>,
        #[serde(default)]
        env: Vec<String>,
        #[serde(default)]
        working_dir: String,
    },
}

/// Metadata returned when an image is prepared on an embedded Host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FfiPreparedImageInfo {
    pub image_id: u64,
    pub host_id: u64,
    pub reference: Option<String>,
    pub entrypoint: Vec<String>,
    pub cmd: Vec<String>,
    pub env: Vec<String>,
    pub working_dir: String,
}

/// Rootfs reference for creating/running an OS on an embedded Host.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FfiRootfsRef {
    #[default]
    Empty,
    Prepared {
        image_id: u64,
    },
    Image {
        reference: String,
        #[serde(default)]
        pull_policy: PullPolicy,
    },
}

fn default_machine() -> String {
    wasmos_kernel::uts::MACHINE.to_string()
}

fn default_hostname() -> String {
    wasmos_kernel::uts::DEFAULT_HOSTNAME.to_string()
}

/// Configuration for creating or running an OS on an embedded Host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FfiOsSpec {
    pub host_id: u64,
    pub name: Option<String>,
    pub rootfs: FfiRootfsRef,
    pub files: Vec<FfiSeedFile>,
    pub symlinks: Vec<(String, String)>,
    pub mounts: Vec<MountSpec>,
    pub argv: Vec<String>,
    pub entrypoint: Option<String>,
    pub env: Vec<String>,
    pub cwd: Option<String>,
    pub init: bool,
    pub vcpus: usize,
    pub memory_max: u64,
    pub oom_policy: OomPolicySpec,
    pub max_vmas: u64,
    pub pids_max: u64,
    pub hostname: String,
    pub machine: String,
    pub net_mode: NetModeSpec,
    pub net_allow: Vec<String>,
    pub net_deny: Vec<String>,
    pub publish: Vec<String>,
    pub dns: Vec<String>,
    pub tty: bool,
    pub raw_tty: bool,
    pub open_stdin: bool,
    pub stream_output: bool,
    pub winsize: WinSizeSpec,
    /// Optional blob index carrying initial `stdin` bytes.
    pub stdin_blob: Option<usize>,
}

impl Default for FfiOsSpec {
    fn default() -> Self {
        Self {
            host_id: 0,
            name: None,
            rootfs: FfiRootfsRef::Empty,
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
            hostname: default_hostname(),
            machine: default_machine(),
            net_mode: NetModeSpec::None,
            net_allow: Vec::new(),
            net_deny: Vec::new(),
            publish: Vec::new(),
            dns: Vec::new(),
            tty: false,
            raw_tty: false,
            open_stdin: false,
            stream_output: false,
            winsize: WinSizeSpec::default(),
            stdin_blob: None,
        }
    }
}

/// Completion metadata returned by `os_run` and `os_wait` (paired with `[stdout_blob, stderr_blob]`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FfiRunResult {
    pub os_id: u64,
    pub exit_code: i32,
    pub outcome: OutcomeInfo,
    pub main_pid: i32,
    pub crashes: Vec<String>,
    pub main_crash: Option<String>,
    pub fork_refusals: Vec<String>,
    pub oom_count: u64,
}

/// Synchronous FFI commands (`wasmos_ffi_call_sync`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum SyncRequest {
    HostCreate { spec: Box<HostCreateSpec> },
    HostInfo { host_id: u64 },
    HostDrop { host_id: u64 },
    NetworkCreate { host_id: u64, name: String },
    NetworkDelete { host_id: u64, name: String },
    NetworkList { host_id: u64 },
    ImageClose { image_id: u64 },
    OsCreate { spec: Box<FfiOsSpec> },
    OsGet { os_id: u64 },
    OsList { host_id: u64 },
    OsSignal { os_id: u64, signal: u8, pid: Option<i32> },
    OsResize { os_id: u64, winsize: WinSizeSpec },
    OsStats { os_id: u64 },
    OsEvents { os_id: u64, since_seq: Option<u64> },
    OsStdinClose { os_id: u64 },
    OsKill { os_id: u64 },
    OsClose { os_id: u64 },
}

/// Asynchronous FFI commands (`wasmos_ffi_call_async`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum AsyncRequest {
    HostClose {
        host_id: u64,
        grace_ms: Option<u64>,
    },
    ImagePrepare {
        host_id: u64,
        source: ImageSourceSpec,
        #[serde(default)]
        precompile_entrypoint: bool,
    },
    OsRun {
        spec: Box<FfiOsSpec>,
    },
    OsStart {
        os_id: u64,
    },
    OsWait {
        os_id: u64,
    },
    OsStop {
        os_id: u64,
        grace_ms: Option<u64>,
    },
    OsStdinWrite {
        os_id: u64,
        blob_index: usize,
    },
    OsStdoutRead {
        os_id: u64,
    },
    OsStderrRead {
        os_id: u64,
    },
}

/// JSON payloads returned inside success envelopes (`status = 0`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum FfiResponse {
    Ok,
    Host { info: Box<HostStatusInfo> },
    Image { image: Box<FfiPreparedImageInfo> },
    Os { os_id: u64, summary: Box<OsSummary> },
    OsList { oses: Vec<OsSummary> },
    Networks { networks: Vec<String> },
    SignalDelivered { delivered: bool },
    Stats { stats: Box<OsStatsInfo> },
    Events { events: Vec<OsEventInfo> },
    Completed { result: Box<FfiRunResult> },
    Chunk { eof: bool },
    Error { error: FfiError },
}

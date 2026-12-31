//! Reusable initialized language-runtime snapshots (`SUB-2759`, `docs/arch.md` §13.8).
//!
//! A [`RuntimeSnapshot`] captures clean, secret-free initialized language state (starting with
//! Node.js / V8 startup snapshots) inside a versioned, SHA-256-verified envelope keyed to the
//! exact guest runtime binaries, shared libraries, ABI version, architecture, and builder inputs.
//! One immutable [`RuntimeSnapshot`] can be restored concurrently into many independent fresh
//! [`crate::Os`] instances, each receiving its own per-run arguments, environment, entropy,
//! clocks, filesystem mutations, descriptors, network policy, and memory budget.

#![forbid(unsafe_code)]

mod codec;
pub(crate) mod compat;
mod prepare;

#[cfg(test)]
mod tests;

use std::fmt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use wasmos_kernel::vfs::BaseImage;

pub use self::codec::{
    MAX_RUNTIME_SNAPSHOT_BYTES, RUNTIME_SNAPSHOT_FORMAT_VERSION, RUNTIME_SNAPSHOT_MAGIC,
};
pub use self::compat::{
    NODE_SNAPSHOT_GUEST_PATH, NodeRestorePlan, compute_node_compat_key, plan_node_restore,
    verify_compat_against_base,
};

/// Guest architecture identifier recorded in Node.js V8 runtime snapshot compatibility keys.
pub const NODE_GUEST_ARCH: &str = "wasm64+aarch64-dyncode";

/// Default guest path of the Node.js runtime executable.
pub const DEFAULT_NODE_EXE_PATH: &str = "/usr/bin/node";

/// Default memory limit used while preparing a clean Node.js runtime snapshot (2 GiB).
pub const DEFAULT_PREPARE_MEMORY_MAX: u64 = 2 << 30;

/// Default wall-clock timeout for preparing a clean Node.js runtime snapshot.
pub const DEFAULT_PREPARE_TIMEOUT: Duration = Duration::from_secs(60);

/// Maximum size of a custom builder script passed to [`NodeSnapshotOptions`] (1 MiB).
pub const MAX_BUILDER_SCRIPT_BYTES: usize = 1 << 20;

/// Language runtime snapshot format stored inside a [`RuntimeSnapshot`] envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u32)]
pub enum RuntimeKind {
    /// Node.js V8 startup snapshot blob (`--build-snapshot` / `--snapshot-blob`).
    NodeV8StartupSnapshot = 1,
}

impl RuntimeKind {
    pub(crate) const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            1 => Some(Self::NodeV8StartupSnapshot),
            _ => None,
        }
    }

    pub(crate) const fn as_u32(self) -> u32 {
        self as u32
    }

    /// Short stable identifier for diagnostics and documentation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NodeV8StartupSnapshot => "node-v8-startup-snapshot",
        }
    }
}

/// Exact compatibility key binding a [`RuntimeSnapshot`] to the guest runtime binaries,
/// shared libraries, ABI, architecture, and builder inputs it was prepared from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeCompatKey {
    /// Runtime snapshot format kind.
    pub runtime_kind: RuntimeKind,
    /// WasmOS target ABI major version (`wasmos_abi::TARGET_ABI_MAJOR`).
    pub abi_major: u16,
    /// WasmOS target ABI minor version (`wasmos_abi::TARGET_ABI_MINOR`).
    pub abi_minor: u16,
    /// Normalized guest path of the target runtime executable (e.g. `/usr/bin/node`).
    pub exe_path: String,
    /// SHA-256 of the exact runtime executable binary in the root filesystem.
    pub exe_sha256: [u8; 32],
    /// Sorted `(normalized_path, sha256)` pairs for every `DT_NEEDED` shared library resolved
    /// for the runtime executable (e.g. `/lib/libc.so`).
    pub dso_hashes: Vec<(String, [u8; 32])>,
    /// Guest execution architecture string (e.g. `wasm64+aarch64-dyncode`).
    pub guest_arch: String,
    /// Runtime version extracted from the prepared snapshot (e.g. `26.14.0`).
    pub runtime_version: String,
    /// SHA-256 of the builder options and builder script used to produce this template.
    pub builder_sha256: [u8; 32],
}

/// Policy controlling how [`crate::Os::start`] reacts when an attached [`RuntimeSnapshot`] is
/// incompatible with the OS's root filesystem or runtime binaries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RuntimeRestoreMode {
    /// Reject an incompatible snapshot with [`crate::KernelError::InvalidConfig`] before any
    /// guest code runs. Compatible snapshots still bypass injection for invocations that do not
    /// initialize the runtime (such as `node --version`) or already specify snapshot flags.
    #[default]
    Strict,
    /// Safely discard an incompatible snapshot and fall back to the normal cold startup path,
    /// recording the mismatch in [`RuntimeRestoreStatus::RejectedFallback`].
    FallbackToCold,
}

/// Per-OS configuration attaching a verified [`RuntimeSnapshot`] to [`crate::OsConfig`].
#[derive(Clone, Debug)]
pub struct RuntimeSnapshotConfig {
    /// The verified, immutable runtime snapshot template to restore from.
    pub snapshot: RuntimeSnapshot,
    /// Whether an incompatible snapshot fails boot ([`RuntimeRestoreMode::Strict`]) or safely
    /// falls back to normal cold startup ([`RuntimeRestoreMode::FallbackToCold`]).
    pub mode: RuntimeRestoreMode,
}

impl RuntimeSnapshotConfig {
    /// Attaches `snapshot` in [`RuntimeRestoreMode::Strict`] mode.
    #[must_use]
    pub const fn strict(snapshot: RuntimeSnapshot) -> Self {
        Self {
            snapshot,
            mode: RuntimeRestoreMode::Strict,
        }
    }

    /// Attaches `snapshot` in [`RuntimeRestoreMode::FallbackToCold`] mode.
    #[must_use]
    pub const fn with_fallback(snapshot: RuntimeSnapshot) -> Self {
        Self {
            snapshot,
            mode: RuntimeRestoreMode::FallbackToCold,
        }
    }
}

/// Observed outcome of runtime-snapshot restore for one [`crate::Os`] run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum RuntimeRestoreStatus {
    /// No runtime snapshot was configured on [`crate::OsConfig`].
    #[default]
    NotConfigured,
    /// The snapshot passed compatibility verification and was injected into the fresh OS.
    Restored {
        kind: RuntimeKind,
        payload_bytes: usize,
    },
    /// The snapshot was compatible, but the specific invocation bypassed restore (for example
    /// `node --version`, a non-Node executable, or user-supplied `--snapshot-blob`).
    Bypassed { reason: &'static str },
    /// Under [`RuntimeRestoreMode::FallbackToCold`], the snapshot was rejected as incompatible
    /// and the OS booted via the normal cold startup path.
    RejectedFallback { reason: String },
}

/// Options for preparing a clean, reusable Node.js runtime snapshot via
/// [`crate::Host::prepare_node_snapshot`].
#[derive(Clone, Debug)]
pub struct NodeSnapshotOptions {
    /// Guest path of the Node.js executable inside the base image (default: `/usr/bin/node`).
    pub exe_path: String,
    /// Optional pure JavaScript builder script executed during snapshot preparation. Defaults to
    /// empty (a clean Node.js + V8 startup realm with zero user state or secrets).
    pub builder_script: Vec<u8>,
    /// When `true`, omits V8 bytecode/code cache from the snapshot (`withoutCodeCache: true`).
    /// Defaults to `false` (retaining V8 code cache for faster restore).
    pub without_code_cache: bool,
    /// Memory budget for the ephemeral preparation OS (default: 2 GiB).
    pub memory_max: u64,
    /// Wall-clock timeout for the preparation OS (default: 60 s).
    pub timeout: Duration,
}

impl Default for NodeSnapshotOptions {
    fn default() -> Self {
        Self {
            exe_path: DEFAULT_NODE_EXE_PATH.to_string(),
            builder_script: Vec::new(),
            without_code_cache: false,
            memory_max: DEFAULT_PREPARE_MEMORY_MAX,
            timeout: DEFAULT_PREPARE_TIMEOUT,
        }
    }
}

/// Errors produced when encoding, decoding, loading, saving, validating, or preparing a
/// [`RuntimeSnapshot`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuntimeSnapshotError {
    /// Envelope does not begin with [`RUNTIME_SNAPSHOT_MAGIC`].
    InvalidMagic,
    /// Envelope format version is not supported by this build of WasmOS.
    UnsupportedVersion(u32),
    /// Runtime kind tag is unknown to this build of WasmOS.
    UnsupportedRuntimeKind(u32),
    /// Snapshot header or payload exceeds the hard safety cap.
    Oversized { len: u64, max: u64 },
    /// Input ended before the declared header or payload bytes were complete.
    Truncated,
    /// Extra unparsed trailing bytes followed the declared payload.
    TrailingBytes,
    /// Header or payload SHA-256 digest did not match the bytes present.
    IntegrityMismatch,
    /// Encoded metadata or runtime payload header is structurally invalid.
    InvalidPayload(String),
    /// Snapshot compatibility key does not match the target base image or runtime.
    Incompatible(String),
    /// Preparation OS failed to produce a valid snapshot blob.
    PreparationFailed(String),
    /// Safe host file I/O refusal or error (including symlink refusal).
    Io(String),
}

impl fmt::Display for RuntimeSnapshotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic => f.write_str("invalid runtime snapshot magic"),
            Self::UnsupportedVersion(v) => {
                write!(f, "unsupported runtime snapshot format version {v}")
            }
            Self::UnsupportedRuntimeKind(k) => {
                write!(f, "unsupported runtime snapshot kind {k}")
            }
            Self::Oversized { len, max } => {
                write!(f, "runtime snapshot size {len} exceeds maximum {max} bytes")
            }
            Self::Truncated => f.write_str("truncated runtime snapshot envelope"),
            Self::TrailingBytes => f.write_str("unexpected trailing bytes in runtime snapshot"),
            Self::IntegrityMismatch => f.write_str("runtime snapshot SHA-256 integrity mismatch"),
            Self::InvalidPayload(msg) => write!(f, "invalid runtime snapshot payload: {msg}"),
            Self::Incompatible(msg) => write!(f, "incompatible runtime snapshot: {msg}"),
            Self::PreparationFailed(msg) => {
                write!(f, "runtime snapshot preparation failed: {msg}")
            }
            Self::Io(msg) => write!(f, "runtime snapshot I/O error: {msg}"),
        }
    }
}

impl std::error::Error for RuntimeSnapshotError {}

/// Immutable, integrity-verified initialized runtime template shareable across many independent
/// [`crate::Os`] instances (`Arc`-backed zero-copy payload).
#[derive(Clone, Debug)]
pub struct RuntimeSnapshot {
    key: RuntimeCompatKey,
    payload: Arc<[u8]>,
    payload_sha256: [u8; 32],
    prep_duration_ms: u64,
}

impl RuntimeSnapshot {
    pub(crate) fn new_verified(
        key: RuntimeCompatKey,
        payload: Arc<[u8]>,
        payload_sha256: [u8; 32],
        prep_duration_ms: u64,
    ) -> Self {
        Self {
            key,
            payload,
            payload_sha256,
            prep_duration_ms,
        }
    }

    /// Compatibility key identifying the exact runtime, binaries, ABI, and builder inputs.
    #[must_use]
    pub const fn key(&self) -> &RuntimeCompatKey {
        &self.key
    }

    /// Shared read-only payload bytes (for Node.js, the raw V8 startup snapshot blob).
    #[must_use]
    pub fn payload_arc(&self) -> Arc<[u8]> {
        Arc::clone(&self.payload)
    }

    /// Slice view of the raw snapshot payload.
    #[must_use]
    pub fn payload_bytes(&self) -> &[u8] {
        &self.payload
    }

    /// Size of the raw runtime snapshot payload in bytes.
    #[must_use]
    pub fn payload_len(&self) -> usize {
        self.payload.len()
    }

    /// SHA-256 digest of the raw payload bytes.
    #[must_use]
    pub const fn payload_sha256(&self) -> [u8; 32] {
        self.payload_sha256
    }

    /// Recorded preparation time in milliseconds (informational).
    #[must_use]
    pub const fn prep_duration_ms(&self) -> u64 {
        self.prep_duration_ms
    }

    /// Verifies that this snapshot is compatible with `base` (ABI, architecture, executable
    /// SHA-256, and every `DT_NEEDED` shared library SHA-256).
    pub fn verify_compatible(&self, base: &BaseImage) -> Result<(), RuntimeSnapshotError> {
        verify_compat_against_base(&self.key, base).map_err(RuntimeSnapshotError::Incompatible)
    }

    /// Encodes this snapshot into a self-verifying binary envelope (`wasmos-runtime-snapshot-v1`).
    pub fn to_bytes(&self) -> Result<Vec<u8>, RuntimeSnapshotError> {
        codec::encode(self)
    }

    /// Parses and cryptographically verifies a binary snapshot envelope from untrusted bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, RuntimeSnapshotError> {
        codec::decode(bytes)
    }

    /// Writes the encoded snapshot envelope atomically to `path` (`0600` on Unix, refusing
    /// symbolic links).
    pub fn save_file(&self, path: &Path) -> Result<(), RuntimeSnapshotError> {
        codec::save_file(self, path)
    }

    /// Loads and cryptographically verifies a snapshot envelope from `path`, refusing symbolic
    /// links and oversized files before reading.
    pub fn load_file(path: &Path) -> Result<Self, RuntimeSnapshotError> {
        codec::load_file(path)
    }
}

//! Errors and structured wire error codes for `wasmos-daemon`.

#![forbid(unsafe_code)]

use std::fmt;
use std::io;

use serde::{Deserialize, Serialize};
use wasmos_vm::KernelError;

/// Machine-readable classification of a daemon control failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// Malformed request or impossible OS/network configuration (`EINVAL`).
    InvalidConfig,
    /// Host memory admission refused the OS (`docs/arch.md` §13.4).
    Oversubscribed,
    /// Requested OS or virtual network does not exist.
    NotFound,
    /// State conflict (duplicate name, OS already running, already attached, or delete while running).
    Conflict,
    /// Image pull/load or guest binary boot failure.
    ImageOrBoot,
    /// Protocol version mismatch or malformed frame.
    Protocol,
    /// Internal kernel/VM or host I/O error.
    Internal,
}

/// Errors produced by daemon server operations, wire framing, or the client.
#[derive(Debug)]
pub enum DaemonError {
    /// Local socket, file, or lock I/O error.
    Io(io::Error),
    /// Wire protocol framing, JSON, or version mismatch failure.
    Protocol(String),
    /// Remote error returned by the daemon for a control request.
    Remote {
        code: ErrorCode,
        message: String,
    },
    /// Failed to auto-start or connect to the on-demand daemon.
    Startup(String),
    /// Operation unsupported on this host platform.
    Unsupported(String),
}

impl DaemonError {
    #[must_use]
    pub fn remote(code: ErrorCode, message: impl Into<String>) -> Self {
        Self::Remote {
            code,
            message: message.into(),
        }
    }

    #[must_use]
    pub fn from_kernel_error(err: &KernelError) -> Self {
        let code = match err {
            KernelError::InvalidConfig(_) => ErrorCode::InvalidConfig,
            KernelError::Oversubscribed(_) => ErrorCode::Oversubscribed,
            KernelError::Guest(_) => ErrorCode::ImageOrBoot,
            KernelError::Bug(_) => ErrorCode::Internal,
        };
        Self::remote(code, err.to_string())
    }

    /// If this is a remote error returned by the daemon, returns its [`ErrorCode`].
    #[must_use]
    pub const fn code(&self) -> Option<ErrorCode> {
        match self {
            Self::Remote { code, .. } => Some(*code),
            _ => None,
        }
    }
}

impl fmt::Display for DaemonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Protocol(msg) => write!(f, "protocol error: {msg}"),
            Self::Remote { message, .. } => f.write_str(message),
            Self::Startup(msg) => write!(f, "daemon startup failed: {msg}"),
            Self::Unsupported(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for DaemonError {}

impl From<io::Error> for DaemonError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

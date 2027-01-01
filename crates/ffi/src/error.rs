//! Structured FFI error taxonomy distinguishing configuration errors, resource/admission limits,
//! guest/image boot faults, cancellation, and internal host/engine failures.

#![forbid(unsafe_code)]

use std::any::Any;
use std::fmt;

use serde::{Deserialize, Serialize};
use wasmos_daemon::{DaemonError, ErrorCode};
use wasmos_vm::{GuestFault, KernelError};

/// High-level error classification surfaced to Python and TypeScript SDKs (`SUB-2760`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCategory {
    InvalidConfig,
    ResourceLimit,
    GuestOrImage,
    NotFound,
    Conflict,
    Cancelled,
    HostFault,
}

/// Structured error serialized into error response envelopes (`status = 1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FfiError {
    pub category: ErrorCategory,
    pub code: String,
    pub message: String,
}

impl FfiError {
    #[must_use]
    pub fn new(category: ErrorCategory, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            category,
            code: code.into(),
            message: message.into(),
        }
    }

    #[must_use]
    pub fn invalid_config(msg: impl Into<String>) -> Self {
        Self::new(ErrorCategory::InvalidConfig, "invalid_config", msg)
    }

    #[must_use]
    pub fn oversubscribed(msg: impl Into<String>) -> Self {
        Self::new(ErrorCategory::ResourceLimit, "oversubscribed", msg)
    }

    #[must_use]
    pub fn out_of_memory(msg: impl Into<String>) -> Self {
        Self::new(ErrorCategory::ResourceLimit, "out_of_memory", msg)
    }

    #[must_use]
    pub fn image_or_boot(msg: impl Into<String>) -> Self {
        Self::new(ErrorCategory::GuestOrImage, "image_or_boot", msg)
    }

    #[must_use]
    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::new(ErrorCategory::NotFound, "not_found", msg)
    }

    #[must_use]
    pub fn conflict(msg: impl Into<String>) -> Self {
        Self::new(ErrorCategory::Conflict, "conflict", msg)
    }

    #[must_use]
    pub fn cancelled(msg: impl Into<String>) -> Self {
        Self::new(ErrorCategory::Cancelled, "cancelled", msg)
    }

    #[must_use]
    pub fn host_fault(msg: impl Into<String>) -> Self {
        Self::new(ErrorCategory::HostFault, "host_fault", msg)
    }

    #[must_use]
    pub fn from_kernel_error(err: &KernelError) -> Self {
        match err {
            KernelError::InvalidConfig(msg) => Self::invalid_config(msg.clone()),
            KernelError::Oversubscribed(over) => Self::oversubscribed(over.to_string()),
            KernelError::Guest(GuestFault::OutOfMemory { detail }) => {
                Self::out_of_memory(detail.clone())
            }
            KernelError::Guest(GuestFault::AddressSpaceExhausted { detail }) => {
                Self::new(ErrorCategory::ResourceLimit, "address_space_exhausted", detail.clone())
            }
            KernelError::Guest(other) => Self::image_or_boot(other.to_string()),
            KernelError::Bug(bug) => Self::host_fault(bug.to_string()),
        }
    }

    #[must_use]
    pub fn from_daemon_error(err: &DaemonError) -> Self {
        match err {
            DaemonError::Remote { code, message } => match code {
                ErrorCode::InvalidConfig => Self::invalid_config(message.clone()),
                ErrorCode::Oversubscribed => Self::oversubscribed(message.clone()),
                ErrorCode::NotFound => Self::not_found(message.clone()),
                ErrorCode::Conflict => Self::conflict(message.clone()),
                ErrorCode::ImageOrBoot => Self::image_or_boot(message.clone()),
                ErrorCode::Protocol | ErrorCode::Internal => Self::host_fault(message.clone()),
            },
            other => Self::host_fault(other.to_string()),
        }
    }

    #[must_use]
    pub fn from_panic_payload(payload: &(dyn Any + Send)) -> Self {
        let detail = if let Some(s) = payload.downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = payload.downcast_ref::<String>() {
            s.clone()
        } else {
            "unexpected panic across FFI boundary".to_string()
        };
        Self::host_fault(format!("FFI boundary caught panic: {detail}"))
    }
}

impl fmt::Display for FfiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.code, self.message)
    }
}

impl std::error::Error for FfiError {}

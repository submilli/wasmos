//! `wasmos-ffi`: Embeddable C ABI (`libwasmos`) for Python and Node.js/TypeScript applications
//! (`SUB-2760`; `docs/arch.md` §12, §13).
//!
//! `unsafe` is denied crate-wide and re-allowed only on [`c_api`], which validates raw pointers,
//! catches panics before the `extern "C"` boundary, and delegates immediately to safe handle
//! tables and binary-envelope handlers.

#![deny(unsafe_code)]
#![deny(clippy::await_holding_lock)]

#[allow(unsafe_code)]
pub mod c_api;
pub mod envelope;
pub mod error;
#[allow(unsafe_code)]
pub mod napi_api;
mod net;
pub mod ops_async;
pub mod ops_sync;
pub mod protocol;
pub mod registry;
mod rootfs;

pub use c_api::{
    FFI_ABI_VERSION, wasmos_ffi_abi_version, wasmos_ffi_buf_free, wasmos_ffi_call_async,
    wasmos_ffi_call_sync, wasmos_ffi_cancel, wasmos_ffi_take_completion,
};
pub use envelope::{DecodedEnvelope, decode_envelope, encode_envelope};
pub use error::{ErrorCategory, FfiError};
pub use protocol::{
    AsyncRequest, FfiOsSpec, FfiPreparedImageInfo, FfiResponse, FfiRootfsRef, FfiRunResult,
    FfiSeedFile, HostCreateSpec, HostStatusInfo, ImageSourceSpec, MemoryAdmissionSpec, SyncRequest,
};
pub use registry::{FfiRegistry, global_registry};

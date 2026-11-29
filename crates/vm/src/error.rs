//! Public VM configuration, interactive host events, run outcomes, and error types.

use std::fmt;

use wasmos_abi::Errno;
use wasmos_kernel::net::NetworkConfig;
use wasmos_kernel::tty::WinSize;
use wasmos_kernel::vfs::{BaseImage, BindMount};

#[derive(Debug)]
pub enum KernelError {
    Wasmtime(wasmtime::Error),
    InvalidBinary(Errno),
    MissingExport(&'static str),
    OutOfMemory,
    ProcessFault(String),
}

impl fmt::Display for KernelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Wasmtime(e) => write!(f, "wasmtime error: {e:#}"),
            Self::InvalidBinary(errno) => write!(f, "invalid submilli binary: {errno:?}"),
            Self::MissingExport(name) => write!(f, "missing required guest export `{name}`"),
            Self::OutOfMemory => write!(f, "OS memory budget exhausted"),
            Self::ProcessFault(msg) => write!(f, "guest process fault: {msg}"),
        }
    }
}

impl std::error::Error for KernelError {}

impl From<wasmtime::Error> for KernelError {
    fn from(value: wasmtime::Error) -> Self {
        Self::Wasmtime(value)
    }
}

impl From<wasmtime::MemoryAccessError> for KernelError {
    fn from(_value: wasmtime::MemoryAccessError) -> Self {
        Self::InvalidBinary(Errno::Efault)
    }
}

/// Interactive input event sent from the host CLI into a running VM.
#[derive(Clone, Debug)]
pub enum VmInputEvent {
    Input(Vec<u8>),
    Resize(WinSize),
    Eof,
}

/// Launch configuration for [`crate::WasmOs::run_vm`].
#[derive(Clone)]
pub struct VmRunConfig {
    pub base_image: BaseImage,
    pub binds: Vec<BindMount>,
    pub argv: Vec<String>,
    pub env: Vec<String>,
    pub workdir: String,
    pub interactive_tty: bool,
    pub raw_host_tty: bool,
    pub initial_winsize: WinSize,
    pub initial_stdin: Vec<u8>,
    pub network: NetworkConfig,
}

/// Result of running a command or VM session in [`crate::WasmOs`].
#[derive(Debug)]
pub struct RunOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

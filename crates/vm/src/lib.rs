//! `wasmos-vm`: `#![forbid(unsafe_code)]` Wasmtime execution layer (`WasmOs`, static & `dylink.0`
//! loaders, cooperative fiber scheduler, fault boundary, and `SyscallCtx` seam adapter onto
//! `wasmos-kernel`).
//!
//! Upholds `docs/arch.md` §3.5 & §5.1: `wasmos-vm` is the *only* crate in the workspace that
//! depends on `wasmtime`, keeping `wasmos-kernel` 100% engine-free, and strictly separates
//! [`GuestFault`]s from [`KernelBug`]s so guest faults never escape the scheduler.

pub(crate) mod dylink;
pub mod error;
pub mod fault;
pub(crate) mod lifecycle;
pub(crate) mod linker;
pub mod loader;
pub(crate) mod memory;
pub mod os;
pub(crate) mod scheduler;
pub(crate) mod session;
pub(crate) mod state;

pub use error::{GuestFault, KernelBug, KernelError, RunOutput, VmInputEvent, VmRunConfig};
pub use fault::trap_to_signal;
pub use loader::{extract_target_header, validate_v2_module};
pub use os::WasmOs;

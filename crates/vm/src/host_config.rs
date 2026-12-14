//! Host configuration (`HostConfig`), default fiber stack size, admission, and validation
//! helpers (`docs/arch.md` §9.5, §12.2, §13.1, §13.4; `docs/arch-plan.md` M5-07, M8-04).

#![forbid(unsafe_code)]

use std::num::NonZeroUsize;
use std::path::Path;
use std::time::Duration;

use wasmos_abi::{DEFAULT_TASK_SIZE, PAGE_SIZE};

use crate::disk_cache::DEFAULT_DISK_CACHE_SOFT_LIMIT_BYTES;
use crate::epoch::DEFAULT_EPOCH_TICK_INTERVAL;
use crate::error::KernelError;
use crate::module_cache::DEFAULT_MODULE_CACHE_BYTES;

/// Default host fiber stack size per guest thread (`256 MiB`: a `128 MiB` Wasm stack;
/// `docs/arch.md` §9.5; `docs/arch-plan.md` M5-07).
///
/// On Linux a thread has one stack, and a runtime that checks its own depth against that stack
/// (V8, CPython) stops before it runs out. Here the depth such a runtime can see is the C stack
/// in guest memory, while the frames themselves also take Wasm stack, several times as much for
/// code that keeps few locals in memory. V8's JSON parser in a Node.js worker with a `4 MiB`
/// stack needs more than `16 MiB` of it. The Wasm stack is therefore sized well past any C stack
/// a guest sizes its checks by; the host commits it only as frames touch it.
pub const DEFAULT_FIBER_STACK_SIZE: usize = 256 << 20;

/// Most a fiber stack is charged against the OS budget (`4 MiB`; `docs/arch.md` §9.5). A fiber
/// stack is a reservation the host commits only as frames touch it, so the charge is a fixed
/// estimate of what a thread uses, not its size.
pub const FIBER_STACK_CHARGE_CAP: usize = 4 << 20;

/// Minimum allowed host fiber stack size (`256 KiB`). Must be a multiple of [`PAGE_SIZE`].
pub const MIN_FIBER_STACK_SIZE: usize = 256 << 10;

/// Computes Wasmtime's `max_wasm_stack` budget inside a host fiber stack of `fiber_stack_size`
/// bytes: half the fiber stack is reserved for Wasm frames and half for synchronous host calls
/// (including nested `dyncall` / `dylink` callouts, `docs/arch.md` §3.6).
#[must_use]
pub const fn max_wasm_stack_for_fiber(fiber_stack_size: usize) -> usize {
    fiber_stack_size / 2
}

/// What one fiber stack of `fiber_stack_size` bytes is charged against the OS budget: its size,
/// up to [`FIBER_STACK_CHARGE_CAP`].
#[must_use]
pub const fn fiber_stack_charge(fiber_stack_size: usize) -> usize {
    if fiber_stack_size < FIBER_STACK_CHARGE_CAP {
        fiber_stack_size
    } else {
        FIBER_STACK_CHARGE_CAP
    }
}

/// Default [`crate::Host`] worker-pool thread count (`available_parallelism`, at least `2`).
#[must_use]
pub fn default_worker_count() -> usize {
    std::thread::available_parallelism()
        .map(NonZeroUsize::get)
        .unwrap_or(4)
        .max(2)
}

/// Default share of the host's memory that the memory limits of a Host's OSes may add up to,
/// in percent ([`MemoryAdmission::HostShare`]). The rest is the Host's own (compiled code, the
/// module cache) and the machine's.
pub const DEFAULT_HOST_MEMORY_SHARE: u32 = 80;

/// What the memory limits of a Host's OSes may add up to (`docs/arch.md` §13.4).
///
/// Each OS counts as its memory limit (`OsConfig::memory_max`) plus [`crate::OS_OVERHEAD`],
/// from [`crate::Host::create_os`] until the `Os` is dropped. An OS that would take the sum
/// past what this allows is refused ([`crate::KernelError::Oversubscribed`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryAdmission {
    /// This many percent of the host's memory ([`wasmos_hostmem::host_memory`]: the
    /// machine's, or the host process's control group's if that is less). Over 100
    /// overcommits: the OSes' limits may then add up to more than the host has.
    HostShare(u32),
    /// This many bytes, whatever the host has.
    Bytes(u64),
    /// No check: any number of OSes of any memory limit.
    Unlimited,
}

impl Default for MemoryAdmission {
    fn default() -> Self {
        Self::HostShare(DEFAULT_HOST_MEMORY_SHARE)
    }
}

/// Configuration for constructing a [`crate::Host`] (`docs/arch.md` §9.5, §12.2, §13.1).
#[derive(Clone, Debug)]
pub struct HostConfig<'a> {
    pub cache_dir: Option<&'a Path>,
    /// Soft total-size limit for the on-disk compiled-module cache in bytes when `cache_dir` is
    /// `Some` (`DEFAULT_DISK_CACHE_SOFT_LIMIT_BYTES` = 2 GiB by default; `docs/arch.md` §13.5).
    pub disk_cache_max_bytes: u64,
    pub module_cache_bytes: usize,
    pub task_size: u64,
    pub workers: usize,
    pub epoch_tick_interval: Duration,
    pub fiber_stack_size: usize,
    /// What the memory limits of the Host's OSes may add up to (`docs/arch.md` §13.4):
    /// [`DEFAULT_HOST_MEMORY_SHARE`] percent of the host's memory by default.
    pub memory_admission: MemoryAdmission,
}

impl Default for HostConfig<'_> {
    fn default() -> Self {
        Self {
            cache_dir: None,
            disk_cache_max_bytes: DEFAULT_DISK_CACHE_SOFT_LIMIT_BYTES,
            module_cache_bytes: DEFAULT_MODULE_CACHE_BYTES,
            task_size: DEFAULT_TASK_SIZE,
            workers: default_worker_count(),
            epoch_tick_interval: DEFAULT_EPOCH_TICK_INTERVAL,
            fiber_stack_size: DEFAULT_FIBER_STACK_SIZE,
            memory_admission: MemoryAdmission::default(),
        }
    }
}

pub(crate) fn validate_host_config(config: &HostConfig<'_>) -> Result<(), KernelError> {
    if config.cache_dir.is_some() && config.disk_cache_max_bytes == 0 {
        return Err(KernelError::invalid_config(
            "Host disk cache limit (`disk_cache_max_bytes`) must be at least 1 byte when `cache_dir` is set",
        ));
    }
    if config.workers == 0 {
        return Err(KernelError::invalid_config(
            "Host worker pool size (`workers`) must be at least 1",
        ));
    }
    if config.epoch_tick_interval.is_zero() {
        return Err(KernelError::invalid_config("Host epoch tick interval must be non-zero"));
    }
    if config.task_size < PAGE_SIZE || (config.task_size & PAGE_SIZE.saturating_sub(1)) != 0 {
        return Err(KernelError::invalid_config(format!(
            "task_size ({} bytes) must be a non-zero multiple of {PAGE_SIZE}",
            config.task_size
        )));
    }
    let page_usize = usize::try_from(PAGE_SIZE).unwrap_or(65_536);
    if config.fiber_stack_size < MIN_FIBER_STACK_SIZE
        || (config.fiber_stack_size & page_usize.saturating_sub(1)) != 0
    {
        return Err(KernelError::invalid_config(format!(
            "fiber_stack_size ({} bytes) must be at least {MIN_FIBER_STACK_SIZE} and a multiple of {PAGE_SIZE}",
            config.fiber_stack_size
        )));
    }
    match config.memory_admission {
        MemoryAdmission::HostShare(0) => Err(KernelError::invalid_config(
            "Host memory share (`MemoryAdmission::HostShare`) must be at least 1 percent",
        )),
        MemoryAdmission::Bytes(0) => Err(KernelError::invalid_config(
            "Host memory for OSes (`MemoryAdmission::Bytes`) must be at least 1 byte",
        )),
        _ => Ok(()),
    }
}

//! `wasmos-vm`: `#![forbid(unsafe_code)]` execution layer on our own Wasm engine (`Host`, `Os`, `OsHandle`, static &
//! `dylink.0` loaders, cooperative fiber scheduler, fault boundary, and `SyscallCtx` seam adapter
//! onto `wasmos-kernel`).
//!
//! Upholds `docs/arch.md` §3.2, §3.5, §4.4, & §5.1: `wasmos-vm` is the crate that drives the
//! engine (`wasmos-wasm-engine`, with `wasmos-hostmem` providing its memories), keeping
//! `wasmos-kernel` 100% engine-free; [`Os`] owns
//! [`wasmos_kernel::state::KernelState`] behind the single per-OS kernel lock (never held across
//! `.await` or fiber suspension, Invariant I5); and [`GuestFault`]s are strictly separated from
//! [`KernelBug`]s so guest faults never escape the scheduler.

#![forbid(unsafe_code)]
#![deny(clippy::await_holding_lock)]

mod a64_fault;
mod aarch64;
pub mod aarch64_report;
pub mod admission;
pub mod backtrace;
pub(crate) mod crash;
pub mod disk_cache;
pub(crate) mod disk_store;
pub(crate) mod dylink;
pub(crate) mod dyn_code;
pub(crate) mod elf_dyn;
pub(crate) mod dyncall;
mod elf_image;
pub(crate) mod elf_link;
pub mod epoch;
pub mod error;
pub(crate) mod events;
pub(crate) mod fast_clock;
pub mod fault;
pub(crate) mod guest_mem;
mod guest_mem_pages;
pub mod host;
mod host_caps;
pub mod host_fs;
pub mod host_net;
mod host_config;
pub mod host_limits;
pub mod inspect;
pub(crate) mod lifecycle;
pub(crate) mod linker;
pub(crate) mod linker_backtrace;
pub mod loader;
pub(crate) mod memory;
pub(crate) mod native_frames;
pub mod metrics;
pub mod module_cache;
pub mod observability;
pub mod os;
mod os_config;
mod os_handle;
mod os_registry;
mod os_task;
pub(crate) mod os_shutdown;
pub(crate) mod os_instance;
pub(crate) mod proc_store;
pub(crate) mod process_vm;
pub mod run_queue;
pub mod runtime_snapshot;
pub(crate) mod aarch64_tier;
pub(crate) mod tier;
pub(crate) mod safepoint;
mod store_limits;
pub(crate) mod scheduler;
pub(crate) mod session;
pub(crate) mod shm;
pub(crate) mod sig_handler_type;
pub(crate) mod state;
mod symbols;
pub(crate) mod teardown;
pub mod thread_ctx;
pub(crate) mod validate;
pub(crate) mod vm_handles;
pub mod vnet;

pub use aarch64::{A64_NATIVE_ENV, a64_host_lse, a64_host_reason, a64_hwcap, a64_native};
pub use aarch64_report::{
    A64_NATIVE_LOG_ENV, A64CompiledReason, A64HostReason, A64NativeInfo, A64NativeInspection,
};
pub use wasmos_aarch64_aot::native::{
    EmitError as A64EmitError, NativeOutcome as A64NativeOutcome, NativeReport as A64NativeReport,
    NotBuilt as A64NotBuilt, Skip as A64Skip, SkipCounts as A64SkipCounts,
};
pub use backtrace::demangle_symbol;
pub use disk_cache::{
    DEFAULT_DISK_CACHE_SOFT_LIMIT_BYTES, cache_module_version, default_disk_cache_dir,
    resolve_disk_cache_dir, resolve_submilli_home,
};
pub use disk_store::CACHE_FORMAT_SUBDIR as DISK_CACHE_FORMAT_SUBDIR;
pub use epoch::{
    DEFAULT_EPOCH_TICK_INTERVAL, DEFAULT_SLICE_TICKS, EpochRunGuard, HostYieldHook,
    HostYieldOutcome, MAX_SLICE_TICKS, duration_to_slice_ticks, slice_ticks_to_duration,
};
pub use error::{
    DEADLOCK_EXIT_CODE, FAULTED_EXIT_CODE, GuestFault, KernelBug, KernelError,
    OOM_KILLED_EXIT_CODE, OsOutcome, RunOutput, SHUTDOWN_EXIT_CODE, VmInputEvent,
};
pub use fault::trap_to_signal;
pub use admission::{
    AdmissionResource, DEFAULT_HOST_VA_SHARE, OS_OVERHEAD, Oversubscribed,
    PROCESS_MEMORY_GUARD_BYTES, admission_cost, reservation_va_cost,
};
pub use host::{
    DEFAULT_FIBER_STACK_SIZE, DEFAULT_HOST_MEMORY_SHARE, Host, HostConfig, MIN_FIBER_STACK_SIZE,
    MemoryAdmission, default_worker_count,
};
pub use host_caps::{HostClock, HostEntropy};
pub use host_fs::{Mount, MountSource, open_mount};
pub use host_net::TokioHostNet;
pub use host_limits::{
    HOST_MAPPINGS_RESERVED, HostLimitWarning, HostLimits, MappingShortfall, OPEN_FILES_WANTED,
    host_mapping_shortfall, mapping_shortfall, mapping_shortfall_with_vma_cap,
};
pub use loader::{extract_target_header, validate_v2_module};
pub use memory::AddressSpaceStats;
pub use metrics::{KernelLockGuard, SchedulerMetrics};
pub use module_cache::{DEFAULT_MODULE_CACHE_BYTES, ModuleCacheStats};
pub use observability::{MAX_OS_EVENTS, OsEvent, OsEventKind, OsStats};
pub use os::Os;
pub use os_config::{Console, DEFAULT_OS_MEMORY_MAX, DEFAULT_OS_VCPUS, MAX_OS_VCPUS, OsConfig};
pub use wasmos_kernel::console::{
    CONSOLE_STREAM_CAPACITY, ConsoleClosed, ConsoleInput, ConsoleOutput, ConsoleReader,
    ConsoleWriter, console_input, console_output,
};
pub use os_handle::{OsHandle, OsState};
pub use os_registry::{OsId, OsInfo};
pub use run_queue::VmRunState;
pub use runtime_snapshot::{
    DEFAULT_NODE_EXE_PATH, DEFAULT_PREPARE_MEMORY_MAX, DEFAULT_PREPARE_TIMEOUT,
    MAX_RUNTIME_SNAPSHOT_BYTES, NODE_GUEST_ARCH, NODE_SNAPSHOT_GUEST_PATH, NodeRestorePlan,
    NodeSnapshotOptions, RuntimeCompatKey, RuntimeKind, RuntimeRestoreMode, RuntimeRestoreStatus,
    RuntimeSnapshot, RuntimeSnapshotConfig, RuntimeSnapshotError,
};
pub use state::{DEFAULT_PROCESS_STORE_LIMITS, StoreResourceLimits};
pub use thread_ctx::ThreadLinkMode;
pub use wasmos_abi::image::ImageFormat;
pub use wasmos_abi::{DEFAULT_TASK_SIZE, PAGE_SIZE};
pub use wasmos_hostmem::{
    HostCpuTime, HostMemoryStats, host_address_space, host_cpu_time, host_mapping_limit,
    host_memory, host_memory_stats, host_rss_bytes,
};
pub use wasmos_kernel::budget::{ChargeError, DEFAULT_MAX_VMAS_PER_OS, VMA_METADATA_BYTES};
pub use wasmos_kernel::clock::{Clock, FakeClock};
pub use wasmos_kernel::crash::{
    CrashFrame, CrashFrameKind, CrashLog, CrashReason, CrashReport, MAX_CRASH_REPORTS_PER_OS,
};
pub use wasmos_kernel::entropy::{DeterministicEntropy, Entropy};
pub use wasmos_kernel::fork_policy::{
    ForkClass, ForkRefusalLog, ForkRefusalReason, ForkRefusalRecord, LoadedModuleForkInfo,
    MAX_FORK_REFUSALS_PER_OS, ProcessForkInfo,
};
pub use vnet::{Attachment, Connection, MemberInfo, Network, NetworkSpec};
pub use wasmos_kernel::net::{
    HostNet, IpNet, NetDirection, NetLink, NetNamespace, NetPolicy, NetProto, NetRule, NetTarget,
    NetworkConfig, PortMapping,
};
pub use wasmos_kernel::oom::{OomConsumer, OomDiagnosis, OomPolicy};
pub use wasmos_kernel::state::DEFAULT_PIDS_MAX;

//! `wasmos-hostmem`: the host mappings behind guest address spaces (`docs/arch.md` §6.2, §11.2).
//!
//! A [`Reservation`] is `TASK_SIZE` bytes of host address space with nothing accessible. The
//! kernel makes private guest pages usable with [`Reservation::commit`], aliases a
//! [`SharedObject`] across reservations with [`Reservation::map_shared`] and
//! [`Reservation::unmap_shared`], changes page access with [`Reservation::protect`], and returns
//! pages to the host with [`Reservation::decommit`]. A [`SharedObject`] is backed by `memfd_create`
//! on Linux and by an unlinked file in a private directory on macOS, and enforces the never-shrink
//! rule (`docs/arch.md` I10, §11.4, §11.6). One made of a host file ([`SharedObject::from_file`])
//! is the exception: the host can shrink it, so a reservation that maps one has faults past the
//! file's end repaired while its own data accesses take them (`docs/arch.md` §11.5). A per-page
//! permission table records the result, and
//! [`Reservation::check_access`] is the check host code makes before it copies to or from guest
//! memory. The table also records which pages the guest may execute ([`Reservation::set_exec`],
//! [`Reservation::check_exec`]); that bit is guest metadata, never host protection.
//!
//! The crate knows nothing about kernel policy: no VMAs, no accounting, no errno. It answers
//! one question for every request, namely whether the range lies inside a reservation it
//! created, and then does exactly what was asked.
//!
//! With the `engine` feature, [`HostMemoryProvider`] gives reservations to the Wasm engine as
//! the memories of a store, so every linear memory compiled code runs on is a `Reservation`.
//!
//! # `unsafe` policy
//!
//! This is the one crate of the kernel's side where `unsafe` is allowed (`docs/arch.md` I9; the
//! Wasm engine has three modules of its own for it, and `wasmos-ffi` its foreign boundary). It is
//! kept honest by these rules, which `crates/vm/tests/architecture_guards.rs` checks:
//!
//! 1. **Opt-in per module.** `unsafe_code` is denied crate-wide and re-allowed, by name, on the
//!    modules listed below. Everything else, including all range arithmetic
//!    ([`layout`](crate::layout)) and the commit/protect/decommit state machine
//!    ([`reservation`](crate::reservation)), is safe code.
//!
//!    | Module | What needs `unsafe` |
//!    |---|---|
//!    | `sys` (and its `unix`/`windows` backends) | the host virtual-memory calls |
//!    | `sys::fault` | the `SIGBUS` handler that repairs a fault on a page of a host file |
//!    | `backing` | viewing the table's bytes as `&[AtomicU8]`, plus race-tolerant atomic copies and word operations on the data range |
//!
//! 2. **Every `unsafe` block and `unsafe impl` carries a `// SAFETY:` comment**, and every
//!    `unsafe fn` a `# Safety` section. One block holds one unsafe operation. Clippy enforces
//!    all three (`undocumented_unsafe_blocks`, `multiple_unsafe_ops_per_block`,
//!    `missing_safety_doc`), together with `unsafe_op_in_unsafe_fn`.
//! 3. **The public API is safe and validates everything.** No public function takes a raw
//!    pointer to dereference or trusts a caller-supplied range. A range that is unaligned,
//!    overflows, or leaves the reservation is refused before any host call.
//! 4. **Raw pointers do not cross module boundaries as capabilities.** `sys::Mapping` owns its
//!    region and re-checks every range itself; `Backing` owns the mapping and refuses any
//!    operation that would touch the permission table.
//! 5. **No references into guest memory.** The crate never forms a `&[u8]` or `&mut [u8]` over
//!    the data range (`docs/arch.md` I6). The only slice it creates is the table of atomics.
//! 6. **The table never promises more than the host grants.** Access is granted on the host
//!    first and recorded second; it is removed from the table first and on the host second.
//!
//! What the type system cannot express is stated on [`Reservation`]: removing access from a
//! range is memory-safe in itself, but host code that touches the range afterwards without
//! checking the table takes a fatal host fault. That is why the kernel reaches guest memory
//! only through `GuestMem`.

#![deny(unsafe_code)]

mod access;
#[allow(unsafe_code)]
mod backing;
mod copy;
mod error;
mod heal;
mod layout;
mod limits;
#[cfg(any(test, feature = "engine"))]
mod pool;
#[cfg(feature = "engine")]
mod provider;
mod registry;
mod reservation;
mod shared;
#[allow(unsafe_code)]
mod sys;
mod table;

pub use access::{
    Access, PERM_COMMITTED, PERM_EXEC, PERM_FILE, PERM_READ, PERM_SHARED, PERM_WRITE, PageState,
};
pub use error::HostMemError;
pub use layout::ReservationSpec;
pub use limits::{host_address_space, host_mapping_limit, host_memory};
#[cfg(feature = "engine")]
pub use pool::ReservationPool;
#[cfg(feature = "engine")]
pub use provider::{HostMemoryProvider, ReservedMemory};
pub use registry::ReservationRegistry;
pub use reservation::Reservation;
pub use shared::SharedObject;

/// The host page size in bytes: the smallest granule a [`ReservationSpec`] may use.
#[must_use]
pub fn host_page_size() -> usize {
    sys::host_page_size()
}

/// Snapshot of the host process's resident memory, separating private and shared/file-backed
/// pages where the host reports them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostMemoryStats {
    /// Total resident set size (RSS) of this host process in bytes.
    pub rss_bytes: u64,
    /// Private resident/footprint bytes (`RssAnon` on Linux, `ri_phys_footprint` on macOS).
    pub private_bytes: Option<u64>,
    /// Shared or clean file-backed resident bytes (`RssFile + RssShmem` on Linux,
    /// `rss_bytes.saturating_sub(ri_phys_footprint)` on macOS).
    pub shared_bytes: Option<u64>,
}

/// Cumulative CPU time consumed by this host process (all threads combined), in nanoseconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HostCpuTime {
    pub user_ns: u64,
    pub system_ns: u64,
}

impl HostCpuTime {
    /// Combined user and system CPU time in nanoseconds.
    #[must_use]
    pub const fn total_ns(self) -> u64 {
        self.user_ns.saturating_add(self.system_ns)
    }

    /// Saturated elapsed CPU time since `earlier`.
    #[must_use]
    pub const fn saturating_sub(self, earlier: Self) -> Self {
        Self {
            user_ns: self.user_ns.saturating_sub(earlier.user_ns),
            system_ns: self.system_ns.saturating_sub(earlier.system_ns),
        }
    }
}

/// The current resident set size (RSS) of this host process in bytes, or `None` on hosts where
/// it is not queried.
#[must_use]
pub fn host_rss_bytes() -> Option<u64> {
    sys::rss_bytes()
}

/// Detailed resident memory breakdown of this host process (total RSS, private/footprint, and
/// shared/file-backed bytes), or `None` on hosts where it is not queried.
#[must_use]
pub fn host_memory_stats() -> Option<HostMemoryStats> {
    sys::memory_stats()
}

/// Cumulative user and system CPU time of this host process, or `None` on hosts where it is not
/// queried.
#[must_use]
pub fn host_cpu_time() -> Option<HostCpuTime> {
    sys::cpu_time()
}

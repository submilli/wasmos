//! Start-up check of the host's limits (`docs/arch.md` §6.2, §13.4; `docs/arch-plan.md` M3-04,
//! M8-04): what a Host reads of the host when it is made ([`HostLimits`]), and the host's limit
//! on mappings against what an OS can need.
//!
//! Page protection is enforced by the host, so every run of guest pages with one protection is
//! a host mapping. A guest that alternates protection page by page needs one mapping per 64 KiB
//! page it can hold, and what it can hold is bounded by the OS memory limit. When the host
//! allows fewer mappings than that, such a guest gets `ENOMEM` from `mmap` and `mprotect`
//! earlier than its memory limit suggests. The embedder can find that out before it starts.

#![forbid(unsafe_code)]

use std::fmt;

use wasmos_abi::PAGE_SIZE;

use crate::admission::{address_space_capacity, capacity, reservation_va_cost};
use crate::error::KernelError;
use crate::host_config::MemoryAdmission;

/// Open files a Host would have the host allow it before it warns ([`HostLimits::warnings`]):
/// each open description of a bind-mounted file is a descriptor of the host process, for every
/// OS together (`docs/arch.md` §12.5).
pub const OPEN_FILES_WANTED: u64 = 4_096;

/// What the host allows that a Host leans on, read once when the Host is made
/// ([`crate::Host::limits`]; `docs/arch.md` §13.4). `None` is a limit the host has not, or does
/// not report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostLimits {
    /// The host's memory ([`wasmos_hostmem::host_memory`]).
    pub memory: Option<u64>,
    /// What the memory limits of the Host's OSes, each with [`crate::OS_OVERHEAD`], may add up
    /// to (`HostConfig::memory_admission`); `None` for no limit.
    pub admission_capacity: Option<u64>,
    /// User virtual address space of this host process ([`wasmos_hostmem::host_address_space`]).
    pub address_space: Option<u64>,
    /// Virtual address space this Host admits for its OSes' `TASK_SIZE` reservations
    /// ([`crate::DEFAULT_HOST_VA_SHARE`]% of [`Self::address_space`]); `None` when unknown.
    pub address_space_capacity: Option<u64>,
    /// Mappings the host allows this process (`vm.max_map_count` on Linux).
    pub mappings: Option<u64>,
    /// Files this process may hold open: the soft limit (`RLIMIT_NOFILE` on Unix).
    pub open_files: Option<u64>,
}

/// A host limit that is lower than what the Host admits can need. None is fatal: what runs
/// short is refused to a guest with an error (`ENOMEM`, `ENFILE`) when it gets there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostLimitWarning {
    /// The memory the Host admits is more than the host has: its OSes, all at their limits,
    /// would not fit.
    Overcommitted { capacity: u64, memory: u64 },
    /// OSes that fill what the Host admits, each fragmenting its address space a page at a
    /// time, can need more mappings than the host allows.
    Mappings(MappingShortfall),
    /// The host allows this process fewer open files than [`OPEN_FILES_WANTED`].
    OpenFiles { limit: u64 },
}

impl HostLimits {
    /// Reads the host's limits, and what `admission` lets a Host's OSes hold on it.
    pub(crate) fn probe(admission: MemoryAdmission) -> Result<Self, KernelError> {
        let memory = wasmos_hostmem::host_memory();
        let address_space = wasmos_hostmem::host_address_space();
        Ok(Self {
            memory,
            admission_capacity: capacity(admission, memory)?,
            address_space,
            address_space_capacity: address_space_capacity(address_space),
            mappings: wasmos_hostmem::host_mapping_limit(),
            open_files: open_file_limit(),
        })
    }

    /// How many guest process address spaces of `task_size` bytes fit in
    /// [`Self::address_space_capacity`], or `None` if the host address space is unknown.
    #[must_use]
    pub const fn max_processes(&self, task_size: u64) -> Option<u64> {
        match self.address_space_capacity {
            Some(cap) => cap.checked_div(reservation_va_cost(task_size)),
            None => None,
        }
    }

    /// The limits that fall short of what the Host admits, for the embedder to report.
    #[must_use]
    pub fn warnings(&self) -> Vec<HostLimitWarning> {
        let mut out = Vec::new();
        if let (Some(capacity), Some(memory)) = (self.admission_capacity, self.memory) {
            if capacity > memory {
                out.push(HostLimitWarning::Overcommitted { capacity, memory });
            }
        }
        if let (Some(capacity), Some(limit)) = (self.admission_capacity, self.mappings) {
            out.extend(mapping_shortfall(limit, capacity).map(HostLimitWarning::Mappings));
        }
        if let Some(limit) = self.open_files.filter(|&n| n < OPEN_FILES_WANTED) {
            out.push(HostLimitWarning::OpenFiles { limit });
        }
        out
    }
}

impl fmt::Display for HostLimitWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Overcommitted { capacity, memory } => write!(
                f,
                "the Host admits OSes whose memory limits add up to {} MiB, but the host has \
                 {} MiB: OSes that all reach their limits will not fit",
                capacity >> 20,
                memory >> 20
            ),
            Self::Mappings(short) => write!(
                f,
                "the host allows {} mappings (vm.max_map_count), but the OSes this Host admits \
                 can need {}; a guest that fragments its address space may get ENOMEM. Raise it \
                 with `sysctl -w vm.max_map_count={}`",
                short.host_limit, short.worst_case, short.worst_case
            ),
            Self::OpenFiles { limit } => write!(
                f,
                "the host allows this process {limit} open files; each open file of a bind \
                 mount is one of them, for every OS together, and a guest past it gets ENFILE. \
                 Raise it with `ulimit -n {OPEN_FILES_WANTED}`"
            ),
        }
    }
}

#[cfg(unix)]
fn open_file_limit() -> Option<u64> {
    rustix::process::getrlimit(rustix::process::Resource::Nofile).current
}

#[cfg(not(unix))]
fn open_file_limit() -> Option<u64> {
    None
}

/// Mappings the runtime itself needs beside guest pages: compiled code, fiber stacks, the
/// allocator's arenas, and the table and guards of every reservation.
pub const HOST_MAPPINGS_RESERVED: u64 = 4_096;

/// The host allows fewer mappings than an OS can need at its memory limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MappingShortfall {
    /// Mappings the host allows this process (`vm.max_map_count` on Linux).
    pub host_limit: u64,
    /// Mappings the OS can need: one per guest page its memory limit allows, plus
    /// [`HOST_MAPPINGS_RESERVED`].
    pub worst_case: u64,
}

/// Compares a host limit with the worst case of an OS limited to `memory_limit` bytes.
#[must_use]
pub fn mapping_shortfall(host_limit: u64, memory_limit: u64) -> Option<MappingShortfall> {
    let worst_case = (memory_limit / PAGE_SIZE).saturating_add(HOST_MAPPINGS_RESERVED);
    (worst_case > host_limit).then_some(MappingShortfall {
        host_limit,
        worst_case,
    })
}

/// Compares a host limit with the worst case of an OS limited to `memory_limit` bytes and
/// `max_vmas` VMAs.
#[must_use]
pub fn mapping_shortfall_with_vma_cap(
    host_limit: u64,
    memory_limit: u64,
    max_vmas: u64,
) -> Option<MappingShortfall> {
    let worst_case = (memory_limit / PAGE_SIZE)
        .min(max_vmas)
        .saturating_add(HOST_MAPPINGS_RESERVED);
    (worst_case > host_limit).then_some(MappingShortfall {
        host_limit,
        worst_case,
    })
}

/// Returns how far the host's limit on mappings falls short of what an OS limited to
/// `memory_max` bytes and `max_vmas` VMAs can need, or `None` if it is enough or the host has no
/// such limit. Running short is not fatal: the guest request that would exceed the limit fails
/// with `ENOMEM`.
#[must_use]
pub fn host_mapping_shortfall(memory_max: u64, max_vmas: u64) -> Option<MappingShortfall> {
    mapping_shortfall_with_vma_cap(wasmos_hostmem::host_mapping_limit()?, memory_max, max_vmas)
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn warnings_name_each_limit_below_what_the_host_admits() {
        let gib: u64 = 1 << 30;
        let roomy = HostLimits {
            memory: Some(16 * gib),
            admission_capacity: Some(4 * gib),
            address_space: Some(128 << 40),
            address_space_capacity: address_space_capacity(Some(128 << 40)),
            mappings: Some(262_144),
            open_files: Some(OPEN_FILES_WANTED),
        };
        assert_eq!(roomy.warnings(), []);
        let tight = HostLimits {
            admission_capacity: Some(32 * gib),
            mappings: Some(65_530),
            open_files: Some(256),
            ..roomy
        };
        assert_eq!(
            tight.warnings(),
            [
                HostLimitWarning::Overcommitted { capacity: 32 * gib, memory: 16 * gib },
                HostLimitWarning::Mappings(MappingShortfall {
                    host_limit: 65_530,
                    worst_case: 32 * gib / PAGE_SIZE + HOST_MAPPINGS_RESERVED,
                }),
                HostLimitWarning::OpenFiles { limit: 256 },
            ]
        );
        let unknown = HostLimits {
            memory: None,
            admission_capacity: None,
            address_space: None,
            address_space_capacity: None,
            mappings: None,
            open_files: None,
        };
        assert_eq!(unknown.warnings(), [], "a limit the host does not report is no warning");
        let text = HostLimitWarning::OpenFiles { limit: 256 }.to_string();
        assert!(text.contains("256 open files") && text.contains("ulimit -n 4096"), "{text}");
    }

    #[test]
    fn the_probe_reads_the_host() {
        let limits = HostLimits::probe(MemoryAdmission::HostShare(50));
        let limits = limits.unwrap_or_else(|e| panic!("probe: {e}"));
        let memory = limits.memory.unwrap_or_else(|| panic!("this host reports its memory"));
        assert_eq!(limits.admission_capacity, Some(memory / 2));
        assert_eq!(limits.mappings, wasmos_hostmem::host_mapping_limit());
        if cfg!(unix) {
            assert!(limits.open_files.is_some_and(|n| n > 0), "{limits:?}");
        }
        let unlimited = HostLimits::probe(MemoryAdmission::Unlimited);
        assert_eq!(unlimited.ok().map(|l| l.admission_capacity), Some(None));
    }

    #[test]
    fn a_shortfall_is_reported_only_when_the_worst_case_exceeds_the_host_limit() {
        let linux_default = 65_530;
        // 256 MiB is 4,096 pages; with the reserve that is far below the default limit.
        assert_eq!(mapping_shortfall(linux_default, 256 << 20), None);
        assert_eq!(mapping_shortfall(linux_default, 2 << 30), None);
        // 4 GiB is 65,536 pages: more than the default allows even before the reserve.
        assert_eq!(
            mapping_shortfall(linux_default, 4 << 30),
            Some(MappingShortfall {
                host_limit: linux_default,
                worst_case: 65_536 + HOST_MAPPINGS_RESERVED,
            })
        );
        assert_eq!(mapping_shortfall(262_144, 4 << 30), None);
        // The boundary is exact, and a huge limit does not overflow.
        assert_eq!(mapping_shortfall(HOST_MAPPINGS_RESERVED + 1, PAGE_SIZE), None);
        assert!(mapping_shortfall(HOST_MAPPINGS_RESERVED, PAGE_SIZE).is_some());
        assert!(mapping_shortfall(u64::MAX, u64::MAX).is_none());
    }
}

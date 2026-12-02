//! Start-up check of the host's limit on mappings (`docs/arch.md` §6.2; `docs/arch-plan.md`
//! M3-04).
//!
//! Page protection is enforced by the host, so every run of guest pages with one protection is
//! a host mapping. A guest that alternates protection page by page needs one mapping per 64 KiB
//! page it can hold, and what it can hold is bounded by the OS memory limit. When the host
//! allows fewer mappings than that, such a guest gets `ENOMEM` from `mmap` and `mprotect`
//! earlier than its memory limit suggests. The embedder can find that out before it starts.

#![forbid(unsafe_code)]

use wasmos_abi::PAGE_SIZE;

use crate::os::WasmOs;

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

impl WasmOs {
    /// Returns how far the host's limit on mappings falls short of what this OS can need, or
    /// `None` if it is enough or the host has no such limit. Running short is not fatal: the
    /// guest request that would exceed the limit fails with `ENOMEM`.
    #[must_use]
    pub fn host_mapping_shortfall(&self) -> Option<MappingShortfall> {
        mapping_shortfall_with_vma_cap(
            wasmos_hostmem::host_mapping_limit()?,
            self.budget().limit(),
            self.budget().max_vmas(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

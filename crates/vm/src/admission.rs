//! Admission: how much of the host's memory a Host's OSes may hold, and the refusal of an OS
//! that would take them past it (`docs/arch.md` §13.4; `docs/arch-plan.md` M8-04).
//!
//! Each OS counts as its memory limit plus [`OS_OVERHEAD`], from [`crate::Host::create_os`]
//! until the `Os` is dropped. The count is kept by the Host's registry
//! (`crate::os_registry`), under the lock that lists the OSes, so two OSes created at once are
//! never both admitted into the room for one.

#![forbid(unsafe_code)]

use std::fmt;

use wasmos_abi::PAGE_SIZE;

use crate::error::KernelError;
use crate::host_config::MemoryAdmission;

/// What an OS costs the host beyond what its budget charges, as admission counts it (2 MiB):
/// its kernel state's own tables, its run queue and tasks, its entry in the registry, and the
/// engine's bookkeeping for each process's `Store` and instance.
///
/// Measured on macOS arm64 (M8-04): an OS that is created but not started grows the host's
/// resident memory by about 35 KiB, and one whose busybox shell is running by about 0.4 MiB,
/// which includes the guest pages its budget charges. The estimate is five times that. Guest
/// pages, kernel objects and the charge for each thread's host stack are inside the memory
/// limit (`docs/arch.md` §6.3), so they are not overhead.
pub const OS_OVERHEAD: u64 = 2 << 20;

/// Default share of the host process's user virtual address space that a Host's OSes may
/// reserve (90%; `docs/arch.md` §13.4). The remainder stays free for the host process's own
/// heap, shared libraries, compiled modules, and fiber stacks.
pub const DEFAULT_HOST_VA_SHARE: u32 = 90;

/// Guard bytes placed on each side of a process's `TASK_SIZE` linear-memory reservation
/// (`32 MiB`, well above `aarch64-aot`'s `192 KiB` reach): the engine's `Config::memory_guard`
/// after it, and the memory provider's guard before it (`crate::proc_store`).
pub const PROCESS_MEMORY_GUARD_BYTES: u64 = 32 << 20;

/// What an OS of memory limit `memory_max` counts for admission.
#[must_use]
pub const fn admission_cost(memory_max: u64) -> u64 {
    memory_max.saturating_add(OS_OVERHEAD)
}

/// Host virtual address space consumed by one guest process's `TASK_SIZE` reservation: the
/// `task_size` data range, its per-page permission table (one byte per 64 KiB page, rounded up
/// to a 64 KiB granule), and the two guard regions.
#[must_use]
pub const fn reservation_va_cost(task_size: u64) -> u64 {
    let pages = task_size / PAGE_SIZE;
    let mask = PAGE_SIZE.saturating_sub(1);
    let table_bytes = pages.saturating_add(mask) & !mask;
    let guards = PROCESS_MEMORY_GUARD_BYTES.saturating_mul(2);
    task_size.saturating_add(table_bytes).saturating_add(guards)
}

/// How many bytes of host virtual address space the OSes of a Host may reserve, on a host
/// process whose user virtual address space is `host_va` bytes: `None` when unknown.
pub(crate) fn address_space_capacity(host_va: Option<u64>) -> Option<u64> {
    let va = host_va?;
    let share = u128::from(va)
        .saturating_mul(u128::from(DEFAULT_HOST_VA_SHARE))
        .checked_div(100)
        .unwrap_or(0);
    Some(u64::try_from(share).unwrap_or(u64::MAX))
}

/// How many bytes `admission` lets the OSes of a Host hold, on a host of `host_memory` bytes:
/// `None` for no limit. A share of a host whose memory is unknown is a configuration that Host
/// cannot run with.
pub(crate) fn capacity(
    admission: MemoryAdmission,
    host_memory: Option<u64>,
) -> Result<Option<u64>, KernelError> {
    match admission {
        MemoryAdmission::Unlimited => Ok(None),
        MemoryAdmission::Bytes(bytes) => Ok(Some(bytes)),
        MemoryAdmission::HostShare(percent) => {
            let memory = host_memory.ok_or_else(|| {
                KernelError::invalid_config(
                    "this host does not report its memory, so a share of it \
                     (`MemoryAdmission::HostShare`) cannot be admitted: give the Host \
                     `MemoryAdmission::Bytes` or `MemoryAdmission::Unlimited`",
                )
            })?;
            let share = u128::from(memory)
                .saturating_mul(u128::from(percent))
                .checked_div(100)
                .unwrap_or(0);
            Ok(Some(u64::try_from(share).unwrap_or(u64::MAX)))
        }
    }
}

/// Which Host resource an [`Oversubscribed`] refusal ran out of (`docs/arch.md` §13.4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AdmissionResource {
    /// Admitted host memory for OS memory limits (`HostConfig::memory_admission`).
    #[default]
    Memory,
    /// Host process virtual address space for per-process `TASK_SIZE` reservations
    /// (`HostConfig::task_size`).
    AddressSpace,
}

/// An OS the Host did not create because the memory limits or virtual address-space
/// reservations of its OSes would add up to more than it admits
/// ([`KernelError::Oversubscribed`]; `docs/arch.md` §13.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Oversubscribed {
    /// Which Host resource ran out: admitted memory or host process virtual address space.
    pub resource: AdmissionResource,
    /// What the refused OS would have counted: its memory limit plus [`OS_OVERHEAD`] for
    /// [`AdmissionResource::Memory`], or [`reservation_va_cost`] for
    /// [`AdmissionResource::AddressSpace`].
    pub requested: u64,
    /// What the Host's OSes count already.
    pub admitted: u64,
    /// What the Host admits in all.
    pub capacity: u64,
}

impl Oversubscribed {
    /// What is left for another OS in the exhausted resource.
    #[must_use]
    pub const fn available(&self) -> u64 {
        self.capacity.saturating_sub(self.admitted)
    }
}

impl fmt::Display for Oversubscribed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.resource {
            AdmissionResource::Memory => write!(
                f,
                "the Host has no room for this OS: its memory limit plus {} of overhead is {}, but \
                 the Host's OSes already hold {} of the {} it admits (`HostConfig::memory_admission`), \
                 which leaves {}; lower the OS's memory limit or end another OS",
                Bytes(OS_OVERHEAD),
                Bytes(self.requested),
                Bytes(self.admitted),
                Bytes(self.capacity),
                Bytes(self.available()),
            ),
            AdmissionResource::AddressSpace => write!(
                f,
                "the Host has no virtual address space for this OS: one guest process reserves {}, \
                 and the Host's OSes already hold {} of the {} this host process admits, which \
                 leaves {}; lower `HostConfig::task_size` (`--task-size`), end another OS, or run \
                 another host process",
                Bytes(self.requested),
                Bytes(self.admitted),
                Bytes(self.capacity),
                Bytes(self.available()),
            ),
        }
    }
}

impl std::error::Error for Oversubscribed {}

/// Formats a byte count for people (`MiB`, `GiB`, or `TiB` to a tenth).
pub(crate) fn format_bytes(bytes: u64) -> String {
    Bytes(bytes).to_string()
}

/// A number of bytes for people: MiB, GiB from 1 GiB on, or TiB from 1 TiB on, to a tenth.
struct Bytes(u64);

impl fmt::Display for Bytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (unit, shift) = if self.0 >= 1 << 40 {
            ("TiB", 40)
        } else if self.0 >= 1 << 30 {
            ("GiB", 30)
        } else {
            ("MiB", 20)
        };
        let tenths = u128::from(self.0).saturating_mul(10) >> shift;
        let (whole, tenth) = (tenths / 10, tenths % 10);
        if tenth == 0 {
            write!(f, "{whole} {unit}")
        } else {
            write!(f, "{whole}.{tenth} {unit}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_share_is_a_percentage_of_the_host_and_needs_to_know_it() {
        let gib = 1 << 30;
        let share = |percent| capacity(MemoryAdmission::HostShare(percent), Some(10 * gib));
        assert_eq!(share(80).ok(), Some(Some(8 * gib)));
        assert_eq!(share(100).ok(), Some(Some(10 * gib)));
        assert_eq!(share(250).ok(), Some(Some(25 * gib)), "a share over 100 overcommits");
        let huge = capacity(MemoryAdmission::HostShare(u32::MAX), Some(u64::MAX));
        assert_eq!(huge.ok(), Some(Some(u64::MAX)), "saturates instead of overflowing");
        assert!(matches!(
            capacity(MemoryAdmission::HostShare(80), None),
            Err(KernelError::InvalidConfig(_))
        ));
        assert_eq!(capacity(MemoryAdmission::Bytes(5), None).ok(), Some(Some(5)));
        assert_eq!(capacity(MemoryAdmission::Unlimited, None).ok(), Some(None));
    }

    #[test]
    fn an_os_counts_as_its_limit_and_the_overhead() {
        assert_eq!(admission_cost(512 << 20), (512 << 20) + OS_OVERHEAD);
        assert_eq!(admission_cost(u64::MAX), u64::MAX);
    }

    #[test]
    fn a_refusal_says_what_was_asked_what_is_held_and_what_is_left() {
        let refused = Oversubscribed {
            resource: AdmissionResource::Memory,
            requested: admission_cost(512 << 20),
            admitted: (7 << 30) + (600 << 20),
            capacity: 8 << 30,
        };
        assert_eq!(refused.available(), 424 << 20);
        assert_eq!(
            refused.to_string(),
            "the Host has no room for this OS: its memory limit plus 2 MiB of overhead is \
             514 MiB, but the Host's OSes already hold 7.5 GiB of the 8 GiB it admits \
             (`HostConfig::memory_admission`), which leaves 424 MiB; lower the OS's memory \
             limit or end another OS"
        );
        let over = Oversubscribed {
            resource: AdmissionResource::Memory,
            requested: 1,
            admitted: 9,
            capacity: 8,
        };
        assert_eq!(over.available(), 0, "a Host over its capacity has nothing left");

        let va_refused = Oversubscribed {
            resource: AdmissionResource::AddressSpace,
            requested: reservation_va_cost(32 << 30),
            admitted: 115 << 40,
            capacity: 115 << 40,
        };
        let va_msg = va_refused.to_string();
        for part in ["virtual address space", "32 GiB", "115 TiB", "--task-size"] {
            assert!(va_msg.contains(part), "{part:?} not in {va_msg:?}");
        }
        assert_eq!(
            address_space_capacity(Some(128 << 40)),
            Some(u64::try_from(u128::from(128_u64 << 40) * 90 / 100).unwrap_or(0))
        );
        assert_eq!(address_space_capacity(None), None);
    }
}

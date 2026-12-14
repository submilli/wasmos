//! Admission: how much of the host's memory a Host's OSes may hold, and the refusal of an OS
//! that would take them past it (`docs/arch.md` §13.4; `docs/arch-plan.md` M8-04).
//!
//! Each OS counts as its memory limit plus [`OS_OVERHEAD`], from [`crate::Host::create_os`]
//! until the `Os` is dropped. The count is kept by the Host's registry
//! (`crate::os_registry`), under the lock that lists the OSes, so two OSes created at once are
//! never both admitted into the room for one.

#![forbid(unsafe_code)]

use std::fmt;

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

/// What an OS of memory limit `memory_max` counts for admission.
#[must_use]
pub const fn admission_cost(memory_max: u64) -> u64 {
    memory_max.saturating_add(OS_OVERHEAD)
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

/// An OS the Host did not create because the memory limits of its OSes would add up to more
/// than it admits ([`KernelError::Oversubscribed`]; `docs/arch.md` §13.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Oversubscribed {
    /// What the refused OS would have counted: its memory limit plus [`OS_OVERHEAD`].
    pub requested: u64,
    /// What the Host's OSes count already.
    pub admitted: u64,
    /// What the Host admits in all (`HostConfig::memory_admission`).
    pub capacity: u64,
}

impl Oversubscribed {
    /// What is left for another OS: its memory limit plus [`OS_OVERHEAD`] may be up to this.
    #[must_use]
    pub const fn available(&self) -> u64 {
        self.capacity.saturating_sub(self.admitted)
    }
}

impl fmt::Display for Oversubscribed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the Host has no room for this OS: its memory limit plus {} of overhead is {}, but \
             the Host's OSes already hold {} of the {} it admits (`HostConfig::memory_admission`), \
             which leaves {}; lower the OS's memory limit or end another OS",
            Bytes(OS_OVERHEAD),
            Bytes(self.requested),
            Bytes(self.admitted),
            Bytes(self.capacity),
            Bytes(self.available()),
        )
    }
}

impl std::error::Error for Oversubscribed {}

/// A number of bytes for people: MiB, or GiB from 1 GiB on, to a tenth.
struct Bytes(u64);

impl fmt::Display for Bytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (unit, shift) = if self.0 >= 1 << 30 { ("GiB", 30) } else { ("MiB", 20) };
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
        let over = Oversubscribed { requested: 1, admitted: 9, capacity: 8 };
        assert_eq!(over.available(), 0, "a Host over its capacity has nothing left");
    }
}

//! What the compiler assumes of a memory, and the runtime checks of each one it makes
//! (`docs/wasm-engine.md` §3.4).

use crate::types::AddrType;

/// What the compiler assumes of every memory (`docs/wasm-engine.md` §3.4).
///
/// A memory is a reservation of address space that never moves. Its **reservation** is the
/// bytes from byte 0 that the memory can ever have: 4 GiB for a memory indexed by `i32`,
/// which is everything such an index can name, and `reservation64` bytes for one indexed by
/// `i64`. After it come `guard` bytes. Nothing past the memory's current length is
/// accessible, in the reservation or in the guard, so an access there faults.
///
/// Compiled code relies on exactly that, and on nothing of a memory's type but the type of
/// its index, so that any memory of an engine can stand in for any other of the same index
/// type. A runtime that gives compiled code a memory has to check it against the plan
/// first ([`MemoryPlan::admits`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryPlan {
    /// The bytes after a memory's reservation that no access can succeed in.
    pub guard: u64,
    /// The reservation of a memory indexed by `i64`, in bytes: a power of two, and at
    /// least one page of memory.
    pub reservation64: u64,
}

impl MemoryPlan {
    /// The bytes an `i32` index can name, which is the reservation of such a memory.
    pub const ADDRESSABLE: u64 = 1 << 32;

    /// A guard past which no access of an `i32` memory can land, whatever its offset: the
    /// largest offset, the largest access, rounded up to a page of memory.
    pub const FULL_GUARD: u64 = (1 << 32) + 65536;

    /// The reservation of an `i64` memory unless the embedder says another: 16 GiB.
    pub const RESERVATION64: u64 = 1 << 34;

    /// The bytes from byte 0 that a memory with indices of this type can ever have.
    pub fn reservation(&self, addr: AddrType) -> u64 {
        match addr {
            AddrType::I32 => Self::ADDRESSABLE,
            AddrType::I64 => self.reservation64,
        }
    }

    /// Whether an index of this type can name a byte at or past the end of the reservation.
    /// An `i32` index cannot: the reservation is all it can name.
    pub fn index_can_pass(&self, addr: AddrType) -> bool {
        addr == AddrType::I64
    }

    /// The address space one memory takes: its reservation and the guard.
    pub fn mapping(&self, addr: AddrType) -> Option<u64> {
        self.reservation(addr).checked_add(self.guard)
    }

    /// Whether a memory laid out as `reservation` bytes followed by `guard` inaccessible
    /// bytes is one that code compiled with this plan may be given.
    ///
    /// The reservation has to be the plan's exactly, because compiled code clamps a 64-bit
    /// index to it. It is a power of two of at least a page of memory, so that it ends on a
    /// page of any host and everything after it can be kept inaccessible. The guard may be
    /// longer than the plan's, never shorter.
    pub fn admits(&self, addr: AddrType, reservation: u64, guard: u64) -> bool {
        reservation == self.reservation(addr)
            && reservation.is_power_of_two()
            && reservation >= crate::types::PAGE_SIZE
            && guard >= self.guard
            && reservation.checked_add(guard).is_some()
    }
}

impl Default for MemoryPlan {
    fn default() -> Self {
        Self { guard: Self::FULL_GUARD, reservation64: Self::RESERVATION64 }
    }
}

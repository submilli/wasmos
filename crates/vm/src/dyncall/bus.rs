//! The memory RV64 code runs against: the process memory, through its permission table
//! (`docs/arch.md` §8.4).

#![forbid(unsafe_code)]

use wasmos_kernel::clock::Clock;
use wasmos_kernel::mem::GuestMem;
use wasmos_rv64::{Bus, BusFault};

use crate::guest_mem::ProcMem;

/// [`ProcMem`] as the interpreter's [`Bus`]: a fetch needs an executable page, a load a
/// readable one and a store a writable one. No permission is cached, so every access sees the
/// protection the address space has now. The decode cache keeps instructions, not
/// permissions: it fetches a block's bytes through here each time it enters the block
/// (`docs/arch.md` §8.8).
pub(crate) struct GuestBus<'a> {
    mem: ProcMem<'a>,
    clock: &'a dyn Clock,
}

impl<'a> GuestBus<'a> {
    pub(crate) fn new(mem: ProcMem<'a>, clock: &'a dyn Clock) -> Self {
        Self { mem, clock }
    }

    /// The fault of an access to `[addr, addr + len)` that was refused: the first of its
    /// bytes `allowed` does not grant. Only a refused access pays for looking.
    fn refused(&self, addr: u64, len: usize, allowed: impl Fn(&ProcMem<'a>, u64) -> bool) -> BusFault {
        let first = (0..len)
            .filter_map(|i| addr.checked_add(u64::try_from(i).ok()?))
            .find(|&byte| !allowed(&self.mem, byte));
        BusFault { addr: first.unwrap_or(addr) }
    }

    fn refused_data(&self, addr: u64, len: usize, write: bool) -> BusFault {
        self.refused(addr, len, |mem, byte| mem.check_access(byte, 1, write).is_ok())
    }
}

impl Bus for GuestBus<'_> {
    fn fetch(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), BusFault> {
        self.mem
            .fetch_into(addr, buf)
            .map_err(|_| self.refused(addr, buf.len(), |mem, byte| mem.check_exec(byte, 1).is_ok()))
    }

    fn load(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), BusFault> {
        self.mem
            .read_into(addr, buf)
            .map_err(|_| self.refused_data(addr, buf.len(), false))
    }

    fn store(&mut self, addr: u64, bytes: &[u8]) -> Result<(), BusFault> {
        self.mem
            .write_bytes(addr, bytes)
            .map_err(|_| self.refused_data(addr, bytes.len(), true))
    }

    /// Sequentially consistent 32-bit or 64-bit atomic compare-exchange through `hostmem`, safe
    /// across shared mappings on multiple vCPUs (`docs/arch-plan.md` M6-02).
    fn compare_exchange(&mut self, addr: u64, old: &mut [u8], new: &[u8]) -> Result<bool, BusFault> {
        if old.len() != new.len() {
            return Err(BusFault { addr });
        }
        let len = old.len();
        let refused = |bus: &Self| bus.refused_data(addr, len, true);
        match (old, new) {
            ([o0, o1, o2, o3], &[n0, n1, n2, n3]) => {
                let expected = u32::from_le_bytes([*o0, *o1, *o2, *o3]);
                let desired = u32::from_le_bytes([n0, n1, n2, n3]);
                match self
                    .mem
                    .atomic_cmpxchg_u32(addr, expected, desired)
                    .map_err(|_| refused(self))?
                {
                    Ok(_) => Ok(true),
                    Err(actual) => {
                        [*o0, *o1, *o2, *o3] = actual.to_le_bytes();
                        Ok(false)
                    }
                }
            }
            ([o0, o1, o2, o3, o4, o5, o6, o7], &[n0, n1, n2, n3, n4, n5, n6, n7]) => {
                let expected = u64::from_le_bytes([*o0, *o1, *o2, *o3, *o4, *o5, *o6, *o7]);
                let desired = u64::from_le_bytes([n0, n1, n2, n3, n4, n5, n6, n7]);
                match self
                    .mem
                    .atomic_cmpxchg_u64(addr, expected, desired)
                    .map_err(|_| refused(self))?
                {
                    Ok(_) => Ok(true),
                    Err(actual) => {
                        [*o0, *o1, *o2, *o3, *o4, *o5, *o6, *o7] = actual.to_le_bytes();
                        Ok(false)
                    }
                }
            }
            _ => Err(BusFault { addr }),
        }
    }

    fn time(&mut self) -> u64 {
        u64::try_from(self.clock.monotonic_elapsed().as_nanos()).unwrap_or(u64::MAX)
    }
}

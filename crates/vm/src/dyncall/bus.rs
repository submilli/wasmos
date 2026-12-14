//! The memory RV64 code runs against: the process memory, through its permission table
//! (`docs/arch.md` §8.4).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::sync::Arc;

use wasmos_kernel::clock::Clock;
use wasmos_kernel::mem::GuestMem;
use wasmos_rv64::{Bus, BusFault};

use crate::elf_image::DIRECTORY_SHIFT;
use crate::guest_mem::ProcMem;

/// [`ProcMem`] as the interpreter's [`Bus`]: a fetch needs an executable page, a load a
/// readable one and a store a writable one. No permission is cached, so every access sees the
/// protection the address space has now. The decode cache keeps instructions, not
/// permissions: it fetches a block's bytes through here each time it enters the block
/// (`docs/arch.md` §8.8).
pub(crate) struct GuestBus<'a> {
    mem: ProcMem<'a>,
    clock: &'a dyn Clock,
    /// Where AArch64 code may be fetched from, if not from every executable page: the slots
    /// of a translated process's directory that hold no module's code (`crate::elf_dyn`).
    code: Option<Arc<BTreeSet<u64>>>,
}

impl<'a> GuestBus<'a> {
    pub(crate) fn new(mem: ProcMem<'a>, clock: &'a dyn Clock) -> Self {
        Self { mem, clock, code: None }
    }

    /// The same bus, which fetches AArch64 code only from the directory slots `code`, if it
    /// is given any: an instruction anywhere else is refused, as on a page that is not
    /// executable, so the interpreter stops in front of a module's code.
    pub(crate) fn fetching_from(mut self, code: Option<Arc<BTreeSet<u64>>>) -> Self {
        self.code = code;
        self
    }

    /// The first byte of `[addr, addr + len)` that is outside the slots code is fetched from.
    fn outside(&self, addr: u64, len: usize) -> Option<u64> {
        let slots = self.code.as_ref()?;
        let last = addr.saturating_add(u64::try_from(len).unwrap_or(u64::MAX).saturating_sub(1));
        (addr >> DIRECTORY_SHIFT..=last >> DIRECTORY_SHIFT)
            .find(|slot| !slots.contains(slot))
            .map(|slot| addr.max(slot << DIRECTORY_SHIFT))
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

impl GuestBus<'_> {
    fn fetch_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), BusFault> {
        self.mem
            .fetch_into(addr, buf)
            .map_err(|_| self.refused(addr, buf.len(), |mem, byte| mem.check_exec(byte, 1).is_ok()))
    }

    fn load_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), BusFault> {
        self.mem
            .read_into(addr, buf)
            .map_err(|_| self.refused_data(addr, buf.len(), false))
    }

    fn store_bytes(&mut self, addr: u64, bytes: &[u8]) -> Result<(), BusFault> {
        self.mem
            .write_bytes(addr, bytes)
            .map_err(|_| self.refused_data(addr, bytes.len(), true))
    }

    fn nanos(&self) -> u64 {
        u64::try_from(self.clock.monotonic_elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    /// A compare-exchange of one or two bytes, as one of the aligned 32-bit word they are in:
    /// its other bytes are put back as they were found.
    fn exchange_narrow(&mut self, addr: u64, old: &mut [u8], new: &[u8]) -> Result<bool, BusFault> {
        let len = old.len();
        let refused = |bus: &Self| bus.refused_data(addr, len, true);
        let word_addr = addr & !3;
        let shift = u32::try_from(addr & 3).unwrap_or(0).saturating_mul(8);
        let wide = |bytes: &[u8]| bytes.iter().rev().fold(0_u32, |value, &byte| (value << 8) | u32::from(byte));
        let mask = if len == 1 { 0xff_u32 } else { 0xffff };
        let mut bytes = [0_u8; 4];
        self.mem.read_into(word_addr, &mut bytes).map_err(|_| refused(self))?;
        let mut found = u32::from_le_bytes(bytes);
        loop {
            let field = (found >> shift) & mask;
            // Unchanged memory still needs to be writable: exchange the word with itself.
            let same = field == wide(old);
            let wanted = if same { (found & !(mask << shift)) | (wide(new) << shift) } else { found };
            match self.mem.atomic_cmpxchg_u32(word_addr, found, wanted).map_err(|_| refused(self))? {
                Ok(_) if same => return Ok(true),
                Ok(_) => {
                    for (slot, byte) in old.iter_mut().zip(field.to_le_bytes()) {
                        *slot = byte;
                    }
                    return Ok(false);
                }
                Err(actual) => found = actual,
            }
        }
    }
}

/// The same memory for AArch64 code: what the reference executor runs for a translated
/// executable (`a64_exec`).
impl wasmos_aarch64::Bus for GuestBus<'_> {
    fn fetch(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), wasmos_aarch64::BusFault> {
        if let Some(addr) = self.outside(addr, buf.len()) {
            return Err(wasmos_aarch64::BusFault { addr });
        }
        self.fetch_bytes(addr, buf).map_err(|fault| wasmos_aarch64::BusFault { addr: fault.addr })
    }

    fn load(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), wasmos_aarch64::BusFault> {
        self.load_bytes(addr, buf).map_err(|fault| wasmos_aarch64::BusFault { addr: fault.addr })
    }

    fn store(&mut self, addr: u64, bytes: &[u8]) -> Result<(), wasmos_aarch64::BusFault> {
        self.store_bytes(addr, bytes).map_err(|fault| wasmos_aarch64::BusFault { addr: fault.addr })
    }

    fn compare_exchange(&mut self, addr: u64, old: &mut [u8], new: &[u8]) -> Result<bool, wasmos_aarch64::BusFault> {
        let narrow = old.len() == new.len() && matches!(old.len(), 1 | 2);
        let done = if narrow { self.exchange_narrow(addr, old, new) } else { Bus::compare_exchange(self, addr, old, new) };
        done.map_err(|fault| wasmos_aarch64::BusFault { addr: fault.addr })
    }

    fn time(&mut self) -> u64 {
        self.nanos()
    }
}

impl Bus for GuestBus<'_> {
    fn fetch(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), BusFault> {
        self.fetch_bytes(addr, buf)
    }

    fn load(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), BusFault> {
        self.load_bytes(addr, buf)
    }

    fn store(&mut self, addr: u64, bytes: &[u8]) -> Result<(), BusFault> {
        self.store_bytes(addr, bytes)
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
        self.nanos()
    }
}

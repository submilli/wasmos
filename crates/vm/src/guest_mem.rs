//! [`ProcMem`]: the kernel's view of one process memory, checked against its page protection
//! (`docs/arch.md` I6, §5.3, §6.2, §11.3; `docs/arch-plan.md` M3-04, M6-02).
//!
//! A process memory is a `hostmem` reservation in which only the pages the address space maps
//! are accessible. Host code that touches any other page takes a fatal host fault, so **every**
//! read, write, instruction fetch, zero check, and atomic word operation on guest memory in this
//! crate goes through this module, which delegates directly to [`Reservation`]'s permission-checked,
//! race-tolerant atomic copies and word operations. No `&[u8]` or `&mut [u8]` reference into guest
//! memory is ever formed, and the engine hands none out (`docs/arch.md` I6).
//!
//! This is also the one place where the address space reaches the host: [`ProcMem`] implements
//! [`GuestMem::protect_pages`] and [`GuestMem::discard_pages`] with the reservation's commit,
//! protect and decommit. Both drop what the RV64 decode cache holds of the range, and
//! [`GuestMem::flush_icache`] drops all of it (`docs/arch.md` §8.8).

#![forbid(unsafe_code)]

use wasmos_abi::{Errno, GuestAddr, PAGE_SIZE};
use wasmos_hostmem::{Access, PageState, Reservation};
use wasmos_kernel::mem::{GuestMem, PagePerm};
use wasmos_kernel::mm::SharedObjectRef;
use wasmos_wasm_engine::Memory;

use crate::error::KernelBug;
use crate::fault::HostTrap;
use crate::guest_mem_pages::{
    access_of, discard, errno_of, for_each_run, page_range, set_access, set_exec,
};
use crate::proc_store::{Caller, Cx, Store};
use crate::state::StoreData;

pub(crate) use crate::guest_mem_pages::committed_runs;

const NO_RESERVATION: KernelBug =
    KernelBug::Invariant("process memory is not the hostmem reservation of its Store");

/// Validates `[addr, addr + len)` against `mem_len` and refuses non-empty ranges touching page 0
/// (`wasmos_kernel::mm::NULL_PAGE_PERM`), returning `(offset, len, end)`.
fn guest_range(addr: u64, len: u64, mem_len: u64) -> Result<(usize, usize, u64), Errno> {
    let end = GuestAddr::new(addr).validate_range(len, mem_len)?;
    if len > 0 && addr < PAGE_SIZE {
        return Err(Errno::Efault);
    }
    let offset = usize::try_from(addr).map_err(|_| Errno::Efault)?;
    let len = usize::try_from(len).map_err(|_| Errno::Efault)?;
    Ok((offset, len, end))
}

/// The length of `mem` in bytes, as the engine has it.
fn byte_len(cx: &(impl Cx + ?Sized), mem: Memory) -> u64 {
    mem.size(cx.engine_store()).map_or(0, |pages| pages.saturating_mul(PAGE_SIZE))
}

/// Read-write view of one process memory for kernel code: the [`GuestMem`] of a live process.
///
/// Every copy and atomic word operation goes directly through the underlying [`Reservation`]
/// without ever forming a Rust slice or reference into guest memory (`docs/arch.md` I6, §11.3).
/// The memory does not grow while a view of it lives: only the kernel grows it, and not from
/// under a view.
pub(crate) struct ProcMem<'a> {
    store: &'a wasmos_wasm_engine::Store,
    data: &'a StoreData,
    /// The permission table that guards the bytes of the memory.
    pages: &'a Reservation,
    len: u64,
}

impl<'a> ProcMem<'a> {
    /// The memory `mem` of the process that owns the store of `cx`.
    pub(crate) fn new(cx: &'a (impl Cx + ?Sized), mem: Memory) -> Result<Self, KernelBug> {
        let data = cx.data();
        let pages = data.address_space_of(mem).ok_or(NO_RESERVATION)?;
        let len = byte_len(cx, mem);
        if usize::try_from(len).map_or(true, |len| len > pages.size()) {
            return Err(NO_RESERVATION);
        }
        Ok(Self { store: cx.engine_store(), data, pages, len })
    }

    /// [`Self::new`] for a host import, where a broken invariant is reported as a trap.
    pub(crate) fn for_caller(caller: &'a Caller<'_, '_>, mem: Memory) -> Result<Self, HostTrap> {
        Self::new(caller, mem).map_err(|bug| HostTrap::KernelBug(bug.to_string()))
    }
}

impl Cx for ProcMem<'_> {
    fn engine_store(&self) -> &wasmos_wasm_engine::Store {
        self.store
    }

    fn data(&self) -> &StoreData {
        self.data
    }
}

impl ProcMem<'_> {

    #[allow(clippy::unnecessary_wraps)]
    const fn pages(&self) -> Result<&Reservation, Errno> {
        Ok(self.pages)
    }

    /// Whether every byte of `[addr, addr + len)` is zero. The range must be readable.
    pub(crate) fn is_zero(&self, addr: u64, len: u64) -> Result<bool, Errno> {
        let (offset, len, _) = guest_range(addr, len, self.mem_len())?;
        self.pages()?.is_zero(offset, len).map_err(|e| errno_of(&e))
    }

    /// Copies instruction bytes out of pages the guest may execute, for the RV64 interpreter
    /// (`docs/abi.md` §12.3). An executable page is readable, which the table checks with the
    /// same lookup.
    pub(crate) fn fetch_into(&self, addr: u64, dst: &mut [u8]) -> Result<(), Errno> {
        let len = u64::try_from(dst.len()).map_err(|_| Errno::Efault)?;
        let _ = GuestAddr::new(addr).validate_range(len, self.mem_len())?;
        let offset = usize::try_from(addr).map_err(|_| Errno::Efault)?;
        self.pages()?
            .fetch_into(offset, dst)
            .map_err(|e| errno_of(&e))
    }

    /// Sequentially consistent little-endian atomic load of 1, 2, 4, or 8 naturally-aligned bytes.
    pub(crate) fn atomic_load(&self, addr: u64, dst: &mut [u8]) -> Result<(), Errno> {
        let len = u64::try_from(dst.len()).map_err(|_| Errno::Efault)?;
        if len == 0 || !len.is_power_of_two() || len > 8 || (addr & len.wrapping_sub(1)) != 0 {
            return Err(Errno::Einval);
        }
        let (offset, _, _) = guest_range(addr, len, self.mem_len())?;
        let pages = self.pages()?;
        match dst {
            [b] => *b = pages.atomic_load_u8(offset).map_err(|e| errno_of(&e))?,
            [b0, b1] => [*b0, *b1] = pages.atomic_load_u16(offset).map_err(|e| errno_of(&e))?.to_le_bytes(),
            [b0, b1, b2, b3] => {
                [*b0, *b1, *b2, *b3] = pages.atomic_load_u32(offset).map_err(|e| errno_of(&e))?.to_le_bytes();
            }
            [b0, b1, b2, b3, b4, b5, b6, b7] => {
                [*b0, *b1, *b2, *b3, *b4, *b5, *b6, *b7] =
                    pages.atomic_load_u64(offset).map_err(|e| errno_of(&e))?.to_le_bytes();
            }
            _ => return Err(Errno::Einval),
        }
        Ok(())
    }

    /// Sequentially consistent little-endian atomic store of 1, 2, 4, or 8 naturally-aligned bytes.
    pub(crate) fn atomic_store(&mut self, addr: u64, src: &[u8]) -> Result<(), Errno> {
        let len = u64::try_from(src.len()).map_err(|_| Errno::Efault)?;
        if len == 0 || !len.is_power_of_two() || len > 8 || (addr & len.wrapping_sub(1)) != 0 {
            return Err(Errno::Einval);
        }
        let (offset, _, _) = guest_range(addr, len, self.mem_len())?;
        let pages = self.pages()?;
        match *src {
            [b] => pages.atomic_store_u8(offset, b).map_err(|e| errno_of(&e)),
            [b0, b1] => pages.atomic_store_u16(offset, u16::from_le_bytes([b0, b1])).map_err(|e| errno_of(&e)),
            [b0, b1, b2, b3] => {
                pages.atomic_store_u32(offset, u32::from_le_bytes([b0, b1, b2, b3])).map_err(|e| errno_of(&e))
            }
            [b0, b1, b2, b3, b4, b5, b6, b7] => pages
                .atomic_store_u64(offset, u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]))
                .map_err(|e| errno_of(&e)),
            _ => Err(Errno::Einval),
        }
    }

    /// Atomic 8-byte-aligned 64-bit compare-exchange for RV64 dynamic code (`sc.d` / `amo*.d`;
    /// `docs/arch-plan.md` M6-02).
    pub(crate) fn atomic_cmpxchg_u64(
        &mut self,
        addr: u64,
        expected: u64,
        desired: u64,
    ) -> Result<Result<u64, u64>, Errno> {
        if (addr & 7) != 0 {
            return Err(Errno::Einval);
        }
        let (offset, _, _) = guest_range(addr, 8, self.mem_len())?;
        self.pages()?
            .atomic_cmpxchg_u64(offset, expected, desired)
            .map_err(|e| errno_of(&e))
    }
}

impl GuestMem for ProcMem<'_> {
    fn mem_len(&self) -> u64 {
        self.len
    }

    fn check_access(&self, addr: u64, len: u64, write: bool) -> Result<u64, Errno> {
        let (offset, len, end) = guest_range(addr, len, self.mem_len())?;
        let required = if write { Access::ReadWrite } else { Access::Read };
        self.pages()?
            .check_access(offset, len, required)
            .map_err(|_| Errno::Efault)?;
        Ok(end)
    }

    fn read_into(&self, addr: u64, dst: &mut [u8]) -> Result<(), Errno> {
        let len = u64::try_from(dst.len()).map_err(|_| Errno::Efault)?;
        let (offset, _, _) = guest_range(addr, len, self.mem_len())?;
        self.pages()?
            .read_into(offset, dst)
            .map_err(|e| errno_of(&e))
    }

    fn write_bytes(&mut self, addr: u64, src: &[u8]) -> Result<(), Errno> {
        let len = u64::try_from(src.len()).map_err(|_| Errno::Efault)?;
        let (offset, _, _) = guest_range(addr, len, self.mem_len())?;
        self.pages()?
            .write_from(offset, src)
            .map_err(|e| errno_of(&e))
    }

    fn atomic_load_u32(&self, addr: u64) -> Result<u32, Errno> {
        if (addr & 3) != 0 {
            return Err(Errno::Einval);
        }
        let (offset, _, _) = guest_range(addr, 4, self.mem_len())?;
        self.pages()?
            .atomic_load_u32(offset)
            .map_err(|e| errno_of(&e))
    }

    fn atomic_cmpxchg_u32(
        &mut self,
        addr: u64,
        expected: u32,
        desired: u32,
    ) -> Result<Result<u32, u32>, Errno> {
        if (addr & 3) != 0 {
            return Err(Errno::Einval);
        }
        let (offset, _, _) = guest_range(addr, 4, self.mem_len())?;
        self.pages()?
            .atomic_cmpxchg_u32(offset, expected, desired)
            .map_err(|e| errno_of(&e))
    }

    /// The memory cannot grow while it is borrowed: memory syscalls ask the VM for
    /// `SyscallControl::GrowMemory` and run again.
    fn grow_pages(&mut self, _delta_pages: u64) -> Result<(), Errno> {
        Err(Errno::Enomem)
    }

    fn can_grow_inline(&self) -> bool {
        false
    }

    /// Drops what the decode cache holds of the range, too (`docs/arch.md` §8.8).
    fn protect_pages(&mut self, addr: u64, len: u64, perm: PagePerm) -> Result<(), Errno> {
        self.data.code().invalidate(addr, len);
        let pages = self.pages()?;
        let (start, pages_len) = page_range(pages, addr, len, self.mem_len())?;
        let had_existing = set_access(pages, start, pages_len, access_of(perm))?;
        let want_exec = perm.exec && perm.read;
        if want_exec || had_existing {
            set_exec(pages, start, pages_len, want_exec)?;
        }
        // In a translated AArch64 process, a jump to these pages now runs what they hold
        // (`docs/arch.md` §8.16).
        if want_exec {
            crate::elf_dyn::cover(&*self, addr, len);
        }
        Ok(())
    }

    fn check_exec(&self, addr: u64, len: u64) -> Result<u64, Errno> {
        let end = GuestAddr::new(addr).validate_range(len, self.mem_len())?;
        let offset = usize::try_from(addr).map_err(|_| Errno::Efault)?;
        let len = usize::try_from(len).map_err(|_| Errno::Efault)?;
        self.pages()?
            .check_exec(offset, len)
            .map_err(|_| Errno::Efault)?;
        Ok(end)
    }

    /// Drops what the decode cache holds of the range, too (`docs/arch.md` §8.8).
    fn discard_pages(&mut self, addr: u64, len: u64) -> Result<(), Errno> {
        self.data.code().invalidate(addr, len);
        let pages = self.pages()?;
        let (start, len) = page_range(pages, addr, len, self.mem_len())?;
        discard(pages, start, len)
    }

    /// Maps `[object_offset, object_offset + len)` of `object` shared over `[addr, addr + len)`,
    /// discarding any previous pages and invalidating the RV64 decode cache (`docs/arch.md` §11.1).
    fn map_shared_pages(
        &mut self,
        addr: u64,
        len: u64,
        object: &SharedObjectRef,
        object_offset: u64,
        perm: PagePerm,
    ) -> Result<(), Errno> {
        self.data.code().invalidate(addr, len);
        let pages = self.pages()?;
        let (start, len) = page_range(pages, addr, len, self.mem_len())?;
        let obj_off = usize::try_from(object_offset).map_err(|_| Errno::Einval)?;
        let host_obj = crate::shm::host_shared_object(object)?;
        discard(pages, start, len)?;
        pages
            .map_shared(start, len, host_obj, obj_off, access_of(perm))
            .map_err(|e| errno_of(&e))?;
        set_exec(pages, start, len, perm.exec && perm.read)
    }

    /// Ensures `[addr, addr + len)` maps `object` at `object_offset` with access `perm`,
    /// reprotecting already-shared runs in place and mapping any reserved/private runs.
    fn mirror_shared_pages(
        &mut self,
        addr: u64,
        len: u64,
        object: &SharedObjectRef,
        object_offset: u64,
        perm: PagePerm,
    ) -> Result<(), Errno> {
        self.data.code().invalidate(addr, len);
        let pages = self.pages()?;
        let (start, len) = page_range(pages, addr, len, self.mem_len())?;
        let obj_off = usize::try_from(object_offset).map_err(|_| Errno::Einval)?;
        let host_obj = crate::shm::host_shared_object(object)?;
        let access = access_of(perm);
        for_each_run(pages, start, len, |offset, run, state| {
            let res = match state {
                PageState::Shared(cur) if cur == access => Ok(()),
                PageState::Shared(_) => pages.protect(offset, run, access),
                PageState::Reserved => {
                    let rel = offset.saturating_sub(start);
                    pages.map_shared(offset, run, host_obj, obj_off.saturating_add(rel), access)
                }
                PageState::Committed(_) => {
                    let rel = offset.saturating_sub(start);
                    pages.decommit(offset, run).and_then(|()| {
                        pages.map_shared(
                            offset,
                            run,
                            host_obj,
                            obj_off.saturating_add(rel),
                            access,
                        )
                    })
                }
            };
            res.map_err(|e| errno_of(&e))
        })?;
        set_exec(pages, start, len, perm.exec && perm.read)
    }

    fn flush_icache(&mut self, start: u64, end: u64) {
        self.data.code().flush(start, end);
    }
}

/// Read-only view of one process memory, for code that holds its `Store` shared: the parent of
/// a `fork`, and the writeback of a process that has ended. Never hands out a slice or reference
/// into guest memory (`docs/arch.md` I6, §11.3).
pub(crate) struct GuestView<'a> {
    len: u64,
    pages: &'a Reservation,
}

impl<'a> GuestView<'a> {
    /// The memory `mem` of the process that owns `store`, or `None` if it has no reservation.
    pub(crate) fn new(store: &'a Store, mem: Memory) -> Option<Self> {
        let pages = store.data().address_space_of(mem)?;
        let len = byte_len(store, mem);
        usize::try_from(len).is_ok_and(|len| len <= pages.size()).then_some(Self { len, pages })
    }

    /// Bytes of guest linear memory in bounds for compiled code.
    #[must_use]
    pub(crate) const fn len(&self) -> u64 {
        self.len
    }

    /// The reservation behind the memory.
    #[must_use]
    pub(crate) const fn pages(&self) -> &'a Reservation {
        self.pages
    }

    /// Checks that every byte of `[addr, addr + len)` is readable.
    pub(crate) fn check_read(&self, addr: u64, len: u64) -> Result<(), Errno> {
        let (offset, len, _) = guest_range(addr, len, self.len())?;
        self.pages
            .check_access(offset, len, Access::Read)
            .map_err(|e| errno_of(&e))
    }

    /// Copies `[addr, addr + dst.len())` into `dst` without forming a slice into guest memory.
    pub(crate) fn read_into(&self, addr: u64, dst: &mut [u8]) -> Result<(), Errno> {
        let len = u64::try_from(dst.len()).map_err(|_| Errno::Efault)?;
        let (offset, _, _) = guest_range(addr, len, self.len())?;
        self.pages
            .read_into(offset, dst)
            .map_err(|e| errno_of(&e))
    }

    /// Whether every byte of `[addr, addr + len)` is zero.
    pub(crate) fn is_zero(&self, addr: u64, len: u64) -> Result<bool, Errno> {
        let (offset, len, _) = guest_range(addr, len, self.len())?;
        self.pages.is_zero(offset, len).map_err(|e| errno_of(&e))
    }

    /// Runs `f` with `[addr, addr + len)` readable, whatever access the pages have, and puts
    /// their access back afterwards. The range is page aligned and committed. Nothing of the
    /// process runs meanwhile: the caller holds its `Store`.
    pub(crate) fn with_readable<R>(
        &self,
        addr: u64,
        len: u64,
        access: Access,
        f: impl FnOnce(&Self) -> R,
    ) -> Result<R, Errno> {
        if access != Access::None {
            return Ok(f(self));
        }
        let (start, len) = page_range(self.pages, addr, len, self.len())?;
        let _ = set_access(self.pages, start, len, Access::Read)?;
        let out = f(self);
        let _ = set_access(self.pages, start, len, Access::None)?;
        Ok(out)
    }
}

/// Lock-free permission-checked write of `src` to `addr` in `data`'s address space, without
/// looking up `Memory` in `OsVmHandles`. Rejects page 0, range overflow, and any page lacking
/// [`Access::ReadWrite`] with [`Errno::Efault`].
pub(crate) fn write_store_bytes(data: &StoreData, addr: u64, src: &[u8]) -> Result<(), Errno> {
    let pages = data.address_space().ok_or(Errno::Efault)?;
    let len = u64::try_from(src.len()).map_err(|_| Errno::Efault)?;
    let mem_len = u64::try_from(pages.size()).unwrap_or(0);
    let (offset, _, _) = guest_range(addr, len, mem_len)?;
    pages.write_from(offset, src).map_err(|e| errno_of(&e))
}

#[cfg(test)]
#[path = "guest_mem_tests.rs"]
mod tests;

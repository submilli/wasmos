//! [`ProcMem`]: the kernel's view of one process memory, checked against its page protection
//! (`docs/arch.md` I6, §5.3, §6.2, §11.3; `docs/arch-plan.md` M3-04, M6-02).
//!
//! A process memory is a `hostmem` reservation in which only the pages the address space maps
//! are accessible. Host code that touches any other page takes a fatal host fault, so **every**
//! read, write, instruction fetch, zero check, and atomic word operation on guest memory in this
//! crate goes through this module, which delegates directly to [`Reservation`]'s permission-checked,
//! race-tolerant atomic copies and word operations. No `&[u8]` or `&mut [u8]` reference into guest
//! memory is ever formed, and Wasmtime's slice accessors are never used (`docs/arch.md` I6).
//!
//! This is also the one place where the address space reaches the host: [`ProcMem`] implements
//! [`GuestMem::protect_pages`] and [`GuestMem::discard_pages`] with the reservation's commit,
//! protect and decommit. Both drop what the RV64 decode cache holds of the range, and
//! [`GuestMem::flush_icache`] drops all of it (`docs/arch.md` §8.8).

#![forbid(unsafe_code)]

use wasmos_abi::{Errno, GuestAddr, PAGE_SIZE};
use wasmos_hostmem::{Access, HostMemError, PageState, Reservation};
use wasmos_kernel::mem::{GuestMem, PagePerm};
use wasmos_kernel::mm::SharedObjectRef;
use wasmtime::{AsContext, Caller, Memory, Store, StoreContextMut};

use crate::error::KernelBug;
use crate::fault::HostTrap;
use crate::state::StoreData;

const NO_RESERVATION: KernelBug =
    KernelBug::Invariant("process memory is not the hostmem reservation of its Store");

fn access_of(perm: PagePerm) -> Access {
    match (perm.read, perm.write) {
        (_, true) => Access::ReadWrite,
        (true, false) => Access::Read,
        (false, false) => Access::None,
    }
}

/// A host refusal (out of memory, or out of host mappings) is `ENOMEM`, a misaligned atomic word
/// address is `EINVAL`, and anything else is `EFAULT`.
fn errno_of(err: &HostMemError) -> Errno {
    match err {
        HostMemError::Host { source, .. }
            if source.kind() == std::io::ErrorKind::Unsupported =>
        {
            Errno::Enosys
        }
        HostMemError::Host { .. } => Errno::Enomem,
        HostMemError::MisalignedAtomic { .. } => Errno::Einval,
        _ => Errno::Efault,
    }
}

/// Calls `f(offset, len, state)` for each maximal run of pages of `[start, start + len)` that
/// share one state. `start` and `len` are multiples of the reservation's page size.
fn for_each_run(
    pages: &Reservation,
    start: usize,
    len: usize,
    mut f: impl FnMut(usize, usize, PageState) -> Result<(), Errno>,
) -> Result<(), Errno> {
    let page = pages.page_size();
    let end = start.checked_add(len).ok_or(Errno::Efault)?;
    let mut run_start = start;
    let mut run_state: Option<PageState> = None;
    let mut cur = start;
    while cur < end {
        let state = pages.page_state(cur).map_err(|e| errno_of(&e))?;
        match run_state {
            Some(prev) if prev == state => {}
            Some(prev) => {
                f(run_start, cur.saturating_sub(run_start), prev)?;
                run_start = cur;
                run_state = Some(state);
            }
            None => run_state = Some(state),
        }
        cur = cur.saturating_add(page);
    }
    match run_state {
        Some(state) => f(run_start, end.saturating_sub(run_start), state),
        None => Ok(()),
    }
}

/// Gives every page of the range `access`, keeping what committed pages hold. A page that holds
/// nothing is committed (zero-filled) if it gets access and left alone if it gets none.
fn set_access(pages: &Reservation, start: usize, len: usize, access: Access) -> Result<(), Errno> {
    let eff_len = if access == Access::None {
        let hw = pages.committed_high_water();
        let end = start.checked_add(len).ok_or(Errno::Efault)?.min(hw);
        if end <= start {
            return Ok(());
        }
        end.saturating_sub(start)
    } else {
        len
    };
    for_each_run(pages, start, eff_len, |offset, run, state| {
        let res = match state {
            PageState::Reserved if access == Access::None => Ok(()),
            PageState::Reserved => pages.commit(offset, run, access),
            PageState::Committed(current) | PageState::Shared(current) if current == access => {
                Ok(())
            }
            PageState::Committed(_) | PageState::Shared(_) => pages.protect(offset, run, access),
        };
        res.map_err(|e| errno_of(&e))
    })
}

/// Records whether the guest may execute the pages of the range. Only committed readable pages
/// can be executable, and [`set_access`] has just made them so when `exec` is set. A range that
/// holds nothing needs no clearing.
fn set_exec(pages: &Reservation, start: usize, len: usize, exec: bool) -> Result<(), Errno> {
    let len = if exec {
        len
    } else {
        let end = start.checked_add(len).ok_or(Errno::Efault)?;
        end.min(pages.committed_high_water()).saturating_sub(start)
    };
    if len == 0 {
        return Ok(());
    }
    pages.set_exec(start, len, exec).map_err(|e| errno_of(&e))
}

/// Returns every committed page of the range to the host. A range that holds nothing costs no
/// host call.
fn discard(pages: &Reservation, start: usize, len: usize) -> Result<(), Errno> {
    let hw = pages.committed_high_water();
    let end = start.checked_add(len).ok_or(Errno::Efault)?.min(hw);
    if end <= start {
        return Ok(());
    }
    let eff_len = end.saturating_sub(start);
    let mut first: Option<usize> = None;
    let mut last_end = start;
    for_each_run(pages, start, eff_len, |offset, run, state| {
        if matches!(state, PageState::Committed(_) | PageState::Shared(_)) {
            first.get_or_insert(offset);
            last_end = offset.saturating_add(run);
        }
        Ok(())
    })?;
    let Some(first) = first else {
        return Ok(());
    };
    pages
        .decommit(first, last_end.saturating_sub(first))
        .map_err(|e| errno_of(&e))
}

/// The committed runs of `[start, end)` as `(address, length, access)`, lowest first. This is
/// what a process memory holds: everything else reads as zeros and need not be copied.
pub(crate) fn committed_runs(pages: &Reservation, start: u64, end: u64) -> Vec<(u64, u64, Access)> {
    let (Ok(s), Ok(e)) = (usize::try_from(start), usize::try_from(end)) else {
        return Vec::new();
    };
    let e = e.min(pages.committed_high_water());
    if e <= s {
        return Vec::new();
    }
    let mut runs = Vec::new();
    let _ = for_each_run(pages, s, e.saturating_sub(s), |offset, run, state| {
        if let PageState::Committed(access) = state {
            if let (Ok(addr), Ok(len)) = (u64::try_from(offset), u64::try_from(run)) {
                runs.push((addr, len, access));
            }
        }
        Ok(())
    });
    runs
}

/// A page-aligned guest range as reservation offsets, or `EINVAL` / `EFAULT`.
fn page_range(pages: &Reservation, addr: u64, len: u64, mem_len: u64) -> Result<(usize, usize), Errno> {
    let mask = u64::try_from(pages.page_size())
        .map_err(|_| Errno::Efault)?
        .saturating_sub(1);
    if (addr & mask) != 0 || (len & mask) != 0 {
        return Err(Errno::Einval);
    }
    let _ = GuestAddr::new(addr).validate_range(len, mem_len)?;
    let start = usize::try_from(addr).map_err(|_| Errno::Efault)?;
    let len = usize::try_from(len).map_err(|_| Errno::Efault)?;
    Ok((start, len))
}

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

/// Whether `mem` in `store` is backed by `pages`: the permission table that is asked must be the
/// one that guards the bytes, checked by raw base address and size without forming a slice.
fn guards(pages: &Reservation, store: impl AsContext, mem: Memory) -> bool {
    let store = store.as_context();
    mem.data_ptr(&store).addr() == pages.base_addr() && mem.data_size(&store) <= pages.size()
}

/// Read-write view of one process memory for kernel code: the [`GuestMem`] of a live process.
///
/// Every copy and atomic word operation goes directly through the underlying [`Reservation`]
/// without ever forming a Rust slice or reference into guest memory (`docs/arch.md` I6, §11.3).
pub(crate) struct ProcMem<'a> {
    store: StoreContextMut<'a, StoreData>,
    mem: Memory,
}

impl<'a> ProcMem<'a> {
    /// The memory `mem` of the process that owns `store`.
    pub(crate) fn new(
        store: impl Into<StoreContextMut<'a, StoreData>>,
        mem: Memory,
    ) -> Result<Self, KernelBug> {
        let store = store.into();
        let pages = store.data().address_space().ok_or(NO_RESERVATION)?;
        if !guards(pages, &store, mem) {
            return Err(NO_RESERVATION);
        }
        Ok(Self { store, mem })
    }

    /// [`Self::new`] for a host import, where a broken invariant is reported as a trap.
    pub(crate) fn for_caller(
        caller: &'a mut Caller<'_, StoreData>,
        mem: Memory,
    ) -> Result<Self, HostTrap> {
        Self::new(caller, mem).map_err(|bug| HostTrap::KernelBug(bug.to_string()))
    }

    fn pages(&self) -> Result<&Reservation, Errno> {
        self.store.data().address_space().ok_or(Errno::Efault)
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
        u64::try_from(self.mem.data_size(&self.store)).unwrap_or(0)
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
        self.store.data_mut().code_mut().invalidate(addr, len);
        let pages = self.pages()?;
        let (start, pages_len) = page_range(pages, addr, len, self.mem_len())?;
        set_access(pages, start, pages_len, access_of(perm))?;
        set_exec(pages, start, pages_len, perm.exec && perm.read)?;
        // In a translated AArch64 process, a jump to these pages now runs what they hold
        // (`docs/arch.md` §8.16).
        if perm.exec && perm.read {
            crate::elf_dyn::cover(&mut self.store, addr, len);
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
        self.store.data_mut().code_mut().invalidate(addr, len);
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
        self.store.data_mut().code_mut().invalidate(addr, len);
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
        self.store.data_mut().code_mut().invalidate(addr, len);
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
        self.store.data_mut().code_mut().flush(start, end);
    }
}

/// Read-only view of one process memory, for code that holds its `Store` shared: the parent of
/// a `fork`, and the writeback of a process that has ended. Never hands out a slice or reference
/// into guest memory (`docs/arch.md` I6, §11.3).
pub(crate) struct GuestView<'a> {
    store: &'a Store<StoreData>,
    mem: Memory,
    pages: &'a Reservation,
}

impl<'a> GuestView<'a> {
    /// The memory `mem` of the process that owns `store`, or `None` if it has no reservation.
    pub(crate) fn new(store: &'a Store<StoreData>, mem: Memory) -> Option<Self> {
        let pages = store.data().address_space()?;
        guards(pages, store, mem).then_some(Self { store, mem, pages })
    }

    /// Bytes of guest linear memory in bounds for compiled code.
    #[must_use]
    pub(crate) fn len(&self) -> u64 {
        u64::try_from(self.mem.data_size(self.store)).unwrap_or(0)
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
        set_access(self.pages, start, len, Access::Read)?;
        let out = f(self);
        set_access(self.pages, start, len, Access::None)?;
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

//! [`ProcMem`]: the kernel's view of one process memory, checked against its page protection
//! (`docs/arch.md` §5.3, §6.2; `docs/arch-plan.md` M3-04).
//!
//! A process memory is a `hostmem` reservation in which only the pages the address space maps
//! are accessible. Host code that touches any other page takes a fatal host fault, so **every**
//! read and write of guest memory in this crate goes through this module, which asks the
//! reservation's permission table first. An address the table does not grant is `EFAULT`.
//!
//! This is also the one place where the address space reaches the host: [`ProcMem`] implements
//! [`GuestMem::protect_pages`] and [`GuestMem::discard_pages`] with the reservation's commit,
//! protect and decommit. Both drop what the RV64 decode cache holds of the range, and
//! [`GuestMem::flush_icache`] drops all of it (`docs/arch.md` §8.8).
//!
//! The bytes themselves are still copied through the engine's slice over the memory. The slice
//! spans pages that cannot be touched; it is taken for one copy at a time and only ever indexed
//! after the table has granted the range. `crates/vm/tests/architecture_guards_hostmem.rs` keeps
//! the engine's accessors out of every other file. Copies that tolerate a concurrent writer,
//! which shared memory needs, replace the slice in `docs/arch-plan.md` M6-02.

#![forbid(unsafe_code)]

use wasmos_abi::{Errno, GuestAddr, PAGE_SIZE};
use wasmos_hostmem::{Access, HostMemError, PageState, Reservation};
use wasmos_kernel::mem::{GuestMem, PagePerm};
use wasmtime::{Caller, Memory, Store, StoreContextMut};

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

/// A host refusal (out of memory, or out of host mappings) is `ENOMEM`; anything else is a
/// range the reservation does not contain.
fn errno_of(err: &HostMemError) -> Errno {
    match err {
        HostMemError::Host { .. } => Errno::Enomem,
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

/// Whether `data`, the engine's slice over a memory, is the data range of `pages`. The table
/// that is asked must be the one that guards the bytes.
fn guards(pages: &Reservation, data: &[u8]) -> bool {
    data.as_ptr().addr() == pages.base_addr() && data.len() <= pages.size()
}

/// Read-write view of one process memory for kernel code: the [`GuestMem`] of a live process.
///
/// It holds the `Store`, not a slice: each copy borrows the memory for just that copy, after
/// the table has granted the range, so no slice outlives a change of protection.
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
        if !guards(pages, mem.data(&store)) {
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
        let len = usize::try_from(len).map_err(|_| Errno::Efault)?;
        let (start, end) = self.checked_range(addr, len, false)?;
        let bytes = self.mem.data(&self.store).get(start..end).ok_or(Errno::Efault)?;
        Ok(bytes.iter().all(|&b| b == 0))
    }

    /// Copies instruction bytes out of pages the guest may execute, for the RV64 interpreter
    /// (`docs/abi.md` §12.3). An executable page is readable, which the table checks with the
    /// same lookup.
    pub(crate) fn fetch_into(&self, addr: u64, dst: &mut [u8]) -> Result<(), Errno> {
        let len = u64::try_from(dst.len()).map_err(|_| Errno::Efault)?;
        let end = self.check_exec(addr, len)?;
        let start = usize::try_from(addr).map_err(|_| Errno::Efault)?;
        let end = usize::try_from(end).map_err(|_| Errno::Efault)?;
        let src = self.mem.data(&self.store).get(start..end).ok_or(Errno::Efault)?;
        dst.copy_from_slice(src);
        Ok(())
    }

    fn checked_range(&self, addr: u64, len: usize, write: bool) -> Result<(usize, usize), Errno> {
        let len_u64 = u64::try_from(len).map_err(|_| Errno::Efault)?;
        let end = self.check_access(addr, len_u64, write)?;
        let start = usize::try_from(addr).map_err(|_| Errno::Efault)?;
        let end = usize::try_from(end).map_err(|_| Errno::Efault)?;
        Ok((start, end))
    }
}

impl GuestMem for ProcMem<'_> {
    fn mem_len(&self) -> u64 {
        u64::try_from(self.mem.data_size(&self.store)).unwrap_or(0)
    }

    fn check_access(&self, addr: u64, len: u64, write: bool) -> Result<u64, Errno> {
        let end = GuestAddr::new(addr).validate_range(len, self.mem_len())?;
        // Page 0 is never mapped (`wasmos_kernel::mm::NULL_PAGE_PERM`): the kernel never
        // follows a null pointer.
        if len > 0 && addr < PAGE_SIZE {
            return Err(Errno::Efault);
        }
        let offset = usize::try_from(addr).map_err(|_| Errno::Efault)?;
        let len = usize::try_from(len).map_err(|_| Errno::Efault)?;
        let required = if write { Access::ReadWrite } else { Access::Read };
        self.pages()?
            .check_access(offset, len, required)
            .map_err(|_| Errno::Efault)?;
        Ok(end)
    }

    fn read_into(&self, addr: u64, dst: &mut [u8]) -> Result<(), Errno> {
        let (start, end) = self.checked_range(addr, dst.len(), false)?;
        let src = self.mem.data(&self.store).get(start..end).ok_or(Errno::Efault)?;
        dst.copy_from_slice(src);
        Ok(())
    }

    fn write_bytes(&mut self, addr: u64, src: &[u8]) -> Result<(), Errno> {
        let (start, end) = self.checked_range(addr, src.len(), true)?;
        let dst = self
            .mem
            .data_mut(&mut self.store)
            .get_mut(start..end)
            .ok_or(Errno::Efault)?;
        dst.copy_from_slice(src);
        Ok(())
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
        self.store.data_mut().decode_cache_mut().invalidate(addr, len);
        let pages = self.pages()?;
        let (start, len) = page_range(pages, addr, len, self.mem_len())?;
        set_access(pages, start, len, access_of(perm))?;
        set_exec(pages, start, len, perm.exec && perm.read)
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
        self.store.data_mut().decode_cache_mut().invalidate(addr, len);
        let pages = self.pages()?;
        let (start, len) = page_range(pages, addr, len, self.mem_len())?;
        discard(pages, start, len)
    }

    fn flush_icache(&mut self) {
        self.store.data_mut().decode_cache_mut().clear();
    }
}

/// Read-only view of one process memory, for code that holds its `Store` shared: the parent of
/// a `fork`, and the writeback of a process that has ended.
pub(crate) struct GuestView<'a> {
    store: &'a Store<StoreData>,
    mem: Memory,
    pages: &'a Reservation,
}

impl<'a> GuestView<'a> {
    /// The memory `mem` of the process that owns `store`, or `None` if it has no reservation.
    pub(crate) fn new(store: &'a Store<StoreData>, mem: Memory) -> Option<Self> {
        let pages = store.data().address_space()?;
        guards(pages, mem.data(store)).then_some(Self { store, mem, pages })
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

    /// The bytes of `[start, end)`, or `None` if any of them is on a page that cannot be read.
    /// The slice is good until the next change of the pages' protection.
    #[must_use]
    pub(crate) fn bytes(&self, start: usize, end: usize) -> Option<&'a [u8]> {
        let len = end.checked_sub(start)?;
        self.pages.check_access(start, len, Access::Read).ok()?;
        self.mem.data(self.store).get(start..end)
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

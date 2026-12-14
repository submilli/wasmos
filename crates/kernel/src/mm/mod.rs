//! Per-process virtual address spaces modeled as a tree of 64 KiB page-aligned VMAs
//! (`docs/arch.md` §6; `docs/abi.md` §3; `docs/arch-plan.md` M3-01).
//!
//! Supports both [`AddressSpaceMode::Flat`] (bring-up mode over contiguous linear memory) and
//! [`AddressSpaceMode::Sparse`] (target sparse `TASK_SIZE` mode with `mmap` at or above
//! `max(DYN_BASE, brk)`).

#![forbid(unsafe_code)]

mod accounting;
mod code_arch;
mod flush;
mod fork;
mod mirror;
mod mremap_madvise;
mod ops;
mod shm;
mod small;
mod tree;
mod types;

#[cfg(test)]
mod proptest;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use wasmos_abi::{DEFAULT_TASK_SIZE, DYN_BASE, Errno, PAGE_SIZE};

pub use self::accounting::{MmChargeError, MmReservation};
pub use self::code_arch::CodeArch;
use self::accounting::MmAccounting;
use crate::mem::PagePerm;

pub use self::flush::{
    BindMmapChunkFlush, BindMmapSpan, BindMmapTeardownPlan, extract_munmap_bind_flushes,
    flush_shared_mmaps_range_mem, next_msync_bind_chunk, pop_munmap_bind_chunk,
    take_bind_shared_mmap_teardown,
};
pub use self::fork::{ForkCopyVma, ForkMmSnapshot, ForkSharedObjectVma, ForkZeroVma};
pub use self::mirror::NULL_PAGE_PERM;
pub use self::small::{SMALL_PAGE_SIZE, SmallPages, small_pages_in};
pub use self::shm::{
    InMemorySharedBacking, InMemorySharedProvider, SharedMemObject, SharedMemProvider,
    SharedObjectBacking, SharedObjectError, SharedObjectRef, SharedObjectTable, WeakSharedObjectRef,
};
pub use self::types::{
    AddressSpaceMode, BrkPlan, InitialRegion, KernelVmaKind, MadvisePlan, MmapBackingReq,
    MmapPlan, MmapRequest, MprotectPlan, MremapPlan, MremapRequest, MunmapResult, PAGE_MASK,
    SharedWritebackSpan, Vma, VmaAdvice, VmaBacking, VmaFlags, VmaProt, VmaSharing,
    bytes_to_pages_checked, is_page_aligned, page_align_down, page_align_up,
};

/// Per-process virtual address space owned by the kernel (`docs/arch.md` §6.1, §6.2).
///
/// Stores mapped 64 KiB-aligned [`Vma`]s in a sorted, strictly non-overlapping, maximally coalesced
/// `BTreeMap` keyed by `Vma::start`, plus transient `unmapping` reservations held while off-lock
/// bind-mount `MAP_SHARED` `munmap` writebacks drain.
#[derive(Debug)]
pub struct AddressSpace {
    pub(crate) mode: AddressSpaceMode,
    pub(crate) task_size: u64,
    pub(crate) brk_start: u64,
    pub(crate) brk_end: u64,
    pub(crate) vmas: BTreeMap<u64, Vma>,
    pub(crate) unmapping: BTreeMap<u64, u64>,
    pub(crate) accounting: Option<MmAccounting>,
    /// High-water mark of committed private bytes observed for this address space (`ru_maxrss`).
    pub(crate) peak_committed_bytes: u64,
    /// Access to the null page: [`NULL_PAGE_PERM`], or none at all (see
    /// [`Self::forbid_null_page_reads`]). Never writable.
    pub(crate) null_page: PagePerm,
    /// Set for a process with 4 KiB pages (`small`).
    pub(crate) small: Option<SmallPages>,
    /// The instruction set of the code the process writes into executable memory
    /// ([`Self::code_arch`]).
    pub(crate) code_arch: CodeArch,
}

impl Default for AddressSpace {
    fn default() -> Self {
        Self::new(AddressSpaceMode::Flat, PAGE_SIZE, DEFAULT_TASK_SIZE)
    }
}

impl AddressSpace {
    /// Creates an address space with `[PAGE_SIZE, brk_start)` mapped as `KernelVmaKind::Image`
    /// (`VmaProt::RW`) and page 0 (`[0, PAGE_SIZE)`) permanently unmapped.
    #[must_use]
    pub fn new(mode: AddressSpaceMode, brk_start: u64, task_size: u64) -> Self {
        let clamped_task = page_align_down(task_size).max(PAGE_SIZE.saturating_mul(2));
        let aligned_brk = page_align_up(brk_start)
            .unwrap_or(clamped_task)
            .clamp(PAGE_SIZE, clamped_task);
        let mut vmas = BTreeMap::new();
        if aligned_brk > PAGE_SIZE {
            vmas.insert(
                PAGE_SIZE,
                Vma {
                    start: PAGE_SIZE,
                    len: aligned_brk.saturating_sub(PAGE_SIZE),
                    prot: VmaProt::RW,
                    committed: true,
                    sharing: VmaSharing::Private,
                    flags: VmaFlags::default(),
                    backing: VmaBacking::Kernel(KernelVmaKind::Image),
                },
            );
        }
        let initial_committed = aligned_brk.saturating_sub(PAGE_SIZE);
        Self {
            mode,
            task_size: clamped_task,
            brk_start: aligned_brk,
            brk_end: aligned_brk,
            vmas,
            unmapping: BTreeMap::new(),
            accounting: None,
            peak_committed_bytes: initial_committed,
            null_page: NULL_PAGE_PERM,
            small: None,
            code_arch: CodeArch::default(),
        }
    }

    /// Creates a flat-mode address space (`docs/arch.md` §6.2) with `[PAGE_SIZE, brk_start)` mapped.
    #[must_use]
    pub fn new_flat(brk_start: u64, task_size: u64) -> Self {
        Self::new(AddressSpaceMode::Flat, brk_start, task_size)
    }

    /// Creates a sparse-mode address space (`docs/arch.md` §6.1) with `[PAGE_SIZE, brk_start)` mapped.
    #[must_use]
    pub fn new_sparse(brk_start: u64, task_size: u64) -> Self {
        Self::new(AddressSpaceMode::Sparse, brk_start, task_size)
    }

    /// Builds an address space populated with explicit initial image/aux/kernel-block regions.
    #[must_use]
    pub fn from_initial_regions(
        mode: AddressSpaceMode,
        regions: &[InitialRegion],
        brk_start: u64,
        task_size: u64,
    ) -> Self {
        let clamped_task = page_align_down(task_size).max(PAGE_SIZE.saturating_mul(2));
        let aligned_brk = page_align_up(brk_start)
            .unwrap_or(clamped_task)
            .clamp(PAGE_SIZE, clamped_task);
        let mut mm = Self {
            mode,
            task_size: clamped_task,
            brk_start: aligned_brk,
            brk_end: aligned_brk,
            vmas: BTreeMap::new(),
            unmapping: BTreeMap::new(),
            accounting: None,
            peak_committed_bytes: 0,
            null_page: NULL_PAGE_PERM,
            small: None,
            code_arch: CodeArch::default(),
        };
        for r in regions {
            if r.len == 0
                || r.start < PAGE_SIZE
                || !is_page_aligned(r.start)
                || !is_page_aligned(r.len)
            {
                continue;
            }
            let Some(end) = r.start.checked_add(r.len) else {
                continue;
            };
            if end > clamped_task {
                continue;
            }
            mm.insert_and_coalesce(Vma {
                start: r.start,
                len: r.len,
                prot: r.prot,
                committed: r.prot.is_committed(),
                sharing: VmaSharing::Private,
                flags: VmaFlags::default(),
                backing: VmaBacking::Kernel(r.kind),
            });
        }
        mm
    }

    #[must_use]
    pub const fn mode(&self) -> AddressSpaceMode {
        self.mode
    }

    #[must_use]
    pub const fn task_size(&self) -> u64 {
        self.task_size
    }

    #[must_use]
    pub const fn brk_start(&self) -> u64 {
        self.brk_start
    }

    #[must_use]
    pub const fn brk_end(&self) -> u64 {
        self.brk_end
    }

    /// Lowest address eligible for non-fixed `mmap` placement (`docs/arch.md` §6.1, §6.2).
    ///
    /// - In [`AddressSpaceMode::Sparse`]: `max(DYN_BASE, page_align_up(brk_end))`.
    /// - In [`AddressSpaceMode::Flat`]: `page_align_up(brk_end)`.
    #[must_use]
    pub fn mmap_floor(&self) -> u64 {
        let brk_page_end = page_align_up(self.brk_end).unwrap_or(self.task_size);
        match self.mode {
            AddressSpaceMode::Flat => brk_page_end.max(PAGE_SIZE),
            AddressSpaceMode::Sparse => brk_page_end.max(DYN_BASE),
        }
    }

    #[must_use]
    pub fn vma_count(&self) -> usize {
        self.vmas.len()
    }

    pub fn iter_vmas(&self) -> impl Iterator<Item = &Vma> {
        self.vmas.values()
    }

    /// Returns the VMA containing `addr`, if any.
    #[must_use]
    pub fn vma_at(&self, addr: u64) -> Option<&Vma> {
        let (_, vma) = self.vmas.range(..=addr).next_back()?;
        (addr < vma.end()).then_some(vma)
    }

    /// Returns `true` iff every byte in `[start, start + len)` is covered by mapped VMAs.
    #[must_use]
    pub fn is_range_mapped(&self, start: u64, len: u64) -> bool {
        if len == 0 {
            return true;
        }
        let Some(end) = start.checked_add(len) else {
            return false;
        };
        if start < PAGE_SIZE || end > self.task_size {
            return false;
        }
        let mut cur = start;
        while cur < end {
            let Some(vma) = self.vma_at(cur) else {
                return false;
            };
            cur = vma.end().min(end);
        }
        true
    }

    /// Checks whether `[addr, addr + len)` is mapped with `need_write` / `need_exec` permissions.
    pub fn check_access(
        &self,
        addr: u64,
        len: u64,
        need_write: bool,
        need_exec: bool,
    ) -> Result<u64, Errno> {
        if len == 0 {
            return if addr <= self.task_size {
                Ok(addr)
            } else {
                Err(Errno::Efault)
            };
        }
        let end = addr.checked_add(len).ok_or(Errno::Efault)?;
        if addr < PAGE_SIZE || end > self.task_size {
            return Err(Errno::Efault);
        }
        let mut cur = addr;
        while cur < end {
            let vma = self.vma_at(cur).ok_or(Errno::Efault)?;
            if need_write {
                if !vma.prot.contains_write() {
                    return Err(Errno::Efault);
                }
            } else if need_exec {
                if !vma.prot.contains_exec() {
                    return Err(Errno::Efault);
                }
            } else if !vma.prot.contains_read() {
                return Err(Errno::Efault);
            }
            cur = vma.end().min(end);
        }
        Ok(end)
    }

    /// Total mapped virtual bytes across all VMAs (including `PROT_NONE` reservations).
    #[must_use]
    pub fn mapped_bytes(&self) -> u64 {
        self.vmas.values().fold(0_u64, |acc, v| acc.saturating_add(v.len))
    }

    /// Total committed private bytes across all VMAs holding per-process host pages (arch §6.3,
    /// §11.4): includes any private-backed VMA that has or previously had access until unmapped or
    /// dropped via `MADV_DONTNEED`, and excludes [`VmaBacking::SharedObject`] VMAs (charged once
    /// to the shared object).
    #[must_use]
    pub fn committed_bytes(&self) -> u64 {
        self.vmas
            .values()
            .filter(|v| v.committed && v.has_private_pages())
            .fold(0_u64, |acc, v| acc.saturating_add(v.len))
    }

    /// Peak committed private bytes observed across this address space's lifetime (`ru_maxrss`).
    #[must_use]
    pub fn peak_committed_bytes(&self) -> u64 {
        self.peak_committed_bytes.max(self.committed_bytes())
    }

    pub(crate) fn update_peak_committed(&mut self) {
        let cur = self.committed_bytes();
        if cur > self.peak_committed_bytes {
            self.peak_committed_bytes = cur;
        }
    }

    /// Highest end address across all mapped VMAs (or `brk_start` if empty).
    #[must_use]
    pub fn highest_mapped_end(&self) -> u64 {
        self.vmas
            .values()
            .next_back()
            .map_or(self.brk_start, Vma::end)
    }

    /// Returns `true` if any `MAP_SHARED` writable file-backed VMA is currently mapped.
    #[must_use]
    pub fn has_shared_file_mmaps(&self) -> bool {
        self.vmas.values().any(Vma::is_shared_dirty_file)
    }

    /// Returns the active transient `unmapping` reservations (used during async bind `munmap`).
    #[must_use]
    pub const fn unmapping_ranges(&self) -> &BTreeMap<u64, u64> {
        &self.unmapping
    }

    /// Resolves a 4-byte-aligned guest address `addr` into a [`crate::sync::FutexKey`]
    /// (`docs/arch.md` §9.4; `docs/arch-plan.md` M6-07).
    ///
    /// - When `is_private` is `true` (`FUTEX_PRIVATE_FLAG`), always returns
    ///   `FutexKey::Private { mem_id, addr }` — even inside a `MAP_SHARED` VMA.
    /// - When `is_private` is `false` and `addr` lies in a readable `MAP_SHARED`
    ///   [`VmaBacking::SharedObject`] VMA, returns `FutexKey::Shared { object_id, offset }`,
    ///   where `offset = vma_offset + (addr - vma.start)`.
    /// - When `is_private` is `false` and `addr` lies in a `PROT_NONE` `SharedObject` VMA,
    ///   returns `Err(Errno::Efault)`.
    /// - Otherwise, returns `FutexKey::Private { mem_id, addr }`.
    pub fn resolve_futex_key(
        &self,
        mem_id: u64,
        addr: u64,
        is_private: bool,
    ) -> Result<crate::sync::FutexKey, Errno> {
        if is_private {
            return Ok(crate::sync::FutexKey::private(mem_id, addr));
        }
        if let Some(vma) = self.vma_at(addr) {
            if vma.sharing == VmaSharing::Shared {
                if let VmaBacking::SharedObject { object, offset, .. } = &vma.backing {
                    if !vma.prot.contains_read() {
                        return Err(Errno::Efault);
                    }
                    let rel = addr.saturating_sub(vma.start);
                    let obj_off = offset.checked_add(rel).ok_or(Errno::Efault)?;
                    return Ok(crate::sync::FutexKey::shared(object.id(), obj_off));
                }
            }
        }
        Ok(crate::sync::FutexKey::private(mem_id, addr))
    }

    /// Finds a mapped virtual address covering `[obj_offset, obj_offset + 4)` of shared object
    /// `object_id` with read (or write when `need_write` is `true`) permission.
    #[must_use]
    pub fn find_shared_object_addr(
        &self,
        object_id: u64,
        obj_offset: u64,
        need_write: bool,
    ) -> Option<u64> {
        let req_end = obj_offset.checked_add(4)?;
        for vma in self.vmas.values() {
            if vma.sharing != VmaSharing::Shared {
                continue;
            }
            let has_perm = if need_write {
                vma.prot.contains_write()
            } else {
                vma.prot.contains_read()
            };
            if !has_perm {
                continue;
            }
            if let VmaBacking::SharedObject { object, offset, .. } = &vma.backing {
                if object.id() != object_id {
                    continue;
                }
                let vma_obj_end = offset.checked_add(vma.len)?;
                if obj_offset >= *offset && req_end <= vma_obj_end {
                    let delta = obj_offset.saturating_sub(*offset);
                    return vma.start.checked_add(delta);
                }
            }
        }
        None
    }
}

//! Core types and 64 KiB page-alignment helpers for [`super::AddressSpace`]
//! (`docs/arch.md` §6; `docs/abi.md` §3; `docs/arch-plan.md` M3-01).

#![forbid(unsafe_code)]

use wasmos_abi::linux::{PROT_EXEC, PROT_READ, PROT_WRITE};
use wasmos_abi::{Errno, PAGE_SHIFT, PAGE_SIZE};

use super::shm::SharedObjectRef;
use crate::vfs::HostFileRef;

/// Mask for the low 16 bits within a 64 KiB guest page (`PAGE_SIZE - 1`).
pub const PAGE_MASK: u64 = PAGE_SIZE.saturating_sub(1);

/// Returns `true` iff `addr` is aligned to the 64 KiB guest page size.
#[must_use]
pub const fn is_page_aligned(addr: u64) -> bool {
    (addr & PAGE_MASK) == 0
}

/// Rounds `val` up to the next multiple of `PAGE_SIZE`, returning `None` on `u64` overflow.
#[must_use]
pub const fn page_align_up(val: u64) -> Option<u64> {
    match val.checked_add(PAGE_MASK) {
        Some(sum) => Some(sum & !PAGE_MASK),
        None => None,
    }
}

/// Rounds `val` down to the nearest multiple of `PAGE_SIZE`.
#[must_use]
pub const fn page_align_down(val: u64) -> u64 {
    val & !PAGE_MASK
}

/// Converts a byte count to the number of 64 KiB pages required, returning `None` on overflow.
#[must_use]
pub const fn bytes_to_pages_checked(bytes: u64) -> Option<u64> {
    match page_align_up(bytes) {
        Some(aligned) => Some(aligned >> PAGE_SHIFT),
        None => None,
    }
}

/// Address-space backing mode (`docs/arch.md` §6.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum AddressSpaceMode {
    /// Bring-up flat mode: contiguous linear memory from 0, protections tracked in VMAs,
    /// `PROT_EXEC` refused, non-fixed `mmap` placed compactly above `brk`.
    #[default]
    Flat,
    /// Target sparse mode: sparse `TASK_SIZE` reservation, non-fixed `mmap` placed at or above
    /// `max(DYN_BASE, brk)`, `PROT_EXEC` allowed only at or above `DYN_BASE`.
    Sparse,
}

/// Page protection bitmask (`PROT_READ`, `PROT_WRITE`, `PROT_EXEC`; empty = `PROT_NONE`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VmaProt(u8);

impl VmaProt {
    pub const NONE: Self = Self(0);
    pub const READ: Self = Self(1 << 0);
    pub const WRITE: Self = Self(1 << 1);
    pub const EXEC: Self = Self(1 << 2);
    pub const RW: Self = Self((1 << 0) | (1 << 1));
    pub const RX: Self = Self((1 << 0) | (1 << 2));
    pub const RWX: Self = Self((1 << 0) | (1 << 1) | (1 << 2));

    pub fn from_linux_prot(prot: i32) -> Result<Self, Errno> {
        let allowed = PROT_READ | PROT_WRITE | PROT_EXEC;
        if (prot & !allowed) != 0 {
            return Err(Errno::Einval);
        }
        let mut bits = 0_u8;
        if (prot & PROT_READ) != 0 {
            bits |= Self::READ.0;
        }
        if (prot & PROT_WRITE) != 0 {
            bits |= Self::WRITE.0;
        }
        if (prot & PROT_EXEC) != 0 {
            bits |= Self::EXEC.0;
        }
        Ok(Self(bits))
    }

    #[must_use]
    pub const fn to_linux_prot(self) -> i32 {
        let mut out = 0_i32;
        if self.contains_read() {
            out |= PROT_READ;
        }
        if self.contains_write() {
            out |= PROT_WRITE;
        }
        if self.contains_exec() {
            out |= PROT_EXEC;
        }
        out
    }

    #[must_use]
    pub const fn contains_read(self) -> bool {
        (self.0 & Self::READ.0) != 0
    }

    #[must_use]
    pub const fn contains_write(self) -> bool {
        (self.0 & Self::WRITE.0) != 0
    }

    #[must_use]
    pub const fn contains_exec(self) -> bool {
        (self.0 & Self::EXEC.0) != 0
    }

    #[must_use]
    pub const fn is_none(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` when this protection commits host pages (`PROT_NONE` is free; arch §6.3).
    #[must_use]
    pub const fn is_committed(self) -> bool {
        self.0 != 0
    }
}

/// Sharing mode of a VMA (`MAP_PRIVATE` vs `MAP_SHARED`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VmaSharing {
    Private,
    Shared,
}

/// Advisory access pattern recorded by `madvise(2)`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum VmaAdvice {
    #[default]
    Normal,
    Random,
    Sequential,
    WillNeed,
}

/// Per-VMA policy flags updated by `madvise(2)`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VmaFlags {
    pub advice: VmaAdvice,
    pub dontfork: bool,
    pub wipeonfork: bool,
}

/// Sub-category of kernel-owned regions mapped into the guest address space (`docs/abi.md` §3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KernelVmaKind {
    /// Static or dynamic program image (stack, data, BSS, DSO static memory).
    Image,
    /// Initial `argv`/`envp`/`auxv` string area.
    Aux,
    /// Per-thread kernel block (guest must not unmap/reprotect).
    KernelBlock,
    /// Per-thread `fork` unwind frame buffer, allocated lazily at the thread's first `fork`
    /// (guest must not unmap/reprotect; `docs/abi.md` §3, §8.1).
    ForkFrameBuffer,
    /// Runtime dynamic-linker allocations (`dlopen`, extra TLS, `dladdr` strings).
    Dylink,
}

/// Backing store of a VMA (`docs/arch.md` §6.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VmaBacking {
    /// Demand-zero anonymous private or shared memory (`brk`, stacks, `MAP_ANONYMOUS`).
    Anonymous,
    /// File-backed mapping (`MAP_PRIVATE` copy or `MAP_SHARED` VFS writeback).
    File {
        ino: Option<u64>,
        path: String,
        offset: u64,
        /// Byte length covered by the original mapping for `MAP_SHARED` writeback clamping
        /// (`<= vma.len`).
        valid_len: u64,
        /// Whether the backing FD was opened writable (`O_RDWR`); gates `mprotect(PROT_WRITE)`
        /// on `MAP_SHARED` mappings.
        file_writable: bool,
        /// Whether this `MAP_SHARED` mapping has ever been writable and therefore requires
        /// writeback on `msync`, `munmap`, or process teardown.
        may_have_dirty: bool,
        /// The host file a shared mapping is written back to: its descriptor's (§11.5).
        host: Option<HostFileRef>,
    },
    /// Shared memory object backing (`MAP_SHARED | MAP_ANONYMOUS`, `shm`, mapped tmpfs files;
    /// `docs/arch.md` §11.1, §11.4, §11.5).
    SharedObject {
        object: SharedObjectRef,
        offset: u64,
        /// Whether the underlying mapping may be made writable (`true` for anonymous shared
        /// objects and `O_RDWR` file descriptors; `false` for `O_RDONLY` `MAP_SHARED` files).
        writable: bool,
    },
    /// Kernel-managed mapping (image, auxv, kernel block / frame buffer, dynamic-linker memory).
    Kernel(KernelVmaKind),
}

/// One contiguous, 64 KiB page-aligned virtual memory area in an [`AddressSpace`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vma {
    pub start: u64,
    pub len: u64,
    pub prot: VmaProt,
    /// `true` once pages have been committed for this VMA (mapped with access or file content, or
    /// previously given access via `mprotect`). `PROT_NONE` VMAs that have never had access (or
    /// whose pages were dropped via `MADV_DONTNEED`) have `committed == false` and cost no pages
    /// (`docs/arch.md` §6.3; `docs/arch-plan.md` M3-05).
    pub committed: bool,
    pub sharing: VmaSharing,
    pub flags: VmaFlags,
    pub backing: VmaBacking,
}

impl Vma {
    #[must_use]
    pub const fn end(&self) -> u64 {
        self.start.saturating_add(self.len)
    }

    /// Returns `true` for kernel-protected per-thread mappings (`KernelBlock` and
    /// `ForkFrameBuffer`) that guest memory syscalls must not unmap, reprotect, or overwrite
    /// (`docs/abi.md` §3).
    #[must_use]
    pub const fn is_kernel_block(&self) -> bool {
        matches!(
            self.backing,
            VmaBacking::Kernel(KernelVmaKind::KernelBlock | KernelVmaKind::ForkFrameBuffer)
        )
    }

    /// Returns `true` iff this VMA is a lazily allocated per-thread `fork` unwind frame buffer.
    #[must_use]
    pub const fn is_fork_frame_buffer(&self) -> bool {
        matches!(self.backing, VmaBacking::Kernel(KernelVmaKind::ForkFrameBuffer))
    }

    /// Returns `true` when this VMA is backed by per-process pages (charged to this
    /// `AddressSpace` and copied on `fork`), as opposed to a [`VmaBacking::SharedObject`] whose
    /// pages are owned by the shared object and aliased across `fork` (`docs/arch.md` §6.3, §7.1,
    /// §11.4).
    #[must_use]
    pub const fn has_private_pages(&self) -> bool {
        !matches!(self.backing, VmaBacking::SharedObject { .. })
    }

    #[must_use]
    pub fn is_shared_dirty_file(&self) -> bool {
        self.sharing == VmaSharing::Shared
            && matches!(
                self.backing,
                VmaBacking::File {
                    valid_len,
                    may_have_dirty: true,
                    ..
                } if valid_len > 0
            )
    }

    /// Splits `self` at page-aligned interior boundary `mid` (`self.start < mid < self.end()`).
    #[must_use]
    pub(crate) fn split_at(self, mid: u64) -> (Self, Self) {
        let left_len = mid.saturating_sub(self.start);
        let right_len = self.end().saturating_sub(mid);
        let (left_backing, right_backing) = match self.backing {
            VmaBacking::Anonymous => (VmaBacking::Anonymous, VmaBacking::Anonymous),
            VmaBacking::Kernel(k) => (VmaBacking::Kernel(k), VmaBacking::Kernel(k)),
            VmaBacking::SharedObject { object, offset, writable } => (
                VmaBacking::SharedObject {
                    object: object.clone(),
                    offset,
                    writable,
                },
                VmaBacking::SharedObject {
                    object,
                    offset: offset.saturating_add(left_len),
                    writable,
                },
            ),
            VmaBacking::File { ino, path, offset, valid_len, file_writable, may_have_dirty, host } => (
                VmaBacking::File {
                    ino,
                    path: path.clone(),
                    offset,
                    valid_len: valid_len.min(left_len),
                    file_writable,
                    may_have_dirty,
                    host: host.clone(),
                },
                VmaBacking::File {
                    ino,
                    path,
                    offset: offset.saturating_add(left_len),
                    valid_len: valid_len.saturating_sub(left_len),
                    file_writable,
                    may_have_dirty,
                    host,
                },
            ),
        };
        (
            Self { start: self.start, len: left_len, prot: self.prot, committed: self.committed, sharing: self.sharing, flags: self.flags, backing: left_backing },
            Self { start: mid, len: right_len, prot: self.prot, committed: self.committed, sharing: self.sharing, flags: self.flags, backing: right_backing },
        )
    }

    /// Returns `true` iff `self` and immediately following `next` can coalesce into one VMA.
    #[must_use]
    pub(crate) fn can_merge_with(&self, next: &Self) -> bool {
        if self.end() != next.start
            || self.prot != next.prot
            || self.committed != next.committed
            || self.sharing != next.sharing
            || self.flags != next.flags
        {
            return false;
        }
        match (&self.backing, &next.backing) {
            (VmaBacking::Anonymous, VmaBacking::Anonymous)
            | (VmaBacking::Kernel(KernelVmaKind::Image), VmaBacking::Kernel(KernelVmaKind::Image)) => true,
            (
                VmaBacking::SharedObject { object: o1, offset: off1, writable: w1 },
                VmaBacking::SharedObject { object: o2, offset: off2, writable: w2 },
            ) => o1.id() == o2.id() && w1 == w2 && off1.checked_add(self.len) == Some(*off2),
            (
                VmaBacking::File { ino: i1, path: p1, offset: o1, valid_len: vl1, file_writable: w1, may_have_dirty: d1, host: h1 },
                VmaBacking::File { ino: i2, path: p2, offset: o2, file_writable: w2, may_have_dirty: d2, host: h2, .. },
            ) => (i1, p1, h1, w1, d1) == (i2, p2, h2, w2, d2) && *vl1 == self.len && o1.checked_add(self.len) == Some(*o2),
            _ => false,
        }
    }

    /// Merges `next` into `self` (caller must have checked [`Self::can_merge_with`]).
    pub(crate) fn merge_right(&mut self, next: Self) {
        let old_len = self.len;
        self.len = self.len.saturating_add(next.len);
        if let (
            VmaBacking::File { valid_len: vl1, .. },
            VmaBacking::File { valid_len: vl2, .. },
        ) = (&mut self.backing, &next.backing)
        {
            *vl1 = old_len.saturating_add(*vl2);
        }
    }

    /// Extracts a `MAP_SHARED` file writeback span if `self` is a dirty-capable shared file VMA.
    #[must_use]
    pub(crate) fn shared_writeback_span(&self) -> Option<SharedWritebackSpan> {
        if self.sharing != VmaSharing::Shared {
            return None;
        }
        if let VmaBacking::File { ino, path, offset, valid_len, may_have_dirty: true, host, .. } = &self.backing {
            if *valid_len > 0 {
                return Some(SharedWritebackSpan {
                    start: self.start,
                    end: self.start.saturating_add(*valid_len),
                    ino: *ino,
                    path: path.clone(),
                    file_off: *offset,
                    host: host.clone(),
                });
            }
        }
        None
    }
}

/// Extracted `MAP_SHARED` file-backed writeback slice returned when unmapping or tearing down VMAs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedWritebackSpan {
    pub start: u64,
    pub end: u64,
    pub ino: Option<u64>,
    pub path: String,
    pub file_off: u64,
    pub host: Option<HostFileRef>,
}

/// Initial region descriptor supplied by static/dynamic image loaders (`loader.rs`, `dylink/`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InitialRegion {
    pub start: u64,
    pub len: u64,
    pub prot: VmaProt,
    pub kind: KernelVmaKind,
}

/// Planned `SYS_brk` transition produced before mutating linear memory or `AddressSpace`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrkPlan {
    NoChange { cur_brk: u64 },
    Shrink { new_brk: u64, unmap_start: u64, unmap_end: u64 },
    Grow { new_brk: u64, map_start: u64, map_end: u64 },
}

/// Requested backing kind for [`AddressSpace::plan_mmap`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MmapBackingReq {
    Anonymous,
    File {
        ino: Option<u64>,
        path: String,
        offset: u64,
        file_writable: bool,
        host: Option<HostFileRef>,
    },
    SharedObject {
        object: SharedObjectRef,
        offset: u64,
        writable: bool,
    },
}

/// Parsed request parameters for [`AddressSpace::plan_mmap`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MmapRequest {
    pub addr: u64,
    pub len: u64,
    pub prot: i32,
    pub flags: i32,
    pub backing: MmapBackingReq,
}

/// Validated placement plan for `SYS_mmap`, applied via [`AddressSpace::commit_mmap`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MmapPlan {
    pub start: u64,
    pub aligned_len: u64,
    pub requested_len: u64,
    pub prot: VmaProt,
    pub sharing: VmaSharing,
    pub replace_existing: bool,
}

impl MmapPlan {
    #[must_use]
    pub const fn end(&self) -> u64 {
        self.start.saturating_add(self.aligned_len)
    }
}

/// Result of [`AddressSpace::munmap`]: page-aligned unmapped span and extracted `MAP_SHARED` flushes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MunmapResult {
    pub start: u64,
    pub end: u64,
    pub shared_flushes: Vec<SharedWritebackSpan>,
}

/// Parsed request parameters for [`AddressSpace::plan_mremap`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MremapRequest {
    pub old_addr: u64,
    pub old_size: u64,
    pub new_size: u64,
    pub flags: i32,
    pub new_addr: u64,
}

/// Validated transition plan for `SYS_mprotect`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MprotectPlan {
    pub start: u64,
    pub end: u64,
    pub new_prot: VmaProt,
    pub commit_delta: u64,
    pub vma_delta: u64,
}

/// Validated transition plan for `SYS_mremap`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MremapPlan {
    pub old_start: u64,
    pub old_len: u64,
    pub old_committed: bool,
    pub new_start: u64,
    pub new_len: u64,
    pub copy_len: u64,
    pub zero_ranges: Vec<(u64, u64)>,
    pub shrink_unmap: Option<(u64, u64)>,
    pub replace_target: bool,
    pub remove_old: bool,
    pub new_vma: Vma,
}

/// Outcome of [`AddressSpace::madvise`]: guest memory ranges (if any) that must be zeroed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MadvisePlan {
    pub zero_ranges: Vec<(u64, u64)>,
}

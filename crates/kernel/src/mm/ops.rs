//! Address-space operations for `brk`, `mmap`, `munmap`, `mprotect`, and `msync`
//! (`docs/arch.md` §6; `docs/abi.md` §3; `docs/arch-plan.md` M3-01).

#![forbid(unsafe_code)]

use wasmos_abi::linux::{
    MAP_FIXED, MAP_FIXED_NOREPLACE, MAP_PRIVATE, MAP_SHARED, MAP_SHARED_VALIDATE, MAP_TYPE,
    MS_ASYNC, MS_INVALIDATE, MS_SYNC,
};
use wasmos_abi::{Errno, PAGE_SIZE};

use super::tree::remove_interval;
use super::{
    AddressSpace, BrkPlan, MmapBackingReq, MmapPlan, MmapRequest, MunmapResult,
    SharedWritebackSpan, Vma, VmaBacking, VmaFlags, VmaProt, VmaSharing, is_page_aligned,
    page_align_up,
};

impl AddressSpace {
    /// Plans a `SYS_brk(requested)` transition without mutating `self`.
    #[must_use]
    pub fn plan_brk(&self, requested: u64) -> BrkPlan {
        if requested == 0 || requested < self.brk_start || requested == self.brk_end {
            return BrkPlan::NoChange {
                cur_brk: self.brk_end,
            };
        }
        let Some(old_page_end) = page_align_up(self.brk_end) else {
            return BrkPlan::NoChange {
                cur_brk: self.brk_end,
            };
        };
        let Some(new_page_end) = page_align_up(requested) else {
            return BrkPlan::NoChange {
                cur_brk: self.brk_end,
            };
        };
        if new_page_end > self.task_size {
            return BrkPlan::NoChange {
                cur_brk: self.brk_end,
            };
        }
        if requested < self.brk_end {
            if new_page_end < old_page_end
                && self.overlaps_kernel_block(new_page_end, old_page_end)
            {
                return BrkPlan::NoChange {
                    cur_brk: self.brk_end,
                };
            }
            return BrkPlan::Shrink {
                new_brk: requested,
                unmap_start: new_page_end,
                unmap_end: old_page_end,
            };
        }
        if new_page_end > old_page_end && self.overlaps_any(old_page_end, new_page_end) {
            return BrkPlan::NoChange {
                cur_brk: self.brk_end,
            };
        }
        BrkPlan::Grow {
            new_brk: requested,
            map_start: old_page_end,
            map_end: new_page_end,
        }
    }

    /// Applies a previously planned [`BrkPlan`], returning the new `brk` and any `MAP_SHARED`
    /// spans extracted on shrink.
    pub fn commit_brk(&mut self, plan: BrkPlan) -> (u64, Vec<SharedWritebackSpan>) {
        match plan {
            BrkPlan::NoChange { cur_brk } => (cur_brk, Vec::new()),
            BrkPlan::Shrink {
                new_brk,
                unmap_start,
                unmap_end,
            } => {
                let flushes = if unmap_end > unmap_start {
                    self.remove_range(unmap_start, unmap_end)
                } else {
                    Vec::new()
                };
                self.brk_end = new_brk;
                (new_brk, flushes)
            }
            BrkPlan::Grow {
                new_brk,
                map_start,
                map_end,
            } => {
                if map_end > map_start {
                    self.insert_and_coalesce(Vma {
                        start: map_start,
                        len: map_end.saturating_sub(map_start),
                        prot: VmaProt::RW,
                        sharing: VmaSharing::Private,
                        flags: VmaFlags::default(),
                        backing: VmaBacking::Anonymous,
                    });
                }
                self.brk_end = new_brk;
                (new_brk, Vec::new())
            }
        }
    }

    /// Direct in-memory `brk(requested)` (plans and commits immediately).
    pub fn brk(&mut self, requested: u64) -> u64 {
        let plan = self.plan_brk(requested);
        self.commit_brk(plan).0
    }

    /// Validates and plans a `SYS_mmap` placement without mutating `self`.
    pub fn plan_mmap(
        &self,
        req: &MmapRequest,
        flat_hint_limit: Option<u64>,
    ) -> Result<MmapPlan, Errno> {
        if req.len == 0 {
            return Err(Errno::Einval);
        }
        let aligned_len = page_align_up(req.len).ok_or(Errno::Enomem)?;
        if aligned_len > self.task_size {
            return Err(Errno::Enomem);
        }
        let prot = VmaProt::from_linux_prot(req.prot)?;
        let sharing = match req.flags & MAP_TYPE {
            MAP_PRIVATE => VmaSharing::Private,
            MAP_SHARED | MAP_SHARED_VALIDATE => VmaSharing::Shared,
            _ => return Err(Errno::Einval),
        };
        if let MmapBackingReq::File {
            offset,
            file_writable,
            ..
        } = &req.backing
        {
            if !is_page_aligned(*offset) {
                return Err(Errno::Einval);
            }
            let max_off = u64::try_from(i64::MAX).unwrap_or(u64::MAX);
            if offset.checked_add(aligned_len).is_none_or(|e| e > max_off) {
                return Err(Errno::Eoverflow);
            }
            if sharing == VmaSharing::Shared && prot.contains_write() && !*file_writable {
                return Err(Errno::Eacces);
            }
        }

        let is_noreplace = (req.flags & MAP_FIXED_NOREPLACE) != 0;
        let is_fixed = (req.flags & MAP_FIXED) != 0 || is_noreplace;

        if is_fixed {
            if !is_page_aligned(req.addr) || req.addr < PAGE_SIZE {
                return Err(Errno::Einval);
            }
            let end = req.addr.checked_add(aligned_len).ok_or(Errno::Enomem)?;
            if end > self.task_size {
                return Err(Errno::Enomem);
            }
            self.check_exec_allowed(req.addr, prot)?;
            if self.overlaps_kernel_block(req.addr, end) {
                return Err(Errno::Eacces);
            }
            if is_noreplace && self.overlaps_any(req.addr, end) {
                return Err(Errno::Eexist);
            }
            Ok(MmapPlan {
                start: req.addr,
                aligned_len,
                requested_len: req.len,
                prot,
                sharing,
                replace_existing: !is_noreplace,
            })
        } else {
            self.check_exec_allowed(self.mmap_floor(), prot)?;
            let hint = (req.addr != 0).then_some(req.addr);
            let start = self.find_free_region(aligned_len, hint, flat_hint_limit)?;
            self.check_exec_allowed(start, prot)?;
            Ok(MmapPlan {
                start,
                aligned_len,
                requested_len: req.len,
                prot,
                sharing,
                replace_existing: false,
            })
        }
    }

    /// Commits a planned `mmap` into the VMA tree, replacing overlapping VMAs and trimming any
    /// overlapping `unmapping` reservations when `plan.replace_existing` is set.
    pub fn commit_mmap(&mut self, plan: &MmapPlan, backing: MmapBackingReq) -> u64 {
        let end = plan.end();
        if plan.replace_existing {
            let _ = self.remove_range(plan.start, end);
            remove_interval(&mut self.unmapping, plan.start, plan.aligned_len);
        }
        let vma_backing = match backing {
            MmapBackingReq::Anonymous => VmaBacking::Anonymous,
            MmapBackingReq::File {
                path,
                offset,
                file_writable,
            } => VmaBacking::File {
                path,
                offset,
                valid_len: plan.requested_len.min(plan.aligned_len),
                file_writable,
                may_have_dirty: plan.sharing == VmaSharing::Shared && plan.prot.contains_write(),
            },
        };
        self.insert_and_coalesce(Vma {
            start: plan.start,
            len: plan.aligned_len,
            prot: plan.prot,
            sharing: plan.sharing,
            flags: VmaFlags::default(),
            backing: vma_backing,
        });
        plan.start
    }

    /// Direct in-memory `mmap` (plans and commits immediately).
    pub fn mmap(&mut self, req: MmapRequest) -> Result<u64, Errno> {
        let plan = self.plan_mmap(&req, None)?;
        Ok(self.commit_mmap(&plan, req.backing))
    }

    /// Unmaps `[addr, align_up(addr + len))`, returning any extracted `MAP_SHARED` writeback spans.
    pub fn munmap(&mut self, addr: u64, len: u64) -> Result<MunmapResult, Errno> {
        if len == 0 || !is_page_aligned(addr) {
            return Err(Errno::Einval);
        }
        let aligned_len = page_align_up(len).ok_or(Errno::Einval)?;
        let end = addr.checked_add(aligned_len).ok_or(Errno::Einval)?;
        if end > self.task_size {
            return Err(Errno::Einval);
        }
        if self.overlaps_kernel_block(addr, end) {
            return Err(Errno::Einval);
        }
        let shared_flushes = self.remove_range(addr, end);
        Ok(MunmapResult {
            start: addr,
            end,
            shared_flushes,
        })
    }

    /// Reserves `[start, end)` in `self.unmapping` while async bind-mount `munmap` writeback runs.
    pub fn reserve_unmapping(&mut self, start: u64, end: u64) -> Vec<(u64, u64)> {
        self.claim_unmapping(start, end)
    }

    /// Updates protection bits on `[addr, align_up(addr + len))` (`SYS_mprotect`).
    pub fn mprotect(&mut self, addr: u64, len: u64, prot: i32) -> Result<(), Errno> {
        if !is_page_aligned(addr) {
            return Err(Errno::Einval);
        }
        let new_prot = VmaProt::from_linux_prot(prot)?;
        if addr > self.task_size {
            return Err(Errno::Enomem);
        }
        if len == 0 {
            return Ok(());
        }
        let aligned_len = page_align_up(len).ok_or(Errno::Enomem)?;
        let end = addr.checked_add(aligned_len).ok_or(Errno::Enomem)?;
        if end > self.task_size || addr < PAGE_SIZE {
            return Err(Errno::Enomem);
        }
        self.check_exec_allowed(addr, new_prot)?;

        let mut cur = addr;
        while cur < end {
            let vma = self.vma_at(cur).ok_or(Errno::Enomem)?;
            if vma.is_kernel_block() {
                return Err(Errno::Eacces);
            }
            if new_prot.contains_write() && vma.sharing == VmaSharing::Shared {
                if let VmaBacking::File {
                    file_writable: false,
                    ..
                } = vma.backing
                {
                    return Err(Errno::Eacces);
                }
            }
            cur = vma.end().min(end);
        }

        self.split_at_boundary(addr);
        self.split_at_boundary(end);
        for (_, vma) in self.vmas.range_mut(addr..end) {
            vma.prot = new_prot;
            if new_prot.contains_write() && vma.sharing == VmaSharing::Shared {
                if let VmaBacking::File { may_have_dirty, .. } = &mut vma.backing {
                    *may_have_dirty = true;
                }
            }
        }
        self.coalesce_range(addr, end);
        Ok(())
    }

    /// Validates `SYS_msync(addr, len, flags)` arguments and VMA coverage.
    pub fn validate_msync(&self, addr: u64, len: u64, flags: i32) -> Result<u64, Errno> {
        if !is_page_aligned(addr) {
            return Err(Errno::Einval);
        }
        let allowed = MS_ASYNC | MS_SYNC | MS_INVALIDATE;
        if (flags & !allowed) != 0 || ((flags & MS_ASYNC) != 0 && (flags & MS_SYNC) != 0) {
            return Err(Errno::Einval);
        }
        if len == 0 {
            return Ok(0);
        }
        let aligned_len = page_align_up(len).ok_or(Errno::Enomem)?;
        let end = addr.checked_add(aligned_len).ok_or(Errno::Enomem)?;
        if !self.is_range_mapped(addr, aligned_len) {
            return Err(Errno::Enomem);
        }
        Ok(end)
    }

    /// Collects all `MAP_SHARED` dirty-capable file writeback spans overlapping `[rs, re)`.
    #[must_use]
    pub fn shared_writebacks_in_range(&self, rs: u64, re: u64) -> Vec<SharedWritebackSpan> {
        if re <= rs {
            return Vec::new();
        }
        let mut out = Vec::new();
        for (_, vma) in self.vmas.range(..re) {
            if vma.end() <= rs {
                continue;
            }
            if let Some(span) = vma.shared_writeback_span() {
                let ov_s = span.start.max(rs);
                let ov_e = span.end.min(re);
                if ov_e > ov_s {
                    out.push(SharedWritebackSpan {
                        start: ov_s,
                        end: ov_e,
                        path: span.path,
                        file_off: span.file_off.saturating_add(ov_s.saturating_sub(span.start)),
                    });
                }
            }
        }
        out
    }

    /// Extracts all `MAP_SHARED` dirty-capable file writeback spans and clears their dirty flags
    /// (used once during process exit / `execve` teardown).
    pub fn take_all_shared_writebacks(&mut self) -> Vec<SharedWritebackSpan> {
        let mut out = Vec::new();
        for vma in self.vmas.values_mut() {
            if let Some(span) = vma.shared_writeback_span() {
                out.push(span);
                if let VmaBacking::File { may_have_dirty, .. } = &mut vma.backing {
                    *may_have_dirty = false;
                }
            }
        }
        out
    }

    pub(crate) fn coalesce_range(&mut self, start: u64, end: u64) {
        let mut boundaries: Vec<u64> = self.vmas.range(start..=end).map(|(&k, _)| k).collect();
        boundaries.push(end);
        for b in boundaries {
            self.coalesce_at_boundary(b);
        }
    }
}

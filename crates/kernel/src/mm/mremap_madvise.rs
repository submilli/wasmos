//! Address-space operations for `madvise` and `mremap`, plus VMA tree invariant checking
//! (`docs/arch.md` §6; `docs/abi.md` §3; `docs/arch-plan.md` M3-01).

#![forbid(unsafe_code)]

use wasmos_abi::linux::{
    MADV_COLD, MADV_DODUMP, MADV_DOFORK, MADV_DONTDUMP, MADV_DONTFORK, MADV_DONTNEED, MADV_FREE,
    MADV_HUGEPAGE, MADV_KEEPONFORK, MADV_MERGEABLE, MADV_NOHUGEPAGE, MADV_NORMAL, MADV_PAGEOUT,
    MADV_POPULATE_READ, MADV_POPULATE_WRITE, MADV_RANDOM, MADV_REMOVE, MADV_SEQUENTIAL,
    MADV_UNMERGEABLE, MADV_WILLNEED, MADV_WIPEONFORK, MREMAP_DONTUNMAP, MREMAP_FIXED,
    MREMAP_MAYMOVE,
};
use wasmos_abi::{Errno, PAGE_SIZE};

use super::tree::remove_interval;
use super::{
    AddressSpace, MadvisePlan, MremapPlan, MremapRequest, SharedWritebackSpan, Vma, VmaAdvice,
    VmaBacking, VmaSharing, is_page_aligned, page_align_up,
};

impl AddressSpace {
    /// Validates and applies `SYS_madvise(addr, len, advice)`, returning any anonymous private
    /// ranges that must be zero-filled in guest linear memory (`MADV_DONTNEED`).
    pub fn madvise(&mut self, addr: u64, len: u64, advice: i32) -> Result<MadvisePlan, Errno> {
        if !is_page_aligned(addr) || !is_known_madvise(advice) {
            return Err(Errno::Einval);
        }
        if len == 0 {
            return Ok(MadvisePlan::default());
        }
        let aligned_len = page_align_up(len).ok_or(Errno::Einval)?;
        let end = addr.checked_add(aligned_len).ok_or(Errno::Einval)?;
        if end > self.task_size || addr < PAGE_SIZE {
            return Err(Errno::Enomem);
        }

        let mut cur = addr;
        let mut zero_ranges = Vec::new();
        let mut decommits_none = false;
        while cur < end {
            let vma = self.vma_at(cur).ok_or(Errno::Enomem)?;
            let ov_end = vma.end().min(end);
            let is_anon_priv = vma.sharing == VmaSharing::Private
                && matches!(vma.backing, VmaBacking::Anonymous);
            if vma.is_kernel_block()
                && matches!(
                    advice,
                    MADV_DONTNEED | MADV_FREE | MADV_REMOVE | MADV_DONTFORK | MADV_WIPEONFORK
                )
            {
                return Err(Errno::Einval);
            }
            match advice {
                MADV_FREE | MADV_WIPEONFORK if !is_anon_priv => return Err(Errno::Einval),
                MADV_REMOVE => {
                    return Err(if is_anon_priv {
                        Errno::Einval
                    } else {
                        Errno::Eopnotsupp
                    });
                }
                MADV_POPULATE_READ if !vma.prot.contains_read() => return Err(Errno::Efault),
                MADV_POPULATE_WRITE if !vma.prot.contains_write() => return Err(Errno::Efault),
                MADV_DONTNEED if is_anon_priv => {
                    zero_ranges.push((cur, ov_end.saturating_sub(cur)));
                    if !vma.prot.is_committed() && vma.committed {
                        decommits_none = true;
                    }
                }
                _ => {}
            }
            cur = ov_end;
        }

        if decommits_none {
            self.split_at_boundary(addr);
            self.split_at_boundary(end);
            for (_, vma) in self.vmas.range_mut(addr..end) {
                let is_anon_priv = vma.sharing == VmaSharing::Private
                    && matches!(vma.backing, VmaBacking::Anonymous);
                if is_anon_priv && !vma.prot.is_committed() {
                    vma.committed = false;
                }
            }
            self.coalesce_range(addr, end);
        }

        let modifies_flags = matches!(
            advice,
            MADV_NORMAL
                | MADV_RANDOM
                | MADV_SEQUENTIAL
                | MADV_WILLNEED
                | MADV_DONTFORK
                | MADV_DOFORK
                | MADV_WIPEONFORK
                | MADV_KEEPONFORK
        );
        if modifies_flags {
            self.split_at_boundary(addr);
            self.split_at_boundary(end);
            for (_, vma) in self.vmas.range_mut(addr..end) {
                match advice {
                    MADV_NORMAL => vma.flags.advice = VmaAdvice::Normal,
                    MADV_RANDOM => vma.flags.advice = VmaAdvice::Random,
                    MADV_SEQUENTIAL => vma.flags.advice = VmaAdvice::Sequential,
                    MADV_WILLNEED => vma.flags.advice = VmaAdvice::WillNeed,
                    MADV_DONTFORK => vma.flags.dontfork = true,
                    MADV_DOFORK => vma.flags.dontfork = false,
                    MADV_WIPEONFORK => vma.flags.wipeonfork = true,
                    MADV_KEEPONFORK => vma.flags.wipeonfork = false,
                    _ => {}
                }
            }
            self.coalesce_range(addr, end);
        }

        Ok(MadvisePlan { zero_ranges })
    }

    /// Validates and plans a `SYS_mremap` transition without mutating `self`.
    pub fn plan_mremap(&self, req: MremapRequest) -> Result<MremapPlan, Errno> {
        let allowed = MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP;
        if (req.flags & !allowed) != 0 {
            return Err(Errno::Einval);
        }
        let may_move = (req.flags & MREMAP_MAYMOVE) != 0;
        let is_fixed = (req.flags & MREMAP_FIXED) != 0;
        let dont_unmap = (req.flags & MREMAP_DONTUNMAP) != 0;
        if (is_fixed || dont_unmap) && !may_move {
            return Err(Errno::Einval);
        }
        if !is_page_aligned(req.old_addr) || req.old_size == 0 || req.new_size == 0 {
            return Err(Errno::Einval);
        }
        let old_len = page_align_up(req.old_size).ok_or(Errno::Einval)?;
        let new_len = page_align_up(req.new_size).ok_or(Errno::Enomem)?;
        if dont_unmap && old_len != new_len {
            return Err(Errno::Einval);
        }
        let old_end = req.old_addr.checked_add(old_len).ok_or(Errno::Efault)?;
        if req.old_addr < PAGE_SIZE || old_end > self.task_size {
            return Err(Errno::Efault);
        }

        let src_vma = self.vma_at(req.old_addr).ok_or(Errno::Efault)?;
        if src_vma.end() < old_end {
            return Err(Errno::Efault);
        }
        if src_vma.is_kernel_block() {
            return Err(Errno::Einval);
        }
        if dont_unmap
            && (src_vma.sharing != VmaSharing::Private
                || !matches!(src_vma.backing, VmaBacking::Anonymous))
        {
            return Err(Errno::Einval);
        }

        let rel_off = req.old_addr.saturating_sub(src_vma.start);
        let old_committed = src_vma.committed;
        let new_backing = slice_backing_for_mremap(&src_vma.backing, rel_off, req.new_size, new_len);
        let mk_vma = |start: u64, backing: VmaBacking| Vma {
            start,
            len: new_len,
            prot: src_vma.prot,
            committed: src_vma.prot.is_committed() || old_committed,
            sharing: src_vma.sharing,
            flags: src_vma.flags,
            backing,
        };

        if is_fixed {
            if !is_page_aligned(req.new_addr) || req.new_addr < PAGE_SIZE {
                return Err(Errno::Einval);
            }
            let new_end = req.new_addr.checked_add(new_len).ok_or(Errno::Enomem)?;
            if new_end > self.task_size {
                return Err(Errno::Enomem);
            }
            if req.new_addr < old_end && new_end > req.old_addr {
                return Err(Errno::Einval);
            }
            self.check_exec_allowed(req.new_addr, src_vma.prot)?;
            if self.overlaps_kernel_block(req.new_addr, new_end) {
                return Err(Errno::Eacces);
            }
            let mut zero_ranges = Vec::new();
            if new_len > old_len {
                zero_ranges.push((
                    req.new_addr.saturating_add(old_len),
                    new_len.saturating_sub(old_len),
                ));
            }
            if dont_unmap {
                zero_ranges.push((req.old_addr, old_len));
            }
            return Ok(MremapPlan {
                old_start: req.old_addr,
                old_len,
                old_committed,
                new_start: req.new_addr,
                new_len,
                copy_len: old_len.min(new_len),
                zero_ranges,
                shrink_unmap: None,
                replace_target: true,
                remove_old: !dont_unmap,
                new_vma: mk_vma(req.new_addr, new_backing),
            });
        }

        if dont_unmap {
            let new_start = self.find_free_region(new_len, None, None)?;
            self.check_exec_allowed(new_start, src_vma.prot)?;
            return Ok(MremapPlan {
                old_start: req.old_addr,
                old_len,
                old_committed,
                new_start,
                new_len,
                copy_len: old_len,
                zero_ranges: vec![(req.old_addr, old_len)],
                shrink_unmap: None,
                replace_target: false,
                remove_old: false,
                new_vma: mk_vma(new_start, new_backing),
            });
        }

        if new_len <= old_len {
            let shrink_unmap = (new_len < old_len)
                .then(|| (req.old_addr.saturating_add(new_len), old_end));
            return Ok(MremapPlan {
                old_start: req.old_addr,
                old_len,
                old_committed,
                new_start: req.old_addr,
                new_len,
                copy_len: 0,
                zero_ranges: Vec::new(),
                shrink_unmap,
                replace_target: false,
                remove_old: false,
                new_vma: mk_vma(req.old_addr, new_backing),
            });
        }

        if let Some(ge) = req.old_addr.checked_add(new_len) {
            if ge <= self.task_size && !self.overlaps_any(old_end, ge) {
                return Ok(MremapPlan {
                    old_start: req.old_addr,
                    old_len,
                    old_committed,
                    new_start: req.old_addr,
                    new_len,
                    copy_len: 0,
                    zero_ranges: vec![(old_end, new_len.saturating_sub(old_len))],
                    shrink_unmap: None,
                    replace_target: false,
                    remove_old: false,
                    new_vma: mk_vma(req.old_addr, new_backing),
                });
            }
        }

        if !may_move {
            return Err(Errno::Enomem);
        }
        let new_start = self.find_free_region(new_len, None, None)?;
        self.check_exec_allowed(new_start, src_vma.prot)?;
        Ok(MremapPlan {
            old_start: req.old_addr,
            old_len,
            old_committed,
            new_start,
            new_len,
            copy_len: old_len,
            zero_ranges: vec![(
                new_start.saturating_add(old_len),
                new_len.saturating_sub(old_len),
            )],
            shrink_unmap: None,
            replace_target: false,
            remove_old: true,
            new_vma: mk_vma(new_start, new_backing),
        })
    }

    /// Commits a planned [`MremapPlan`], returning the new base address and any `MAP_SHARED`
    /// writeback spans from an in-place shrink.
    pub fn commit_mremap(&mut self, plan: MremapPlan) -> (u64, Vec<SharedWritebackSpan>) {
        if let Some((us, ue)) = plan.shrink_unmap {
            let flushes = self.remove_range(us, ue);
            if matches!(plan.new_vma.backing, VmaBacking::File { .. }) {
                let _ = self.remove_range(
                    plan.old_start,
                    plan.old_start.saturating_add(plan.new_len),
                );
                self.insert_and_coalesce(plan.new_vma);
            }
            return (plan.new_start, flushes);
        }
        if plan.new_start == plan.old_start && plan.new_len == plan.old_len {
            return (plan.new_start, Vec::new());
        }
        let insert_new = |mm: &mut Self, vma: Vma| {
            if plan.new_len > plan.old_len
                && vma.has_private_pages()
                && !vma.prot.is_committed()
                && plan.old_committed
            {
                let mid = plan.new_start.saturating_add(plan.old_len);
                let (head, mut tail) = vma.split_at(mid);
                tail.committed = false;
                mm.insert_and_coalesce(head);
                mm.insert_and_coalesce(tail);
            } else {
                mm.insert_and_coalesce(vma);
            }
        };
        if plan.new_start == plan.old_start {
            let _ = self.remove_range(
                plan.old_start,
                plan.old_start.saturating_add(plan.old_len),
            );
            insert_new(self, plan.new_vma);
            return (plan.new_start, Vec::new());
        }
        if plan.replace_target {
            let new_end = plan.new_start.saturating_add(plan.new_len);
            let _ = self.remove_range(plan.new_start, new_end);
            remove_interval(&mut self.unmapping, plan.new_start, plan.new_len);
        }
        let old_end = plan.old_start.saturating_add(plan.old_len);
        if plan.remove_old {
            let _ = self.remove_range(plan.old_start, old_end);
        } else if !plan.new_vma.prot.is_committed() {
            self.split_at_boundary(plan.old_start);
            self.split_at_boundary(old_end);
            for (_, vma) in self.vmas.range_mut(plan.old_start..old_end) {
                vma.committed = false;
            }
            self.coalesce_range(plan.old_start, old_end);
        }
        insert_new(self, plan.new_vma);
        (plan.new_start, Vec::new())
    }

    /// Direct in-memory `mremap` (plans and commits immediately).
    pub fn mremap(&mut self, req: MremapRequest) -> Result<u64, Errno> {
        let plan = self.plan_mremap(req)?;
        Ok(self.commit_mremap(plan).0)
    }

    /// Verifies all structural invariants of the VMA tree (`tests` and property tests).
    pub fn check_invariants(&self) -> Result<(), String> {
        if self.brk_start < PAGE_SIZE || !is_page_aligned(self.brk_start) {
            return Err(format!("invalid brk_start: {:#x}", self.brk_start));
        }
        if self.brk_end < self.brk_start || self.brk_end > self.task_size {
            return Err(format!("invalid brk_end {:#x}", self.brk_end));
        }
        let mut prev: Option<&Vma> = None;
        for (&key, vma) in &self.vmas {
            if key != vma.start
                || vma.len == 0
                || !is_page_aligned(vma.start)
                || !is_page_aligned(vma.len)
                || vma.start < PAGE_SIZE
            {
                return Err(format!("invalid VMA: {vma:?}"));
            }
            let Some(end) = vma.start.checked_add(vma.len) else {
                return Err(format!("VMA end overflow: {vma:?}"));
            };
            if end > self.task_size {
                return Err(format!("VMA exceeds task_size: {vma:?}"));
            }
            self.check_exec_allowed(vma.start, vma.prot)
                .map_err(|e| format!("PROT_EXEC invariant violated ({e:?}): {vma:?}"))?;
            if let VmaBacking::File { valid_len, .. } = vma.backing {
                if valid_len > vma.len {
                    return Err(format!("File valid_len {valid_len} > vma.len {}", vma.len));
                }
            }
            if let VmaBacking::SharedObject { object, offset, .. } = &vma.backing {
                if vma.sharing != VmaSharing::Shared
                    || !is_page_aligned(*offset)
                    || offset
                        .checked_add(vma.len)
                        .is_none_or(|e| e > object.size())
                {
                    return Err(format!("invalid SharedObject VMA: {vma:?}"));
                }
            }
            if let Some(p) = prev {
                if p.end() > vma.start {
                    return Err(format!("overlapping VMAs: {p:?} and {vma:?}"));
                }
                if p.can_merge_with(vma) {
                    return Err(format!("uncoalesced adjacent VMAs: {p:?} and {vma:?}"));
                }
            }
            prev = Some(vma);
        }
        let mut prev_u: Option<(u64, u64)> = None;
        for (&us, &ul) in &self.unmapping {
            if ul == 0 || !is_page_aligned(us) || !is_page_aligned(ul) || us < PAGE_SIZE {
                return Err(format!("invalid unmapping range ({us:#x}, {ul:#x})"));
            }
            let Some(ue) = us.checked_add(ul) else {
                return Err(format!("unmapping end overflow ({us:#x}, {ul:#x})"));
            };
            if ue > self.task_size {
                return Err(format!("unmapping exceeds task_size ({us:#x}, {ul:#x})"));
            }
            if let Some((ps, pe)) = prev_u {
                if pe >= us {
                    return Err(format!("uncoalesced unmapping ({ps:#x}..{pe:#x}) and {us:#x}"));
                }
            }
            if self.vmas.range(..ue).any(|(_, v)| v.end() > us) {
                return Err(format!("unmapping ({us:#x}..{ue:#x}) overlaps a mapped VMA"));
            }
            prev_u = Some((us, ue));
        }
        Ok(())
    }
}

fn slice_backing_for_mremap(
    backing: &VmaBacking,
    rel_off: u64,
    new_req_size: u64,
    new_aligned: u64,
) -> VmaBacking {
    match backing {
        VmaBacking::Anonymous => VmaBacking::Anonymous,
        VmaBacking::Kernel(k) => VmaBacking::Kernel(*k),
        VmaBacking::SharedObject { object, offset, writable } => VmaBacking::SharedObject {
            object: object.clone(),
            offset: offset.saturating_add(rel_off),
            writable: *writable,
        },
        VmaBacking::File {
            ino,
            path,
            offset,
            file_writable,
            may_have_dirty,
            host,
            ..
        } => VmaBacking::File {
            ino: *ino,
            path: path.clone(),
            offset: offset.saturating_add(rel_off),
            valid_len: new_req_size.min(new_aligned),
            file_writable: *file_writable,
            may_have_dirty: *may_have_dirty,
            host: host.clone(),
        },
    }
}

const fn is_known_madvise(advice: i32) -> bool {
    matches!(
        advice,
        MADV_NORMAL
            | MADV_RANDOM
            | MADV_SEQUENTIAL
            | MADV_WILLNEED
            | MADV_DONTNEED
            | MADV_FREE
            | MADV_REMOVE
            | MADV_DONTFORK
            | MADV_DOFORK
            | MADV_MERGEABLE
            | MADV_UNMERGEABLE
            | MADV_HUGEPAGE
            | MADV_NOHUGEPAGE
            | MADV_DONTDUMP
            | MADV_DODUMP
            | MADV_WIPEONFORK
            | MADV_KEEPONFORK
            | MADV_COLD
            | MADV_PAGEOUT
            | MADV_POPULATE_READ
            | MADV_POPULATE_WRITE
    )
}

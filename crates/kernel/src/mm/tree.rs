//! Low-level VMA interval tree primitives, placement, kernel-region allocation, fork cloning,
//! and structural invariant checks (`docs/arch.md` §6.1, §6.2; `docs/arch-plan.md` M3-01).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use wasmos_abi::{DYN_BASE, Errno, PAGE_SIZE};

use super::{
    AddressSpace, AddressSpaceMode, KernelVmaKind, SharedWritebackSpan, Vma, VmaBacking, VmaFlags,
    VmaProt, VmaSharing, is_page_aligned, page_align_down, page_align_up,
};

/// Inserts `[start, start + len)` into a coalesced interval map (`unmapping`).
pub(crate) fn insert_interval(map: &mut BTreeMap<u64, u64>, start: u64, len: u64) {
    if len == 0 {
        return;
    }
    let mut new_start = start;
    let mut new_end = start.saturating_add(len);

    if let Some((&prev_start, &prev_len)) = map.range(..=start).next_back() {
        let prev_end = prev_start.saturating_add(prev_len);
        if prev_end >= new_start {
            new_start = prev_start;
            new_end = new_end.max(prev_end);
            map.remove(&prev_start);
        }
    }
    loop {
        let next_opt = map.range(new_start..).next().map(|(&s, &l)| (s, l));
        let Some((next_start, next_len)) = next_opt else {
            break;
        };
        if next_start > new_end {
            break;
        }
        new_end = new_end.max(next_start.saturating_add(next_len));
        map.remove(&next_start);
    }
    let merged = new_end.saturating_sub(new_start);
    if merged > 0 {
        map.insert(new_start, merged);
    }
}

/// Removes `[start, start + len)` from a coalesced interval map (`unmapping`), splitting if needed.
pub(crate) fn remove_interval(map: &mut BTreeMap<u64, u64>, start: u64, len: u64) {
    if len == 0 {
        return;
    }
    let end = start.saturating_add(len);
    if let Some((&prev_start, &prev_len)) = map.range(..start).next_back() {
        let prev_end = prev_start.saturating_add(prev_len);
        if prev_end > start {
            map.remove(&prev_start);
            let left = start.saturating_sub(prev_start);
            if left > 0 {
                map.insert(prev_start, left);
            }
            if prev_end > end {
                map.insert(end, prev_end.saturating_sub(end));
            }
        }
    }
    loop {
        let next_opt = map.range(start..).next().map(|(&s, &l)| (s, l));
        let Some((next_start, next_len)) = next_opt else {
            break;
        };
        if next_start >= end {
            break;
        }
        map.remove(&next_start);
        let next_end = next_start.saturating_add(next_len);
        if next_end > end {
            map.insert(end, next_end.saturating_sub(end));
            break;
        }
    }
}

impl AddressSpace {
    /// Checks `PROT_EXEC` policy (`docs/arch.md` §6.2; `docs/abi.md` §3).
    pub(crate) fn check_exec_allowed(&self, start: u64, prot: VmaProt) -> Result<(), Errno> {
        if !prot.contains_exec() {
            return Ok(());
        }
        match self.mode {
            AddressSpaceMode::Flat => Err(Errno::Eacces),
            AddressSpaceMode::Sparse => {
                if start < DYN_BASE {
                    Err(Errno::Eacces)
                } else {
                    Ok(())
                }
            }
        }
    }

    /// Returns `true` if `[start, end)` overlaps any mapped VMA or transient `unmapping` range.
    #[must_use]
    pub(crate) fn overlaps_any(&self, start: u64, end: u64) -> bool {
        if end <= start {
            return false;
        }
        if let Some((_, prev)) = self.vmas.range(..start).next_back() {
            if prev.end() > start {
                return true;
            }
        }
        if let Some((&next_s, _)) = self.vmas.range(start..).next() {
            if next_s < end {
                return true;
            }
        }
        if let Some((&u_s, &u_l)) = self.unmapping.range(..start).next_back() {
            if u_s.saturating_add(u_l) > start {
                return true;
            }
        }
        if let Some((&u_s, _)) = self.unmapping.range(start..).next() {
            if u_s < end {
                return true;
            }
        }
        false
    }

    /// Returns `true` if `[start, end)` overlaps any `KernelVmaKind::KernelBlock` VMA.
    #[must_use]
    pub(crate) fn overlaps_kernel_block(&self, start: u64, end: u64) -> bool {
        if end <= start {
            return false;
        }
        if let Some((_, prev)) = self.vmas.range(..start).next_back() {
            if prev.end() > start && prev.is_kernel_block() {
                return true;
            }
        }
        for (_, vma) in self.vmas.range(start..end) {
            if vma.is_kernel_block() {
                return true;
            }
        }
        false
    }

    /// Finds a free 64 KiB-aligned region `[base, base + len)` at or above [`Self::mmap_floor`]
    /// and below `self.task_size`, honoring an optional advisory `hint` when free and in bounds.
    pub(crate) fn find_free_region(
        &self,
        len: u64,
        hint: Option<u64>,
        flat_hint_limit: Option<u64>,
    ) -> Result<u64, Errno> {
        if len == 0 || !is_page_aligned(len) || len > self.task_size {
            return Err(Errno::Enomem);
        }
        let floor = self.mmap_floor();
        if let Some(raw_hint) = hint {
            let aligned_hint = page_align_down(raw_hint);
            if aligned_hint >= floor {
                if let Some(hint_end) = aligned_hint.checked_add(len) {
                    let within_flat = match (self.mode, flat_hint_limit) {
                        (AddressSpaceMode::Flat, Some(lim)) => hint_end <= lim,
                        _ => true,
                    };
                    if within_flat
                        && hint_end <= self.task_size
                        && !self.overlaps_any(aligned_hint, hint_end)
                    {
                        return Ok(aligned_hint);
                    }
                }
            }
        }
        self.find_free_in_bounds(floor, self.task_size, len)
    }

    /// Finds the lowest free 64 KiB-aligned interval `[base, base + len)` within `[floor, limit)`.
    pub(crate) fn find_free_in_bounds(&self, floor: u64, limit: u64, len: u64) -> Result<u64, Errno> {
        if len == 0 || !is_page_aligned(len) || floor >= limit {
            return Err(Errno::Enomem);
        }
        let mut cursor = floor;
        loop {
            let Some(cand_end) = cursor.checked_add(len) else {
                return Err(Errno::Enomem);
            };
            if cand_end > limit {
                return Err(Errno::Enomem);
            }
            if let Some(block_end) = self.next_occupied_overlap_end(cursor, cand_end) {
                if block_end <= cursor {
                    return Err(Errno::Enomem);
                }
                cursor = block_end;
            } else {
                return Ok(cursor);
            }
        }
    }

    /// If `[start, end)` overlaps any VMA or `unmapping` interval, returns the end of the
    /// overlapping interval so [`Self::find_free_region`] can jump directly past it.
    fn next_occupied_overlap_end(&self, start: u64, end: u64) -> Option<u64> {
        let mut jump: Option<u64> = None;
        if let Some((_, prev)) = self.vmas.range(..start).next_back() {
            if prev.end() > start {
                jump = Some(prev.end());
            }
        }
        if jump.is_none() {
            if let Some((&ns, nv)) = self.vmas.range(start..end).next() {
                if ns < end {
                    jump = Some(nv.end());
                }
            }
        }
        if let Some((&us, &ul)) = self.unmapping.range(..start).next_back() {
            let ue = us.saturating_add(ul);
            if ue > start {
                jump = Some(jump.map_or(ue, |j| j.max(ue)));
            }
        }
        if let Some((&us, &ul)) = self.unmapping.range(start..end).next() {
            if us < end {
                let ue = us.saturating_add(ul);
                jump = Some(jump.map_or(ue, |j| j.max(ue)));
            }
        }
        jump
    }

    /// Finds the highest free 64 KiB-aligned interval `[base, base + len)` within `[floor, limit)`.
    pub(crate) fn find_free_top_down(&self, floor: u64, limit: u64, len: u64) -> Result<u64, Errno> {
        if len == 0 || !is_page_aligned(len) || floor >= limit {
            return Err(Errno::Enomem);
        }
        let mut end = limit;
        loop {
            let Some(cand_start) = end.checked_sub(len) else {
                return Err(Errno::Enomem);
            };
            if cand_start < floor {
                return Err(Errno::Enomem);
            }
            if let Some(block_start) = self.prev_occupied_overlap_start(cand_start, end) {
                if block_start >= end {
                    return Err(Errno::Enomem);
                }
                end = block_start;
            } else {
                return Ok(cand_start);
            }
        }
    }

    /// If `[start, end)` overlaps any VMA or `unmapping` interval, returns the lowest start among
    /// the highest overlapping VMA / `unmapping` intervals so [`Self::find_free_top_down`] can
    /// jump directly below them without skipping any valid placement.
    fn prev_occupied_overlap_start(&self, start: u64, end: u64) -> Option<u64> {
        let mut jump: Option<u64> = None;
        if let Some((&vs, vma)) = self.vmas.range(..end).next_back() {
            if vma.end() > start {
                jump = Some(vs);
            }
        }
        if let Some((&us, &ul)) = self.unmapping.range(..end).next_back() {
            if us.saturating_add(ul) > start {
                jump = Some(jump.map_or(us, |j| j.min(us)));
            }
        }
        jump
    }

    /// Splits any VMA strictly straddling `boundary` (`vma.start < boundary < vma.end()`).
    pub(crate) fn split_at_boundary(&mut self, boundary: u64) {
        let split_key = self
            .vmas
            .range(..boundary)
            .next_back()
            .and_then(|(&s, v)| (v.end() > boundary).then_some(s));
        if let Some(key) = split_key {
            if let Some(vma) = self.vmas.remove(&key) {
                let (left, right) = vma.split_at(boundary);
                self.vmas.insert(left.start, left);
                self.vmas.insert(right.start, right);
            }
        }
    }

    /// Inserts `vma` into an unoccupied slot `[vma.start, vma.end())` and coalesces with any
    /// immediately adjacent compatible VMAs.
    pub(crate) fn insert_and_coalesce(&mut self, mut vma: Vma) {
        if vma.len == 0 {
            return;
        }
        let left_key = self
            .vmas
            .range(..vma.start)
            .next_back()
            .and_then(|(&s, prev)| prev.can_merge_with(&vma).then_some(s));
        if let Some(lk) = left_key {
            if let Some(mut left) = self.vmas.remove(&lk) {
                left.merge_right(vma);
                vma = left;
            }
        }
        let right_key = self
            .vmas
            .get(&vma.end())
            .and_then(|next| vma.can_merge_with(next).then_some(next.start));
        if let Some(rk) = right_key {
            if let Some(right) = self.vmas.remove(&rk) {
                vma.merge_right(right);
            }
        }
        self.vmas.insert(vma.start, vma);
        self.update_peak_committed();
    }

    /// Coalesces compatible adjacent VMAs touching `boundary`.
    pub(crate) fn coalesce_at_boundary(&mut self, boundary: u64) {
        let pair = self
            .vmas
            .range(..boundary)
            .next_back()
            .and_then(|(&ls, left)| {
                let right = self.vmas.get(&boundary)?;
                left.can_merge_with(right).then_some((ls, boundary))
            });
        if let Some((ls, rs)) = pair {
            if let (Some(mut left), Some(right)) = (self.vmas.remove(&ls), self.vmas.remove(&rs)) {
                left.merge_right(right);
                self.vmas.insert(left.start, left);
            }
        }
    }

    /// Removes all VMA coverage in `[start, end)`, splitting boundary VMAs as needed, and returns
    /// any extracted `MAP_SHARED` file writeback spans.
    pub(crate) fn remove_range(&mut self, start: u64, end: u64) -> Vec<SharedWritebackSpan> {
        if end <= start {
            return Vec::new();
        }
        self.split_at_boundary(start);
        self.split_at_boundary(end);
        let keys: Vec<u64> = self.vmas.range(start..end).map(|(&k, _)| k).collect();
        let mut flushes = Vec::new();
        for k in keys {
            if let Some(removed) = self.vmas.remove(&k) {
                if let Some(span) = removed.shared_writeback_span() {
                    flushes.push(span);
                }
            }
        }
        flushes
    }

    /// Claims non-overlapping sub-intervals of `[start, end)` (clamped above page 0) in
    /// `self.unmapping`, returning the newly claimed spans for later release via
    /// [`Self::finish_unmapping`].
    pub(crate) fn claim_unmapping(&mut self, start: u64, end: u64) -> Vec<(u64, u64)> {
        let start = start.max(PAGE_SIZE);
        if end <= start {
            return Vec::new();
        }
        let mut cand = BTreeMap::new();
        insert_interval(&mut cand, start, end.saturating_sub(start));
        for (&us, &ul) in self.unmapping.range(..end) {
            if us.saturating_add(ul) > start {
                remove_interval(&mut cand, us, ul);
            }
        }
        for (&vs, vma) in self.vmas.range(..end) {
            if vma.end() > start {
                remove_interval(&mut cand, vs, vma.len);
            }
        }
        let claims: Vec<(u64, u64)> = cand.into_iter().collect();
        for &(cs, cl) in &claims {
            insert_interval(&mut self.unmapping, cs, cl);
        }
        claims
    }

    /// Releases previously claimed `unmapping` intervals once off-lock writeback completes or aborts.
    pub fn finish_unmapping(&mut self, claims: &[(u64, u64)]) {
        for &(cs, cl) in claims {
            remove_interval(&mut self.unmapping, cs, cl);
        }
    }

    /// Plans a free 64 KiB-aligned kernel-internal allocation (`KernelBlock`, `ForkFrameBuffer`,
    /// `Dylink`). In [`AddressSpaceMode::Sparse`], places top-down from `task_size` so lazy
    /// kernel mappings never reuse or fragment guest `mmap` addresses growing up from `DYN_BASE`.
    pub fn plan_kernel_region(&self, len: u64) -> Result<(u64, u64), Errno> {
        let aligned = page_align_up(len.max(PAGE_SIZE)).ok_or(Errno::Enomem)?;
        let base = match self.mode {
            AddressSpaceMode::Flat => self.find_free_region(aligned, None, None)?,
            AddressSpaceMode::Sparse => {
                self.find_free_top_down(self.mmap_floor(), self.task_size, aligned)?
            }
        };
        Ok((base, aligned))
    }

    /// Commits a kernel-internal allocation at `[base, base + aligned_len)`.
    pub fn commit_kernel_region(
        &mut self,
        base: u64,
        aligned_len: u64,
        kind: KernelVmaKind,
    ) -> Result<(), Errno> {
        if aligned_len == 0
            || !is_page_aligned(base)
            || !is_page_aligned(aligned_len)
            || base < PAGE_SIZE
        {
            return Err(Errno::Einval);
        }
        let end = base.checked_add(aligned_len).ok_or(Errno::Enomem)?;
        if end > self.task_size || self.overlaps_any(base, end) {
            return Err(Errno::Enomem);
        }
        self.insert_and_coalesce(Vma {
            start: base,
            len: aligned_len,
            prot: VmaProt::RW,
            committed: true,
            sharing: VmaSharing::Private,
            flags: VmaFlags::default(),
            backing: VmaBacking::Kernel(kind),
        });
        Ok(())
    }

    /// Frees a kernel-internal region `[base, base + len)` (e.g. thread exit or `dlopen` rollback).
    pub fn free_kernel_region(&mut self, base: u64, len: u64) {
        let Some(aligned) = page_align_up(len) else {
            return;
        };
        if aligned == 0 || !is_page_aligned(base) || base < PAGE_SIZE {
            return;
        }
        let Some(end) = base.checked_add(aligned) else {
            return;
        };
        let _ = self.remove_range(base, end.min(self.task_size));
    }
}

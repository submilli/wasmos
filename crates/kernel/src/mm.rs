//! Per-process virtual memory tracking (`AddressSpace`, `SharedMmap`, free-VMA coalescing).

#[path = "mm_flush.rs"]
mod mm_flush;

use std::collections::BTreeMap;

pub use self::mm_flush::{
    BindMmapChunkFlush, BindMmapSpan, BindMmapTeardownPlan, extract_munmap_bind_flushes,
    flush_shared_mmaps_range_mem, next_msync_bind_chunk, pop_munmap_bind_chunk,
    take_bind_shared_mmap_teardown,
};

/// Active `MAP_SHARED` file-backed mapping tracked for writeback on `msync`, `munmap`, and exit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedMmap {
    pub len: u64,
    pub path: String,
    pub offset: u64,
}

/// Process virtual address-space state (`brk`, free VMA pool, unmap tails, shared mappings).
#[derive(Clone, Debug, Default)]
pub struct AddressSpace {
    pub brk_pos: u64,
    pub free_vmas: BTreeMap<u64, u64>,
    pub mmap_tails: BTreeMap<u64, (u64, u64)>,
    pub shared_mmaps: BTreeMap<u64, SharedMmap>,
}

impl AddressSpace {
    #[must_use]
    pub fn new(brk_pos: u64) -> Self {
        Self {
            brk_pos,
            free_vmas: BTreeMap::new(),
            mmap_tails: BTreeMap::new(),
            shared_mmaps: BTreeMap::new(),
        }
    }

    pub fn insert_free(&mut self, start: u64, len: u64) {
        insert_free_vma(&mut self.free_vmas, start, len);
    }

    pub fn take_free(&mut self, needed: u64) -> Option<u64> {
        take_free_vma(&mut self.free_vmas, needed)
    }

    pub fn remove_free_range(&mut self, start: u64, len: u64) {
        remove_free_vma_range(&mut self.free_vmas, start, len);
    }
}

/// Inserts `[start, start + len)` into `free_vmas`, coalescing adjacent or overlapping free ranges.
pub fn insert_free_vma(free_vmas: &mut BTreeMap<u64, u64>, start: u64, len: u64) {
    if len == 0 {
        return;
    }
    let mut new_start = start;
    let mut new_end = start.saturating_add(len);

    if let Some((&prev_start, &prev_len)) = free_vmas.range(..=start).next_back() {
        let prev_end = prev_start.saturating_add(prev_len);
        if prev_end >= new_start {
            new_start = prev_start;
            if prev_end > new_end {
                new_end = prev_end;
            }
            free_vmas.remove(&prev_start);
        }
    }

    loop {
        let next_opt = free_vmas
            .range(new_start..)
            .next()
            .map(|(&s, &l)| (s, l));
        let Some((next_start, next_len)) = next_opt else {
            break;
        };
        if next_start > new_end {
            break;
        }
        let next_end = next_start.saturating_add(next_len);
        if next_end > new_end {
            new_end = next_end;
        }
        free_vmas.remove(&next_start);
    }

    let merged_len = new_end.saturating_sub(new_start);
    if merged_len > 0 {
        free_vmas.insert(new_start, merged_len);
    }
}

/// Carves and returns the lowest free VMA region of size `>= needed`, keeping any remainder.
pub fn take_free_vma(free_vmas: &mut BTreeMap<u64, u64>, needed: u64) -> Option<u64> {
    if needed == 0 {
        return None;
    }
    let (start, avail) = free_vmas
        .iter()
        .find(|(_, &avail)| avail >= needed)
        .map(|(&s, &l)| (s, l))?;
    free_vmas.remove(&start);
    let rem = avail.saturating_sub(needed);
    if rem > 0 {
        free_vmas.insert(start.saturating_add(needed), rem);
    }
    Some(start)
}

/// Removes `[start, start + len)` from `free_vmas` (e.g. when `MAP_FIXED` claims an address range).
pub fn remove_free_vma_range(free_vmas: &mut BTreeMap<u64, u64>, start: u64, len: u64) {
    if len == 0 {
        return;
    }
    let end = start.saturating_add(len);
    if let Some((&prev_start, &prev_len)) = free_vmas.range(..start).next_back() {
        let prev_end = prev_start.saturating_add(prev_len);
        if prev_end > start {
            free_vmas.remove(&prev_start);
            let left_len = start.saturating_sub(prev_start);
            if left_len > 0 {
                free_vmas.insert(prev_start, left_len);
            }
            if prev_end > end {
                free_vmas.insert(end, prev_end.saturating_sub(end));
            }
        }
    }
    loop {
        let next_opt = free_vmas
            .range(start..)
            .next()
            .map(|(&s, &l)| (s, l));
        let Some((next_start, next_len)) = next_opt else {
            break;
        };
        if next_start >= end {
            break;
        }
        free_vmas.remove(&next_start);
        let next_end = next_start.saturating_add(next_len);
        if next_end > end {
            free_vmas.insert(end, next_end.saturating_sub(end));
            break;
        }
    }
}

/// Claims all sub-intervals of `[start, start + len)` that are neither in `free_vmas` nor
/// already in `unmapping_vmas`, adding them to `unmapping_vmas` and returning the claimed spans.
pub fn claim_unmapping_vmas(
    free_vmas: &BTreeMap<u64, u64>,
    unmapping_vmas: &mut BTreeMap<u64, u64>,
    start: u64,
    len: u64,
) -> Vec<(u64, u64)> {
    if len == 0 {
        return Vec::new();
    }
    let end = start.saturating_add(len);
    let mut cand = BTreeMap::new();
    insert_free_vma(&mut cand, start, len);
    for (&fs, &fl) in free_vmas.range(..end) {
        if fs.saturating_add(fl) > start {
            remove_free_vma_range(&mut cand, fs, fl);
        }
    }
    for (&us, &ul) in unmapping_vmas.range(..end) {
        if us.saturating_add(ul) > start {
            remove_free_vma_range(&mut cand, us, ul);
        }
    }
    let claims: Vec<(u64, u64)> = cand.into_iter().collect();
    for &(cs, cl) in &claims {
        insert_free_vma(unmapping_vmas, cs, cl);
    }
    claims
}

/// Releases `claims` from `unmapping_vmas`, moving any sub-intervals not reclaimed by a racing
/// `MAP_FIXED` into `free_vmas`.
pub fn finish_unmapping_vmas(
    free_vmas: &mut BTreeMap<u64, u64>,
    unmapping_vmas: &mut BTreeMap<u64, u64>,
    claims: &[(u64, u64)],
) {
    for &(cs, cl) in claims {
        if cl == 0 {
            continue;
        }
        let ce = cs.saturating_add(cl);
        let mut to_free = Vec::new();
        for (&us, &ul) in unmapping_vmas.range(..ce) {
            let ue = us.saturating_add(ul);
            if ue > cs {
                let ov_s = cs.max(us);
                let ov_e = ce.min(ue);
                if ov_e > ov_s {
                    to_free.push((ov_s, ov_e.saturating_sub(ov_s)));
                }
            }
        }
        remove_free_vma_range(unmapping_vmas, cs, cl);
        for (fs, fl) in to_free {
            insert_free_vma(free_vmas, fs, fl);
        }
    }
}

/// Carves `[rs, re)` out of `shared_mmaps`, preserving any non-overlapping left/right suffixes
/// when `MAP_FIXED` overwrites a sub-range of an existing `MAP_SHARED` mapping.
pub fn split_out_shared_mmaps(
    shared_mmaps: &mut BTreeMap<u64, SharedMmap>,
    rs: u64,
    re: u64,
) {
    if re <= rs {
        return;
    }
    let hits: Vec<(u64, SharedMmap)> = shared_mmaps
        .iter()
        .filter_map(|(&m_start, m)| {
            let m_end = m_start.saturating_add(m.len);
            (m_start < re && m_end > rs).then(|| (m_start, m.clone()))
        })
        .collect();
    for (m_start, m) in hits {
        shared_mmaps.remove(&m_start);
        let m_end = m_start.saturating_add(m.len);
        if m_start < rs {
            shared_mmaps.insert(
                m_start,
                SharedMmap {
                    len: rs.saturating_sub(m_start),
                    path: m.path.clone(),
                    offset: m.offset,
                },
            );
        }
        if m_end > re {
            shared_mmaps.insert(
                re,
                SharedMmap {
                    len: m_end.saturating_sub(re),
                    path: m.path,
                    offset: m.offset.saturating_add(re.saturating_sub(m_start)),
                },
            );
        }
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn coalesces_splits_and_carves_free_vma_ranges() {
        let mut mm = AddressSpace::new(0x4_0000);
        mm.insert_free(0x10_0000, 0x1_0000);
        mm.insert_free(0x12_0000, 0x1_0000);
        assert_eq!(mm.free_vmas.len(), 2);

        // Bridge the middle gap -> coalesces into [0x10_0000, 0x13_0000)
        mm.insert_free(0x11_0000, 0x1_0000);
        assert_eq!(mm.free_vmas.len(), 1);
        assert_eq!(mm.free_vmas.get(&0x10_0000), Some(&0x3_0000));

        // Carve middle [0x11_0000, 0x12_0000) via remove_free_range (`MAP_FIXED`)
        mm.remove_free_range(0x11_0000, 0x1_0000);
        assert_eq!(mm.free_vmas.get(&0x10_0000), Some(&0x1_0000));
        assert_eq!(mm.free_vmas.get(&0x12_0000), Some(&0x1_0000));

        // Take 0x8000 -> splits [0x10_0000, 0x11_0000) leaving [0x10_8000, 0x8000)
        assert_eq!(mm.take_free(0x8000), Some(0x10_0000));
        assert_eq!(mm.free_vmas.get(&0x10_8000), Some(&0x8000));
    }
}

//! Per-process virtual memory tracking (`AddressSpace`, `SharedMmap`, free-VMA coalescing).

use std::collections::BTreeMap;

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

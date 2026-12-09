//! 4 KiB pages for a process whose program was linked for them (`docs/arch.md` §6.6).
//!
//! The kernel's page is 64 KiB: a mapping starts and ends on a multiple of it. A
//! `linux/riscv64` program from a distribution is linked for 4 KiB pages, and its dynamic
//! linker maps each segment of a library at the 4 KiB boundary the file gives it, so two
//! segments with different content, and different protection, meet inside one kernel page.
//!
//! An address space with small pages therefore lets a mapping call name any multiple of 4 KiB
//! (`syscall::small_pages`). The mappings themselves stay whole kernel pages; what is kept
//! here is which sixteenths of a kernel page are in use, for the pages that are not in use
//! whole. That is what says when the last user of a kernel page has unmapped its part and the
//! page can go.
//!
//! What the emulation does not give: a small page that was unmapped, or mapped without
//! access, can still be read and written while a neighbour in the same kernel page has
//! access. A guard page smaller than 64 KiB does not guard.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use wasmos_abi::PAGE_SIZE;

use super::AddressSpace;

/// The page size such a process is told (`AT_PAGESZ`).
pub const SMALL_PAGE_SIZE: u64 = 4096;

/// Every small page of a kernel page.
const WHOLE: u16 = u16::MAX;

/// Which small pages are in use, for the kernel pages of which only some are.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SmallPages {
    partial: BTreeMap<u64, u16>,
}

/// The small pages of the kernel page at `page` that `[start, end)` touches, as a bit each.
#[must_use]
pub fn small_pages_in(page: u64, start: u64, end: u64) -> u16 {
    let page_end = page.saturating_add(PAGE_SIZE);
    let (low, high) = (start.max(page), end.min(page_end));
    if high <= low {
        return 0;
    }
    let below = |count: u64| if count >= 16 { WHOLE } else { (1_u16 << count).wrapping_sub(1) };
    let first = low.saturating_sub(page) / SMALL_PAGE_SIZE;
    let last = high.saturating_sub(page).div_ceil(SMALL_PAGE_SIZE);
    below(last) & !below(first)
}

impl AddressSpace {
    /// Gives this address space 4 KiB pages. A `fork` child inherits them; an `exec` builds a
    /// new address space without.
    pub fn use_small_pages(&mut self) {
        self.small.get_or_insert_with(SmallPages::default);
    }

    #[must_use]
    pub const fn has_small_pages(&self) -> bool {
        self.small.is_some()
    }

    /// The small pages in use in the kernel page at `page`: all of them if a mapping covers it
    /// and nothing says otherwise, none if no mapping does.
    #[must_use]
    pub fn small_in_use(&self, page: u64) -> u16 {
        if self.vma_at(page).is_none() {
            return 0;
        }
        self.small.as_ref().and_then(|small| small.partial.get(&page)).copied().unwrap_or(WHOLE)
    }

    /// Records the small pages in use in the kernel page at `page`.
    pub fn set_small_in_use(&mut self, page: u64, in_use: u16) {
        let Some(small) = self.small.as_mut() else { return };
        if in_use == WHOLE || in_use == 0 {
            small.partial.remove(&page);
        } else {
            small.partial.insert(page, in_use);
        }
    }

    /// The kernel pages of `[start, end)` are in use whole, or not at all.
    pub fn forget_small(&mut self, start: u64, end: u64) {
        let Some(small) = self.small.as_mut() else { return };
        if start < end {
            small.partial.retain(|page, _| !(start..end).contains(page));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mm::{MmapBackingReq, MmapRequest};
    use wasmos_abi::linux::{MAP_ANONYMOUS, MAP_PRIVATE};

    #[test]
    fn a_range_touches_the_small_pages_it_overlaps() {
        let page = 4 * PAGE_SIZE;
        assert_eq!(small_pages_in(page, page, page + PAGE_SIZE), WHOLE);
        assert_eq!(small_pages_in(page, 0, u64::MAX), WHOLE);
        assert_eq!(small_pages_in(page, page, page + 4096), 0b1);
        assert_eq!(small_pages_in(page, page + 4096, page + 3 * 4096), 0b110);
        assert_eq!(small_pages_in(page, page + 15 * 4096, page + 20 * 4096), 0x8000);
        // A range that ends inside a small page still uses it.
        assert_eq!(small_pages_in(page, page, page + 4097), 0b11);
        assert_eq!(small_pages_in(page, page + PAGE_SIZE, page + 2 * PAGE_SIZE), 0);
        assert_eq!(small_pages_in(page, page - 4096, page), 0);
        assert_eq!(small_pages_in(page, page + 8, page + 8), 0);
    }

    #[test]
    fn a_kernel_page_is_whole_until_told_otherwise_and_only_while_mapped() {
        let mut mm = AddressSpace::new_sparse(2 * PAGE_SIZE, 1 << 32);
        mm.use_small_pages();
        assert!(mm.has_small_pages());
        let req = MmapRequest {
            addr: 0,
            len: 2 * PAGE_SIZE,
            prot: 3,
            flags: MAP_PRIVATE | MAP_ANONYMOUS,
            backing: MmapBackingReq::Anonymous,
        };
        let at = mm.mmap(req).unwrap_or(0);
        assert_ne!(at, 0);
        assert_eq!(mm.small_in_use(at), WHOLE);
        assert_eq!(mm.small_in_use(at + 2 * PAGE_SIZE), 0);
        mm.set_small_in_use(at + PAGE_SIZE, 0b111);
        assert_eq!(mm.small_in_use(at + PAGE_SIZE), 0b111);
        mm.forget_small(at, at + PAGE_SIZE);
        assert_eq!(mm.small_in_use(at + PAGE_SIZE), 0b111);
        mm.forget_small(at, at + 2 * PAGE_SIZE);
        assert_eq!(mm.small_in_use(at + PAGE_SIZE), WHOLE);
        // An address space without small pages records nothing.
        let mut plain = AddressSpace::new_sparse(2 * PAGE_SIZE, 1 << 32);
        plain.set_small_in_use(PAGE_SIZE, 1);
        assert_eq!(plain.small_in_use(PAGE_SIZE), WHOLE);
        assert!(!plain.has_small_pages());
    }

    #[test]
    fn a_fork_child_keeps_the_small_pages() {
        let mut mm = AddressSpace::new_sparse(2 * PAGE_SIZE, 1 << 32);
        mm.use_small_pages();
        mm.set_small_in_use(PAGE_SIZE, 0b1010);
        let child = mm.clone_for_fork(&[]).child_mm;
        assert!(child.has_small_pages());
        assert_eq!(child.small_in_use(PAGE_SIZE), 0b1010);
    }
}

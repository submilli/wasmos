//! Mirroring VMAs into page protection (`docs/arch.md` §6.2; `docs/arch-plan.md` M3-04).
//!
//! The VMA tree says what a process may touch; the pages behind its memory enforce it. The two
//! are kept in step through [`GuestMem::protect_pages`] and [`GuestMem::discard_pages`]:
//!
//! | Address space | Pages |
//! |---|---|
//! | the null page | read-only zeros ([`NULL_PAGE_PERM`]) |
//! | no VMA | hold nothing, no access |
//! | VMA with `PROT_NONE` | keep what they hold, no access |
//! | VMA with read or execute access | read-only |
//! | VMA with write access | read-write |
//!
//! Syscalls that know exactly what changed call those two operations themselves. Everything
//! else (a new image, a forked child, the end of an operation that can be overtaken by another)
//! calls [`AddressSpace::mirror_range`], which derives the pages from the tree and so cannot
//! drift from it.

#![forbid(unsafe_code)]

use wasmos_abi::{Errno, PAGE_SIZE};

use super::{AddressSpace, VmaProt, page_align_down};
use crate::mem::{GuestMem, PagePerm};

impl From<VmaProt> for PagePerm {
    /// The page access that enforces `prot`. The host has no write-only or execute-only page,
    /// so write access includes read access and execute access is read access: executable
    /// guest memory holds RV64 code that an interpreter reads (`docs/arch.md` §8.1).
    fn from(prot: VmaProt) -> Self {
        if prot.contains_write() {
            Self::RW
        } else if prot.contains_read() || prot.contains_exec() {
            Self::RO
        } else {
            Self::NONE
        }
    }
}

/// Access to the null page, `[0, 64 KiB)`, which no mapping can ever cover.
///
/// A store to it faults, which is what makes a null-pointer write and a stack overflow of a
/// static image end with `SIGSEGV`. A load from it reads zeros instead of faulting, because the
/// toolchain makes correct programs do exactly that: a variadic call that passes no variadic
/// argument hands the callee a null `va_list`, and libc functions such as `fcntl` and `ioctl`
/// read their optional argument before they know whether one was passed
/// (`docs/abi.md` section 3). When the toolchain stops doing so this becomes
/// [`PagePerm::NONE`] (`docs/arch-plan.md` M3-10). A program that never does this can have
/// no access at all already ([`AddressSpace::forbid_null_page_reads`]).
pub const NULL_PAGE_PERM: PagePerm = PagePerm::RO;

/// What the address space says about the pages starting at one address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Span {
    /// The null page.
    Null,
    /// Covered by a VMA with this protection.
    Mapped(VmaProt),
    /// Unmapped, but still being written back by a `munmap` in progress. Whoever is doing that
    /// owns the pages until it finishes.
    Unmapping,
    /// Not mapped.
    Free,
}

impl AddressSpace {
    /// Access to the null page in this address space: [`NULL_PAGE_PERM`] unless
    /// [`Self::forbid_null_page_reads`] was called. A `fork` child inherits it; an `exec` builds
    /// a new address space and starts again from [`NULL_PAGE_PERM`].
    #[must_use]
    pub const fn null_page(&self) -> PagePerm {
        self.null_page
    }

    /// Makes a load from the null page fault too, for an image whose code never reads there on
    /// purpose: a `linux/riscv64` executable, built against stock libc (`docs/abi.md` §16.4).
    /// The Go runtime relies on it: its compiler leaves out the check of a pointer it will
    /// load from at a small offset, and turns the fault into a panic.
    ///
    /// Call it before the address space is charged ([`Self::charge_initial`]) and mirrored.
    pub fn forbid_null_page_reads(&mut self) {
        self.null_page = PagePerm::NONE;
    }

    /// The span starting at page-aligned `cur` and where it ends (at most `limit`).
    fn span_at(&self, cur: u64, limit: u64) -> (Span, u64) {
        if cur < PAGE_SIZE {
            return (Span::Null, PAGE_SIZE.min(limit));
        }
        if let Some(vma) = self.vma_at(cur) {
            return (Span::Mapped(vma.prot), vma.end().min(limit));
        }
        if let Some((&start, &len)) = self.unmapping.range(..=cur).next_back() {
            let end = start.saturating_add(len);
            if end > cur {
                return (Span::Unmapping, end.min(limit));
            }
        }
        let next_vma = self.vmas.range(cur..).next().map(|(&start, _)| start);
        let next_unmapping = self.unmapping.range(cur..).next().map(|(&start, _)| start);
        let end = [next_vma, next_unmapping]
            .into_iter()
            .flatten()
            .fold(limit, u64::min);
        (Span::Free, end)
    }

    /// Makes the pages of `[start, end)` match the address space: pages under a VMA get its
    /// protection and keep what they hold, pages under no VMA are discarded, and the null page
    /// gets [`Self::null_page`].
    ///
    /// The range is widened to whole pages and cut off at [`GuestMem::mem_len`]. Ranges a
    /// `munmap` in progress still has to write back are left alone. If the host refuses a
    /// change the first error is returned after the rest of the range has been tried, so a
    /// failure never leaves more of the range out of step than it has to.
    pub fn mirror_range(&self, mem: &mut dyn GuestMem, start: u64, end: u64) -> Result<(), Errno> {
        let limit = end
            .checked_add(PAGE_SIZE.saturating_sub(1))
            .map_or(u64::MAX, page_align_down)
            .min(page_align_down(mem.mem_len()));
        let mut cur = page_align_down(start);
        let mut first_err = Ok(());
        while cur < limit {
            let (span, span_end) = self.span_at(cur, limit);
            if span_end <= cur {
                break;
            }
            let len = span_end.saturating_sub(cur);
            let res = match span {
                Span::Null => mem.protect_pages(cur, len, self.null_page),
                Span::Mapped(prot) => mem.protect_pages(cur, len, prot.into()),
                Span::Free => mem.discard_pages(cur, len),
                Span::Unmapping => Ok(()),
            };
            if first_err.is_ok() {
                first_err = res;
            }
            cur = span_end;
        }
        first_err
    }

    /// [`Self::mirror_range`] over the whole of `mem`, for a freshly built address space.
    pub fn mirror_all(&self, mem: &mut dyn GuestMem) -> Result<(), Errno> {
        let len = mem.mem_len();
        self.mirror_range(mem, 0, len)
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use wasmos_abi::linux::{MAP_ANONYMOUS, MAP_PRIVATE, PROT_NONE, PROT_READ, PROT_WRITE};
    use wasmos_abi::{DEFAULT_TASK_SIZE, PAGE_SHIFT};

    use super::*;
    use crate::mem::VecGuestMem;
    use crate::mm::{MmapBackingReq, MmapRequest};

    const P: u64 = PAGE_SIZE;

    fn perms(mem: &VecGuestMem, pages: u64) -> Vec<PagePerm> {
        (0..pages).map(|p| mem.page_perm(p)).collect()
    }

    fn anon(mm: &mut AddressSpace, pages: u64, prot: i32) -> u64 {
        mm.mmap(MmapRequest {
            addr: 0,
            len: pages.saturating_mul(P),
            prot,
            flags: MAP_PRIVATE | MAP_ANONYMOUS,
            backing: MmapBackingReq::Anonymous,
        })
        .unwrap_or_else(|e| panic!("mmap: {e:?}"))
    }

    #[test]
    fn protection_maps_to_the_page_access_that_enforces_it() {
        for (prot, perm) in [
            (VmaProt::NONE, PagePerm::NONE),
            (VmaProt::READ, PagePerm::RO),
            (VmaProt::EXEC, PagePerm::RO),
            (VmaProt::RX, PagePerm::RO),
            (VmaProt::WRITE, PagePerm::RW),
            (VmaProt::RW, PagePerm::RW),
            (VmaProt::RWX, PagePerm::RW),
        ] {
            assert_eq!(PagePerm::from(prot), perm, "{prot:?}");
        }
    }

    #[test]
    fn mirror_all_protects_the_null_page_and_unmaps_every_gap() {
        // Image on pages 1..3, then a read-only, a PROT_NONE and a read-write mapping.
        let mut mm = AddressSpace::new_flat(3 * P, DEFAULT_TASK_SIZE);
        let ro = anon(&mut mm, 1, PROT_READ);
        let none = anon(&mut mm, 1, PROT_NONE);
        let rw = anon(&mut mm, 2, PROT_READ | PROT_WRITE);
        assert_eq!((ro, none, rw), (3 * P, 4 * P, 5 * P));
        mm.munmap(5 * P, P).unwrap_or_else(|e| panic!("munmap: {e:?}"));

        let mut mem = VecGuestMem::new(8 * 65_536);
        assert_eq!(mem.write_u64(5 * P, 7), Ok(()));
        assert_eq!(mem.write_u64(4 * P, 9), Ok(()));
        assert_eq!(mm.mirror_all(&mut mem), Ok(()));
        assert_eq!(
            perms(&mem, 8),
            [
                NULL_PAGE_PERM, // the null page: never writable
                PagePerm::RW,
                PagePerm::RW,
                PagePerm::RO,
                PagePerm::NONE, // PROT_NONE
                PagePerm::NONE, // unmapped
                PagePerm::RW,
                PagePerm::NONE, // above every mapping
            ]
        );
        // A PROT_NONE page keeps what it holds; an unmapped one does not.
        let data = mem.as_slice();
        let word = |addr: u64| {
            usize::try_from(addr)
                .ok()
                .and_then(|a| data.get(a..a.saturating_add(8)))
                .map(<[u8]>::to_vec)
        };
        assert_eq!(word(4 * P), Some(9_u64.to_le_bytes().to_vec()));
        assert_eq!(word(5 * P), Some(vec![0; 8]));
    }

    #[test]
    fn mirror_range_touches_whole_pages_inside_the_range_only() {
        let mut mm = AddressSpace::new_flat(2 * P, DEFAULT_TASK_SIZE);
        let a = anon(&mut mm, 2, PROT_READ);
        assert_eq!(a, 2 * P);
        let mut mem = VecGuestMem::new(6 * 65_536);
        // An unaligned range covering part of page 2 mirrors page 2 and nothing else.
        assert_eq!(mm.mirror_range(&mut mem, 2 * P + 5, 2 * P + 9), Ok(()));
        assert_eq!(
            perms(&mem, 6),
            [PagePerm::RW, PagePerm::RW, PagePerm::RO, PagePerm::RW, PagePerm::RW, PagePerm::RW]
        );
        // A range past the end of memory stops at the end, and an empty one does nothing.
        assert_eq!(mm.mirror_range(&mut mem, 5 * P, u64::MAX), Ok(()));
        assert_eq!(mem.page_perm(5), PagePerm::NONE);
        assert_eq!(mm.mirror_range(&mut mem, 0, 0), Ok(()));
        assert_eq!(mem.page_perm(0), PagePerm::RW);
        // No mapping covers the null page, and it is not treated as a gap either.
        assert_ne!(NULL_PAGE_PERM, PagePerm::RW, "a store to the null page must fault");
        assert_eq!(mm.mirror_range(&mut mem, 0, 1), Ok(()));
        assert_eq!(mem.page_perm(0), NULL_PAGE_PERM);
    }

    #[test]
    fn mirror_range_leaves_a_range_that_is_still_being_written_back() {
        let mut mm = AddressSpace::new_flat(2 * P, DEFAULT_TASK_SIZE);
        let a = anon(&mut mm, 3, PROT_READ | PROT_WRITE);
        mm.munmap(a, 3 * P).unwrap_or_else(|e| panic!("munmap: {e:?}"));
        let claims = mm.reserve_unmapping(a.saturating_add(P), a.saturating_add(2 * P));
        let mut mem = VecGuestMem::new(6 * 65_536);
        assert_eq!(mem.write_u64(a.saturating_add(P), 3), Ok(()));
        assert_eq!(mm.mirror_range(&mut mem, a, a.saturating_add(3 * P)), Ok(()));
        let page = a >> PAGE_SHIFT;
        assert_eq!(mem.page_perm(page), PagePerm::NONE);
        assert_eq!(mem.page_perm(page.saturating_add(1)), PagePerm::RW, "left alone");
        assert_eq!(mem.page_perm(page.saturating_add(2)), PagePerm::NONE);
        assert_eq!(mem.read_u64(a.saturating_add(P)), Ok(3));
        mm.finish_unmapping(&claims);
        assert_eq!(mm.mirror_range(&mut mem, a, a.saturating_add(3 * P)), Ok(()));
        assert_eq!(mem.page_perm(page.saturating_add(1)), PagePerm::NONE);
    }
}

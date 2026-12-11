//! The mapping calls of a process with 4 KiB pages (`mm::small`, `docs/arch.md` §6.6).
//!
//! Each handler here takes what the process asked for, in multiples of 4 KiB, and asks the
//! kernel's own handler (`mm`) for whole 64 KiB pages. A process without small pages goes
//! straight through.
//!
//! - A mapping at a fixed address replaces whole kernel pages. Where its first or last one is
//!   shared with a mapping already there, that mapping's bytes are read first and put back,
//!   and the page gets the access of both.
//! - Unmapping gives a kernel page back once none of its small pages is in use.
//! - Changing protection of part of a kernel page can only add access to it.
//!
//! A private mapping of a file with `PROT_EXEC` ends with [`SyscallControl::MapCode`]: such a
//! process has a dynamic linker, and that is how it loads a library's code
//! (`docs/abi.md` §16.10).

#![forbid(unsafe_code)]

use wasmos_abi::linux::{
    MADV_DONTNEED, MAP_ANONYMOUS, MAP_FIXED, MAP_FIXED_NOREPLACE, MAP_PRIVATE, MAP_TYPE,
    MREMAP_FIXED, PROT_EXEC,
};
use wasmos_abi::{Errno, PAGE_SIZE};

use super::mm;
use super::seam::{SyscallControl, SyscallCtx, SyscallOutcome};
use crate::mem::{GuestMem, PagePerm};
use crate::mm::{
    MmapPlan, SMALL_PAGE_SIZE, VmaBacking, VmaProt, VmaSharing, is_page_aligned, page_align_down,
    page_align_up, small_pages_in,
};

/// What a mapping of a process with 4 KiB pages has around the part the caller asked for,
/// in the kernel pages it is made of.
#[derive(Debug, Default)]
pub(super) struct Around {
    /// Bytes from the start of the kernel's mapping to the start of the caller's.
    pub head: u64,
    /// The caller's length: how much of the file is read, from an offset of any 4 KiB.
    pub file_len: u64,
    /// What the kernel pages held before the caller's part, and after it.
    pub before: Vec<u8>,
    pub after: Vec<u8>,
}

impl Around {
    /// `mm::back_new_mapping`, with the caller's content in its place and the rest put back.
    pub(super) fn back(&self, mem: &mut dyn GuestMem, plan: &MmapPlan, file: Option<&[u8]>) -> Result<(), Errno> {
        let (start, len) = (plan.start, plan.aligned_len);
        mem.discard_pages(start, len)?;
        let after_at = self.head.saturating_add(self.file_len);
        let parts = [(0, self.before.as_slice()), (self.head, file.unwrap_or_default()), (after_at, &self.after)];
        if parts.iter().any(|(_, bytes)| !bytes.is_empty()) {
            mem.protect_pages(start, len, PagePerm::RW)?;
            for (at, bytes) in parts.into_iter().filter(|(_, bytes)| !bytes.is_empty()) {
                mem.copy_out(start.saturating_add(at), bytes)?;
            }
        }
        mem.protect_pages(start, len, plan.prot.into())
    }
}

fn enabled(ctx: &SyscallCtx<'_>) -> bool {
    ctx.kernel.active_proc().is_ok_and(|p| p.mm.has_small_pages())
}

const fn is_small_aligned(value: u64) -> bool {
    value & SMALL_PAGE_SIZE.saturating_sub(1) == 0
}

/// `[addr, addr + len)` with its end on a small page, and the kernel pages that hold it.
#[derive(Clone, Copy)]
struct Span {
    start: u64,
    end: u64,
    outer_start: u64,
    outer_end: u64,
}

impl Span {
    fn new(addr: u64, len: u64) -> Result<Self, Errno> {
        if !is_small_aligned(addr) {
            return Err(Errno::Einval);
        }
        let len = len.checked_add(SMALL_PAGE_SIZE.saturating_sub(1)).ok_or(Errno::Enomem)?
            & !SMALL_PAGE_SIZE.saturating_sub(1);
        let end = addr.checked_add(len).ok_or(Errno::Enomem)?;
        let outer_end = page_align_up(end).ok_or(Errno::Enomem)?;
        Ok(Self { start: addr, end, outer_start: page_align_down(addr), outer_end })
    }

    /// The kernel pages the span covers whole.
    fn inner(self) -> (u64, u64) {
        let start = page_align_up(self.start).unwrap_or(self.outer_end);
        (start, page_align_down(self.end).max(start))
    }

    /// The kernel pages the span covers only part of: its first, its last, or one that is both.
    fn partial(self) -> impl Iterator<Item = u64> {
        let last = self.outer_end.saturating_sub(PAGE_SIZE);
        let first = (self.start > self.outer_start).then_some(self.outer_start);
        let last = (self.end < self.outer_end && first != Some(last)).then_some(last);
        first.into_iter().chain(last)
    }
}

fn done(outcome: &SyscallOutcome) -> Option<u64> {
    match outcome {
        SyscallOutcome::Done(value) => u64::try_from(*value).ok(),
        _ => None,
    }
}

/// What the kernel page at `page` holds in `[from, to)` and the access its mapping has, for a
/// mapping about to replace the page; nothing if the page has no mapping or no content.
fn kept(ctx: &mut SyscallCtx<'_>, page: u64, from: u64, to: u64) -> Result<(Vec<u8>, VmaProt), Errno> {
    let (prot, committed) = match ctx.kernel.active_proc()?.mm.vma_at(page) {
        None => return Ok((Vec::new(), VmaProt::NONE)),
        Some(vma) => {
            // Only a private mapping can be put back as a copy of what it held.
            let private = matches!(vma.backing, VmaBacking::Anonymous | VmaBacking::File { .. })
                && vma.sharing == VmaSharing::Private;
            if !private {
                return Err(Errno::Einval);
            }
            (vma.prot, vma.committed)
        }
    };
    if !committed || to <= from {
        return Ok((Vec::new(), prot));
    }
    let mut bytes = vec![0_u8; usize::try_from(to.saturating_sub(from)).map_err(|_| Errno::Enomem)?];
    let hidden = PagePerm::from(prot) == PagePerm::NONE;
    if hidden {
        ctx.mem.protect_pages(page, PAGE_SIZE, PagePerm::RO)?;
    }
    let read = ctx.mem.copy_in(from, &mut bytes);
    if hidden {
        let _ = ctx.mem.protect_pages(page, PAGE_SIZE, PagePerm::NONE);
    }
    read.map(|()| (bytes, prot))
}

fn union(a: VmaProt, b: VmaProt) -> i32 {
    a.to_linux_prot() | b.to_linux_prot()
}

/// `SYS_mmap`.
#[allow(clippy::too_many_arguments)]
pub fn sys_mmap(ctx: &mut SyscallCtx<'_>, addr: u64, len: u64, prot: i32, flags: i32, fd: i32, offset: u64) -> SyscallOutcome {
    if !enabled(ctx) {
        return mm::sys_mmap(ctx, addr, len, prot, flags, fd, offset);
    }
    let anonymous = flags & MAP_ANONYMOUS != 0;
    let fixed = flags & (MAP_FIXED | MAP_FIXED_NOREPLACE) != 0;
    if flags & MAP_TYPE != MAP_PRIVATE {
        // A shared mapping is the same pages in two places: it cannot share a kernel page
        // with anything else.
        if (fixed && !is_page_aligned(addr)) || (!anonymous && !is_page_aligned(offset)) {
            return SyscallOutcome::err(Errno::Einval);
        }
        let out = mm::sys_mmap(ctx, addr, len, prot, flags, fd, offset);
        if let Some(at) = done(&out) {
            note_mapped(ctx, at, len);
        }
        return out;
    }
    if len == 0 || (!anonymous && !is_small_aligned(offset)) {
        return SyscallOutcome::err(Errno::Einval);
    }
    let out = if fixed {
        match mmap_fixed(ctx, addr, len, prot, flags, fd, offset) {
            Ok(out) => out,
            Err(e) => return SyscallOutcome::err(e),
        }
    } else {
        let around = Around { file_len: len, ..Around::default() };
        let out = mm::mmap_pages(ctx, addr, len, prot, flags, fd, offset, Some(&around));
        if let Some(at) = done(&out) {
            note_mapped(ctx, at, len);
        }
        out
    };
    let Some(result) = done(&out) else { return out };
    if anonymous || prot & PROT_EXEC == 0 {
        return out;
    }
    let at = if fixed { addr } else { result };
    let path = ctx.kernel.active_proc().ok().and_then(|p| match &p.mm.vma_at(at)?.backing {
        VmaBacking::File { path, .. } => Some(path.clone()),
        _ => None,
    });
    match path {
        Some(path) => SyscallOutcome::Control(SyscallControl::MapCode {
            result: i64::try_from(result).unwrap_or(0),
            addr: at,
            offset,
            path,
        }),
        None => out,
    }
}

/// A shared mapping made by a call other than `mmap` (`shmat`) at `[at, at + len)`.
pub(super) fn note_shared(ctx: &mut SyscallCtx<'_>, at: u64, len: u64) {
    if enabled(ctx) {
        note_mapped(ctx, at, len);
    }
}

/// A new mapping at `[at, at + len)`, placed by the kernel: its last kernel page is in use
/// as far as the mapping goes.
fn note_mapped(ctx: &mut SyscallCtx<'_>, at: u64, len: u64) {
    let (Ok(span), Ok(p)) = (Span::new(at, len), ctx.kernel.active_proc_mut()) else { return };
    p.mm.forget_small(span.outer_start, span.outer_end);
    for page in span.partial() {
        p.mm.set_small_in_use(page, small_pages_in(page, span.start, span.end));
    }
}

/// A private mapping at the address the caller gave.
#[allow(clippy::too_many_arguments)]
fn mmap_fixed(ctx: &mut SyscallCtx<'_>, addr: u64, len: u64, prot: i32, flags: i32, fd: i32, offset: u64) -> Result<SyscallOutcome, Errno> {
    let span = Span::new(addr, len)?;
    let wanted = VmaProt::from_linux_prot(prot)?;
    let (inner_start, inner_end) = span.inner();
    let mut around = Around {
        head: span.start.saturating_sub(span.outer_start),
        file_len: span.end.saturating_sub(span.start),
        ..Around::default()
    };
    let mut access = prot;
    let mut in_use = Vec::new();
    for page in span.partial() {
        let asked = small_pages_in(page, span.start, span.end);
        let before = ctx.kernel.active_proc()?.mm.small_in_use(page);
        if flags & MAP_FIXED_NOREPLACE != 0 && before & asked != 0 {
            return Err(Errno::Eexist);
        }
        in_use.push((page, before | asked));
        if page < span.start {
            let (bytes, had) = kept(ctx, page, page, span.start)?;
            around.before = bytes;
            access |= union(had, wanted);
        }
        let page_end = page.saturating_add(PAGE_SIZE);
        if span.end < page_end {
            let (bytes, had) = kept(ctx, page, span.end, page_end)?;
            around.after = bytes;
            access |= union(had, wanted);
        }
    }
    let replaces = flags & MAP_FIXED_NOREPLACE == 0;
    if !replaces && ctx.kernel.active_proc()?.mm.overlaps_any(inner_start, inner_end) {
        return Err(Errno::Eexist);
    }
    let flags = (flags & !MAP_FIXED_NOREPLACE) | MAP_FIXED;
    let outer_len = span.outer_end.saturating_sub(span.outer_start);
    let out = mm::mmap_pages(ctx, span.outer_start, outer_len, access, flags, fd, offset, Some(&around));
    if done(&out).is_none() {
        return Ok(out);
    }
    if let Ok(p) = ctx.kernel.active_proc_mut() {
        p.mm.forget_small(span.outer_start, span.outer_end);
        for (page, bits) in in_use {
            p.mm.set_small_in_use(page, bits);
        }
    }
    // The kernel pages the mapping has to itself get the access it asked for and no more.
    if access != prot && inner_start < inner_end {
        let _ = mm::sys_mprotect(ctx, inner_start, inner_end.saturating_sub(inner_start), prot);
    }
    Ok(SyscallOutcome::ok(i64::try_from(addr).unwrap_or(0)))
}

/// `SYS_munmap`.
pub fn sys_munmap(ctx: &mut SyscallCtx<'_>, addr: u64, len: u64) -> SyscallOutcome {
    if !enabled(ctx) {
        return mm::sys_munmap(ctx, addr, len);
    }
    if len == 0 {
        return SyscallOutcome::err(Errno::Einval);
    }
    let span = match Span::new(addr, len) {
        Ok(span) => span,
        Err(e) => return SyscallOutcome::err(e),
    };
    // A kernel page goes when the last of its small pages does. Nothing is recorded until
    // the kernel's handler is done: it may block and be entered again, and then finds the
    // address space as it left it, which is what this plan is made from.
    let (mut start, mut end) = (span.outer_start, span.outer_end);
    let mut left = Vec::new();
    for page in span.partial() {
        let Ok(p) = ctx.kernel.active_proc() else { return SyscallOutcome::err(Errno::Esrch) };
        let rest = p.mm.small_in_use(page) & !small_pages_in(page, span.start, span.end);
        left.push((page, rest));
        if rest != 0 && page == span.outer_start {
            start = page.saturating_add(PAGE_SIZE);
        } else if rest != 0 {
            end = page;
        }
    }
    if start < end {
        let out = mm::sys_munmap(ctx, start, end.saturating_sub(start));
        if out != SyscallOutcome::ok(0) {
            return out;
        }
    }
    if let Ok(p) = ctx.kernel.active_proc_mut() {
        p.mm.forget_small(span.outer_start, span.outer_end);
        for (page, rest) in left {
            p.mm.set_small_in_use(page, rest);
        }
    }
    SyscallOutcome::ok(0)
}

/// `SYS_mprotect`.
pub fn sys_mprotect(ctx: &mut SyscallCtx<'_>, addr: u64, len: u64, prot: i32) -> SyscallOutcome {
    if !enabled(ctx) {
        return mm::sys_mprotect(ctx, addr, len, prot);
    }
    let (span, wanted) = match (Span::new(addr, len), VmaProt::from_linux_prot(prot)) {
        (Ok(span), Ok(wanted)) => (span, wanted),
        (Err(e), _) | (_, Err(e)) => return SyscallOutcome::err(e),
    };
    if len == 0 {
        return SyscallOutcome::ok(0);
    }
    for page in span.partial() {
        let had = match ctx.kernel.active_proc().map(|p| p.mm.vma_at(page).map(|vma| vma.prot)) {
            Ok(Some(had)) => had,
            Ok(None) => return SyscallOutcome::err(Errno::Enomem),
            Err(e) => return SyscallOutcome::err(e),
        };
        let both = union(had, wanted);
        if both != had.to_linux_prot() {
            let out = mm::sys_mprotect(ctx, page, PAGE_SIZE, both);
            if out != SyscallOutcome::ok(0) {
                return out;
            }
        }
    }
    let (start, end) = span.inner();
    if start < end {
        return mm::sys_mprotect(ctx, start, end.saturating_sub(start), prot);
    }
    SyscallOutcome::ok(0)
}

/// `SYS_madvise`. Advice applies to the kernel pages the range covers whole. `MADV_DONTNEED`
/// also empties the rest of a private anonymous range, which a caller relies on.
pub fn sys_madvise(ctx: &mut SyscallCtx<'_>, addr: u64, len: u64, advice: i32) -> SyscallOutcome {
    if !enabled(ctx) {
        return mm::sys_madvise(ctx, addr, len, advice);
    }
    let span = match Span::new(addr, len) {
        Ok(span) => span,
        Err(e) => return SyscallOutcome::err(e),
    };
    let (start, end) = span.inner();
    if advice == MADV_DONTNEED {
        for page in span.partial() {
            let (from, to) = (span.start.max(page), span.end.min(page.saturating_add(PAGE_SIZE)));
            let writable = ctx.kernel.active_proc().is_ok_and(|p| {
                p.mm.vma_at(page).is_some_and(|vma| {
                    vma.backing == VmaBacking::Anonymous
                        && vma.sharing == VmaSharing::Private
                        && vma.committed
                        && PagePerm::from(vma.prot) == PagePerm::RW
                })
            });
            let zeros = vec![0_u8; usize::try_from(to.saturating_sub(from)).unwrap_or(0)];
            if writable {
                let _ = ctx.mem.copy_out(from, &zeros);
            }
        }
    }
    if start < end {
        return mm::sys_madvise(ctx, start, end.saturating_sub(start), advice);
    }
    // Nothing whole to advise about: the call still says whether the arguments make sense.
    mm::sys_madvise(ctx, span.outer_start, 0, advice)
}

/// `SYS_mremap`, for a mapping that starts on a kernel page: one the kernel placed. Any other
/// is refused, and the caller allocates and copies as it does when the kernel cannot move one.
pub fn sys_mremap(ctx: &mut SyscallCtx<'_>, old_addr: u64, old_size: u64, new_size: u64, flags: i32, new_addr: u64) -> SyscallOutcome {
    if let Err(e) = super::mm_limits::may_remap(ctx, old_addr, old_size, new_size) {
        return SyscallOutcome::err(e);
    }
    if !enabled(ctx) {
        return mm::sys_mremap(ctx, old_addr, old_size, new_size, flags, new_addr);
    }
    if !is_small_aligned(old_addr) || (flags & MREMAP_FIXED != 0 && !is_small_aligned(new_addr)) {
        return SyscallOutcome::err(Errno::Einval);
    }
    if !is_page_aligned(old_addr) || (flags & MREMAP_FIXED != 0 && !is_page_aligned(new_addr)) {
        return SyscallOutcome::err(Errno::Enomem);
    }
    let out = mm::sys_mremap(ctx, old_addr, old_size, new_size, flags, new_addr);
    if let Some(at) = done(&out) {
        if let (Ok(old), Ok(p)) = (Span::new(old_addr, old_size), ctx.kernel.active_proc_mut()) {
            p.mm.forget_small(old.outer_start, old.outer_end);
        }
        note_mapped(ctx, at, new_size);
    }
    out
}

/// `SYS_msync`: of the kernel pages that hold the range.
pub fn sys_msync(ctx: &mut SyscallCtx<'_>, addr: u64, len: u64, flags: i32) -> SyscallOutcome {
    if !enabled(ctx) || !is_small_aligned(addr) {
        return mm::sys_msync(ctx, addr, len, flags);
    }
    let start = page_align_down(addr);
    mm::sys_msync(ctx, start, len.saturating_add(addr.saturating_sub(start)), flags)
}

#[cfg(test)]
#[path = "small_pages_tests.rs"]
mod tests;

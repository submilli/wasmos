//! Seeded property test: after any sequence of memory syscalls, the pages behind the memory
//! are exactly what the address space says (`docs/arch.md` §6.2; `docs/arch-plan.md` M3-04).
//!
//! Two things are checked after every call, for every page of the memory:
//! - **access**: the null page has [`NULL_PAGE_PERM`], a page under a VMA has the access that
//!   enforces the VMA's protection, and every other page has none;
//! - **content**: a mapped page holds what a model of the syscalls says it holds, whatever its
//!   protection, and a page under no VMA holds nothing.

#![allow(clippy::panic)]

use std::collections::BTreeMap;

use wasmos_abi::linux::{
    MADV_DONTNEED, MAP_FIXED, MAP_PRIVATE, MREMAP_DONTUNMAP, MREMAP_MAYMOVE, PROT_NONE, PROT_READ,
    PROT_WRITE,
};
use wasmos_abi::{Errno, PAGE_SHIFT};

use super::*;
use crate::mem::{GuestMem, PagePerm};
use crate::mm::{NULL_PAGE_PERM, VmaBacking};
use crate::syscall::SyscallHarness;

const ANON_PRIV: i32 = MAP_PRIVATE | MAP_ANONYMOUS;
const PROTS: [i32; 4] = [PROT_NONE, PROT_READ, PROT_WRITE, PROT_READ | PROT_WRITE];

/// xorshift64*: deterministic, so a failure names the seed and step that reproduce it.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next().checked_rem(n).unwrap_or(0)
    }

    fn pick<T: Copy>(&mut self, items: &[T]) -> Option<T> {
        let idx = usize::try_from(self.below(u64::try_from(items.len()).unwrap_or(1))).ok()?;
        items.get(idx).copied()
    }
}

/// What each page created by the test holds in its first word.
type Model = BTreeMap<u64, u64>;

fn done(out: SyscallOutcome) -> i64 {
    match out {
        SyscallOutcome::Done(v) => v,
        other => panic!("memory syscalls finish at once on a growable memory, got {other:?}"),
    }
}

/// A call on a range the test knows to be mapped may run out of memory and nothing else: in
/// particular the protection of the range must never make the kernel's own work fail.
fn done_or_enomem(out: SyscallOutcome, what: &str) -> i64 {
    let ret = done(out);
    assert!(ret >= 0 || ret == Errno::Enomem.to_syscall_ret(), "{what} failed with {ret}");
    ret
}

fn first_word(h: &SyscallHarness, page: u64) -> u64 {
    let at = usize::try_from(page << PAGE_SHIFT).unwrap_or(usize::MAX);
    let bytes = h.mem.as_slice().get(at..at.saturating_add(8));
    bytes
        .and_then(|b| <[u8; 8]>::try_from(b).ok())
        .map_or(u64::MAX, u64::from_le_bytes)
}

fn assert_mirrored(h: &SyscallHarness, model: &Model, what: &str) {
    let mm = &h.kernel.processes.get(&1).unwrap_or_else(|| panic!("process 1")).mm;
    for page in 0..(h.mem.mem_len() >> PAGE_SHIFT) {
        let vma = mm.vma_at(page << PAGE_SHIFT);
        let expected = match (page, vma) {
            (0, _) => NULL_PAGE_PERM,
            (_, Some(vma)) => PagePerm::from(vma.prot),
            (_, None) => PagePerm::NONE,
        };
        assert_eq!(h.mem.page_perm(page), expected, "{what}: access of page {page}");
        match (vma, model.get(&page)) {
            (Some(_), Some(&word)) => {
                assert_eq!(first_word(h, page), word, "{what}: content of page {page}");
            }
            (None, _) if page > 0 => {
                assert_eq!(first_word(h, page), 0, "{what}: unmapped page {page} holds data");
            }
            _ => {}
        }
    }
}

/// The anonymous mappings the test may change, as `(first page, pages)`.
fn anon_vmas(h: &SyscallHarness) -> Vec<(u64, u64)> {
    let mm = &h.kernel.processes.get(&1).unwrap_or_else(|| panic!("process 1")).mm;
    mm.iter_vmas()
        .filter(|v| matches!(v.backing, VmaBacking::Anonymous) && v.start >= mm.brk_end())
        .map(|v| (v.start >> PAGE_SHIFT, v.len >> PAGE_SHIFT))
        .collect()
}

/// A random run of pages inside one of the test's mappings.
fn pick_range(h: &SyscallHarness, rng: &mut Rng) -> Option<(u64, u64)> {
    let (first, pages) = rng.pick(&anon_vmas(h))?;
    let skip = rng.below(pages);
    let take = rng.below(pages.saturating_sub(skip)).saturating_add(1);
    Some((first.saturating_add(skip), take))
}

fn bytes(pages: u64) -> u64 {
    pages << PAGE_SHIFT
}

fn step(h: &mut SyscallHarness, rng: &mut Rng, model: &mut Model) -> String {
    let fresh = |model: &mut Model, first: u64, pages: u64| {
        for page in first..first.saturating_add(pages) {
            model.insert(page, 0);
        }
    };
    let forget = |model: &mut Model, first: u64, pages: u64| {
        for page in first..first.saturating_add(pages) {
            model.remove(&page);
        }
    };
    match rng.below(8) {
        0 | 1 => {
            let (pages, prot) = (rng.below(4).saturating_add(1), rng.pick(&PROTS).unwrap_or(0));
            let ret = done(h.call(|c| sys_mmap(c, 0, bytes(pages), prot, ANON_PRIV, -1, 0)));
            if let Ok(addr) = u64::try_from(ret) {
                fresh(model, addr >> PAGE_SHIFT, pages);
            }
            format!("mmap({pages} pages, prot {prot}) = {ret:#x}")
        }
        2 => {
            let Some((first, pages)) = pick_range(h, rng) else {
                return "mmap(MAP_FIXED): nothing mapped".to_string();
            };
            let prot = rng.pick(&PROTS).unwrap_or(0);
            let flags = ANON_PRIV | MAP_FIXED;
            let out = h.call(|c| sys_mmap(c, bytes(first), bytes(pages), prot, flags, -1, 0));
            let ret = done_or_enomem(out, "mmap(MAP_FIXED)");
            if ret >= 0 {
                fresh(model, first, pages);
            }
            format!("mmap(MAP_FIXED, page {first}, {pages} pages, prot {prot}) = {ret:#x}")
        }
        3 => {
            let Some((first, pages)) = pick_range(h, rng) else {
                return "munmap: nothing mapped".to_string();
            };
            let ret = done_or_enomem(h.call(|c| sys_munmap(c, bytes(first), bytes(pages))), "munmap");
            if ret == 0 {
                forget(model, first, pages);
            }
            format!("munmap(page {first}, {pages} pages) = {ret}")
        }
        4 => {
            let Some((first, pages)) = pick_range(h, rng) else {
                return "mprotect: nothing mapped".to_string();
            };
            let prot = rng.pick(&PROTS).unwrap_or(0);
            let out = h.call(|c| sys_mprotect(c, bytes(first), bytes(pages), prot));
            let ret = done_or_enomem(out, "mprotect");
            format!("mprotect(page {first}, {pages} pages, prot {prot}) = {ret}")
        }
        5 => {
            // The kernel writes where the guest could: a page that takes the write gets a new
            // word, and one that refuses it keeps the old.
            let Some((first, _)) = pick_range(h, rng) else {
                return "write: nothing mapped".to_string();
            };
            let word = rng.next() | 1;
            let res = h.mem.write_u64(bytes(first), word);
            if res.is_ok() {
                model.insert(first, word);
            }
            format!("write(page {first}) = {res:?}")
        }
        6 => {
            let Some((first, pages)) = pick_range(h, rng) else {
                return "madvise: nothing mapped".to_string();
            };
            let out = h.call(|c| sys_madvise(c, bytes(first), bytes(pages), MADV_DONTNEED));
            let ret = done_or_enomem(out, "madvise");
            if ret == 0 {
                fresh(model, first, pages);
            }
            format!("madvise(MADV_DONTNEED, page {first}, {pages} pages) = {ret}")
        }
        _ => {
            let Some((first, pages)) = pick_range(h, rng) else {
                return "mremap: nothing mapped".to_string();
            };
            let dont_unmap = rng.below(4) == 0;
            let new_pages = if dont_unmap { pages } else { rng.below(6).saturating_add(1) };
            let flags = MREMAP_MAYMOVE | if dont_unmap { MREMAP_DONTUNMAP } else { 0 };
            let (old, new) = (bytes(pages), bytes(new_pages));
            let out = h.call(|c| sys_mremap(c, bytes(first), old, new, flags, 0));
            let ret = done_or_enomem(out, "mremap");
            if let Ok(addr) = u64::try_from(ret) {
                let moved_to = addr >> PAGE_SHIFT;
                let held: Vec<Option<u64>> = (first..first.saturating_add(pages))
                    .map(|page| model.get(&page).copied())
                    .collect();
                if moved_to != first {
                    if dont_unmap {
                        fresh(model, first, pages);
                    } else {
                        forget(model, first, pages);
                    }
                } else if new_pages < pages {
                    forget(model, first.saturating_add(new_pages), pages.saturating_sub(new_pages));
                }
                for (page, idx) in (moved_to..moved_to.saturating_add(new_pages)).zip(0_usize..) {
                    match held.get(idx).copied() {
                        Some(Some(word)) => model.insert(page, word),
                        Some(None) => model.remove(&page),
                        None => model.insert(page, 0),
                    };
                }
            }
            format!("mremap(page {first}, {pages} -> {new_pages} pages, flags {flags}) = {ret:#x}")
        }
    }
}

#[test]
fn pages_mirror_the_address_space_after_every_memory_syscall() {
    for seed in 1..=24_u64 {
        let mut h = SyscallHarness::new();
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let mut model = Model::new();
        {
            let proc = h.kernel.processes.get(&1).unwrap_or_else(|| panic!("process 1"));
            assert_eq!(proc.mm.mirror_all(&mut h.mem), Ok(()));
        }
        assert_mirrored(&h, &model, "start");
        // The heap first, while no mapping is in its way: growing it maps empty pages,
        // shrinking unmaps them, and growing again does not bring their content back.
        let brk = u64::try_from(done(h.call(|c| sys_brk(c, 0)))).unwrap_or(0);
        let top = brk.saturating_add(bytes(2));
        for round in 0..2 {
            assert_eq!(done(h.call(|c| sys_brk(c, top))), i64::try_from(top).unwrap_or(0));
            assert_mirrored(&h, &model, &format!("seed {seed}: brk grow {round}"));
            assert_eq!(h.mem.read_u64(brk), Ok(0), "seed {seed}: grown heap is empty");
            assert_eq!(h.mem.write_u64(brk, seed), Ok(()));
            assert_eq!(done(h.call(|c| sys_brk(c, brk))), i64::try_from(brk).unwrap_or(0));
            assert_mirrored(&h, &model, &format!("seed {seed}: brk shrink {round}"));
            assert_eq!(h.mem.read_u64(brk), Err(Errno::Efault));
        }
        for n in 0..200 {
            let what = step(&mut h, &mut rng, &mut model);
            assert_mirrored(&h, &model, &format!("seed {seed}, step {n}: {what}"));
        }
    }
}

//! Unit tests for [`AddressSpace`] VMA tree, placement policy (`Flat` vs `Sparse` / `DYN_BASE`),
//! `brk`, `mmap`, `munmap`, `mprotect`, `mremap`, `madvise`, `msync`, kernel regions, and fork
//! cloning (`docs/arch-plan.md` M3-01).

#![allow(clippy::panic)]

use wasmos_abi::linux::{
    MADV_DONTFORK, MADV_DONTNEED, MADV_DOFORK, MADV_FREE, MADV_KEEPONFORK, MADV_NORMAL,
    MADV_POPULATE_READ, MADV_POPULATE_WRITE, MADV_RANDOM, MADV_REMOVE, MADV_SEQUENTIAL,
    MADV_WIPEONFORK, MAP_ANONYMOUS, MAP_FIXED, MAP_FIXED_NOREPLACE, MAP_PRIVATE, MAP_SHARED,
    MREMAP_DONTUNMAP, MREMAP_FIXED, MREMAP_MAYMOVE, MS_ASYNC, MS_SYNC, PROT_EXEC, PROT_NONE,
    PROT_READ, PROT_WRITE,
};
use wasmos_abi::{DEFAULT_TASK_SIZE, DYN_BASE, Errno, PAGE_SIZE};

use super::*;

const RW: i32 = PROT_READ | PROT_WRITE;
const RX: i32 = PROT_READ | PROT_EXEC;
const ANON_PRIV: i32 = MAP_PRIVATE | MAP_ANONYMOUS;

fn anon_req(addr: u64, len: u64, prot: i32, flags: i32) -> MmapRequest {
    MmapRequest {
        addr,
        len,
        prot,
        flags,
        backing: MmapBackingReq::Anonymous,
    }
}

#[test]
fn sparse_placement_places_mmap_at_or_above_dyn_base_and_enforces_exec_boundary() {
    let mut mm = AddressSpace::new_sparse(PAGE_SIZE.saturating_mul(4), DEFAULT_TASK_SIZE);
    assert_eq!(mm.vma_at(0), None, "page 0 must never be mapped");
    assert_eq!(mm.mmap_floor(), DYN_BASE);

    // Non-fixed mmap lands at DYN_BASE even when image ends far below DYN_BASE.
    let a1 = mm.mmap(anon_req(0, PAGE_SIZE.saturating_mul(2), RW, ANON_PRIV));
    assert_eq!(a1, Ok(DYN_BASE));

    // PROT_EXEC allowed at or above DYN_BASE in Sparse mode.
    let exec_addr = mm.mmap(anon_req(0, PAGE_SIZE, RX, ANON_PRIV));
    assert_eq!(exec_addr, Ok(DYN_BASE.saturating_add(PAGE_SIZE.saturating_mul(2))));

    // PROT_EXEC below DYN_BASE via MAP_FIXED or mprotect fails with EACCES.
    let low_addr = PAGE_SIZE.saturating_mul(8);
    assert_eq!(
        mm.mmap(anon_req(low_addr, PAGE_SIZE, RX, ANON_PRIV | MAP_FIXED)),
        Err(Errno::Eacces)
    );
    assert_eq!(
        mm.mmap(anon_req(low_addr, PAGE_SIZE, RW, ANON_PRIV | MAP_FIXED)),
        Ok(low_addr)
    );
    assert_eq!(mm.mprotect(low_addr, PAGE_SIZE, RX), Err(Errno::Eacces));
    assert_eq!(mm.mprotect(DYN_BASE, PAGE_SIZE, RX), Ok(()));

    // brk grows freely below DYN_BASE until it hits low_addr.
    assert_eq!(mm.brk(PAGE_SIZE.saturating_mul(8)), PAGE_SIZE.saturating_mul(8));
    assert_eq!(
        mm.brk(PAGE_SIZE.saturating_mul(9)),
        PAGE_SIZE.saturating_mul(8)
    );
    assert_eq!(mm.check_invariants(), Ok(()));
}

#[test]
fn sparse_non_exec_falls_back_below_dyn_base_only_when_upper_region_is_full() {
    let init_brk = PAGE_SIZE.saturating_mul(4);
    let task_size = DYN_BASE.saturating_add(PAGE_SIZE.saturating_mul(4));
    let mut mm = AddressSpace::new_sparse(init_brk, task_size);

    // Fill the entire `[DYN_BASE, task_size)` region with PROT_NONE.
    assert_eq!(
        mm.mmap(anon_req(0, PAGE_SIZE.saturating_mul(4), PROT_NONE, ANON_PRIV)),
        Ok(DYN_BASE)
    );
    // PROT_EXEC must still never fall back below DYN_BASE.
    assert_eq!(
        mm.mmap(anon_req(0, PAGE_SIZE, RX, ANON_PRIV)),
        Err(Errno::Enomem)
    );
    // Non-exec mapping falls back to `[init_brk, DYN_BASE)`, blocking brk once placed there.
    let fallback_len = DYN_BASE.saturating_sub(init_brk);
    assert_eq!(
        mm.mmap(anon_req(0, fallback_len, PROT_NONE, ANON_PRIV)),
        Ok(init_brk)
    );
    assert_eq!(mm.brk(init_brk.saturating_add(PAGE_SIZE)), init_brk);
    assert_eq!(
        mm.mmap(anon_req(0, PAGE_SIZE, PROT_NONE, ANON_PRIV)),
        Err(Errno::Enomem)
    );
    assert_eq!(mm.check_invariants(), Ok(()));
}

#[test]
fn sparse_placement_above_large_image_uses_end_of_heap_when_higher_than_dyn_base() {
    let big_brk = DYN_BASE.saturating_add(PAGE_SIZE.saturating_mul(8));
    let mut mm = AddressSpace::new_sparse(big_brk, DEFAULT_TASK_SIZE);
    assert_eq!(mm.mmap_floor(), big_brk);
    assert_eq!(mm.mmap(anon_req(0, PAGE_SIZE, RW, ANON_PRIV)), Ok(big_brk));
    assert_eq!(mm.check_invariants(), Ok(()));
}

#[test]
fn flat_mode_refuses_prot_exec_and_places_compactly_above_brk() {
    let init_brk = PAGE_SIZE.saturating_mul(4);
    let mut mm = AddressSpace::new_flat(init_brk, DEFAULT_TASK_SIZE);
    assert_eq!(mm.mmap_floor(), init_brk);

    assert_eq!(
        mm.mmap(anon_req(0, PAGE_SIZE, RX, ANON_PRIV)),
        Err(Errno::Eacces)
    );
    let a = mm.mmap(anon_req(0, PAGE_SIZE.saturating_mul(2), RW, ANON_PRIV));
    assert_eq!(a, Ok(init_brk));
    assert_eq!(mm.mprotect(init_brk, PAGE_SIZE, RX), Err(Errno::Eacces));
    assert_eq!(mm.mprotect(DYN_BASE, PAGE_SIZE, RX), Err(Errno::Eacces));
    assert_eq!(mm.check_invariants(), Ok(()));
}

#[test]
fn vma_splitting_coalescing_mprotect_and_commit_accounting() {
    let mut mm = AddressSpace::new_sparse(PAGE_SIZE.saturating_mul(4), DEFAULT_TASK_SIZE);
    let base = mm.mmap(anon_req(0, PAGE_SIZE.saturating_mul(4), RW, ANON_PRIV)).unwrap_or(0);
    assert_eq!(base, DYN_BASE);
    assert_eq!(mm.vma_count(), 2); // image + 4-page anon

    // Protect middle two pages as PROT_NONE -> splits into 3 VMAs; pages keep content so they
    // stay committed until unmapped or dropped with MADV_DONTNEED (docs/arch.md §6.3).
    let mid = base.saturating_add(PAGE_SIZE);
    let committed_before = mm.committed_bytes();
    assert_eq!(mm.mprotect(mid, PAGE_SIZE.saturating_mul(2), PROT_NONE), Ok(()));
    assert_eq!(mm.vma_count(), 4);
    assert_eq!(mm.committed_bytes(), committed_before);
    assert_eq!(mm.vma_at(mid).map(|v| (v.prot, v.committed)), Some((VmaProt::NONE, true)));
    assert_eq!(mm.check_access(mid, 16, false, false), Err(Errno::Efault));

    // MADV_DONTNEED on PROT_NONE private anonymous pages drops their committed charge.
    assert!(mm.madvise(mid, PAGE_SIZE.saturating_mul(2), MADV_DONTNEED).is_ok());
    assert_eq!(
        mm.committed_bytes(),
        committed_before.saturating_sub(PAGE_SIZE.saturating_mul(2))
    );
    assert_eq!(mm.vma_at(mid).map(|v| v.committed), Some(false));

    // A fresh PROT_NONE mapping holds no pages and is free.
    let guard_base = mm.mmap(anon_req(0, PAGE_SIZE.saturating_mul(3), PROT_NONE, ANON_PRIV)).unwrap_or(0);
    assert_eq!(
        mm.committed_bytes(),
        committed_before.saturating_sub(PAGE_SIZE.saturating_mul(2))
    );
    assert_eq!(mm.munmap(guard_base, PAGE_SIZE.saturating_mul(3)).map(|_| ()), Ok(()));

    // Restore middle to RW -> re-commits and coalesces back into a single 4-page VMA!
    assert_eq!(mm.mprotect(mid, PAGE_SIZE.saturating_mul(2), RW), Ok(()));
    assert_eq!(mm.committed_bytes(), committed_before);
    assert_eq!(mm.vma_count(), 2);
    assert_eq!(mm.vma_at(base).map(|v| v.len), Some(PAGE_SIZE.saturating_mul(4)));

    // mprotect over an unmapped gap fails with ENOMEM atomically.
    assert_eq!(mm.munmap(mid, PAGE_SIZE).map(|_| ()), Ok(()));
    assert_eq!(
        mm.mprotect(base, PAGE_SIZE.saturating_mul(3), PROT_READ),
        Err(Errno::Enomem)
    );
    assert_eq!(mm.vma_at(base).map(|v| v.prot), Some(VmaProt::RW));
    assert_eq!(mm.check_invariants(), Ok(()));
}

#[test]
fn map_fixed_noreplace_page_zero_and_kernel_block_protection() {
    let kb_start = PAGE_SIZE.saturating_mul(3);
    let regions = [
        InitialRegion {
            start: PAGE_SIZE,
            len: PAGE_SIZE.saturating_mul(2),
            prot: VmaProt::RW,
            kind: KernelVmaKind::Image,
        },
        InitialRegion {
            start: kb_start,
            len: PAGE_SIZE,
            prot: VmaProt::RW,
            kind: KernelVmaKind::KernelBlock,
        },
    ];
    let mut mm = AddressSpace::from_initial_regions(
        AddressSpaceMode::Sparse,
        &regions,
        PAGE_SIZE.saturating_mul(4),
        DEFAULT_TASK_SIZE,
    );

    // Page 0 cannot be mapped or protected.
    assert_eq!(
        mm.mmap(anon_req(0, PAGE_SIZE, RW, ANON_PRIV | MAP_FIXED)),
        Err(Errno::Einval)
    );
    assert_eq!(mm.mprotect(0, PAGE_SIZE, RW), Err(Errno::Enomem));

    // KernelBlock cannot be unmapped, reprotected, or overwritten by MAP_FIXED.
    assert_eq!(mm.munmap(kb_start, PAGE_SIZE), Err(Errno::Einval));
    assert_eq!(mm.mprotect(kb_start, PAGE_SIZE, PROT_NONE), Err(Errno::Eacces));
    assert_eq!(
        mm.mmap(anon_req(kb_start, PAGE_SIZE, RW, ANON_PRIV | MAP_FIXED)),
        Err(Errno::Eacces)
    );
    assert_eq!(mm.madvise(kb_start, PAGE_SIZE, MADV_DONTNEED), Err(Errno::Einval));

    // MAP_FIXED_NOREPLACE fails with EEXIST on overlap, succeeds on free address.
    let target = DYN_BASE.saturating_add(PAGE_SIZE.saturating_mul(4));
    assert_eq!(
        mm.mmap(anon_req(target, PAGE_SIZE, RW, ANON_PRIV | MAP_FIXED_NOREPLACE)),
        Ok(target)
    );
    assert_eq!(
        mm.mmap(anon_req(target, PAGE_SIZE, RW, ANON_PRIV | MAP_FIXED_NOREPLACE)),
        Err(Errno::Eexist)
    );
    assert_eq!(
        mm.mmap(anon_req(target, PAGE_SIZE, PROT_READ, ANON_PRIV | MAP_FIXED)),
        Ok(target)
    );
    assert_eq!(mm.vma_at(target).map(|v| v.prot), Some(VmaProt::READ));
    assert_eq!(mm.check_invariants(), Ok(()));
}

#[test]
fn brk_grows_shrinks_and_respects_vma_collisions() {
    let brk0 = PAGE_SIZE.saturating_mul(4);
    let mut mm = AddressSpace::new_sparse(brk0, DEFAULT_TASK_SIZE);

    assert_eq!(mm.brk(0), brk0);
    assert_eq!(mm.brk(PAGE_SIZE), brk0);
    let b1 = brk0.saturating_add(0x4000);
    assert_eq!(mm.brk(b1), b1);
    assert!(mm.is_range_mapped(brk0, PAGE_SIZE));

    let b2 = brk0.saturating_add(PAGE_SIZE.saturating_mul(2).saturating_add(128));
    assert_eq!(mm.brk(b2), b2);
    assert!(mm.is_range_mapped(brk0, PAGE_SIZE.saturating_mul(3)));

    // Shrink back to brk0 + PAGE_SIZE -> frees top 2 heap pages.
    let shrunk = brk0.saturating_add(PAGE_SIZE);
    assert_eq!(mm.brk(shrunk), shrunk);
    assert!(mm.is_range_mapped(brk0, PAGE_SIZE));
    assert_eq!(mm.vma_at(shrunk), None);

    // Block above shrunk break with MAP_FIXED -> brk stops at the obstacle.
    let obstacle = shrunk.saturating_add(PAGE_SIZE);
    assert_eq!(
        mm.mmap(anon_req(obstacle, PAGE_SIZE, RW, ANON_PRIV | MAP_FIXED)),
        Ok(obstacle)
    );
    assert_eq!(mm.brk(obstacle), obstacle);
    assert_eq!(mm.brk(obstacle.saturating_add(1)), obstacle);
    assert_eq!(mm.check_invariants(), Ok(()));
}

#[test]
fn mremap_shrink_inplace_grow_maymove_fixed_and_dontunmap() {
    let mut mm = AddressSpace::new_sparse(PAGE_SIZE.saturating_mul(4), DEFAULT_TASK_SIZE);
    let a = mm.mmap(anon_req(0, PAGE_SIZE.saturating_mul(2), RW, ANON_PRIV)).unwrap_or(0);
    let b = mm.mmap(anon_req(0, PAGE_SIZE, PROT_READ, ANON_PRIV)).unwrap_or(0);
    assert_eq!(b, a.saturating_add(PAGE_SIZE.saturating_mul(2)));

    // Growing `a` without MREMAP_MAYMOVE fails because `b` blocks expansion.
    assert_eq!(
        mm.mremap(MremapRequest {
            old_addr: a,
            old_size: PAGE_SIZE.saturating_mul(2),
            new_size: PAGE_SIZE.saturating_mul(3),
            flags: 0,
            new_addr: 0,
        }),
        Err(Errno::Enomem)
    );

    // With MREMAP_MAYMOVE, `a` moves past `b` and unmaps the old 2 pages.
    let moved = mm
        .mremap(MremapRequest {
            old_addr: a,
            old_size: PAGE_SIZE.saturating_mul(2),
            new_size: PAGE_SIZE.saturating_mul(3),
            flags: MREMAP_MAYMOVE,
            new_addr: 0,
        })
        .unwrap_or(0);
    assert_eq!(moved, b.saturating_add(PAGE_SIZE));
    assert_eq!(mm.vma_at(a), None);
    assert!(mm.is_range_mapped(moved, PAGE_SIZE.saturating_mul(3)));

    // Shrink `moved` from 3 pages down to 1 page in place.
    assert_eq!(
        mm.mremap(MremapRequest {
            old_addr: moved,
            old_size: PAGE_SIZE.saturating_mul(3),
            new_size: PAGE_SIZE,
            flags: 0,
            new_addr: 0,
        }),
        Ok(moved)
    );
    assert_eq!(mm.vma_at(moved.saturating_add(PAGE_SIZE)), None);

    // Grow in place back to 2 pages (tail is free now).
    assert_eq!(
        mm.mremap(MremapRequest {
            old_addr: moved,
            old_size: PAGE_SIZE,
            new_size: PAGE_SIZE.saturating_mul(2),
            flags: 0,
            new_addr: 0,
        }),
        Ok(moved)
    );

    // MREMAP_FIXED | MREMAP_MAYMOVE rejects overlap with old range, succeeds to disjoint target.
    assert_eq!(
        mm.mremap(MremapRequest {
            old_addr: moved,
            old_size: PAGE_SIZE.saturating_mul(2),
            new_size: PAGE_SIZE.saturating_mul(2),
            flags: MREMAP_MAYMOVE | MREMAP_FIXED,
            new_addr: moved.saturating_add(PAGE_SIZE),
        }),
        Err(Errno::Einval)
    );
    let fixed_dst = moved.saturating_add(PAGE_SIZE.saturating_mul(8));
    assert_eq!(
        mm.mremap(MremapRequest {
            old_addr: moved,
            old_size: PAGE_SIZE.saturating_mul(2),
            new_size: PAGE_SIZE.saturating_mul(2),
            flags: MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP,
            new_addr: fixed_dst,
        }),
        Ok(fixed_dst)
    );
    assert!(mm.is_range_mapped(moved, PAGE_SIZE.saturating_mul(2)));
    assert!(mm.is_range_mapped(fixed_dst, PAGE_SIZE.saturating_mul(2)));
    assert_eq!(mm.check_invariants(), Ok(()));
}

#[test]
fn madvise_validates_advice_records_flags_and_drives_fork_clone() {
    let mut mm = AddressSpace::new_sparse(PAGE_SIZE.saturating_mul(4), DEFAULT_TASK_SIZE);
    let a = mm.mmap(anon_req(0, PAGE_SIZE.saturating_mul(3), RW, ANON_PRIV)).unwrap_or(0);

    // Unknown advice or unaligned addr -> EINVAL; unmapped hole -> ENOMEM.
    assert_eq!(mm.madvise(a, PAGE_SIZE, 999), Err(Errno::Einval));
    assert_eq!(mm.madvise(a.saturating_add(1), PAGE_SIZE, MADV_NORMAL), Err(Errno::Einval));
    assert_eq!(
        mm.madvise(a.saturating_add(PAGE_SIZE.saturating_mul(4)), PAGE_SIZE, MADV_NORMAL),
        Err(Errno::Enomem)
    );
    assert_eq!(mm.madvise(a, PAGE_SIZE, MADV_REMOVE), Err(Errno::Einval));

    // Mark page 0 MADV_DONTFORK, page 1 MADV_WIPEONFORK, page 2 MADV_SEQUENTIAL.
    assert_eq!(mm.madvise(a, PAGE_SIZE, MADV_DONTFORK), Ok(MadvisePlan::default()));
    assert_eq!(
        mm.madvise(a.saturating_add(PAGE_SIZE), PAGE_SIZE, MADV_WIPEONFORK),
        Ok(MadvisePlan::default())
    );
    assert_eq!(
        mm.madvise(a.saturating_add(PAGE_SIZE.saturating_mul(2)), PAGE_SIZE, MADV_SEQUENTIAL),
        Ok(MadvisePlan::default())
    );

    // MADV_DONTNEED returns exact anonymous private zero ranges.
    let dontneed = mm.madvise(a, PAGE_SIZE.saturating_mul(2), MADV_DONTNEED);
    assert_eq!(
        dontneed,
        Ok(MadvisePlan {
            zero_ranges: vec![(a, PAGE_SIZE), (a.saturating_add(PAGE_SIZE), PAGE_SIZE)],
        })
    );

    // Clone for fork: page 0 dropped (DONTFORK), page 1 reported in wipe_ranges (WIPEONFORK).
    let snap = mm.clone_for_fork(&[]);
    assert_eq!(snap.child_mm.vma_at(a), None);
    assert_eq!(snap.wipe_ranges, vec![(a.saturating_add(PAGE_SIZE), PAGE_SIZE)]);
    assert_eq!(
        snap.child_mm
            .vma_at(a.saturating_add(PAGE_SIZE.saturating_mul(2)))
            .map(|v| v.flags.advice),
        Some(VmaAdvice::Sequential)
    );
    assert_eq!(snap.child_mm.check_invariants(), Ok(()));

    // Resetting flags coalesces all three pages back into one VMA.
    assert_eq!(mm.madvise(a, PAGE_SIZE, MADV_DOFORK), Ok(MadvisePlan::default()));
    assert_eq!(
        mm.madvise(a.saturating_add(PAGE_SIZE), PAGE_SIZE, MADV_KEEPONFORK),
        Ok(MadvisePlan::default())
    );
    assert_eq!(
        mm.madvise(a.saturating_add(PAGE_SIZE.saturating_mul(2)), PAGE_SIZE, MADV_NORMAL),
        Ok(MadvisePlan::default())
    );
    assert_eq!(mm.vma_at(a).map(|v| v.len), Some(PAGE_SIZE.saturating_mul(3)));

    // MADV_POPULATE_WRITE fails with EFAULT on read-only page; MADV_POPULATE_READ succeeds.
    assert_eq!(mm.mprotect(a, PAGE_SIZE, PROT_READ), Ok(()));
    assert_eq!(mm.madvise(a, PAGE_SIZE, MADV_POPULATE_READ), Ok(MadvisePlan::default()));
    assert_eq!(mm.madvise(a, PAGE_SIZE, MADV_POPULATE_WRITE), Err(Errno::Efault));
    assert_eq!(mm.madvise(a, PAGE_SIZE, MADV_RANDOM), Ok(MadvisePlan::default()));
    assert_eq!(mm.madvise(a, PAGE_SIZE, MADV_FREE), Ok(MadvisePlan::default()));
    assert_eq!(mm.check_invariants(), Ok(()));
}

#[test]
fn file_backed_shared_vma_enforces_write_perm_and_msync_validation() {
    let mut mm = AddressSpace::new_sparse(PAGE_SIZE.saturating_mul(4), DEFAULT_TASK_SIZE);
    let ro_req = MmapRequest {
        addr: 0,
        len: 1024,
        prot: PROT_READ,
        flags: MAP_SHARED,
        backing: MmapBackingReq::File {
            ino: None,
            path: "/ro.bin".to_string(),
            offset: 0,
            file_writable: false,
            host: None,
        },
    };
    let a = mm.mmap(ro_req).unwrap_or(0);
    // Cannot upgrade read-only MAP_SHARED file to PROT_WRITE.
    assert_eq!(mm.mprotect(a, PAGE_SIZE, RW), Err(Errno::Eacces));
    // MADV_FREE / MADV_WIPEONFORK rejected on file-backed mappings.
    assert_eq!(mm.madvise(a, PAGE_SIZE, MADV_FREE), Err(Errno::Einval));
    assert_eq!(mm.madvise(a, PAGE_SIZE, MADV_WIPEONFORK), Err(Errno::Einval));

    // msync flag validation and unmapped-gap check.
    assert_eq!(mm.validate_msync(a, 1024, MS_SYNC | MS_ASYNC), Err(Errno::Einval));
    assert_eq!(mm.validate_msync(a.saturating_add(1), 1024, MS_SYNC), Err(Errno::Einval));
    assert!(mm.validate_msync(a, 1024, MS_SYNC).is_ok());
    assert_eq!(mm.validate_msync(a.saturating_add(PAGE_SIZE), 1024, MS_SYNC), Err(Errno::Enomem));
    assert_eq!(mm.check_invariants(), Ok(()));
}

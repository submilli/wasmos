//! Deterministic property-based tests comparing [`AddressSpace`] against an exact per-page
//! reference oracle across thousands of randomized `brk`, `mmap`, `munmap`, `mprotect`, `mremap`,
//! `madvise`, kernel-region, `unmapping`, and `clone_for_fork` operations (`docs/arch-plan.md` M3-01).

#![allow(clippy::panic)]

use wasmos_abi::linux::{
    MADV_DONTFORK, MADV_DONTNEED, MADV_DOFORK, MADV_KEEPONFORK, MADV_NORMAL, MADV_RANDOM,
    MADV_SEQUENTIAL, MADV_WILLNEED, MADV_WIPEONFORK, MAP_ANONYMOUS, MAP_FIXED,
    MAP_FIXED_NOREPLACE, MAP_PRIVATE, MAP_SHARED, MREMAP_DONTUNMAP, MREMAP_FIXED, MREMAP_MAYMOVE,
    PROT_EXEC, PROT_NONE, PROT_READ, PROT_WRITE,
};
use wasmos_abi::{DYN_BASE, PAGE_SHIFT, PAGE_SIZE};

use super::*;

struct Rng(u64);

impl Rng {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn range(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            return 0;
        }
        let rem = self
            .next_u64()
            .checked_rem(u64::try_from(bound).unwrap_or(1))
            .unwrap_or(0);
        usize::try_from(rem).unwrap_or(0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct OraclePage {
    prot: VmaProt,
    committed: bool,
    sharing: VmaSharing,
    flags: VmaFlags,
    is_kernel_block: bool,
    is_anon: bool,
    file_writable: bool,
}

struct PageOracle {
    pages: Vec<Option<OraclePage>>,
    unmapping: Vec<bool>,
    num_pages: usize,
}

impl PageOracle {
    fn new(num_pages: usize, init_brk_pages: usize, kb_page: Option<usize>) -> Self {
        let mut pages = vec![None; num_pages];
        for p in 1..init_brk_pages {
            if let Some(slot) = pages.get_mut(p) {
                *slot = Some(OraclePage {
                    prot: VmaProt::RW,
                    committed: true,
                    sharing: VmaSharing::Private,
                    flags: VmaFlags::default(),
                    is_kernel_block: kb_page == Some(p),
                    is_anon: false,
                    file_writable: false,
                });
            }
        }
        Self {
            pages,
            unmapping: vec![false; num_pages],
            num_pages,
        }
    }

    fn set_range(&mut self, start_p: usize, count: usize, val: Option<OraclePage>) {
        let end_p = start_p.saturating_add(count).min(self.num_pages);
        for p in start_p..end_p {
            if let Some(slot) = self.pages.get_mut(p) {
                *slot = val.clone();
            }
        }
    }

    fn clear_unmapping(&mut self, start_p: usize, count: usize) {
        let end_p = start_p.saturating_add(count).min(self.num_pages);
        for p in start_p..end_p {
            if let Some(u) = self.unmapping.get_mut(p) {
                *u = false;
            }
        }
    }

    fn verify_matches(&self, mm: &AddressSpace, step: usize, seed: u64) {
        if let Err(err) = mm.check_invariants() {
            panic!("seed={seed} step={step}: VMA invariant violation: {err}");
        }
        let mut expected_mapped = 0_u64;
        let mut expected_committed = 0_u64;
        for p in 0..self.num_pages {
            let addr = u64::try_from(p).unwrap_or(0).saturating_mul(PAGE_SIZE);
            let actual = mm.vma_at(addr);
            let expected = self.pages.get(p).and_then(Option::as_ref);
            match (actual, expected) {
                (None, None) => {}
                (Some(vma), Some(op)) => {
                    expected_mapped = expected_mapped.saturating_add(PAGE_SIZE);
                    if op.committed {
                        expected_committed = expected_committed.saturating_add(PAGE_SIZE);
                    }
                    assert_eq!(vma.prot, op.prot, "seed={seed} step={step} page={p}: prot");
                    assert_eq!(
                        vma.committed, op.committed,
                        "seed={seed} step={step} page={p}: committed"
                    );
                    assert_eq!(vma.sharing, op.sharing, "seed={seed} step={step} page={p}: sharing");
                    assert_eq!(vma.flags, op.flags, "seed={seed} step={step} page={p}: flags");
                    assert_eq!(vma.is_kernel_block(), op.is_kernel_block, "seed={seed} step={step} page={p}: kb");
                }
                (a, e) => {
                    panic!("seed={seed} step={step} page={p} ({addr:#x}): actual={a:?} expected={e:?}");
                }
            }
            let in_unmap = mm
                .unmapping_ranges()
                .range(..=addr)
                .next_back()
                .is_some_and(|(&us, &ul)| addr < us.saturating_add(ul));
            let exp_unmap = self.unmapping.get(p).copied().unwrap_or(false);
            assert_eq!(in_unmap, exp_unmap, "seed={seed} step={step} page={p}: unmapping");
        }
        assert_eq!(mm.mapped_bytes(), expected_mapped, "seed={seed} step={step}: mapped");
        assert_eq!(mm.committed_bytes(), expected_committed, "seed={seed} step={step}: committed");
    }
}

fn pick_prot(rng: &mut Rng) -> i32 {
    match rng.range(6) {
        0 => PROT_NONE,
        1 => PROT_READ,
        2 => PROT_READ | PROT_WRITE,
        3 => PROT_READ | PROT_EXEC,
        4 => PROT_READ | PROT_WRITE | PROT_EXEC,
        _ => PROT_WRITE,
    }
}

fn page_idx(addr: u64) -> usize {
    usize::try_from(addr >> PAGE_SHIFT).unwrap_or(0)
}

fn run_fuzz_session(mode: AddressSpaceMode, seed: u64, steps: usize) {
    let mut rng = Rng::new(seed);
    let dyn_pages = page_idx(DYN_BASE);
    let num_pages = match mode {
        AddressSpaceMode::Flat => 64,
        AddressSpaceMode::Sparse => dyn_pages.saturating_add(64),
    };
    let task_size = u64::try_from(num_pages).unwrap_or(64).saturating_mul(PAGE_SIZE);
    let init_brk_pages = 4_usize;
    let init_brk = u64::try_from(init_brk_pages).unwrap_or(4).saturating_mul(PAGE_SIZE);
    let kb_page = 3_usize;
    let regions = [
        InitialRegion {
            start: PAGE_SIZE,
            len: PAGE_SIZE.saturating_mul(2),
            prot: VmaProt::RW,
            kind: KernelVmaKind::Image,
        },
        InitialRegion {
            start: PAGE_SIZE.saturating_mul(3),
            len: PAGE_SIZE,
            prot: VmaProt::RW,
            kind: KernelVmaKind::KernelBlock,
        },
    ];
    let mut mm = AddressSpace::from_initial_regions(mode, &regions, init_brk, task_size);
    let mut oracle = PageOracle::new(num_pages, init_brk_pages, Some(kb_page));
    let mut active_claims: Vec<Vec<(u64, u64)>> = Vec::new();
    let mut kernel_allocs: Vec<(u64, u64)> = Vec::new();

    oracle.verify_matches(&mm, 0, seed);

    for step in 1..=steps {
        let pick_page = |rng: &mut Rng| -> usize {
            match mode {
                AddressSpaceMode::Flat => rng.range(num_pages),
                AddressSpaceMode::Sparse => match rng.range(3) {
                    0 => rng.range(24),
                    1 => dyn_pages.saturating_sub(4).saturating_add(rng.range(48)),
                    _ => rng.range(num_pages),
                },
            }
        };

        match rng.range(10) {
            // 0: brk
            0 => {
                let target_p = pick_page(&mut rng);
                let sub = u64::try_from(rng.range(4)).unwrap_or(0).saturating_mul(4096);
                let req = u64::try_from(target_p)
                    .unwrap_or(0)
                    .saturating_mul(PAGE_SIZE)
                    .saturating_add(sub);
                let old_brk = mm.brk_end();
                let new_brk = mm.brk(req);
                if new_brk != old_brk {
                    let old_pe = page_idx(page_align_up(old_brk).unwrap_or(0));
                    let new_pe = page_idx(page_align_up(new_brk).unwrap_or(0));
                    if new_pe > old_pe {
                        oracle.set_range(
                            old_pe,
                            new_pe.saturating_sub(old_pe),
                            Some(OraclePage {
                                prot: VmaProt::RW,
                                committed: true,
                                sharing: VmaSharing::Private,
                                flags: VmaFlags::default(),
                                is_kernel_block: false,
                                is_anon: true,
                                file_writable: false,
                            }),
                        );
                    } else if new_pe < old_pe {
                        oracle.set_range(new_pe, old_pe.saturating_sub(new_pe), None);
                    }
                }
            }
            // 1..=2: mmap (anonymous or file, non-fixed / fixed / noreplace)
            1 | 2 => {
                let p_count = rng.range(6).saturating_add(1);
                let sub_trim = if rng.range(2) == 0 {
                    0
                } else {
                    u64::try_from(rng.range(4096)).unwrap_or(0)
                };
                let len = u64::try_from(p_count)
                    .unwrap_or(1)
                    .saturating_mul(PAGE_SIZE)
                    .saturating_sub(sub_trim)
                    .max(1);
                let prot = pick_prot(&mut rng);
                let is_shared = rng.range(4) == 0;
                let is_file = rng.range(4) == 0;
                let file_writable = rng.range(2) == 0;
                let fixed_kind = rng.range(4);
                let mut flags = if is_shared { MAP_SHARED } else { MAP_PRIVATE };
                if !is_file {
                    flags |= MAP_ANONYMOUS;
                }
                let addr = match fixed_kind {
                    0 => 0,
                    1 => u64::try_from(pick_page(&mut rng))
                        .unwrap_or(0)
                        .saturating_mul(PAGE_SIZE),
                    2 => {
                        flags |= MAP_FIXED;
                        u64::try_from(pick_page(&mut rng))
                            .unwrap_or(0)
                            .saturating_mul(PAGE_SIZE)
                    }
                    _ => {
                        flags |= MAP_FIXED_NOREPLACE;
                        u64::try_from(pick_page(&mut rng))
                            .unwrap_or(0)
                            .saturating_mul(PAGE_SIZE)
                    }
                };
                let backing = if is_file {
                    MmapBackingReq::File {
                        ino: None, path: format!("/f{}", rng.range(2)),
                        offset: u64::try_from(rng.range(4))
                            .unwrap_or(0)
                            .saturating_mul(PAGE_SIZE),
                        file_writable,
                        host: None,
                    }
                } else {
                    MmapBackingReq::Anonymous
                };
                let req = MmapRequest {
                    addr,
                    len,
                    prot,
                    flags,
                    backing,
                };
                let floor_before = mm.mmap_floor();
                let brk_floor_before = page_align_up(mm.brk_end()).unwrap_or(PAGE_SIZE);
                if let Ok(base) = mm.mmap(req) {
                    if fixed_kind < 2 {
                        let vp_chk = VmaProt::from_linux_prot(prot).unwrap_or(VmaProt::NONE);
                        let min_floor = if vp_chk.contains_exec() {
                            floor_before
                        } else {
                            brk_floor_before
                        };
                        assert!(
                            base >= min_floor,
                            "seed={seed} step={step}: non-fixed mmap {base:#x} < floor {min_floor:#x}"
                        );
                    }
                    let vp = VmaProt::from_linux_prot(prot).unwrap_or(VmaProt::NONE);
                    let sp = page_idx(base);
                    let aligned_p = page_idx(page_align_up(len).unwrap_or(PAGE_SIZE));
                    oracle.set_range(
                        sp,
                        aligned_p,
                        Some(OraclePage {
                            prot: vp,
                            committed: vp.is_committed(),
                            sharing: if is_shared {
                                VmaSharing::Shared
                            } else {
                                VmaSharing::Private
                            },
                            flags: VmaFlags::default(),
                            is_kernel_block: false,
                            is_anon: !is_file,
                            file_writable,
                        }),
                    );
                    if fixed_kind == 2 {
                        oracle.clear_unmapping(sp, aligned_p);
                    }
                }
            }
            // 3: munmap (optionally holding transient `unmapping` reservation)
            3 => {
                let sp = pick_page(&mut rng);
                let count = rng.range(6).saturating_add(1);
                let addr = u64::try_from(sp).unwrap_or(0).saturating_mul(PAGE_SIZE);
                let len = u64::try_from(count).unwrap_or(1).saturating_mul(PAGE_SIZE);
                if let Ok(res) = mm.munmap(addr, len) {
                    let rs = page_idx(res.start);
                    let rc = page_idx(res.end.saturating_sub(res.start));
                    oracle.set_range(rs, rc, None);
                    if rng.range(5) == 0 {
                        let claims = mm.reserve_unmapping(res.start, res.end);
                        for &(cs, cl) in &claims {
                            let cp = page_idx(cs);
                            let cc = page_idx(cl);
                            for p in cp..cp.saturating_add(cc).min(num_pages) {
                                if let Some(u) = oracle.unmapping.get_mut(p) {
                                    *u = true;
                                }
                            }
                        }
                        if !claims.is_empty() {
                            active_claims.push(claims);
                        }
                    }
                }
            }
            // 4: release a pending unmapping claim
            4 => {
                if let Some(claims) = active_claims.pop() {
                    mm.finish_unmapping(&claims);
                    for &(cs, cl) in &claims {
                        oracle.clear_unmapping(page_idx(cs), page_idx(cl));
                    }
                }
            }
            // 5: mprotect
            5 => {
                let sp = pick_page(&mut rng);
                let count = rng.range(5).saturating_add(1);
                let addr = u64::try_from(sp).unwrap_or(0).saturating_mul(PAGE_SIZE);
                let len = u64::try_from(count).unwrap_or(1).saturating_mul(PAGE_SIZE);
                let prot = pick_prot(&mut rng);
                if mm.mprotect(addr, len, prot).is_ok() {
                    let vp = VmaProt::from_linux_prot(prot).unwrap_or(VmaProt::NONE);
                    for p in sp..sp.saturating_add(count).min(num_pages) {
                        if let Some(Some(op)) = oracle.pages.get_mut(p) {
                            op.prot = vp;
                            if vp.is_committed() {
                                op.committed = true;
                            }
                        }
                    }
                }
            }
            // 6: mremap
            6 => {
                let sp = pick_page(&mut rng);
                let old_c = rng.range(4).saturating_add(1);
                let new_c = rng.range(5).saturating_add(1);
                let flags = match rng.range(4) {
                    0 => 0,
                    1 => MREMAP_MAYMOVE,
                    2 => MREMAP_MAYMOVE | MREMAP_FIXED,
                    _ => MREMAP_MAYMOVE | MREMAP_DONTUNMAP,
                };
                let dst_p = pick_page(&mut rng);
                let req = MremapRequest {
                    old_addr: u64::try_from(sp).unwrap_or(0).saturating_mul(PAGE_SIZE),
                    old_size: u64::try_from(old_c).unwrap_or(1).saturating_mul(PAGE_SIZE),
                    new_size: u64::try_from(new_c).unwrap_or(1).saturating_mul(PAGE_SIZE),
                    flags,
                    new_addr: u64::try_from(dst_p).unwrap_or(0).saturating_mul(PAGE_SIZE),
                };
                let template = oracle.pages.get(sp).and_then(Clone::clone);
                if let Ok(new_base) = mm.mremap(req) {
                    let nsp = page_idx(new_base);
                    if (flags & MREMAP_FIXED) != 0 {
                        oracle.clear_unmapping(nsp, new_c);
                    }
                    if (flags & MREMAP_DONTUNMAP) == 0 && (nsp != sp || new_c < old_c) {
                        oracle.set_range(sp, old_c, None);
                    } else if (flags & MREMAP_DONTUNMAP) != 0 && nsp != sp {
                        for p in sp..sp.saturating_add(old_c).min(num_pages) {
                            if let Some(Some(op)) = oracle.pages.get_mut(p) {
                                if !op.prot.is_committed() {
                                    op.committed = false;
                                }
                            }
                        }
                    }
                    let copy_c = old_c.min(new_c);
                    oracle.set_range(nsp, copy_c, template.clone());
                    if new_c > copy_c {
                        let tail = template.map(|mut op| {
                            op.committed = op.prot.is_committed();
                            op
                        });
                        oracle.set_range(nsp.saturating_add(copy_c), new_c.saturating_sub(copy_c), tail);
                    }
                }
            }
            // 7: madvise
            7 => {
                let sp = pick_page(&mut rng);
                let count = rng.range(4).saturating_add(1);
                let addr = u64::try_from(sp).unwrap_or(0).saturating_mul(PAGE_SIZE);
                let len = u64::try_from(count).unwrap_or(1).saturating_mul(PAGE_SIZE);
                let advice = match rng.range(9) {
                    0 => MADV_NORMAL,
                    1 => MADV_RANDOM,
                    2 => MADV_SEQUENTIAL,
                    3 => MADV_WILLNEED,
                    4 => MADV_DONTNEED,
                    5 => MADV_DONTFORK,
                    6 => MADV_DOFORK,
                    7 => MADV_WIPEONFORK,
                    _ => MADV_KEEPONFORK,
                };
                if mm.madvise(addr, len, advice).is_ok() {
                    for p in sp..sp.saturating_add(count).min(num_pages) {
                        if let Some(Some(op)) = oracle.pages.get_mut(p) {
                            match advice {
                                MADV_NORMAL => op.flags.advice = VmaAdvice::Normal,
                                MADV_RANDOM => op.flags.advice = VmaAdvice::Random,
                                MADV_SEQUENTIAL => op.flags.advice = VmaAdvice::Sequential,
                                MADV_WILLNEED => op.flags.advice = VmaAdvice::WillNeed,
                                MADV_DONTFORK => op.flags.dontfork = true,
                                MADV_DOFORK => op.flags.dontfork = false,
                                MADV_WIPEONFORK => op.flags.wipeonfork = true,
                                MADV_KEEPONFORK => op.flags.wipeonfork = false,
                                MADV_DONTNEED
                                    if op.is_anon
                                        && op.sharing == VmaSharing::Private
                                        && !op.prot.is_committed() =>
                                {
                                    op.committed = false;
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            // 8: kernel region alloc / free
            8 => {
                if rng.range(2) == 0 && !kernel_allocs.is_empty() {
                    let idx = rng.range(kernel_allocs.len());
                    let (ka, kl) = kernel_allocs.swap_remove(idx);
                    mm.free_kernel_region(ka, kl);
                    oracle.set_range(page_idx(ka), page_idx(kl), None);
                } else if let Ok((ka, kl)) = mm.plan_kernel_region(PAGE_SIZE) {
                    let is_kb = rng.range(2) == 0;
                    let kind = if is_kb {
                        KernelVmaKind::KernelBlock
                    } else {
                        KernelVmaKind::Dylink
                    };
                    if mm.commit_kernel_region(ka, kl, kind).is_ok() {
                        oracle.set_range(
                            page_idx(ka),
                            page_idx(kl),
                            Some(OraclePage {
                                prot: VmaProt::RW,
                                committed: true,
                                sharing: VmaSharing::Private,
                                flags: VmaFlags::default(),
                                is_kernel_block: is_kb,
                                is_anon: false,
                                file_writable: false,
                            }),
                        );
                        kernel_allocs.push((ka, kl));
                    }
                }
            }
            // 9: clone_for_fork invariant check
            _ => {
                let snap = mm.clone_for_fork(&[]);
                assert_eq!(snap.child_mm.check_invariants(), Ok(()));
                assert!(snap.child_mm.unmapping_ranges().is_empty());
                for p in 0..num_pages {
                    let addr = u64::try_from(p).unwrap_or(0).saturating_mul(PAGE_SIZE);
                    if let Some(Some(op)) = oracle.pages.get(p) {
                        if op.flags.dontfork {
                            assert_eq!(snap.child_mm.vma_at(addr), None);
                        } else {
                            assert!(snap.child_mm.vma_at(addr).is_some());
                        }
                    }
                }
            }
        }

        oracle.verify_matches(&mm, step, seed);
    }
}

#[test]
fn property_test_flat_address_space_against_page_oracle() {
    for seed in [0x1111_2222_3333_4444, 0xdead_beef_cafe_babe, 0x9999_8888_7777_6666] {
        run_fuzz_session(AddressSpaceMode::Flat, seed, 800);
    }
}

#[test]
fn property_test_sparse_address_space_against_page_oracle() {
    for seed in [0xaaaa_bbbb_cccc_dddd, 0x1234_5678_9abc_def0, 0x0fed_cba9_8765_4321] {
        run_fuzz_session(AddressSpaceMode::Sparse, seed, 800);
    }
}

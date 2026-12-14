//! VMA-by-VMA fork planning for [`AddressSpace`] (`docs/arch.md` §6.3, §7.1, §11.4;
//! `docs/arch-plan.md` M3-06).
//!
//! [`AddressSpace::clone_for_fork`] produces the child's [`AddressSpace`] alongside an explicit,
//! disjoint, sorted plan of what the VM layer must do for each VMA in the child:
//! - [`ForkCopyVma`]: committed private-page VMAs whose pages are backed and copied from parent,
//!   then given their final protection (preserving content even for committed `PROT_NONE` VMAs).
//! - [`ForkZeroVma`]: committed `MADV_WIPEONFORK` VMAs that receive fresh zero-filled pages
//!   directly at their final protection without reading or copying parent pages.
//! - [`ForkSharedObjectVma`]: [`VmaBacking::SharedObject`] VMAs that are never copied or charged
//!   as private pages, and are instead aliased at the same address in the child (M6).
//!
//! Excluded from the plan (never backed, copied, or privately charged):
//! - `MADV_DONTFORK` VMAs,
//! - dead sibling thread kernel regions,
//! - parent transient `unmapping` reservations, and
//! - uncommitted VMAs (fresh `PROT_NONE`, `PROT_NONE` after `MADV_DONTNEED`, or `PROT_NONE`
//!   `MADV_WIPEONFORK`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use super::{AddressSpace, SharedObjectRef, VmaBacking, VmaProt};

/// One committed private-page VMA whose pages must be copied from parent to child on `fork`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForkCopyVma {
    pub start: u64,
    pub len: u64,
    pub prot: VmaProt,
}

/// One committed `MADV_WIPEONFORK` VMA that receives fresh zero pages at `prot` in the child
/// without reading or copying the parent's pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForkZeroVma {
    pub start: u64,
    pub len: u64,
    pub prot: VmaProt,
}

/// One [`VmaBacking::SharedObject`] VMA to alias at the same address in the child without copying
/// or charging private pages (`docs/arch.md` §7.1, §11.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForkSharedObjectVma {
    pub start: u64,
    pub len: u64,
    pub prot: VmaProt,
    pub object: SharedObjectRef,
    pub object_offset: u64,
}

/// Cloned child [`AddressSpace`] produced by [`AddressSpace::clone_for_fork`] together with its
/// VMA-by-VMA copy/zero/shared-object plan (`docs/arch-plan.md` M3-06).
#[derive(Debug)]
pub struct ForkMmSnapshot {
    pub child_mm: AddressSpace,
    /// Committed private-page VMAs whose content must be copied from the parent.
    pub copy_vmas: Vec<ForkCopyVma>,
    /// Committed `MADV_WIPEONFORK` VMAs to commit fresh zero-filled pages at `prot` directly.
    pub zero_vmas: Vec<ForkZeroVma>,
    /// Shared-object VMAs to re-map at the same address in the child without copying.
    pub shared_objects: Vec<ForkSharedObjectVma>,
    /// All `MADV_WIPEONFORK` ranges (including uncommitted `PROT_NONE` ones).
    pub wipe_ranges: Vec<(u64, u64)>,
}

impl AddressSpace {
    /// Clones this address space for `fork(2)`: drops transient `unmapping` reservations, removes
    /// `MADV_DONTFORK` VMAs and `dead_sibling_regions`, and partitions the child's VMAs into
    /// private copy VMAs, wipe-on-fork zero VMAs, and shared-object VMAs (`docs/arch.md` §7.1;
    /// `docs/arch-plan.md` M3-06).
    #[must_use]
    pub fn clone_for_fork(&self, dead_sibling_regions: &[(u64, u64)]) -> ForkMmSnapshot {
        let mut child_vmas = BTreeMap::new();
        let mut wipe_ranges = Vec::new();
        for (&start, vma) in &self.vmas {
            if vma.flags.dontfork {
                continue;
            }
            let mut cloned = vma.clone();
            if vma.flags.wipeonfork {
                wipe_ranges.push((vma.start, vma.len));
                if !vma.prot.is_committed() {
                    cloned.committed = false;
                }
            }
            child_vmas.insert(start, cloned);
        }
        let mut child_mm = Self {
            mode: self.mode,
            task_size: self.task_size,
            brk_start: self.brk_start,
            brk_end: self.brk_end,
            vmas: child_vmas,
            unmapping: BTreeMap::new(),
            accounting: None,
            peak_committed_bytes: 0,
            null_page: self.null_page,
            small: self.small.clone(),
            code_arch: self.code_arch,
        };
        for &(addr, len) in dead_sibling_regions {
            child_mm.free_kernel_region(addr, len);
        }
        child_mm.peak_committed_bytes = child_mm.committed_bytes();

        let mut copy_vmas = Vec::new();
        let mut zero_vmas = Vec::new();
        let mut shared_objects = Vec::new();
        for vma in child_mm.vmas.values() {
            match &vma.backing {
                VmaBacking::SharedObject { object, offset, .. } => {
                    shared_objects.push(ForkSharedObjectVma {
                        start: vma.start,
                        len: vma.len,
                        prot: vma.prot,
                        object: object.clone(),
                        object_offset: *offset,
                    });
                }
                _ => {
                    if !vma.committed {
                        continue;
                    }
                    if vma.flags.wipeonfork {
                        zero_vmas.push(ForkZeroVma {
                            start: vma.start,
                            len: vma.len,
                            prot: vma.prot,
                        });
                    } else {
                        copy_vmas.push(ForkCopyVma {
                            start: vma.start,
                            len: vma.len,
                            prot: vma.prot,
                        });
                    }
                }
            }
        }

        ForkMmSnapshot {
            child_mm,
            copy_vmas,
            zero_vmas,
            shared_objects,
            wipe_ranges,
        }
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use wasmos_abi::linux::{
        MADV_DONTFORK, MADV_WIPEONFORK, MAP_ANONYMOUS, MAP_PRIVATE, PROT_NONE, PROT_READ,
        PROT_WRITE,
    };
    use wasmos_abi::{DEFAULT_TASK_SIZE, DYN_BASE, PAGE_SIZE};

    use super::*;
    use crate::budget::{MemoryBudget, VMA_METADATA_BYTES};
    use crate::mm::{
        AddressSpaceMode, KernelVmaKind, MmapBackingReq, MmapRequest, Vma, VmaFlags, VmaSharing,
    };

    const P: u64 = PAGE_SIZE;

    fn map_anon(mm: &mut AddressSpace, pages: u64, prot: i32) -> u64 {
        mm.mmap(MmapRequest {
            addr: 0,
            len: pages.saturating_mul(P),
            prot,
            flags: MAP_PRIVATE | MAP_ANONYMOUS,
            backing: MmapBackingReq::Anonymous,
        })
        .unwrap_or_else(|e| panic!("mmap failed: {e:?}"))
    }

    #[test]
    fn clone_for_fork_partitions_private_copy_zero_uncommitted_dontfork_and_shared_object() {
        let mut mm = AddressSpace::new(AddressSpaceMode::Sparse, 3 * P, DEFAULT_TASK_SIZE);
        let priv_rw = map_anon(&mut mm, 2, PROT_READ | PROT_WRITE);
        let priv_none_committed = map_anon(&mut mm, 1, PROT_READ | PROT_WRITE);
        mm.mprotect(priv_none_committed, P, PROT_NONE)
            .unwrap_or_else(|e| panic!("mprotect NONE: {e:?}"));
        let priv_none_fresh = map_anon(&mut mm, 4, PROT_NONE);
        let dontfork = map_anon(&mut mm, 3, PROT_READ | PROT_WRITE);
        mm.madvise(dontfork, 3 * P, MADV_DONTFORK)
            .unwrap_or_else(|e| panic!("MADV_DONTFORK: {e:?}"));
        let wipe_rw = map_anon(&mut mm, 2, PROT_READ | PROT_WRITE);
        mm.madvise(wipe_rw, 2 * P, MADV_WIPEONFORK)
            .unwrap_or_else(|e| panic!("MADV_WIPEONFORK rw: {e:?}"));
        let wipe_none = map_anon(&mut mm, 2, PROT_READ | PROT_WRITE);
        mm.mprotect(wipe_none, 2 * P, PROT_NONE)
            .unwrap_or_else(|e| panic!("mprotect wipe NONE: {e:?}"));
        mm.madvise(wipe_none, 2 * P, MADV_WIPEONFORK)
            .unwrap_or_else(|e| panic!("MADV_WIPEONFORK none: {e:?}"));

        // Dead sibling thread kernel region & parent transient unmapping range.
        let (sib_base, sib_len) = mm
            .plan_kernel_region(2 * P)
            .unwrap_or_else(|e| panic!("plan_kernel_region: {e:?}"));
        mm.commit_kernel_region(sib_base, sib_len, KernelVmaKind::KernelBlock)
            .unwrap_or_else(|e| panic!("commit_kernel_region: {e:?}"));
        let unmap_addr = DYN_BASE.saturating_add(128 * P);
        let _ = mm.reserve_unmapping(unmap_addr, unmap_addr.saturating_add(2 * P));

        // SharedObject VMA (M6): never copied and never charged as private pages.
        let shm_addr = DYN_BASE.saturating_add(256 * P);
        let shm_obj = SharedObjectRef::for_test(42, 6 * P);
        mm.insert_and_coalesce(Vma {
            start: shm_addr,
            len: 5 * P,
            prot: VmaProt::RW,
            committed: true,
            sharing: VmaSharing::Shared,
            flags: VmaFlags::default(),
            backing: VmaBacking::SharedObject {
                object: shm_obj.clone(),
                offset: P,
                writable: true,
            },
        });
        assert_eq!(mm.check_invariants(), Ok(()));

        let mut snap = mm.clone_for_fork(&[(sib_base, sib_len)]);
        assert_eq!(snap.child_mm.check_invariants(), Ok(()));
        assert!(snap.child_mm.unmapping_ranges().is_empty());
        assert!(snap.child_mm.vma_at(dontfork).is_none());
        assert!(snap.child_mm.vma_at(sib_base).is_none());
        assert!(snap.child_mm.vma_at(unmap_addr).is_none());
        assert!(snap.child_mm.vma_at(priv_none_fresh).is_some_and(|v| !v.committed));
        assert!(snap.child_mm.vma_at(wipe_none).is_some_and(|v| !v.committed));

        assert_eq!(
            snap.copy_vmas,
            vec![
                ForkCopyVma { start: P, len: 2 * P, prot: VmaProt::RW },
                ForkCopyVma { start: priv_rw, len: 2 * P, prot: VmaProt::RW },
                ForkCopyVma { start: priv_none_committed, len: P, prot: VmaProt::NONE },
            ]
        );
        assert_eq!(
            snap.zero_vmas,
            vec![ForkZeroVma { start: wipe_rw, len: 2 * P, prot: VmaProt::RW }]
        );
        assert_eq!(
            snap.shared_objects,
            vec![ForkSharedObjectVma {
                start: shm_addr,
                len: 5 * P,
                prot: VmaProt::RW,
                object: shm_obj,
                object_offset: P,
            }]
        );
        assert_eq!(snap.wipe_ranges, vec![(wipe_rw, 2 * P), (wipe_none, 2 * P)]);

        // Budget accounting: only committed private pages + VMA metadata are charged; SharedObject,
        // MADV_DONTFORK, dead sibling, fresh PROT_NONE, and wipe_none contribute zero page bytes.
        let copy_bytes: u64 = snap.copy_vmas.iter().map(|v| v.len).sum();
        let zero_bytes: u64 = snap.zero_vmas.iter().map(|v| v.len).sum();
        assert_eq!(
            copy_bytes.saturating_add(zero_bytes),
            snap.child_mm.committed_bytes()
        );
        assert_eq!(snap.child_mm.committed_bytes(), 7 * P);

        let budget = MemoryBudget::new(16 * P);
        assert_eq!(snap.child_mm.charge_initial(&budget, false), Ok(()));
        let expected_vmas = u64::try_from(snap.child_mm.vma_count()).unwrap_or(0);
        assert_eq!(
            budget.used(),
            (7 * P).saturating_add(expected_vmas.saturating_mul(VMA_METADATA_BYTES))
        );
        assert_eq!(budget.vma_count(), expected_vmas);
        drop(snap);
        assert_eq!(budget.used(), 0);
        assert_eq!(budget.vma_count(), 0);
    }

    #[test]
    fn clone_for_fork_charge_failure_leaves_budget_and_vma_count_unchanged() {
        use crate::budget::{ChargeError, OomPolicy};
        use crate::mm::MmChargeError;

        let mut parent = AddressSpace::new(AddressSpaceMode::Sparse, 3 * P, DEFAULT_TASK_SIZE);
        let _ = map_anon(&mut parent, 4, PROT_READ | PROT_WRITE);
        let parent_budget = MemoryBudget::with_config(10 * P, OomPolicy::Fail, 4);
        assert_eq!(parent.charge_initial(&parent_budget, false), Ok(()));
        let before_used = parent_budget.used();
        let before_vmas = parent_budget.vma_count();

        // Fail policy: parent (6p) + child (6p) = 12p > 10p -> FailedLimit, budget unchanged.
        let mut child_fail = parent.clone_for_fork(&[]);
        assert_eq!(
            child_fail.child_mm.charge_initial(&parent_budget, false),
            Err(MmChargeError::Budget(ChargeError::FailedLimit))
        );
        assert_eq!(parent_budget.used(), before_used);
        assert_eq!(parent_budget.vma_count(), before_vmas);
        assert_eq!(parent_budget.oom_count(), 1);

        // VMA cap: even under KillOs with ample bytes, exceeding max_vmas returns VmaCap.
        let vma_budget = MemoryBudget::with_config(64 * P, OomPolicy::KillOs, 3);
        let mut parent2 = AddressSpace::new(AddressSpaceMode::Sparse, 3 * P, DEFAULT_TASK_SIZE);
        let _ = map_anon(&mut parent2, 1, PROT_READ | PROT_WRITE);
        assert_eq!(parent2.charge_initial(&vma_budget, false), Ok(()));
        assert_eq!(vma_budget.vma_count(), 2);
        let mut child_vma = parent2.clone_for_fork(&[]);
        assert_eq!(
            child_vma.child_mm.charge_initial(&vma_budget, false),
            Err(MmChargeError::VmaCap)
        );
        assert_eq!(vma_budget.vma_count(), 2);
        assert_eq!(vma_budget.oom_kill_count(), 0);
    }
}

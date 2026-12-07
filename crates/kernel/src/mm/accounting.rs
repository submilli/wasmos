//! Commit and per-OS VMA accounting for [`AddressSpace`] (`docs/arch.md` §6.2–§6.4;
//! `docs/arch-plan.md` M3-05).
//!
//! When an [`AddressSpace`] is attached to a [`MemoryBudget`] via [`AddressSpace::charge_initial`],
//! it holds RAII leases ([`BudgetGuard`] and [`VmaCountGuard`]) covering:
//! - every committed page in `self.vmas` (`vma.committed == true`),
//! - any pages currently held in `self.unmapping` awaiting bind-mount `MAP_SHARED` writeback,
//! - the null page (when committed read-only on the host, [`AddressSpace::null_page`]), and
//! - every live VMA's metadata bytes ([`VMA_METADATA_BYTES`]) and per-OS VMA count cap.
//!
//! Dropping an [`AddressSpace`] (on process exit, `execve`, failed `fork`, or `OomKilled`)
//! automatically drops these guards, guaranteeing budget and VMA usage return to zero.

#![forbid(unsafe_code)]

use std::sync::Arc;

use wasmos_abi::linux::{
    MADV_DOFORK, MADV_DONTFORK, MADV_DONTNEED, MADV_KEEPONFORK, MADV_NORMAL, MADV_RANDOM,
    MADV_SEQUENTIAL, MADV_WILLNEED, MADV_WIPEONFORK,
};
use wasmos_abi::PAGE_SIZE;

use super::{AddressSpace, MremapPlan, VmaProt, is_page_aligned, page_align_up};
use crate::budget::{BudgetGuard, ChargeError, MemoryBudget, VMA_METADATA_BYTES, VmaCountGuard};
use crate::mem::PagePerm;

/// Failure returned when charging an [`AddressSpace`] transition against [`MemoryBudget`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MmChargeError {
    /// Per-OS VMA cap (`MemoryBudget::max_vmas`) reached: always `ENOMEM`, never kills the OS.
    VmaCap,
    /// Memory byte budget refusal (`ExceedsLimit`, `FailedLimit`, or `KillOs`).
    Budget(ChargeError),
}

/// Active RAII leases owned by an [`AddressSpace`] attached to an OS [`MemoryBudget`].
#[derive(Debug)]
pub(crate) struct MmAccounting {
    budget: Arc<MemoryBudget>,
    null_page_bytes: u64,
    bytes_guard: BudgetGuard,
    vma_guard: VmaCountGuard,
}

/// Pre-reserved delta lease held across host page operations before committing to [`AddressSpace`].
///
/// Dropping an unabsorbed reservation immediately releases all reserved bytes and VMA slots.
#[derive(Debug)]
pub enum MmReservation {
    Uncharged,
    Charged {
        bytes_guard: BudgetGuard,
        vma_guard: VmaCountGuard,
    },
}

impl AddressSpace {
    /// Total bytes held in transient `unmapping` ranges (pages kept committed while off-lock
    /// bind-mount `munmap` writeback drains).
    #[must_use]
    pub fn unmapping_bytes(&self) -> u64 {
        self.unmapping
            .values()
            .fold(0_u64, |acc, &len| acc.saturating_add(len))
    }

    /// Total bytes currently charged by this address space against its OS [`MemoryBudget`]
    /// (committed pages + unmapping pages + null page + VMA metadata), or `0` if unattached.
    #[must_use]
    pub fn charged_bytes(&self) -> u64 {
        self.accounting
            .as_ref()
            .map_or(0, |a| a.bytes_guard.bytes())
    }

    /// Returns `true` if this address space is attached to an OS [`MemoryBudget`].
    #[must_use]
    pub const fn has_budget(&self) -> bool {
        self.accounting.is_some()
    }

    /// Computes committed private bytes currently covered by VMAs overlapping `[start, end)`.
    #[must_use]
    pub fn committed_bytes_in_range(&self, start: u64, end: u64) -> u64 {
        if end <= start {
            return 0;
        }
        let mut total = 0_u64;
        for (_, vma) in self.vmas.range(..end) {
            if vma.end() <= start || !vma.committed || !vma.has_private_pages() {
                continue;
            }
            let ov_s = vma.start.max(start);
            let ov_e = vma.end().min(end);
            total = total.saturating_add(ov_e.saturating_sub(ov_s));
        }
        total
    }

    /// Computes bytes in transient `unmapping` intervals overlapping `[start, end)`.
    #[must_use]
    pub fn unmapping_bytes_in_range(&self, start: u64, end: u64) -> u64 {
        if end <= start {
            return 0;
        }
        let mut total = 0_u64;
        for (&us, &ul) in self.unmapping.range(..end) {
            let ue = us.saturating_add(ul);
            if ue <= start {
                continue;
            }
            let ov_s = us.max(start);
            let ov_e = ue.min(end);
            total = total.saturating_add(ov_e.saturating_sub(ov_s));
        }
        total
    }

    /// Computes additional committed private bytes required to change `[start, end)` to `new_prot`
    /// (`mprotect` upgrading previously uncommitted `PROT_NONE` VMAs).
    #[must_use]
    pub fn mprotect_commit_delta(&self, start: u64, end: u64, new_prot: VmaProt) -> u64 {
        if end <= start || !new_prot.is_committed() {
            return 0;
        }
        let mut delta = 0_u64;
        for (_, vma) in self.vmas.range(..end) {
            if vma.end() <= start || vma.committed || !vma.has_private_pages() {
                continue;
            }
            let ov_s = vma.start.max(start);
            let ov_e = vma.end().min(end);
            delta = delta.saturating_add(ov_e.saturating_sub(ov_s));
        }
        delta
    }

    /// Counts `(start_splits, end_splits, overlapping_count)` for `[start, end)`.
    fn range_split_stats(&self, start: u64, end: u64) -> (u64, u64, u64) {
        if end <= start {
            return (0, 0, 0);
        }
        let start_splits = u64::from(self.vma_at(start).is_some_and(|v| v.start < start));
        let end_splits =
            u64::from(self.vma_at(end.saturating_sub(1)).is_some_and(|v| v.end() > end));
        let mut overlapping = 0_u64;
        for (_, vma) in self.vmas.range(..end) {
            if vma.end() > start {
                overlapping = overlapping.saturating_add(1);
            }
        }
        (start_splits, end_splits, overlapping)
    }

    /// Upper bound on additional VMAs created by replacing `[start, end)` with `new_vmas` new VMA(s).
    #[must_use]
    pub fn predict_replace_vma_delta(&self, start: u64, end: u64, new_vmas: u64) -> u64 {
        let (s, e, overlap) = self.range_split_stats(start, end);
        new_vmas
            .saturating_add(s)
            .saturating_add(e)
            .saturating_sub(overlap)
    }

    /// Upper bound on additional VMAs created by removing `[start, end)` (1 if punching a hole
    /// strictly inside one VMA, 0 otherwise).
    #[must_use]
    pub fn predict_remove_vma_delta(&self, start: u64, end: u64) -> u64 {
        let (s, e, overlap) = self.range_split_stats(start, end);
        s.saturating_add(e).saturating_sub(overlap)
    }

    /// Upper bound on additional VMAs created by splitting at `start` and `end` (e.g. `mprotect`,
    /// `madvise`).
    #[must_use]
    pub fn predict_split_vma_delta(&self, start: u64, end: u64) -> u64 {
        let (s, e, _) = self.range_split_stats(start, end);
        s.saturating_add(e)
    }

    /// Upper bound on additional VMAs created by `madvise(addr, len, advice)`.
    #[must_use]
    pub fn predict_madvise_vma_delta(&self, addr: u64, len: u64, advice: i32) -> u64 {
        if len == 0 || !is_page_aligned(addr) {
            return 0;
        }
        let may_split = matches!(
            advice,
            MADV_NORMAL
                | MADV_RANDOM
                | MADV_SEQUENTIAL
                | MADV_WILLNEED
                | MADV_DONTFORK
                | MADV_DOFORK
                | MADV_WIPEONFORK
                | MADV_KEEPONFORK
                | MADV_DONTNEED
        );
        if !may_split {
            return 0;
        }
        let Some(end) = page_align_up(len).and_then(|l| addr.checked_add(l)) else {
            return 0;
        };
        if end > self.task_size || addr < PAGE_SIZE {
            return 0;
        }
        self.predict_split_vma_delta(addr, end)
    }

    /// Computes `(vma_delta, byte_delta, request_total)` for a planned [`MremapPlan`].
    #[must_use]
    pub fn predict_mremap_charge(&self, plan: &MremapPlan) -> (u64, u64, u64) {
        let old_end = plan.old_start.saturating_add(plan.old_len);
        let new_end = plan.new_start.saturating_add(plan.new_len);
        let is_private = plan.new_vma.has_private_pages();
        let old_committed = if is_private && plan.old_committed {
            plan.old_len
        } else {
            0
        };
        let target_committed = if plan.replace_target {
            self.committed_bytes_in_range(plan.new_start, new_end)
                .saturating_add(self.unmapping_bytes_in_range(plan.new_start, new_end))
        } else {
            0
        };
        let new_committed = if !is_private {
            0
        } else if plan.new_vma.prot.is_committed() {
            plan.new_len
        } else if plan.old_committed {
            plan.old_len.min(plan.new_len)
        } else {
            0
        };
        let old_after = if is_private && plan.new_start != plan.old_start && !plan.remove_old {
            if plan.new_vma.prot.is_committed() {
                plan.old_len
            } else {
                0
            }
        } else {
            0
        };
        let after_committed = new_committed.saturating_add(old_after);
        let before_committed = old_committed.saturating_add(target_committed);
        let page_delta = after_committed.saturating_sub(before_committed);
        let released_pages = before_committed.saturating_sub(after_committed);
        let request_pages = if page_delta > 0 { new_committed } else { 0 };

        let split_tail = plan.new_len > plan.old_len
            && plan.new_vma.has_private_pages()
            && !plan.new_vma.prot.is_committed()
            && plan.old_committed;
        let new_vmas = if split_tail { 2 } else { 1 };
        let vma_delta = if let Some((us, ue)) = plan.shrink_unmap {
            self.predict_remove_vma_delta(us, ue)
        } else if plan.new_start == plan.old_start && plan.new_len == plan.old_len {
            0
        } else if plan.new_start == plan.old_start {
            self.predict_replace_vma_delta(plan.old_start, old_end, new_vmas)
        } else {
            let old_add = if plan.remove_old {
                self.predict_remove_vma_delta(plan.old_start, old_end)
            } else if !plan.new_vma.prot.is_committed() {
                self.predict_split_vma_delta(plan.old_start, old_end)
            } else {
                0
            };
            let target_add = if plan.replace_target {
                self.predict_replace_vma_delta(plan.new_start, new_end, new_vmas)
            } else {
                new_vmas
            };
            old_add.saturating_add(target_add)
        };
        let vma_bytes = vma_delta.saturating_mul(VMA_METADATA_BYTES);
        let byte_delta = page_delta
            .saturating_add(vma_bytes)
            .saturating_sub(released_pages);
        let request_total = request_pages.saturating_add(vma_bytes);
        (vma_delta, byte_delta, request_total)
    }

    /// Charges all currently mapped committed pages, VMA metadata, VMA slots, and (when
    /// `charge_null_page` is true and [`AddressSpace::null_page`] is committed) the null page against
    /// `budget`, attaching RAII accounting to `self`.
    pub fn charge_initial(
        &mut self,
        budget: &Arc<MemoryBudget>,
        charge_null_page: bool,
    ) -> Result<(), MmChargeError> {
        let null_page_bytes = if charge_null_page && self.null_page != PagePerm::NONE {
            PAGE_SIZE
        } else {
            0
        };
        let vma_count = u64::try_from(self.vmas.len()).unwrap_or(u64::MAX);
        let vma_bytes = vma_count.saturating_mul(VMA_METADATA_BYTES);
        let total_bytes = self
            .committed_bytes()
            .saturating_add(self.unmapping_bytes())
            .saturating_add(null_page_bytes)
            .saturating_add(vma_bytes);

        let vma_guard = budget
            .try_reserve_vmas(vma_count)
            .map_err(|_| MmChargeError::VmaCap)?;
        let bytes_guard = budget
            .try_charge_commit(total_bytes, total_bytes)
            .map_err(MmChargeError::Budget)?;

        self.accounting = Some(MmAccounting {
            budget: Arc::clone(budget),
            null_page_bytes,
            bytes_guard,
            vma_guard,
        });
        Ok(())
    }

    /// Pre-reserves `vma_delta` VMA slots and `byte_delta` bytes (with `request_total_bytes`
    /// checked against `budget.limit()` so oversized single requests fail with `ExceedsLimit`
    /// without killing the OS).
    pub fn reserve_delta(
        &self,
        vma_delta: u64,
        byte_delta: u64,
        request_total_bytes: u64,
    ) -> Result<MmReservation, MmChargeError> {
        let Some(acc) = &self.accounting else {
            return Ok(MmReservation::Uncharged);
        };
        let vma_guard = acc
            .budget
            .try_reserve_vmas(vma_delta)
            .map_err(|_| MmChargeError::VmaCap)?;
        let bytes_guard = acc
            .budget
            .try_charge_commit(byte_delta, request_total_bytes)
            .map_err(MmChargeError::Budget)?;
        Ok(MmReservation::Charged {
            bytes_guard,
            vma_guard,
        })
    }

    /// Absorbs a pre-reserved [`MmReservation`] after a mutation has committed to `self`, then
    /// immediately releases any excess bytes or VMA slots (e.g. from VMA coalescing or replaced
    /// mappings).
    pub fn absorb_and_reconcile(&mut self, reservation: MmReservation) {
        if let (
            Some(acc),
            MmReservation::Charged {
                bytes_guard,
                vma_guard,
            },
        ) = (&mut self.accounting, reservation)
        {
            acc.bytes_guard.absorb(bytes_guard);
            acc.vma_guard.absorb(vma_guard);
        }
        self.reconcile_release();
    }

    /// Reconciles `self.accounting` down to the exact current VMA count, committed bytes, and
    /// `unmapping` bytes, releasing any freed bytes and VMA slots immediately back to
    /// [`MemoryBudget`].
    pub fn reconcile_release(&mut self) {
        let expected_vmas = u64::try_from(self.vmas.len()).unwrap_or(u64::MAX);
        let expected_committed = self.committed_bytes();
        let expected_unmapping = self.unmapping_bytes();
        let Some(acc) = &mut self.accounting else {
            return;
        };
        let expected_bytes = expected_committed
            .saturating_add(expected_unmapping)
            .saturating_add(acc.null_page_bytes)
            .saturating_add(expected_vmas.saturating_mul(VMA_METADATA_BYTES));
        let excess_bytes = acc.bytes_guard.bytes().saturating_sub(expected_bytes);
        if excess_bytes > 0 {
            acc.bytes_guard.release_partial(excess_bytes);
        }
        let excess_vmas = acc.vma_guard.count().saturating_sub(expected_vmas);
        if excess_vmas > 0 {
            acc.vma_guard.release_partial(excess_vmas);
        }
    }
}

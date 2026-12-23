//! Per-region register allocation and frame requirements (`native::region`).
//!
//! Allocates guest registers from caller-saved host registers (`x0`..`x17`) first so small
//! regions save no callee-saved registers, leaving any excess guest registers directly in the
//! `Cpu` hart (`[hart, #offset]`).

use wasmos_aarch64::decode::{xbit, Op, Reg, RegSet, SP};

use super::stats::{EmitError, Skip};
use super::{region_slot, Refused};
use crate::flow::{self, Flow};
use crate::region::Region;

/// Caller-saved host integer registers (never `x18`, `x29`, `x30`, `sp`).
const CALLER_SAVED: [u8; 18] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17];
/// Callee-saved host integer registers.
const CALLEE_SAVED: [u8; 10] = [19, 20, 21, 22, 23, 24, 25, 26, 27, 28];

/// Why a region could not be built as own code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegionNotBuilt {
    AddressSpace { bits: u32 },
    Layout,
    Skip(Skip),
    Emit(EmitError),
    Verifier(Refused),
}

/// Where a guest general register (`0..=30`, `SP`) lives while the region runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RHome {
    /// Host integer register `0..=17` or `19..=28`.
    Reg(u8),
    /// Directly in the `Cpu` hart (`[hart, #offset]`).
    Hart,
}

/// Per-region register allocation and frame requirements.
#[derive(Clone, Debug)]
pub(super) struct RegionPlan {
    /// Indexed by `0..31` for `x0..x30`, `31` for `SP`.
    home: [RHome; 32],
    pub hart: u8,
    pub mem: Option<u8>,
    pub ticks: u8,
    pub t0: u8,
    pub t1: u8,
    /// Callee-saved integer pairs `(19,20)..(27,28)` actually clobbered by this region.
    pub saved_x: Vec<u8>,
    /// Callee-saved double pairs `(8,9)..(14,15)` actually clobbered by this region.
    pub saved_d: Vec<u8>,
    /// Whether the region contains any loop header requiring epoch checks.
    pub has_polls: bool,
    /// Whether the region executes any scalar FP or vector SIMD instruction needing `FPCR.DN`.
    pub uses_fp: bool,
    /// Total frame bytes below `x29` (`region_slot::HEADER + (saved_x + saved_d) * 16`).
    pub frame: u16,
}

impl RegionPlan {
    pub(super) fn build(region: &Region, flow: &Flow) -> Self {
        let mut weights = [0_u64; 32];
        let mut touched_x: RegSet = 0;
        let mut touched_v: u32 = 0;
        let mut has_mem = false;
        let mut has_polls = false;
        let mut uses_fp = false;

        for (i, block) in region.blocks.iter().enumerate() {
            has_polls |= block.loop_header;
            let w: u64 = if block.loop_header { 8 } else { 1 };
            touched_x |= flow.live_in(i) | flow.dirty_in(i) | flow.dirty_at_end(i);
            for (_, inst) in &block.insts {
                has_mem |= flow::accesses(inst);
                uses_fp |= needs_guest_fpcr(inst.op);
                let (uses, defs) = inst.uses_defs();
                let both = uses | defs;
                touched_x |= both;
                touched_v |= (both >> 64) as u32;
                for reg in 0..31_u8 {
                    if both & xbit(reg) != 0 {
                        if let Some(slot) = weights.get_mut(usize::from(reg)) {
                            *slot = slot.saturating_add(w);
                        }
                    }
                }
                if both & xbit(SP) != 0 {
                    weights[31] = weights[31].saturating_add(w);
                }
            }
        }
        for i in 0..region.blocks.len() {
            let set = flow.live_in(i) | flow.dirty_in(i) | flow.dirty_at_end(i);
            touched_v |= (set >> 64) as u32;
        }

        let fixed_count = if has_mem { 5 } else { 4 };
        let max_guest = CALLER_SAVED.len().saturating_add(CALLEE_SAVED.len()).saturating_sub(fixed_count);

        let mut used_guests: Vec<u8> = (0..32_u8)
            .filter(|&idx| {
                let reg = if idx == 31 { SP } else { idx };
                touched_x & xbit(reg) != 0
            })
            .collect();
        used_guests.sort_by_key(|&idx| (std::cmp::Reverse(weights.get(usize::from(idx)).copied().unwrap_or(0)), idx));
        used_guests.truncate(max_guest);

        let mut pool: Vec<u8> = CALLER_SAVED.iter().copied().chain(CALLEE_SAVED).collect();
        let mut home = [RHome::Hart; 32];
        let mut assigned_non_identity = Vec::new();

        for &idx in &used_guests {
            if idx < 18 {
                if let Some(pos) = pool.iter().position(|&h| h == idx) {
                    pool.remove(pos);
                    if let Some(cell) = home.get_mut(usize::from(idx)) {
                        *cell = RHome::Reg(idx);
                    }
                    continue;
                }
            }
            assigned_non_identity.push(idx);
        }

        for idx in assigned_non_identity {
            if !pool.is_empty() {
                let host = pool.remove(0);
                if let Some(cell) = home.get_mut(usize::from(idx)) {
                    *cell = RHome::Reg(host);
                }
            }
        }

        let mut take = || if pool.is_empty() { 0 } else { pool.remove(0) };
        let hart = take();
        let ticks = take();
        let t0 = take();
        let t1 = take();
        let mem = has_mem.then(take);

        let mut used_host_mask: u32 = (1 << hart) | (1 << ticks) | (1 << t0) | (1 << t1);
        if let Some(m) = mem {
            used_host_mask |= 1 << m;
        }
        for h in home {
            if let RHome::Reg(r) = h {
                used_host_mask |= 1 << r;
            }
        }
        let mut saved_x = Vec::new();
        for pair in 0..5_u8 {
            let first = pair.saturating_mul(2).saturating_add(19);
            let mask = (1_u32 << first) | (1_u32 << first.saturating_add(1));
            if used_host_mask & mask != 0 {
                saved_x.push(first);
            }
        }
        let mut saved_d = Vec::new();
        for pair in 0..4_u8 {
            let first = pair.saturating_mul(2).saturating_add(8);
            let mask = (1_u32 << first) | (1_u32 << first.saturating_add(1));
            if touched_v & mask != 0 {
                saved_d.push(first);
            }
        }

        let pairs = u16::try_from(saved_x.len().saturating_add(saved_d.len())).unwrap_or(0);
        let frame = region_slot::HEADER.saturating_add(pairs.saturating_mul(16));
        Self { home, hart, mem, ticks, t0, t1, saved_x, saved_d, has_polls, uses_fp, frame }
    }

    pub(super) fn home(&self, reg: Reg) -> RHome {
        let index = if reg == SP { 31 } else { usize::from(reg) };
        self.home.get(index).copied().unwrap_or(RHome::Hart)
    }

    pub(super) fn host(&self, reg: Reg) -> Option<u8> {
        match self.home(reg) {
            RHome::Reg(r) => Some(r),
            RHome::Hart => None,
        }
    }

    /// Whether every general register in `set` lives in the host register of its own number.
    pub(super) fn untouched(&self, set: RegSet) -> bool {
        (0..31_u8).all(|reg| xbit(reg) & set == 0 || self.home(reg) == RHome::Reg(reg)) && (set & xbit(SP) == 0)
    }
}

/// Whether `op` executes floating-point arithmetic whose NaN handling depends on `FPCR.DN`.
pub(super) const fn needs_guest_fpcr(op: Op) -> bool {
    use Op::*;
    matches!(
        op,
        Fadd | Fsub
            | Fmul
            | Fdiv
            | Fnmul
            | Fmax
            | Fmin
            | Fmaxnm
            | Fminnm
            | Fmadd
            | Fmsub
            | Fnmadd
            | Fnmsub
            | Fsqrt
            | Fcvt
            | Frint
            | Fcmp
            | Fccmp
            | Fcvts
            | Fcvtu
            | Scvtf
            | Ucvtf
            | SimdV
    )
}

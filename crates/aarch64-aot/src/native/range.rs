//! Intra-block value bounds and `sp`/`adr`-derived address offsets (`native::memory`), used to
//! elide redundant upper-bound tests on stack-relative and jump-table accesses.

use super::NULL_PAGE;
use crate::decode::{xbit, Inst, Mode, Op, Reg, RegSet, SP, ZR};

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct RangeState {
    /// Known inclusive upper bound of general register `0..31` (e.g. `and #small`, `ldrb`, `ldrh`).
    max: [Option<u64>; 31],
    /// If `Some(excess)`, register `0..31` is known to lie in `[NULL_PAGE - DRIFT, 2^bits + excess]`,
    /// where `excess <= 8192` (`<< NULL_PAGE`), so any wrap above `2^bits` lands in `NULL_PAGE`.
    derived: [Option<u32>; 31],
}

impl RangeState {
    pub(super) fn seed_derived(&mut self, regs: &[Reg]) {
        for &r in regs {
            if let Some(slot) = self.derived.get_mut(usize::from(r)) {
                *slot = Some(0);
            }
        }
    }

    pub(super) fn update(&mut self, pc: u64, inst: &Inst, defs: RegSet, drift: u32, address_bits: u32) {
        let new_max = self.compute_max(inst);
        let new_derived = self.compute_derived(pc, inst, drift, address_bits);
        for (reg, (max_slot, drv_slot)) in self.max.iter_mut().zip(&mut self.derived).enumerate() {
            if defs & xbit(reg as Reg) != 0 {
                *max_slot = None;
                *drv_slot = None;
            }
        }
        if let Some((rd, val)) = new_max {
            if let Some(slot) = self.max.get_mut(usize::from(rd)) {
                *slot = Some(val);
            }
        }
        if let Some((rd, excess)) = new_derived {
            if let Some(slot) = self.derived.get_mut(usize::from(rd)) {
                *slot = Some(excess);
            }
        }
    }

    fn compute_max(&self, inst: &Inst) -> Option<(Reg, u64)> {
        let rd = inst.rd;
        if rd >= 31 {
            return None;
        }
        match inst.op {
            Op::And if inst.mode == Mode::Imm => {
                let mask = if inst.sf { inst.imm as u64 } else { u64::from(inst.imm as u32) };
                (mask <= 4095).then_some((rd, mask))
            }
            Op::Ldr | Op::Ldar if inst.size == 0 => Some((rd, 255)),
            Op::Ldr | Op::Ldar if inst.size == 1 => Some((rd, 65_535)),
            Op::MovImm if (0..=4095).contains(&inst.imm) => Some((rd, inst.imm as u64)),
            Op::Orr if inst.mode == Mode::Shifted && inst.rn == ZR && inst.rm == ZR => Some((rd, 0)),
            _ => None,
        }
    }

    fn compute_derived(&self, pc: u64, inst: &Inst, drift: u32, address_bits: u32) -> Option<(Reg, u32)> {
        let rd = inst.rd;
        if rd >= 31 {
            return None;
        }
        match inst.op {
            Op::Add if inst.sf && inst.mode == Mode::Imm && (0..=4095).contains(&inst.imm) => {
                let imm = inst.imm as u32;
                let base_excess = if inst.rn == SP {
                    Some(drift)
                } else {
                    self.derived.get(usize::from(inst.rn)).copied().flatten()
                }?;
                let total = base_excess.checked_add(imm)?;
                (total <= 8192).then_some((rd, total))
            }
            Op::Add if inst.sf && inst.mode == Mode::Shifted && inst.shift == 0 && inst.rn < 31 && inst.rm < 31 => {
                let try_pair = |base: Reg, idx: Reg, shift: u8| -> Option<u32> {
                    let excess = self.derived.get(usize::from(base)).copied().flatten()?;
                    let max_idx = self.max.get(usize::from(idx)).copied().flatten()?;
                    let extra = max_idx.checked_shl(u32::from(shift))?;
                    let total = excess.checked_add(u32::try_from(extra).ok()?)?;
                    (total <= 8192).then_some(total)
                };
                let total = try_pair(inst.rn, inst.rm, inst.amount)
                    .or_else(|| (inst.amount == 0).then(|| try_pair(inst.rm, inst.rn, 0)).flatten())?;
                Some((rd, total))
            }
            Op::Adr | Op::Adrp => {
                let base = if inst.op == Op::Adrp { pc & !0xfff } else { pc };
                let target = base.wrapping_add(inst.imm as u64);
                let space = 1_u64.checked_shl(address_bits)?;
                (target >= NULL_PAGE && target.checked_add(NULL_PAGE).is_some_and(|end| end <= space))
                    .then_some((rd, 0))
            }
            _ => None,
        }
    }

    pub(super) fn base_known(&self, rn: Reg, offset: i64) -> bool {
        let Some(excess) = self.derived.get(usize::from(rn)).copied().flatten() else {
            return false;
        };
        if offset < 0 {
            // `derived` starts at `>= NULL_PAGE - DRIFT` (61,441), so small negative offsets stay >= 0.
            offset >= -4096 && i64::from(excess) < NULL_PAGE as i64
        } else {
            (u64::from(excess)).checked_add(offset as u64).is_some_and(|sum| sum < NULL_PAGE)
        }
    }

    pub(super) fn indexed_known(&self, rn: Reg, rm: Reg, shift: u8, amount: u8) -> bool {
        if !matches!(shift & 7, 2 | 3) {
            return false;
        }
        let Some(excess) = self.derived.get(usize::from(rn)).copied().flatten() else {
            return false;
        };
        let Some(max_rm) = self.max.get(usize::from(rm)).copied().flatten() else {
            return false;
        };
        max_rm
            .checked_shl(u32::from(amount))
            .and_then(|extra| extra.checked_add(u64::from(excess)))
            .is_some_and(|sum| sum < NULL_PAGE)
    }
}

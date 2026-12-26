//! A load or store.
//!
//! The guest's address is never the host's. Cutting the guest address to `address_bits`
//! produces a guest offset in `[0, 2^address_bits)`:
//!
//! - Single-register accesses with zero offset (`ldr`, `ldrs`, `str`, `ldr v`, `str v`)
//!   use `[mem, t0]` directly (`uxtx #0`), skipping `add t0, mem, t0`.
//! - Accesses with a positive immediate offset, pairs, atomics, and SIMD structures add
//!   `mem` to `t0` and access `[t0, #offset]`.
//! - Negative immediate offsets are folded into `t0` (`sub t0, rn, #|imm|`) before testing
//!   and cutting, so no non-stack access can ever reach below `mem` (where the safepoint
//!   page sits).
//!
//! Because `[mem, mem + NULL_PAGE)` is permanently `PROT_NONE` and synchronous faults in own
//! code recover full architectural state (`a64_fault.rs`), no null-page check is emitted;
//! untested addresses only test `addr >> address_bits != 0` and branch to a one-word
//! `ldur xzr, [mem]` trap stub. Loop-hoisted bases (`checked.rs`) and `sp`/`adr`-derived
//! addresses skip the test altogether.

use wasmos_aarch64::encode::{self, asm, After, Field};

use super::buffer::Trap;
use super::checked::{BlockCheck, Precheck};
use super::emit::{Emit, Stub, DRIFT};
use super::inst::tested;
use super::stats::Skip;
use super::NULL_PAGE;
use crate::decode::sysreg::ZVA_BYTES;
use crate::decode::{xbit, Inst, Mode, Op, Reg, RegSet, SP, ZR};

/// A guest address, by the registers an access makes it of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Held {
    /// The value of a register.
    Base(Reg),
    /// `rn` plus `rm`, extended and shifted as an access says.
    Indexed { rn: Reg, rm: Reg, extend: u8, amount: u8 },
}

impl Held {
    /// The registers it is no longer the same address without.
    pub fn regs(self) -> RegSet {
        match self {
            Self::Base(reg) => xbit(reg),
            Self::Indexed { rn, rm, .. } => xbit(rn) | xbit(rm),
        }
    }
}

/// What `t0` currently holds from a previous memory access in the same block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct HeldState {
    pub key: Held,
    /// How far the base register has moved past the address `t0` stands for.
    pub moved: i64,
    /// `true` if `t0` holds the cut guest offset (`First::Offset`); `false` if `t0` already
    /// holds `mem + offset` (`First::Memory`).
    pub offset_only: bool,
}

/// Intra-block value bounds and `sp`/`adr`-derived address offsets, used to elide redundant
/// upper-bound tests on stack-relative and jump-table accesses (e.g. Go interface dispatch).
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
            Op::Ldr if inst.size == 0 => Some((rd, 255)),
            Op::Ldr if inst.size == 1 => Some((rd, 65_535)),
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

    fn base_known(&self, rn: Reg, offset: i64) -> bool {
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

    fn indexed_known(&self, rn: Reg, rm: Reg, shift: u8, amount: u8) -> bool {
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

/// Whether `plain` can be emitted directly as a register-offset access `[mem, t0]` (`uxtx #0`).
fn can_index(plain: &Inst) -> bool {
    plain.imm == 0
        && matches!(plain.op, Op::Ldr | Op::Ldrs | Op::Str | Op::LdrV | Op::StrV)
        && plain.word >> 24 & 0x3f != 0b00_1000
}

impl Emit<'_> {
    fn loop_block_check(&self) -> Option<&BlockCheck> {
        self.checked_loops.get(self.f.index)?.blocks.get(&self.f.block_start)
    }

    /// Emits loop-header prechecks (run only on entry from outside the loop) and binds `H_inner`.
    pub(super) fn emit_loop_precheck(&mut self, block_start: u64) {
        let Some(&inner) = self.f.inner_labels.get(&block_start) else {
            return;
        };
        let checks: Vec<Precheck> = self
            .checked_loops
            .get(self.f.index)
            .and_then(|c| c.headers.get(&block_start))
            .map(|h| h.checks.clone())
            .unwrap_or_default();
        if !checks.is_empty() {
            let (t0, t1, bits) = (self.regs.t0, self.regs.t1, self.host.address_bits as u8);
            let bail = self.code.label();
            for check in checks {
                match check {
                    Precheck::Base { reg, neg } => {
                        let r = self.read(reg, t1);
                        let src = if neg > 0 {
                            self.code.emit(asm::sub_imm(t1, r, neg, false));
                            t1
                        } else {
                            r
                        };
                        self.code.emit(asm::lsr(t1, src, bits));
                        self.jump_if_not_zero(t1, bail);
                    }
                    Precheck::Indexed { rn, rm, shift, amount } => {
                        let r_rn = self.read(rn, t0);
                        let r_rm = self.read(rm, t1);
                        self.code.emit(asm::add_ext(t1, r_rn, r_rm, shift & 7, amount));
                        self.code.emit(asm::lsr(t1, t1, bits));
                        self.jump_if_not_zero(t1, bail);
                    }
                }
            }
            self.later(Stub::BailLoop { at: bail, pc: block_start });
        }
        self.code.bind(inner);
    }

    /// Cuts the guest address in host register `guest` to `[0, 2^address_bits)` in `t0`.
    /// When `!known`, tests `guest >> address_bits != 0` and branches to a one-word null-page trap.
    fn offset_in_t0(&mut self, guest: u8, known: bool, align: u64) -> Result<(), Skip> {
        let (t0, t1) = (self.regs.t0, self.regs.t1);
        if !known {
            let at = self.code.label();
            self.code.emit(asm::lsr(t1, guest, self.host.address_bits as u8));
            self.jump_if_not_zero(t1, at);
            self.later(Stub::Fault { at });
        }
        // The memory starts at a multiple of anything `align` is.
        let within = self.host.space() & !align.saturating_sub(1);
        self.code.emit(asm::and_imm(t0, guest, within).ok_or(Skip::Rewrite)?);
        Ok(())
    }

    pub(super) fn access(&mut self, pc: u64, inst: &Inst) -> Result<(), Skip> {
        let (mut plain, after, _) = encode::access(inst).ok_or(Skip::Rewrite)?;
        let (t0, t1, mem) = (self.regs.t0, self.regs.t1, self.regs.mem);
        // Written back to a register the access also moves: nothing a compiler emits.
        let general = matches!(inst.op, Op::Ldr | Op::Ldrs | Op::Str | Op::Ldp | Op::Ldpsw | Op::Stp);
        if general && after != After::Nothing && (xbit(plain.rd) | xbit(plain.ra)) & xbit(inst.rn) != 0 {
            return Err(Skip::Memory);
        }
        let based = !matches!(inst.mode, Mode::Literal | Mode::Extended);
        // The stack pointer (and any `Home::Base` register at non-negative offset without
        // writeback) is already a verified host address.
        let stack = (based && inst.rn == SP).then(|| self.regs.stack());
        let orig_imm = plain.imm;
        let base_host = if based && stack.is_none() && orig_imm >= 0 && after == After::Nothing {
            match self.regs.home(inst.rn) {
                super::plan::Home::Base(host) => Some(host),
                _ => None,
            }
        } else {
            None
        };
        let direct_host = stack.or(base_host);
        // What `t0` still holds from the last access, if it was at the same registers.
        let key = match inst.mode {
            Mode::Literal => None,
            Mode::Extended => Some(Held::Indexed { rn: inst.rn, rm: inst.rm, extend: inst.shift, amount: inst.amount }),
            _ => Some(Held::Base(inst.rn)),
        };
        let reused = self
            .held
            .filter(|h| Some(h.key) == key)
            .and_then(|h| encode::shifted(&plain, h.moved).filter(|s| s.imm >= 0).map(|s| (s, h.offset_only)));
        let mut use_indexed = false;
        match (reused, inst.mode) {
            _ if direct_host.is_some() => {}
            (Some((shifted, offset_only)), _) => {
                plain = shifted;
                if offset_only {
                    if can_index(&plain) {
                        use_indexed = true;
                    } else {
                        self.code.emit(asm::add_reg(t0, mem, t0));
                        if let Some(h) = &mut self.held {
                            h.offset_only = false;
                        }
                    }
                }
            }
            // A constant address is tested here, when the code is built.
            (None, Mode::Literal) => {
                let address = pc.wrapping_add(inst.imm as u64);
                if address < NULL_PAGE || address >> self.host.address_bits != 0 {
                    return Err(Skip::Memory);
                }
                self.held = None;
                self.mov(t0, address);
                self.code.emit(asm::and_imm(t0, t0, self.host.space()).ok_or(Skip::Rewrite)?);
                use_indexed = can_index(&plain);
                if !use_indexed {
                    self.code.emit(asm::add_reg(t0, mem, t0));
                }
            }
            (None, Mode::Extended) => {
                self.held = None;
                let (rn, rm) = (self.read(inst.rn, t0), self.read(inst.rm, t1));
                self.code.emit(asm::add_ext(t0, rn, rm, inst.shift & 7, inst.amount));
                let known = self.loop_block_check().is_some_and(|b| b.has_indexed(inst.rn, inst.rm, inst.shift & 7, inst.amount))
                    || self.range.indexed_known(inst.rn, inst.rm, inst.shift, inst.amount);
                self.offset_in_t0(t0, known, 1)?;
                use_indexed = can_index(&plain);
                if !use_indexed {
                    self.code.emit(asm::add_reg(t0, mem, t0));
                }
                self.held = key.map(|k| HeldState { key: k, moved: 0, offset_only: use_indexed });
            }
            (None, _) => {
                self.held = None;
                let known = (orig_imm >= 0 && self.checked & tested(xbit(inst.rn)) != 0)
                    || self.loop_block_check().is_some_and(|b| b.has_base(inst.rn, orig_imm))
                    || self.range.base_known(inst.rn, orig_imm);
                let rn = self.read(inst.rn, t0);
                let (guest, moved_base) = if orig_imm < 0 {
                    // Fold negative offset into `t0` so no access through `t0` can reach below `mem`.
                    let shift = orig_imm.checked_neg().ok_or(Skip::Rewrite)?;
                    self.sub_const(t0, rn, orig_imm.unsigned_abs(), t1);
                    plain = encode::shifted(&plain, shift).ok_or(Skip::Rewrite)?;
                    (t0, shift)
                } else {
                    (rn, 0)
                };
                self.offset_in_t0(guest, known, 1)?;
                use_indexed = can_index(&plain);
                if !use_indexed {
                    self.code.emit(asm::add_reg(t0, mem, t0));
                }
                self.held = key.map(|k| HeldState { key: k, moved: moved_base, offset_only: use_indexed });
            }
        }
        // If this SP-based writeback access would exceed `DRIFT`, settle before emitting the
        // access so a bailout resumes at `pc` without re-executing the memory operation.
        let proves_below = stack.is_some()
            && (-512..=0).contains(&plain.imm)
            && !matches!(plain.op, Op::Stxr | Op::Stxp);
        if stack.is_some() {
            if let After::Add(by) = after {
                if let Ok(size) = i32::try_from(by.unsigned_abs()) {
                    let lim = DRIFT as i32;
                    if size <= lim {
                        let post_lo = if proves_below { self.lo_drift.min(plain.imm as i32) } else { self.lo_drift };
                        let exceeds = if by < 0 {
                            post_lo.saturating_add(size) > lim
                        } else {
                            self.hi_drift.saturating_add(size) > lim
                        };
                        if exceeds {
                            self.stack_settled(pc);
                        }
                    }
                }
            }
        }
        match direct_host {
            Some(host) => {
                self.renamed(&plain, Some((Field::Rn, host)), &[t0, t1], true)?;
                if proves_below {
                    self.lo_drift = self.lo_drift.min(plain.imm as i32);
                }
            }
            None if use_indexed => self.emit_indexed(&plain)?,
            // One register is left to stand in for what lives in the frame, and a pair may
            // name two of those.
            None => match self.renamed(&plain, Some((Field::Rn, t0)), &[t1], true) {
                Ok(()) => {}
                Err(why) => self.halves(&plain, why)?,
            },
        }
        // A load into a register of the address: what `t0` holds is no longer that.
        if key.is_some_and(|k| plain.uses_defs().1 & k.regs() != 0) {
            self.held = None;
        }

        let moved = match after {
            After::Nothing => Some(0),
            After::Add(by) if stack.is_some() && by.unsigned_abs() <= u64::from(DRIFT) => {
                self.stack_moved(by)?;
                Some(0)
            }
            After::Add(by) => {
                let (from, to) = (self.read(inst.rn, t0), self.place(inst.rn, t0));
                let size = u16::try_from(by.unsigned_abs()).ok().filter(|&size| size < 4096).ok_or(Skip::Memory)?;
                self.code.emit(if by < 0 { asm::sub_imm(to, from, size, false) } else { asm::add_imm(to, from, size, false) });
                self.written(inst.rn, t0);
                // In the frame, the register went through `t0`.
                self.regs.host(inst.rn).map(|_| by)
            }
            After::AddReg(index) => {
                let (from, by, to) = (self.read(inst.rn, t0), self.read(index, t1), self.place(inst.rn, t0));
                self.code.emit(asm::add_reg(to, from, by));
                self.written(inst.rn, t0);
                None
            }
        };
        // The register is `moved` further past the address in `t0` than it was.
        self.held = match (self.held, moved) {
            (Some(h), Some(delta)) => h.moved.checked_add(delta).map(|now| HeldState { moved: now, ..h }),
            _ => None,
        };
        if based && stack.is_none() && orig_imm >= 0 {
            self.checked |= tested(xbit(inst.rn));
        }
        Ok(())
    }

    /// Emits a zero-offset single-register load or store directly as `[mem, t0]` (`uxtx #0`).
    fn emit_indexed(&mut self, plain: &Inst) -> Result<(), Skip> {
        let (t0, t1, mem) = (self.regs.t0, self.regs.t1, self.regs.mem);
        match plain.op {
            Op::LdrV | Op::StrV => {
                let word = encode::indexed(plain.op, plain.size, plain.sf, plain.rd, mem, t0).ok_or(Skip::Rewrite)?;
                self.code.trap(Trap::Memory);
                self.code.emit(word);
                Ok(())
            }
            Op::Str => {
                let rt = self.read(plain.rd, t1);
                let word = encode::indexed(plain.op, plain.size, plain.sf, rt, mem, t0).ok_or(Skip::Rewrite)?;
                self.code.trap(Trap::Memory);
                self.code.emit(word);
                Ok(())
            }
            Op::Ldr | Op::Ldrs => {
                let rt = if plain.rd == ZR { asm::ZR } else { self.place(plain.rd, t1) };
                let word = encode::indexed(plain.op, plain.size, plain.sf, rt, mem, t0).ok_or(Skip::Rewrite)?;
                self.code.trap(Trap::Memory);
                self.code.emit(word);
                if plain.rd != ZR {
                    self.written(plain.rd, t1);
                }
                Ok(())
            }
            _ => Err(Skip::Rewrite),
        }
    }

    /// The pair `plain` at the host address in `t0`, as two accesses: what is done with a
    /// pair of registers that both live in the frame. The one that loads the base register
    /// is the last, so that a fault leaves the instruction as it was to run again; a fault
    /// in the second leaves the first made, as the processor may.
    fn halves(&mut self, plain: &Inst, fallback: Skip) -> Result<(), Skip> {
        let (t0, t1) = (self.regs.t0, self.regs.t1);
        let [low, high] = encode::halves(plain).ok_or(fallback)?;
        // Put the half that loads `plain.rn` (so a fault in the second leaves the base
        // intact) or writes `Home::Base` (whose `base_written` clobbers `t0`) last.
        let low_last = plain.op != Op::Stp && (low.rd == plain.rn || self.regs.is_base(low.rd));
        let high_last = plain.op != Op::Stp && (high.rd == plain.rn || self.regs.is_base(high.rd));
        if low_last && high_last {
            return Err(fallback);
        }
        for half in if low_last { [high, low] } else { [low, high] } {
            self.renamed(&half, Some((Field::Rn, t0)), &[t1], true)?;
        }
        Ok(())
    }

    /// `dc zva`: zeroes the block of [`ZVA_BYTES`] that contains the address. The host's
    /// own instruction may zero another size.
    pub(super) fn zero_block(&mut self, _pc: u64, inst: &Inst) -> Result<(), Skip> {
        let t0 = self.regs.t0;
        let known = self.checked & tested(xbit(inst.rd)) != 0 || self.range.base_known(inst.rd, 0);
        let rn = self.read(inst.rd, t0);
        self.offset_in_t0(rn, known, ZVA_BYTES)?;
        self.code.emit(asm::add_reg(t0, self.regs.mem, t0));
        for offset in (0..ZVA_BYTES as i16).step_by(16) {
            self.code.trap(Trap::Memory);
            self.code.emit(asm::stp(asm::Index::Offset, asm::ZR, asm::ZR, t0, offset));
        }
        self.checked |= tested(xbit(inst.rd));
        Ok(())
    }
}

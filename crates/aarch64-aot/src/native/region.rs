//! Machine code for a hot region of generated AArch64 code on an arm64 host
//! (`docs/arch.md` §8.16, §8.17; SUB-2741).
//!
//! Unlike an executable's own code (`emit`), a region is one self-contained function in the
//! engine's convention on arm64: `(instance: x2, thread: x3, hart: x4, pc: x5) -> next_pc: x2`,
//! the first two being the contexts of its instance and of the thread it runs on.
//! Guest registers live in host registers allocated specifically for the region (preferring
//! caller-saved `x0`..`x17` so small regions save no callee-saved registers), with any excess
//! guest registers staying directly in the `Cpu` hart (`[hart, #offset]`).
//!
//! Every memory access flushes dirty registers to `hart` beforehand and carries `Trap::Memory`
//! at the guest instruction's `pc`, so faults are exact and handled by the interpreter just as
//! for Cranelift-compiled regions. Normal exits tail-call the next region through the imported
//! `regions` table: the code of the function record in its slot, with that record's context
//! and the thread's.

use std::collections::BTreeMap;

use wasmos_aarch64::decode::{vbit, xbit, Reg, RegSet, FLAGS, SP};
use wasmos_aarch64::encode::{self, asm};
use wasmos_aarch64::HartLayout;

use super::buffer::{Blob, Code, Label, Trap};
use super::region_plan::{RHome, RegionNotBuilt, RegionPlan};
use super::stats::EmitError;
use super::{region_slot, Host, RegionVm};
use crate::flow::{self, Flow};
use crate::region::Region;

/// `FPCR.DN` (default NaNs, matching `wasmos_aarch64::fp`).
const DEFAULT_NAN: u16 = 1 << (25 - 16);

/// Cold out-of-line stub appended after the region's blocks.
pub(super) enum RegionStub {
    /// Loop-header preemption poll hit: flush `dirty`, store `pc` to `hart.pc`, return `POLL`.
    Poll { at: Label, pc: u64, dirty: RegSet },
    /// Normal exit to a constant `target` address outside the region.
    ExitConst { at: Label, target: u64, dirty: RegSet },
    /// Bounds-check failure for a memory access at `pc`: `udf` with `Trap::Memory`.
    Trap { at: Label, pc: u64 },
    /// Multi-byte store crossing a 64 KiB page boundary: probe first and last bytes via `stsetb`.
    Probe { at: Label, back: Label, pc: u64, offset: i64, bytes: u16 },
}

pub(super) struct RegionEmit<'a> {
    pub region: &'a Region,
    pub hart_layout: HartLayout,
    pub vm: RegionVm,
    pub host: Host,
    pub plan: RegionPlan,
    pub code: Code,
    pub block_labels: BTreeMap<u64, Label>,
    pub continue_tail: Label,
    pub return_poll: Label,
    pub stubs: Vec<RegionStub>,
    pub checked: u64,
    pub held: Option<(super::memory::Held, i64)>,
    pub dirty: RegSet,
}

/// Emits native arm64 machine code for `region` without running the verifier
/// (`super::build_region` verifies the finished blob).
pub(super) fn emit_region(region: &Region, hart: HartLayout, vm: RegionVm, host: Host) -> Result<Blob, RegionNotBuilt> {
    if !(32..=47).contains(&host.address_bits) {
        return Err(RegionNotBuilt::AddressSpace { bits: host.address_bits });
    }
    if !vm.table_slots.is_power_of_two() || vm.table_slots == 0 {
        return Err(RegionNotBuilt::Layout);
    }
    let flow = flow::analyze_region(&region.blocks, region.local_call, &region.local_returns);
    let plan = RegionPlan::build(region, &flow);
    let mut code = Code::default();
    let block_labels = region.blocks.iter().map(|b| (b.start, code.label())).collect();
    let continue_tail = code.label();
    let return_poll = code.label();
    let mut emit = RegionEmit {
        region,
        hart_layout: hart,
        vm,
        host,
        plan,
        code,
        block_labels,
        continue_tail,
        return_poll,
        stubs: Vec::new(),
        checked: 0,
        held: None,
        dirty: 0,
    };
    emit.emit_all(&flow)?;
    emit.code.finish().map_err(|_| RegionNotBuilt::Emit(EmitError::Fixup))
}

impl RegionEmit<'_> {
    pub(super) fn hart_off(&self, reg: Reg) -> Result<u16, RegionNotBuilt> {
        let off = if reg == SP {
            self.hart_layout.sp
        } else {
            self.hart_layout.x.saturating_add(usize::from(reg).saturating_mul(8))
        };
        small_off(off, 8)
    }

    pub(super) fn hart_v_off(&self, reg: u8) -> Result<u16, RegionNotBuilt> {
        let off = self.hart_layout.v.saturating_add(usize::from(reg & 31).saturating_mul(16));
        small_off(off, 16)
    }

    pub(super) fn mov(&mut self, rd: u8, value: u64) {
        self.code.emit_all(encode::mov_imm(rd, value).as_slice());
    }

    fn emit_all(&mut self, flow: &Flow) -> Result<(), RegionNotBuilt> {
        let entries = &self.region.entries;
        let Some(&head) = entries.first() else {
            return Err(RegionNotBuilt::Layout);
        };
        let head_idx = self.region.blocks.iter().position(|b| b.start == head).ok_or(RegionNotBuilt::Layout)?;

        let prologue = self.code.label();
        let poll_entry = self.code.label();
        let stack_overflow = self.code.label();
        let check_others = self.code.label();
        let refuse = self.code.label();

        // 1. Entry PC match BEFORE pushing any frame (so slot collisions return immediately).
        self.mov(9, head);
        self.code.emit(asm::sub_reg(9, 5, 9));
        if entries.len() == 1 {
            self.code.cbz(true, true, 9, refuse);
        } else {
            self.code.cbz(true, true, 9, check_others);
        }

        // 2. The engine's safepoint check at the entry, of its clock against the thread's
        //    word (catches infinite cross-region tail-call cycles).
        self.code.bind(prologue);
        self.code.emit(asm::ldr(9, 3, small_off(self.vm.epoch as usize, 8)?));
        self.code.emit(asm::ldr(11, 9, 0));
        self.code.emit(asm::ldr(12, 3, small_off(self.vm.deadline as usize, 8)?));
        self.code.emit(asm::sub_reg(11, 11, 12));
        self.code.tbz(false, 11, 63, poll_entry);

        // 3. Host stack limit check, against the thread's limit.
        self.code.emit(asm::ldr(11, 3, small_off(self.vm.stack_limit as usize, 8)?));
        self.code.emit(asm::sub_ext(11, asm::SP, 11, 3, 0));
        let need = self.plan.frame.saturating_add(16);
        self.code.emit(asm::sub_imm(11, 11, need, false));
        self.code.tbz(true, 11, 63, stack_overflow);

        // 4. Push frame, save used callee-saved registers, save the two contexts and
        //    EPOCH/DEADLINE/HOST_FPCR.
        self.code.emit(asm::stp(asm::Index::Pre, 29, 30, asm::SP, -16));
        self.code.emit(asm::add_imm(29, asm::SP, 0, false));
        self.code.emit(asm::sub_imm(asm::SP, asm::SP, self.plan.frame, false));
        self.emit_callee_saved(true);
        self.code.emit(asm::stur(2, 29, region_slot::offset(region_slot::VMCTX)));
        self.code.emit(asm::stur(3, 29, region_slot::offset(region_slot::THREAD)));
        if self.plan.has_polls {
            self.code.emit(asm::stur(9, 29, region_slot::offset(region_slot::EPOCH)));
            self.code.emit(asm::stur(12, 29, region_slot::offset(region_slot::DEADLINE)));
        }
        if self.plan.uses_fp {
            self.code.emit(asm::mrs(11, wasmos_aarch64::decode::sysreg::SysReg::FPCR));
            self.code.emit(asm::stur(11, 29, region_slot::offset(region_slot::HOST_FPCR)));
            self.code.emit(asm::movz(11, DEFAULT_NAN, 1));
            self.code.emit(asm::msr(wasmos_aarch64::decode::sysreg::SysReg::FPCR, 11));
        }

        // 5. Move (x4 = hart, x5 = pc) into (plan.hart, plan.t0 if multi-entry).
        let multi = entries.len() > 1;
        if multi {
            self.parallel_move(self.plan.hart, self.plan.t0, 4, 5, 11);
        } else if self.plan.hart != 4 {
            self.code.emit(asm::mov_reg(self.plan.hart, 4));
        }
        if let Some(mem) = self.plan.mem {
            let t1 = self.plan.t1;
            // The memory never moves: the context has the address of its byte 0.
            self.code.emit(asm::ldur(t1, 29, region_slot::offset(region_slot::VMCTX)));
            self.code.emit(asm::ldr(mem, t1, small_off(self.vm.memory as usize, 8)?));
        }
        self.code.emit(asm::movz(self.plan.ticks, 0, 0));

        // 6. Entry live-in reload and dispatch into entry block.
        let dispatch_others = self.code.label();
        if multi {
            self.mov(self.plan.t1, head);
            self.code.emit(asm::sub_reg(self.plan.t1, self.plan.t0, self.plan.t1));
            self.code.cbz(true, true, self.plan.t1, dispatch_others);
        }
        self.reload(flow.live_in(head_idx))?;
        let head_label = self.block_labels.get(&head).copied().ok_or(RegionNotBuilt::Layout)?;
        if self.region.blocks.first().is_none_or(|b| b.start != head) {
            self.code.b(head_label);
        }

        // 7. Emit every block of the region.
        for (i, block) in self.region.blocks.iter().enumerate() {
            let following = self.region.blocks.get(i.saturating_add(1)).map(|next| next.start);
            self.emit_block(i, block, flow, following)?;
        }

        // 8. Secondary entry loaders (cold).
        self.code.at(None);
        if multi {
            self.code.bind(dispatch_others);
            let rest: Vec<(u64, usize)> = entries
                .iter()
                .skip(1)
                .filter_map(|&pc| self.region.blocks.iter().position(|b| b.start == pc).map(|idx| (pc, idx)))
                .collect();
            for (pos, &(entry_pc, idx)) in rest.iter().enumerate() {
                let next_check = (pos.saturating_add(1) < rest.len()).then(|| self.code.label());
                if let Some(next_check) = next_check {
                    self.mov(self.plan.t1, entry_pc);
                    self.code.emit(asm::sub_reg(self.plan.t1, self.plan.t0, self.plan.t1));
                    self.code.cbz(true, true, self.plan.t1, next_check);
                }
                self.reload(flow.live_in(idx))?;
                let label = self.block_labels.get(&entry_pc).copied().ok_or(RegionNotBuilt::Layout)?;
                self.code.b(label);
                if let Some(next_check) = next_check {
                    self.code.bind(next_check);
                }
            }
        }

        // 9. Cold stubs (polls, out-of-region exits, traps, whole-store probes).
        self.emit_stubs()?;

        // 10. Shared epilogues: continue_tail (tail-call through `regions` table) and return_poll.
        self.code.at(None);
        self.emit_continue_tail()?;
        if self.plan.has_polls {
            self.emit_return_poll()?;
        }

        // 11. Pre-frame cold paths: secondary PC checks, refuse, entry poll, stack overflow.
        if multi {
            self.code.bind(check_others);
            for &entry_pc in entries.iter().skip(1) {
                self.mov(9, entry_pc);
                self.code.emit(asm::sub_reg(9, 5, 9));
                self.code.cbz(false, true, 9, prologue);
            }
        }
        self.code.bind(refuse);
        self.code.emit(asm::mov_reg(2, 5));
        self.code.emit(asm::RET);

        self.code.bind(poll_entry);
        self.code.emit(asm::str(5, 4, small_off(self.hart_layout.pc, 8)?));
        self.code.emit(asm::movn(2, 0, 0));
        self.code.emit(asm::RET);

        self.code.bind(stack_overflow);
        self.code.trap(Trap::Stack);
        self.code.emit(asm::UDF);
        Ok(())
    }

    fn emit_callee_saved(&mut self, save: bool) {
        let mut off: i16 = 0;
        for &first in &self.plan.saved_x {
            let op = if save { asm::stp } else { asm::ldp };
            self.code.emit(op(asm::Index::Offset, first, first.saturating_add(1), asm::SP, off));
            off = off.saturating_add(16);
        }
        for &first in &self.plan.saved_d {
            let op = if save { asm::stp_d } else { asm::ldp_d };
            self.code.emit(op(asm::Index::Offset, first, first.saturating_add(1), asm::SP, off));
            off = off.saturating_add(16);
        }
    }

    /// Parallel move `(dst_a, dst_b) <- (src_a, src_b)`, using `tmp` (distinct from all 4) on swap.
    fn parallel_move(&mut self, dst_a: u8, dst_b: u8, src_a: u8, src_b: u8, tmp: u8) {
        if dst_a == src_b && dst_b == src_a {
            self.code.emit(asm::mov_reg(tmp, src_a));
            self.code.emit(asm::mov_reg(dst_a, src_b));
            self.code.emit(asm::mov_reg(dst_b, tmp));
        } else if dst_a == src_b {
            if dst_b != src_b {
                self.code.emit(asm::mov_reg(dst_b, src_b));
            }
            if dst_a != src_a {
                self.code.emit(asm::mov_reg(dst_a, src_a));
            }
        } else {
            if dst_a != src_a {
                self.code.emit(asm::mov_reg(dst_a, src_a));
            }
            if dst_b != src_b {
                self.code.emit(asm::mov_reg(dst_b, src_b));
            }
        }
    }

    fn emit_add_ticks(&mut self) -> Result<(), RegionNotBuilt> {
        let (hart, ticks, t1) = (self.plan.hart, self.plan.ticks, self.plan.t1);
        let instret = small_off(self.hart_layout.instret, 8)?;
        self.code.emit(asm::ldr(t1, hart, instret));
        self.code.emit(asm::add_reg(t1, t1, ticks));
        self.code.emit(asm::str(t1, hart, instret));
        Ok(())
    }

    fn emit_restore_fpcr(&mut self) {
        if self.plan.uses_fp {
            let t1 = self.plan.t1;
            self.code.emit(asm::ldur(t1, 29, region_slot::offset(region_slot::HOST_FPCR)));
            self.code.emit(asm::msr(wasmos_aarch64::decode::sysreg::SysReg::FPCR, t1));
        }
    }

    fn emit_continue_tail(&mut self) -> Result<(), RegionNotBuilt> {
        self.code.bind(self.continue_tail);
        self.emit_add_ticks()?;
        self.emit_restore_fpcr();
        // Move (plan.hart, plan.t0 = next_pc) into ABI registers (x4, x5).
        self.parallel_move(4, 5, self.plan.hart, self.plan.t0, self.plan.t1);
        // Before tearing down the frame: this instance's context, which has the table, and
        // the thread's, which the next region is called with as this one was.
        self.code.emit(asm::ldur(2, 29, region_slot::offset(region_slot::VMCTX)));
        self.code.emit(asm::ldur(3, 29, region_slot::offset(region_slot::THREAD)));
        self.emit_callee_saved(false);
        self.code.emit(asm::add_imm(asm::SP, 29, 0, false));
        self.code.emit(asm::ldp(asm::Index::Post, 29, 30, asm::SP, 16));

        // Look up `regions[slot(x5)]`: `slot = ((pc >> 2) ^ (pc >> 18)) & (table_slots - 1)`.
        let mask = u64::from(self.vm.table_slots.saturating_sub(1));
        let and_mask = asm::and_imm(9, 9, mask).ok_or(RegionNotBuilt::Layout)?;
        let miss = self.code.label();
        self.code.emit(asm::lsr(9, 5, 2));
        self.code.emit(asm::eor_shift(9, 9, 9, 1, 16));
        self.code.emit(and_mask);
        // An element is the address of a function record, or zero for none.
        self.code.emit(asm::ldr(10, 2, small_off(self.vm.table as usize, 8)?));
        self.code.emit(asm::ldr_index(9, 10, 9));
        self.code.cbz(false, true, 9, miss);
        self.code.emit(asm::ldr(10, 9, small_off(self.vm.func_ref_code as usize, 8)?));
        self.code.cbz(false, true, 10, miss);
        self.code.emit(asm::ldr(2, 9, small_off(self.vm.func_ref_context as usize, 8)?));
        self.code.emit(asm::br(10));
        self.code.bind(miss);
        self.code.emit(asm::mov_reg(2, 5));
        self.code.emit(asm::RET);
        Ok(())
    }

    fn emit_return_poll(&mut self) -> Result<(), RegionNotBuilt> {
        self.code.bind(self.return_poll);
        self.emit_add_ticks()?;
        self.emit_restore_fpcr();
        self.emit_callee_saved(false);
        self.code.emit(asm::add_imm(asm::SP, 29, 0, false));
        self.code.emit(asm::ldp(asm::Index::Post, 29, 30, asm::SP, 16));
        self.code.emit(asm::movn(2, 0, 0));
        self.code.emit(asm::RET);
        Ok(())
    }

    /// Reloads host-resident guest registers in `set` from `hart`. Uses `t1` for `NZCV`.
    pub(super) fn reload(&mut self, set: RegSet) -> Result<(), RegionNotBuilt> {
        let (hart, t1) = (self.plan.hart, self.plan.t1);
        for reg in (0..31_u8).chain([SP]) {
            if set & xbit(reg) != 0 {
                if let RHome::Reg(host) = self.plan.home(reg) {
                    self.code.emit(asm::ldr(host, hart, self.hart_off(reg)?));
                }
            }
        }
        if set & FLAGS != 0 {
            self.code.emit(asm::ldr_w(t1, hart, small_off(self.hart_layout.nzcv, 4)?));
            self.code.emit(asm::msr(wasmos_aarch64::decode::sysreg::SysReg::NZCV, t1));
        }
        for reg in 0..32_u8 {
            if set & vbit(reg) != 0 {
                self.code.emit(asm::ldr_q(reg, hart, self.hart_v_off(reg)?));
            }
        }
        Ok(())
    }

    /// Flushes host-resident guest registers in `set` to `hart`. Uses `t1` only (preserves `t0`!).
    pub(super) fn flush(&mut self, set: RegSet) -> Result<(), RegionNotBuilt> {
        let (hart, t1) = (self.plan.hart, self.plan.t1);
        for reg in (0..31_u8).chain([SP]) {
            if set & xbit(reg) != 0 {
                if let RHome::Reg(host) = self.plan.home(reg) {
                    self.code.emit(asm::str(host, hart, self.hart_off(reg)?));
                }
            }
        }
        if set & FLAGS != 0 {
            self.code.emit(asm::mrs(t1, wasmos_aarch64::decode::sysreg::SysReg::NZCV));
            self.code.emit(asm::str_w(t1, hart, small_off(self.hart_layout.nzcv, 4)?));
        }
        for reg in 0..32_u8 {
            if set & vbit(reg) != 0 {
                self.code.emit(asm::str_q(reg, hart, self.hart_v_off(reg)?));
            }
        }
        Ok(())
    }
}

pub(super) fn small_off(offset: usize, align: usize) -> Result<u16, RegionNotBuilt> {
    if !offset.is_multiple_of(align) {
        return Err(RegionNotBuilt::Layout);
    }
    let limit = align.saturating_mul(4096);
    (offset < limit).then(|| u16::try_from(offset).ok()).flatten().ok_or(RegionNotBuilt::Layout)
}

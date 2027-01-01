//! Instruction, memory-access, and terminator emission for native own-code regions
//! (`native::region`).

use wasmos_aarch64::decode::sysreg::{self, SysReg, FPCR_MASK, FPSR_MASK};
use wasmos_aarch64::decode::{xbit, Inst, Op, Reg, RegSet, INST_BYTES, LR, ZR};
use wasmos_aarch64::encode::{self, asm, Field};

use super::buffer::{Label, Trap};
use super::inst::tested;
use super::region::{small_off, RegionEmit, RegionStub};
use super::region_plan::{RHome, RegionNotBuilt};
use super::region_slot;
use super::stats::Skip;
use crate::flow::{self, Flow};
use crate::program::{Block, Term};

impl RegionEmit<'_> {
    pub(super) fn emit_block(
        &mut self,
        index: usize,
        block: &Block,
        flow: &Flow,
        following: Option<u64>,
    ) -> Result<(), RegionNotBuilt> {
        let label = self.block_labels.get(&block.start).copied().ok_or(RegionNotBuilt::Layout)?;
        self.code.at(Some(block.start));
        self.code.bind(label);

        if block.loop_header {
            self.emit_loop_poll(block.start, flow.dirty_in(index));
        }
        if !block.insts.is_empty() {
            let count = u16::try_from(block.insts.len()).map_err(|_| RegionNotBuilt::Layout)?;
            if count >= 4096 {
                return Err(RegionNotBuilt::Layout);
            }
            self.code.emit(asm::add_imm(self.plan.ticks, self.plan.ticks, count, false));
        }

        self.checked = 0;
        self.held = None;
        self.dirty = flow.dirty_in(index);

        let (body, last) = match block.term {
            Term::Fall { .. } => (block.insts.as_slice(), None),
            _ => match block.insts.split_last() {
                Some((last, body)) => (body, Some(last)),
                None => return Err(RegionNotBuilt::Skip(Skip::Control)),
            },
        };

        for &(pc, ref inst) in body {
            self.code.at(Some(pc));
            if flow::accesses(inst) && self.dirty != 0 {
                self.flush(self.dirty)?;
                self.dirty = 0;
            }
            self.emit_inst(pc, inst)?;
            self.dirty |= inst.uses_defs().1;
        }

        let end_dirty = flow.dirty_at_end(index);
        match (block.term, last) {
            (Term::Fall { next }, _) => self.emit_goto(next, following, end_dirty),
            (term, Some(&(pc, ref inst))) => self.emit_terminator(pc, inst, term, following, end_dirty),
            _ => Err(RegionNotBuilt::Skip(Skip::Control)),
        }
    }

    fn emit_loop_poll(&mut self, pc: u64, dirty: RegSet) {
        let (t0, t1) = (self.plan.t0, self.plan.t1);
        let at = self.code.label();
        self.code.emit(asm::ldur(t0, 29, region_slot::offset(region_slot::EPOCH)));
        self.code.emit(asm::ldr(t0, t0, 0));
        self.code.emit(asm::ldur(t1, 29, region_slot::offset(region_slot::DEADLINE)));
        self.code.emit(asm::sub_reg(t0, t0, t1));
        self.emit_tbz(false, t0, 63, at);
        self.stubs.push(RegionStub::Poll { at, pc, dirty });
    }

    pub(super) fn emit_tbz(&mut self, nonzero: bool, rt: u8, bit: u8, to: Label) {
        if self.region.insts <= 128 {
            self.code.tbz(nonzero, rt, bit, to);
        } else {
            let past = self.code.label();
            self.code.tbz(!nonzero, rt, bit, past);
            self.code.b(to);
            self.code.bind(past);
        }
    }

    fn emit_inst(&mut self, pc: u64, inst: &Inst) -> Result<(), RegionNotBuilt> {
        use Op::*;
        let (_, defs) = inst.uses_defs();
        let held = self.held;
        match inst.op {
            Add | Adds | Sub | Subs | Adc | Adcs | Sbc | Sbcs => self.copy(inst)?,
            And | Ands | Orr | Eor | Bic | Bics | Orn | Eon => self.copy(inst)?,
            MovImm | Movk | Sbfm | Bfm | Ubfm | Extr => self.copy(inst)?,
            Lslv | Lsrv | Asrv | Rorv | Udiv | Sdiv => self.copy(inst)?,
            Madd | Msub | Smaddl | Smsubl | Umaddl | Umsubl | Smulh | Umulh => self.copy(inst)?,
            Rbit | Rev16 | Rev32 | Rev | Clz | Cls => self.copy(inst)?,
            Csel | Csinc | Csinv | Csneg | Ccmn | Ccmp | Crc32 | Crc32c => self.copy(inst)?,
            Fmov | Fabs | Fneg | Fsqrt | Fcvt | Frint => self.copy(inst)?,
            Fadd | Fsub | Fmul | Fdiv | Fnmul | Fmax | Fmin | Fmaxnm | Fminnm => self.copy(inst)?,
            Fmadd | Fmsub | Fnmadd | Fnmsub | Fcmp | Fccmp | Fcsel | FmovImm => self.copy(inst)?,
            Scvtf | Ucvtf | Fcvts | Fcvtu | FmovToInt | FmovFromInt => self.copy(inst)?,
            SimdV | SimdFromX | SimdToX | Dmb | Dsb => self.copy(inst)?,
            Adr => self.set_guest(inst.rd, pc.wrapping_add(inst.imm as u64), self.plan.t0)?,
            Adrp => self.set_guest(inst.rd, (pc & !0xfff).wrapping_add(inst.imm as u64), self.plan.t0)?,
            Nop => {}
            Mrs | Msr => {
                self.held = None;
                self.emit_system(inst)?;
            }
            DcZva => {
                self.held = None;
                self.emit_zero_block(pc, inst)?;
            }
            Ldr | Ldrs | Str | Ldp | Ldpsw | Stp | LdrV | StrV | LdpV | StpV | Ldar | Stlr => {
                self.emit_access(pc, inst)?
            }
            Cas | Casp | Swp | Ldadd | Ldclr | Ldeor | Ldset | Ldsmax | Ldsmin | Ldumax | Ldumin => {
                if !self.host.lse {
                    return Err(RegionNotBuilt::Skip(Skip::LseAtomics));
                }
                self.emit_access(pc, inst)?
            }
            SimdLoad | SimdStore => self.emit_access(pc, inst)?,
            Ldxr | Stxr | Ldxp | Stxp | Clrex => return Err(RegionNotBuilt::Skip(Skip::ExclusiveAlone)),
            IcIvau => return Err(RegionNotBuilt::Skip(Skip::IcIvau)),
            B | Bl | Bcond | Cbz | Cbnz | Tbz | Tbnz | Br | Blr | Ret | Svc | Brk | Illegal => {
                return Err(RegionNotBuilt::Skip(Skip::Control))
            }
        }
        self.checked &= !tested(defs);
        if self.held == held && held.is_some_and(|(h, _)| defs & h.regs() != 0) {
            self.held = None;
        }
        Ok(())
    }

    fn copy(&mut self, inst: &Inst) -> Result<(), RegionNotBuilt> {
        let (uses, defs) = inst.uses_defs();
        if self.plan.untouched(uses | defs) {
            self.code.emit(inst.word);
            return Ok(());
        }
        self.renamed(inst, None, &[self.plan.t0, self.plan.t1], false)
    }

    pub(super) fn renamed(
        &mut self,
        inst: &Inst,
        fixed: Option<(Field, u8)>,
        free: &[u8],
        faults: bool,
    ) -> Result<(), RegionNotBuilt> {
        let (uses, defs) = inst.uses_defs();
        let mut spilled: Vec<Reg> = Vec::new();
        for (field, _) in encode::general_fields(inst) {
            let reg = field.of(inst);
            let is_fixed = fixed.is_some_and(|(f, _)| f == field);
            if !is_fixed && self.plan.host(reg).is_none() && !spilled.contains(&reg) {
                spilled.push(reg);
            }
        }
        // Read registers first: each needs its own scratch register.
        spilled.sort_by_key(|&reg| uses & xbit(reg) == 0);
        let mut stand_ins: Vec<(Reg, u8)> = Vec::new();
        let mut free_iter = free.iter().copied();
        for reg in spilled {
            let read_only = stand_ins.iter().find(|&&(other, _)| defs & xbit(other) == 0).map(|&(_, h)| h);
            let host = match free_iter.next() {
                Some(h) => h,
                None if !faults && uses & xbit(reg) == 0 => read_only.ok_or(RegionNotBuilt::Skip(Skip::FrameRegs))?,
                None => return Err(RegionNotBuilt::Skip(Skip::FrameRegs)),
            };
            stand_ins.push((reg, host));
        }
        if stand_ins.iter().any(|&(_, h)| h == self.plan.t0) {
            self.held = None;
        }
        let plan = &self.plan;
        let map = |field: Field, reg: Reg| match fixed {
            Some((f, h)) if f == field => h,
            _ => stand_ins
                .iter()
                .find(|&&(other, _)| other == reg)
                .map(|&(_, h)| h)
                .or_else(|| plan.host(reg))
                .unwrap_or(u8::MAX),
        };
        let word = encode::rewrite(inst, &map).ok_or(RegionNotBuilt::Skip(Skip::Rewrite))?;
        for &(reg, host) in &stand_ins {
            if uses & xbit(reg) != 0 {
                self.read_into(reg, host)?;
            }
        }
        if faults {
            self.code.trap(Trap::Memory);
        }
        self.code.emit(word);
        for &(reg, host) in &stand_ins {
            if defs & xbit(reg) != 0 {
                self.write_from(reg, host)?;
            }
        }
        Ok(())
    }

    pub(super) fn read_reg(&mut self, reg: Reg, scratch: u8) -> Result<u8, RegionNotBuilt> {
        if reg == ZR {
            return Ok(asm::ZR);
        }
        match self.plan.home(reg) {
            RHome::Reg(host) => Ok(host),
            RHome::Hart => {
                if scratch == self.plan.t0 {
                    self.held = None;
                }
                self.code.emit(asm::ldr(scratch, self.plan.hart, self.hart_off(reg)?));
                Ok(scratch)
            }
        }
    }

    fn read_into(&mut self, reg: Reg, dst: u8) -> Result<(), RegionNotBuilt> {
        if dst == self.plan.t0 {
            self.held = None;
        }
        if reg == ZR {
            self.code.emit(asm::movz(dst, 0, 0));
            return Ok(());
        }
        match self.plan.home(reg) {
            RHome::Reg(host) if host != dst => self.code.emit(asm::mov_reg(dst, host)),
            RHome::Reg(_) => {}
            RHome::Hart => self.code.emit(asm::ldr(dst, self.plan.hart, self.hart_off(reg)?)),
        }
        Ok(())
    }

    pub(super) fn write_from(&mut self, reg: Reg, src: u8) -> Result<(), RegionNotBuilt> {
        if reg == ZR {
            return Ok(());
        }
        match self.plan.home(reg) {
            RHome::Reg(host) if host != src => self.code.emit(asm::mov_reg(host, src)),
            RHome::Reg(_) => {}
            RHome::Hart => self.code.emit(asm::str(src, self.plan.hart, self.hart_off(reg)?)),
        }
        Ok(())
    }

    fn set_guest(&mut self, reg: Reg, value: u64, scratch: u8) -> Result<(), RegionNotBuilt> {
        if reg == ZR {
            return Ok(());
        }
        match self.plan.home(reg) {
            RHome::Reg(host) => self.mov(host, value),
            RHome::Hart => {
                if scratch == self.plan.t0 {
                    self.held = None;
                }
                self.mov(scratch, value);
                self.code.emit(asm::str(scratch, self.plan.hart, self.hart_off(reg)?));
            }
        }
        Ok(())
    }

    fn emit_system(&mut self, inst: &Inst) -> Result<(), RegionNotBuilt> {
        let (hart, t0, t1) = (self.plan.hart, self.plan.t0, self.plan.t1);
        if inst.imm == SysReg::NZCV {
            return self.copy(inst);
        }
        let field = match inst.imm {
            SysReg::FPCR => Some((self.hart_layout.fpcr, true, FPCR_MASK)),
            SysReg::FPSR => Some((self.hart_layout.fpsr, true, FPSR_MASK)),
            SysReg::TPIDR_EL0 => Some((self.hart_layout.tpidr, false, u64::MAX)),
            _ => None,
        };
        match (inst.op, field) {
            (Op::Msr, Some((offset, narrow, mask))) => {
                let value = self.read_reg(inst.rd, t0)?;
                let kept = if mask == u64::MAX {
                    value
                } else if let Some(and) = asm::and_imm(t0, value, mask) {
                    self.code.emit(and);
                    t0
                } else {
                    self.mov(t1, mask);
                    self.code.emit(asm::and_reg(t0, value, t1));
                    t0
                };
                if narrow {
                    self.code.emit(asm::str_w(kept, hart, small_off(offset, 4)?));
                } else {
                    self.code.emit(asm::str(kept, hart, small_off(offset, 8)?));
                }
                Ok(())
            }
            (Op::Mrs, Some((offset, narrow, _))) => {
                if inst.rd != ZR {
                    let place = self.plan.host(inst.rd).unwrap_or(t0);
                    if narrow {
                        self.code.emit(asm::ldr_w(place, hart, small_off(offset, 4)?));
                    } else {
                        self.code.emit(asm::ldr(place, hart, small_off(offset, 8)?));
                    }
                    self.write_from(inst.rd, place)?;
                }
                Ok(())
            }
            (Op::Mrs, None) if !sysreg::is_counter(inst.imm) => {
                let value = sysreg::constant(inst.imm).ok_or(RegionNotBuilt::Skip(Skip::SysReg))?;
                self.set_guest(inst.rd, value, t0)
            }
            _ => Err(RegionNotBuilt::Skip(Skip::SysReg)),
        }
    }

    fn emit_goto(&mut self, target: u64, following: Option<u64>, dirty: RegSet) -> Result<(), RegionNotBuilt> {
        if following == Some(target) {
            return Ok(());
        }
        if let Some(&label) = self.block_labels.get(&target) {
            self.code.b(label);
            return Ok(());
        }
        self.flush(dirty)?;
        self.mov(self.plan.t0, target);
        self.code.b(self.continue_tail);
        Ok(())
    }

    fn emit_terminator(
        &mut self,
        pc: u64,
        inst: &Inst,
        term: Term,
        following: Option<u64>,
        dirty: RegSet,
    ) -> Result<(), RegionNotBuilt> {
        self.code.at(Some(pc));
        match term {
            Term::Fall { next } => self.emit_goto(next, following, dirty),
            Term::Jump { target } => {
                if inst.op == Op::Bl {
                    self.set_guest(LR, pc.wrapping_add(INST_BYTES), self.plan.t0)?;
                }
                self.emit_goto(target, following, dirty)
            }
            Term::Branch { taken, fall } => {
                let to = match self.block_labels.get(&taken).copied() {
                    Some(label) => label,
                    None => {
                        let at = self.code.label();
                        self.stubs.push(RegionStub::ExitConst { at, target: taken, dirty });
                        at
                    }
                };
                match inst.op {
                    Op::Bcond if inst.cond & 0xe == 0xe => self.code.b(to),
                    Op::Bcond => self.code.b_cond(inst.cond, to),
                    Op::Cbz | Op::Cbnz => {
                        let reg = self.read_reg(inst.rd, self.plan.t0)?;
                        self.code.cbz(inst.op == Op::Cbnz, inst.sf, reg, to);
                    }
                    Op::Tbz | Op::Tbnz => {
                        let reg = self.read_reg(inst.rd, self.plan.t0)?;
                        self.emit_tbz(inst.op == Op::Tbnz, reg, inst.amount, to);
                    }
                    _ => return Err(RegionNotBuilt::Skip(Skip::Control)),
                }
                self.emit_goto(fall, following, dirty)
            }
            Term::Call { target: None, .. } => {
                let (t0, t1) = (self.plan.t0, self.plan.t1);
                // Read callee address BEFORE writing LR (in case `inst.rn == LR`).
                self.read_into(inst.rn, t0)?;
                self.set_guest(LR, pc.wrapping_add(INST_BYTES), t1)?;
                if let Some(head) = self.region.local_call {
                    if let Some(&label) = self.block_labels.get(&head) {
                        self.mov(t1, head);
                        self.code.emit(asm::sub_reg(t1, t0, t1));
                        self.code.cbz(false, true, t1, label);
                    }
                }
                self.flush(dirty)?;
                self.code.emit(asm::str(t0, self.plan.hart, small_off(self.hart_layout.pc, 8)?));
                self.code.b(self.continue_tail);
                Ok(())
            }
            Term::Ret => {
                let (t0, t1) = (self.plan.t0, self.plan.t1);
                self.read_into(inst.rn, t0)?;
                for &addr in &self.region.local_returns {
                    if let Some(&label) = self.block_labels.get(&addr) {
                        self.mov(t1, addr);
                        self.code.emit(asm::sub_reg(t1, t0, t1));
                        self.code.cbz(false, true, t1, label);
                    }
                }
                self.flush(dirty)?;
                self.code.emit(asm::str(t0, self.plan.hart, small_off(self.hart_layout.pc, 8)?));
                self.code.b(self.continue_tail);
                Ok(())
            }
            Term::IndirectJump => {
                let t0 = self.plan.t0;
                self.read_into(inst.rn, t0)?;
                self.flush(dirty)?;
                self.code.emit(asm::str(t0, self.plan.hart, small_off(self.hart_layout.pc, 8)?));
                self.code.b(self.continue_tail);
                Ok(())
            }
            Term::Svc { .. } | Term::Trap | Term::Call { target: Some(_), .. } => {
                Err(RegionNotBuilt::Skip(Skip::Control))
            }
        }
    }

    pub(super) fn emit_stubs(&mut self) -> Result<(), RegionNotBuilt> {
        let stubs = std::mem::take(&mut self.stubs);
        for stub in stubs {
            match stub {
                RegionStub::Poll { at, pc, dirty } => {
                    self.code.at(Some(pc));
                    self.code.bind(at);
                    self.flush(dirty)?;
                    self.mov(self.plan.t0, pc);
                    self.code.emit(asm::str(self.plan.t0, self.plan.hart, small_off(self.hart_layout.pc, 8)?));
                    self.code.b(self.return_poll);
                }
                RegionStub::ExitConst { at, target, dirty } => {
                    self.code.at(None);
                    self.code.bind(at);
                    self.flush(dirty)?;
                    self.mov(self.plan.t0, target);
                    self.code.b(self.continue_tail);
                }
                RegionStub::Trap { at, pc } => {
                    self.code.at(Some(pc));
                    self.code.bind(at);
                    self.code.trap(Trap::Memory);
                    self.code.emit(asm::UDF);
                }
                RegionStub::Probe { at, back, pc, offset, bytes } => {
                    let t0 = self.plan.t0;
                    self.code.at(Some(pc));
                    self.code.bind(at);
                    if offset > 0 {
                        self.code.emit(asm::add_imm(t0, t0, offset as u16, false));
                    } else if offset < 0 {
                        self.code.emit(asm::sub_imm(t0, t0, offset.unsigned_abs() as u16, false));
                    }
                    self.code.trap(Trap::Memory);
                    self.code.emit(asm::stsetb_zero(t0));
                    let span = bytes.saturating_sub(1);
                    self.code.emit(asm::add_imm(t0, t0, span, false));
                    self.code.trap(Trap::Memory);
                    self.code.emit(asm::stsetb_zero(t0));
                    let net = offset.wrapping_add(i64::from(span));
                    if net > 0 {
                        self.code.emit(asm::sub_imm(t0, t0, net as u16, false));
                    } else if net < 0 {
                        self.code.emit(asm::add_imm(t0, t0, net.unsigned_abs() as u16, false));
                    }
                    self.code.b(back);
                }
            }
        }
        Ok(())
    }
}

//! An instruction that is not the end of a block.
//!
//! Most are copied: with the registers they name renamed to where those live, and with a
//! load before and a store after for one that lives in the frame. The match on the
//! operation has no wildcard arm, so a new instruction is not copied until someone says here
//! that the host executes it as the model does.

use wasmos_aarch64::decode::sysreg::{self, SysReg, FPCR_MASK, FPSR_MASK};
use wasmos_aarch64::encode::{self, asm, Field};

use super::buffer::{Helper, Trap};
use super::emit::{Emit, DRIFT};
use super::stats::Skip;
use super::slot;
use crate::decode::{xbit, Inst, Mode, Op, Reg, SP, ZR};

impl Emit<'_> {
    pub(super) fn inst(&mut self, pc: u64, inst: &Inst) -> Result<(), Skip> {
        use Op::*;
        self.at = pc;
        self.code.at(Some(pc));
        let (_, defs) = inst.uses_defs();
        let held = self.held;
        let result = match inst.op {
            // The stack pointer moved by a constant, as every function does.
            Add | Sub if inst.sf && inst.rd == SP && inst.rn == SP && inst.mode == Mode::Imm && small(inst.imm) => {
                self.stack_moved(if inst.op == Sub { inst.imm.wrapping_neg() } else { inst.imm })
            }
            // Registers and flags only, computed by the host as the model computes them:
            // the model is the processor's with `FPCR` as the code runs with it.
            Add | Adds | Sub | Subs | Adc | Adcs | Sbc | Sbcs => self.copy(inst),
            And | Ands | Orr | Eor | Bic | Bics | Orn | Eon => self.copy(inst),
            MovImm | Movk | Sbfm | Bfm | Ubfm | Extr => self.copy(inst),
            Lslv | Lsrv | Asrv | Rorv | Udiv | Sdiv => self.copy(inst),
            Madd | Msub | Smaddl | Smsubl | Umaddl | Umsubl | Smulh | Umulh => self.copy(inst),
            Rbit | Rev16 | Rev32 | Rev | Clz | Cls => self.copy(inst),
            Csel | Csinc | Csinv | Csneg | Ccmn | Ccmp | Crc32 | Crc32c => self.copy(inst),
            Fmov | Fabs | Fneg | Fsqrt | Fcvt | Frint => self.copy(inst),
            Fadd | Fsub | Fmul | Fdiv | Fnmul | Fmax | Fmin | Fmaxnm | Fminnm => self.copy(inst),
            Fmadd | Fmsub | Fnmadd | Fnmsub | Fcmp | Fccmp | Fcsel | FmovImm => self.copy(inst),
            Scvtf | Ucvtf | Fcvts | Fcvtu | FmovToInt | FmovFromInt => self.copy(inst),
            SimdV | SimdFromX | SimdToX | Clrex | Dmb | Dsb => self.copy(inst),
            // An address of the program, which is a constant in an executable.
            Adr => self.constant(inst.rd, pc.wrapping_add(inst.imm as u64)),
            Adrp => self.constant(inst.rd, (pc & !0xfff).wrapping_add(inst.imm as u64)),
            // The hints are among these, and the host would act on some of them.
            Nop => Ok(()),
            // Some are kept in the frame.
            Mrs | Msr if self.spoils(false) || self.spoils(true) => Err(Skip::ExclusiveWindow),
            Mrs | Msr => {
                self.held = None;
                self.system(inst)
            }
            DcZva => {
                self.held = None;
                self.zero_block(pc, inst)
            }
            Ldr | Ldrs | Str | Ldp | Ldpsw | Stp | LdrV | StrV | LdpV | StpV | Ldar | Stlr => self.access(pc, inst),
            Ldxr | Stxr | Ldxp | Stxp => self.exclusive(pc, inst),
            Cas | Casp | Swp | Ldadd | Ldclr | Ldeor | Ldset | Ldsmax | Ldsmin | Ldumax | Ldumin => {
                if self.host.lse {
                    self.access(pc, inst)
                } else {
                    Err(Skip::LseAtomics)
                }
            }
            SimdLoad | SimdStore => self.access(pc, inst),
            // The host is told that generated code in the cache line changed.
            IcIvau if self.spoils(false) || self.spoils(true) => Err(Skip::ExclusiveWindow),
            IcIvau => {
                self.stack_settled(pc);
                let addr = self.read(inst.rd, self.regs.t0);
                if addr != self.regs.t0 {
                    self.code.emit(asm::mov_reg(self.regs.t0, addr));
                }
                self.helper(Helper::IcIvau);
                self.checked = 0;
                self.range = Default::default();
                self.held = None;
                Ok(())
            }
            // These end a block.
            B | Bl | Bcond | Cbz | Cbnz | Tbz | Tbnz | Br | Blr | Ret | Svc | Brk | Illegal => Err(Skip::Control),
        };
        // A register that was written is no longer the address that was tested, nor the
        // one `t0` has the host address of: unless the access itself said how it moved.
        self.checked &= !tested(defs);
        if self.held == held && held.is_some_and(|h| defs & h.key.regs() != 0) {
            self.held = None;
        }
        self.range.update(pc, inst, defs, self.hi_drift.max(0) as u32, self.host.address_bits);
        result
    }

    /// The instruction itself, on the host registers its guest registers are in.
    fn copy(&mut self, inst: &Inst) -> Result<(), Skip> {
        let (uses, defs) = inst.uses_defs();
        if self.regs.untouched(uses | defs) {
            self.code.emit(inst.word);
            return Ok(());
        }
        self.renamed(inst, None, &[self.regs.t0, self.regs.t1], false)
    }

    /// `inst` with every general register it names renamed to where that lives. One that
    /// lives in the frame is loaded into a register of the code's own before and stored
    /// after: one of `free`. `fixed` is a field that takes the register given whatever it
    /// names.
    /// With `faults`, the instruction is a trap site. Without, a register that is only
    /// written may stand where one that is only read does, when `free` has no more.
    pub(super) fn renamed(&mut self, inst: &Inst, fixed: Option<(Field, u8)>, free: &[u8], faults: bool) -> Result<(), Skip> {
        let (uses, defs) = inst.uses_defs();
        let mut framed: Vec<Reg> = Vec::new();
        for (field, _) in encode::general_fields(inst) {
            let reg = field.of(inst);
            let fixed = fixed.is_some_and(|(fixed, _)| fixed == field);
            if !fixed && self.regs.host(reg).is_none() && !framed.contains(&reg) {
                framed.push(reg);
            }
        }
        // What is read first: each of those needs a register to itself. Put `SP` / `Base` last
        // among writes so any other destination is stored before a bailout can happen.
        framed.sort_by_key(|&reg| (uses & xbit(reg) == 0, reg == SP || self.regs.is_base(reg)));
        let mut stand_ins: Vec<(Reg, u8)> = Vec::new();
        let mut free = free.iter().copied();
        for reg in framed {
            let read_only = stand_ins.iter().find(|&&(other, _)| defs & xbit(other) == 0).map(|&(_, host)| host);
            let host = match free.next() {
                Some(host) => host,
                None if !faults && uses & xbit(reg) == 0 => read_only.ok_or(Skip::FrameRegs)?,
                None => return Err(Skip::FrameRegs),
            };
            stand_ins.push((reg, host));
        }
        if stand_ins.iter().any(|&(_, host)| host == self.regs.t0) {
            self.held = None;
        }
        let regs = &self.regs;
        let host = |field: Field, reg: Reg| match fixed {
            Some((fixed, host)) if fixed == field => host,
            _ => {
                let stand_in = stand_ins.iter().find(|&&(other, _)| other == reg).map(|&(_, host)| host);
                stand_in.or(regs.host(reg)).unwrap_or(u8::MAX)
            }
        };
        let word = encode::rewrite(inst, &host).ok_or(Skip::Rewrite)?;
        for &(reg, host) in &stand_ins {
            if uses & xbit(reg) != 0 {
                self.read(reg, host);
            }
        }
        if faults {
            self.code.trap(Trap::Memory);
        }
        self.code.emit(word);
        // Store frame-resident destinations before `SP` / `Base`: `stack_written` and
        // `base_written` clobber the other scratch register and may bail after the instruction.
        for &(reg, host) in &stand_ins {
            if defs & xbit(reg) != 0 && reg != SP && !self.regs.is_base(reg) {
                self.written(reg, host);
            }
        }
        for &(reg, host) in &stand_ins {
            if defs & xbit(reg) != 0 && (reg == SP || self.regs.is_base(reg)) {
                self.written(reg, host);
            }
        }
        Ok(())
    }

    /// Guest register `reg` = `value`.
    fn constant(&mut self, reg: Reg, value: u64) -> Result<(), Skip> {
        if self.regs.host(reg).is_none() {
            self.held = None;
        }
        self.set(reg, value, self.regs.t0);
        Ok(())
    }

    /// `mrs` and `msr`. The flags are the host's; the thread's other registers are in the
    /// frame, and change nothing about how the host computes (`docs/abi.md` §18.9).
    fn system(&mut self, inst: &Inst) -> Result<(), Skip> {
        let (t0, t1) = (self.regs.t0, self.regs.t1);
        let home = match inst.imm {
            SysReg::NZCV => return self.copy(inst),
            SysReg::FPCR => Some((slot::FPCR, FPCR_MASK)),
            SysReg::FPSR => Some((slot::FPSR, FPSR_MASK)),
            SysReg::TPIDR_EL0 => Some((slot::TPIDR, u64::MAX)),
            _ => None,
        };
        match (inst.op, home) {
            (Op::Msr, Some((slot, mask))) => {
                let value = self.read(inst.rd, t0);
                let kept = match asm::and_imm(t0, value, mask) {
                    _ if mask == u64::MAX => value,
                    Some(and) => {
                        self.code.emit(and);
                        t0
                    }
                    None => {
                        self.mov(t1, mask);
                        self.code.emit(asm::and_reg(t0, value, t1));
                        t0
                    }
                };
                self.code.emit(asm::stur(kept, 29, slot::offset(slot)));
                Ok(())
            }
            (Op::Mrs, Some((slot, _))) => {
                if inst.rd != ZR {
                    let place = self.place(inst.rd, t0);
                    self.code.emit(asm::ldur(place, 29, slot::offset(slot)));
                    self.written(inst.rd, t0);
                }
                Ok(())
            }
            // The clock is the kernel's to read.
            (Op::Mrs, None) if !sysreg::is_counter(inst.imm) => {
                let value = sysreg::constant(inst.imm).ok_or(Skip::SysReg)?;
                self.set(inst.rd, value, t0);
                Ok(())
            }
            _ => Err(Skip::SysReg),
        }
    }
}

/// The bits of `Emit::checked` for the general registers of `set`.
pub(super) fn tested(set: crate::decode::RegSet) -> u64 {
    (set as u64 & 0x7fff_ffff) | u64::from(set & xbit(SP) != 0) << 31
}

/// Whether `imm` is a constant the stack pointer is moved by without a test.
fn small(imm: i64) -> bool {
    (0..=i64::from(DRIFT)).contains(&imm)
}

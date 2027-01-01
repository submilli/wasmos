//! Instruction transfer functions for the independent region verifier (`verify::regions`).

use wasmos_aarch64::decode::{xbit, Inst, Mode, Op, RegSet, SP, ZR};

use super::regions::{
    DVal, Fpcr, Out, RVal, RegionChecker, RegionState, SavedPair, SpState, MAX_FRAME, MAX_MEM_OFFSET,
};
use super::{Refused, Why};
use crate::native::buffer::Trap;
use crate::native::region_slot;

/// Host registers no guest instruction may touch (`x18`, `x29`, `x30`, `sp`).
const HOST_REGS: RegSet = xbit(18) | xbit(29) | xbit(30) | xbit(SP);

impl RegionChecker<'_> {
    fn slot_index(imm: i64) -> Option<u8> {
        let index = imm
            .checked_neg()
            .filter(|offset| offset % 8 == 0)
            .map(|offset| (offset / 8).saturating_sub(1))?;
        u8::try_from(index).ok().filter(|&s| s < region_slot::COUNT)
    }

    fn is_hart_offset(&self, off: usize, size: u8) -> bool {
        let h = self.hart;
        match size {
            3 => {
                if off == h.sp || off == h.pc || off == h.tpidr || off == h.instret {
                    return true;
                }
                off >= h.x && off.wrapping_sub(h.x).is_multiple_of(8) && off.wrapping_sub(h.x) / 8 < 31
            }
            2 => off == h.nzcv || off == h.fpcr || off == h.fpsr,
            4 => off >= h.v && off.wrapping_sub(h.v).is_multiple_of(16) && off.wrapping_sub(h.v) / 16 < 32,
            _ => false,
        }
    }

    pub(super) fn arith(&self, at: u32, inst: &Inst, mut state: RegionState) -> Result<Out, Refused> {
        let go = |s: RegionState| Ok(Out { falls: Some(s), edge: None });
        // Operations naming `SP`.
        if inst.rd == SP || inst.rn == SP {
            if !inst.sf {
                return Self::refuse(at, Why::Stack);
            }
            if inst.mode == Mode::Imm {
                match (inst.op, inst.rd, inst.rn, inst.imm) {
                    (Op::Add, 29, SP, 0) if state.sp == SpState::PushedFpLr => {
                        state.set_x(29, RVal::FramePtr);
                        state.sp = SpState::FrameBase;
                        return go(state);
                    }
                    (Op::Sub, SP, SP, imm)
                        if state.sp == SpState::FrameBase
                            && imm >= i64::from(region_slot::HEADER)
                            && imm <= i64::from(MAX_FRAME)
                            && imm % 16 == 0 =>
                    {
                        let frame = imm as u16;
                        if state.stack_checked < frame.saturating_add(16) {
                            return Self::refuse(at, Why::Stack);
                        }
                        state.sp = SpState::Framed(frame);
                        return go(state);
                    }
                    (Op::Add, SP, 29, 0) if matches!(state.sp, SpState::Framed(_)) && state.get_x(29) == RVal::FramePtr => {
                        state.sp = SpState::FrameBase;
                        return go(state);
                    }
                    _ => return Self::refuse(at, Why::Stack),
                }
            }
            // `sub rd, sp, rm, uxtx` for stack-limit check.
            let uxtx = inst.op == Op::Sub
                && inst.mode == Mode::Extended
                && inst.rd < 29
                && inst.rn == SP
                && inst.rm < 29
                && inst.shift == 3
                && inst.amount == 0;
            if uxtx && state.sp == SpState::Entry && state.get_x(inst.rm) == RVal::StackLimit {
                state.set_x(inst.rd, RVal::StackRoom);
                return go(state);
            }
            return Self::refuse(at, Why::Stack);
        }

        let (uses, defs) = inst.uses_defs();
        if (uses | defs) & HOST_REGS != 0 {
            return Self::refuse(at, Why::Register);
        }
        let val = if inst.sf && inst.rd < 29 {
            match inst.mode {
                Mode::Imm => {
                    let rn = if inst.rn < 31 { state.get_x(inst.rn) } else { RVal::Any };
                    match (inst.op, rn) {
                        (Op::Sub, RVal::StackRoom) if inst.imm > 0 && inst.imm <= i64::from(u16::MAX) => {
                            RVal::StackCheck(inst.imm as u16)
                        }
                        (Op::Add, RVal::MemAddr(off)) => i16::try_from(i64::from(off).wrapping_add(inst.imm))
                            .ok()
                            .filter(|&n| n.abs() <= MAX_MEM_OFFSET)
                            .map_or(RVal::Any, RVal::MemAddr),
                        (Op::Sub, RVal::MemAddr(off)) => i16::try_from(i64::from(off).wrapping_sub(inst.imm))
                            .ok()
                            .filter(|&n| n.abs() <= MAX_MEM_OFFSET)
                            .map_or(RVal::Any, RVal::MemAddr),
                        _ => RVal::Any,
                    }
                }
                Mode::Shifted if inst.op == Op::Add && inst.shift == 0 && inst.amount == 0 && inst.rn < 31 && inst.rm < 31 => {
                    match (state.get_x(inst.rn), state.get_x(inst.rm)) {
                        (RVal::MemBase, RVal::MemCut | RVal::TableSlot)
                        | (RVal::MemCut | RVal::TableSlot, RVal::MemBase) => RVal::MemAddr(0),
                        _ => RVal::Any,
                    }
                }
                _ => RVal::Any,
            }
        } else {
            RVal::Any
        };
        if inst.rd < 31 {
            state.set_x(inst.rd, val);
        }
        go(state)
    }

    pub(super) fn and_op(&self, at: u32, inst: &Inst, mut state: RegionState) -> Result<Out, Refused> {
        let (uses, defs) = inst.uses_defs();
        if (uses | defs) & HOST_REGS != 0 {
            return Self::refuse(at, Why::Register);
        }
        let val = if inst.sf && inst.mode == Mode::Imm && inst.rd < 29 {
            let mask = inst.imm as u64;
            let rn = if inst.rn < 31 { state.get_x(inst.rn) } else { RVal::Any };
            let slot_mask = u64::from(self.vm.table_slots.saturating_sub(1));
            if rn == RVal::RawFuncRef && mask == !1 {
                RVal::MaybeFuncRef
            } else if mask == slot_mask {
                RVal::TableSlot
            } else if mask & !self.host.space() == 0 {
                RVal::MemCut
            } else {
                RVal::Any
            }
        } else {
            RVal::Any
        };
        if inst.rd < 31 {
            state.set_x(inst.rd, val);
        }
        Ok(Out { falls: Some(state), edge: None })
    }

    pub(super) fn orr_op(&self, at: u32, inst: &Inst, mut state: RegionState) -> Result<Out, Refused> {
        let (uses, defs) = inst.uses_defs();
        if (uses | defs) & HOST_REGS != 0 {
            return Self::refuse(at, Why::Register);
        }
        let val = if inst.sf && inst.mode == Mode::Shifted && inst.rn == ZR && inst.shift == 0 && inst.amount == 0 {
            if inst.rm == ZR { RVal::Const(0) } else { state.get_x(inst.rm) }
        } else {
            RVal::Any
        };
        if inst.rd < 31 {
            state.set_x(inst.rd, val);
        }
        Ok(Out { falls: Some(state), edge: None })
    }

    pub(super) fn single_mem(&self, at: u32, inst: &Inst, mut state: RegionState) -> Result<Out, Refused> {
        // 1. Frame slot load/store: `[x29, #slot]`.
        if inst.rn == 29 {
            if !matches!(inst.op, Op::Ldr | Op::Str)
                || inst.size != 3
                || inst.mode != Mode::Imm
                || state.get_x(29) != RVal::FramePtr
                || !matches!(state.sp, SpState::Framed(_))
            {
                return Self::refuse(at, Why::Frame);
            }
            let Some(idx) = Self::slot_index(inst.imm) else { return Self::refuse(at, Why::Frame) };
            if inst.op == Op::Ldr {
                if inst.rd >= 29 {
                    return Self::refuse(at, Why::Register);
                }
                state.set_x(inst.rd, state.get_slot(idx));
            } else {
                if inst.rd >= 29 && inst.rd != ZR {
                    return Self::refuse(at, Why::Register);
                }
                let v = if inst.rd == ZR { RVal::Const(0) } else { state.get_x(inst.rd) };
                state.set_slot(idx, v);
            }
            return Ok(Out { falls: Some(state), edge: None });
        }

        if inst.rn >= 29 {
            return Self::refuse(at, Why::Access);
        }
        let base = state.get_x(inst.rn);

        // 2. Guest linear memory access.
        if matches!(base, RVal::MemAddr(_)) {
            return self.guest_mem(at, inst, state);
        }

        // 3. Indexed table lookup: `ldr rt, [table_base, slot, lsl #3]`.
        if base == RVal::TableBase {
            let valid = inst.op == Op::Ldr
                && inst.size == 3
                && inst.mode == Mode::Extended
                && inst.shift == 3
                && inst.amount == 3
                && inst.rd < 29
                && inst.rm < 29
                && state.get_x(inst.rm) == RVal::TableSlot;
            if !valid {
                return Self::refuse(at, Why::Access);
            }
            state.set_x(inst.rd, RVal::RawFuncRef);
            return Ok(Out { falls: Some(state), edge: None });
        }

        if inst.mode != Mode::Imm || inst.imm < 0 {
            return Self::refuse(at, Why::Access);
        }
        let off = usize::try_from(inst.imm).map_err(|_| Refused { at, why: Why::Access })?;

        // 4. Hart (`Cpu`) field load/store.
        if base == RVal::HartPtr {
            if !self.is_hart_offset(off, inst.size) {
                return Self::refuse(at, Why::Access);
            }
            match inst.op {
                Op::Ldr if matches!(inst.size, 2 | 3) => {
                    if inst.rd >= 29 && inst.rd != ZR {
                        return Self::refuse(at, Why::Register);
                    }
                    if inst.rd < 29 {
                        state.set_x(inst.rd, RVal::Any);
                    }
                    return Ok(Out { falls: Some(state), edge: None });
                }
                Op::Str if matches!(inst.size, 2 | 3) => {
                    if inst.rd >= 29 && inst.rd != ZR {
                        return Self::refuse(at, Why::Register);
                    }
                    return Ok(Out { falls: Some(state), edge: None });
                }
                Op::LdrV if inst.size == 4 => {
                    if let Some(i) = inst.rd.checked_sub(8).filter(|&i| i < 8) {
                        if let Some(cell) = state.d_saved.get_mut(usize::from(i)) {
                            *cell = DVal::Any;
                        }
                    }
                    return Ok(Out { falls: Some(state), edge: None });
                }
                Op::StrV if inst.size == 4 => return Ok(Out { falls: Some(state), edge: None }),
                _ => return Self::refuse(at, Why::Access),
            }
        }

        // 5. Wasmtime VM structures (read-only 64-bit loads).
        if inst.op != Op::Ldr || inst.size != 3 || inst.rd >= 29 {
            return Self::refuse(at, Why::Access);
        }
        let off32 = u32::try_from(off).map_err(|_| Refused { at, why: Why::Access })?;
        let loaded = match base {
            RVal::VmCtx if off32 == self.vm.memory => RVal::MemDef,
            RVal::VmCtx if off32 == self.vm.store => RVal::StoreCtx,
            RVal::VmCtx if off32 == self.vm.epoch => RVal::EpochPtr,
            RVal::VmCtx if off32 == self.vm.table => RVal::TableDef,
            RVal::StoreCtx if off32 == self.vm.deadline => RVal::Any,
            RVal::StoreCtx if off32 == self.vm.stack_limit => RVal::StackLimit,
            RVal::MemDef if off32 == self.vm.memory_base => RVal::MemBase,
            RVal::EpochPtr if off32 == 0 => RVal::Any,
            RVal::TableDef if off32 == self.vm.table_base => RVal::TableBase,
            RVal::FuncRef if off32 == self.vm.func_ref_code => RVal::MaybeFuncCode,
            RVal::FuncRef if off32 == self.vm.func_ref_vmctx => RVal::FuncVmCtx,
            _ => return Self::refuse(at, Why::Access),
        };
        state.set_x(inst.rd, loaded);
        Ok(Out { falls: Some(state), edge: None })
    }

    pub(super) fn pair_mem(&self, at: u32, inst: &Inst, mut state: RegionState) -> Result<Out, Refused> {
        // Guest linear memory pair access (including `dc zva` `stp xzr, xzr, [t0, #off]`).
        if inst.rn < 29 && matches!(state.get_x(inst.rn), RVal::MemAddr(_)) {
            return self.guest_mem(at, inst, state);
        }
        if inst.rn != SP || inst.size != 3 {
            return Self::refuse(at, Why::Access);
        }
        match (inst.op, inst.mode) {
            (Op::Stp, Mode::Pre) if inst.imm == -16 => {
                let ok = state.sp == SpState::Entry
                    && inst.rd == 29
                    && inst.ra == 30
                    && state.get_x(29) == RVal::EntryReg(29)
                    && state.get_x(30) == RVal::EntryReg(30)
                    && state.stack_checked >= 16;
                if !ok {
                    return Self::refuse(at, Why::Stack);
                }
                state.sp = SpState::PushedFpLr;
                Ok(Out { falls: Some(state), edge: None })
            }
            (Op::Ldp, Mode::Post) if inst.imm == 16 => {
                if state.sp != SpState::FrameBase || inst.rd != 29 || inst.ra != 30 {
                    return Self::refuse(at, Why::Stack);
                }
                state.set_x(29, RVal::EntryReg(29));
                state.set_x(30, RVal::EntryReg(30));
                state.sp = SpState::Entry;
                Ok(Out { falls: Some(state), edge: None })
            }
            (Op::Stp | Op::Ldp | Op::StpV | Op::LdpV, Mode::Imm) => {
                let SpState::Framed(frame) = state.sp else {
                    return Self::refuse(at, Why::Stack);
                };
                let saved_bytes = i64::from(frame.saturating_sub(region_slot::HEADER));
                if inst.imm < 0 || inst.imm % 16 != 0 || inst.imm.saturating_add(16) > saved_bytes {
                    return Self::refuse(at, Why::Stack);
                }
                let slot = (inst.imm / 16) as usize;
                match inst.op {
                    Op::Stp => {
                        if inst.rd >= 29 || inst.ra >= 29 {
                            return Self::refuse(at, Why::Register);
                        }
                        let pair = SavedPair::X(state.get_x(inst.rd), state.get_x(inst.ra));
                        if let Some(cell) = state.saved.get_mut(slot) {
                            *cell = pair;
                        }
                    }
                    Op::Ldp => {
                        if inst.rd >= 29 || inst.ra >= 29 {
                            return Self::refuse(at, Why::Register);
                        }
                        let Some(SavedPair::X(v0, v1)) = state.saved.get(slot).copied() else {
                            return Self::refuse(at, Why::Stack);
                        };
                        state.set_x(inst.rd, v0);
                        state.set_x(inst.ra, v1);
                    }
                    Op::StpV => {
                        let read_d = |r: u8| {
                            r.checked_sub(8)
                                .and_then(|i| state.d_saved.get(usize::from(i)).copied())
                                .unwrap_or(DVal::Any)
                        };
                        if let Some(cell) = state.saved.get_mut(slot) {
                            *cell = SavedPair::D(read_d(inst.rd), read_d(inst.ra));
                        }
                    }
                    Op::LdpV => {
                        let Some(SavedPair::D(v0, v1)) = state.saved.get(slot).copied() else {
                            return Self::refuse(at, Why::Stack);
                        };
                        for (reg, val) in [(inst.rd, v0), (inst.ra, v1)] {
                            if let Some(i) = reg.checked_sub(8).filter(|&i| i < 8) {
                                if let Some(cell) = state.d_saved.get_mut(usize::from(i)) {
                                    *cell = val;
                                }
                            }
                        }
                    }
                    _ => return Self::refuse(at, Why::Access),
                }
                Ok(Out { falls: Some(state), edge: None })
            }
            _ => Self::refuse(at, Why::Stack),
        }
    }

    pub(super) fn guest_mem(&self, at: u32, inst: &Inst, mut state: RegionState) -> Result<Out, Refused> {
        let (uses, defs) = inst.uses_defs();
        if (uses | defs) & HOST_REGS != 0 {
            return Self::refuse(at, Why::Register);
        }
        if inst.mode != Mode::Imm || inst.rn >= 29 || !matches!(state.get_x(inst.rn), RVal::MemAddr(_)) {
            return Self::refuse(at, Why::Access);
        }
        if defs & xbit(inst.rn) != 0 {
            return Self::refuse(at, Why::Access);
        }
        if self.traps.get(&at) != Some(&Trap::Memory) {
            return Self::refuse(at, Why::TrapSite);
        }
        state.clobber_defs(defs);
        Ok(Out { falls: Some(state), edge: None })
    }

    pub(super) fn plain(&self, at: u32, inst: &Inst, mut state: RegionState) -> Result<Out, Refused> {
        use Op::*;
        let (uses, defs) = inst.uses_defs();
        if (uses | defs) & HOST_REGS != 0 {
            return Self::refuse(at, Why::Register);
        }
        let needs_fp = matches!(
            inst.op,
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
        );
        if needs_fp && state.fpcr != Fpcr::Guest {
            return Self::refuse(at, Why::Instruction);
        }
        let allowed = match inst.op {
            Add | Adds | Sub | Subs | Adc | Adcs | Sbc | Sbcs => true,
            And | Ands | Orr | Eor | Bic | Bics | Orn | Eon => true,
            MovImm | Movk | Sbfm | Bfm | Ubfm | Extr => true,
            Lslv | Lsrv | Asrv | Rorv | Udiv | Sdiv => true,
            Madd | Msub | Smaddl | Smsubl | Umaddl | Umsubl | Smulh | Umulh => true,
            Rbit | Rev16 | Rev32 | Rev | Clz | Cls => true,
            Csel | Csinc | Csinv | Csneg | Ccmn | Ccmp | Crc32 | Crc32c => true,
            Fmov | Fabs | Fneg | Fsqrt | Fcvt | Frint => true,
            Fadd | Fsub | Fmul | Fdiv | Fnmul | Fmax | Fmin | Fmaxnm | Fminnm => true,
            Fmadd | Fmsub | Fnmadd | Fnmsub | Fcmp | Fccmp | Fcsel | FmovImm => true,
            Scvtf | Ucvtf | Fcvts | Fcvtu | FmovToInt | FmovFromInt => true,
            SimdV | SimdFromX | SimdToX | Dmb | Dsb => true,
            // Everything else is handled above or forbidden in a region.
            Ldr | Ldrs | Str | Ldp | Ldpsw | Stp | LdrV | StrV | LdpV | StpV => false,
            Ldar | Stlr | Ldxr | Stxr | Ldxp | Stxp | Clrex | Cas | Casp => false,
            Swp | Ldadd | Ldclr | Ldeor | Ldset | Ldsmax | Ldsmin | Ldumax | Ldumin => false,
            SimdLoad | SimdStore => false,
            B | Bl | Bcond | Cbz | Cbnz | Tbz | Tbnz | Br | Blr | Ret => false,
            Adr | Adrp | Mrs | Msr | Svc | Brk | Nop | DcZva | IcIvau | Illegal => false,
        };
        if !allowed {
            return Self::refuse(at, Why::Instruction);
        }
        state.clobber_defs(defs);
        Ok(Out { falls: Some(state), edge: None })
    }
}

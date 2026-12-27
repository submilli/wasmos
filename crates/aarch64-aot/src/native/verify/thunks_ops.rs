//! Instruction transfer functions for the thunk verifier (`thunks`).

use wasmos_aarch64::decode::{Inst, Mode, Op, SP, ZR};

use super::thunks::{Out, ThunkChecker};
use super::thunks_state::{DVal, SpState, ThunkKind, ThunkState, Val};
use super::{Refused, Why};
use crate::native::{slot, Helper, NULL_PAGE};

/// Expected host-stack save area size for the syscall helper's `clock_gettime` fast path:
/// `x0..x17` (144) + `NZCV`/pad (16) + `q0..q31` (512).
const FAST_CLOCK_FRAME: i64 = 672;
const FAST_X_BYTES: i64 = 144;
const FAST_NZCV_OFF: i64 = 144;
const FAST_Q_BASE: i64 = 160;

impl ThunkChecker<'_> {
    fn is_globals(&self, val: Val) -> bool {
        val == Val::Globals || (self.vm.imported.is_none() && val == Val::VmCtxOff(self.first_global))
    }

    fn is_table_def(&self, val: Val) -> bool {
        val == Val::TableDef || self.vm.code_directory.is_some_and(|t| !t.imported && val == Val::VmCtxOff(t.at))
    }

    fn slot_index(imm: i64) -> Option<u8> {
        let index = imm.checked_neg().filter(|offset| offset % 8 == 0).map(|offset| (offset / 8).saturating_sub(1))?;
        u8::try_from(index).ok().filter(|&s| s < slot::COUNT)
    }

    fn is_helper_readonly_slot(idx: u8) -> bool {
        matches!(
            idx,
            slot::VMCTX | slot::EPOCH | slot::LIMIT | slot::MEM | slot::HOST_FPCR | slot::RETURN | slot::HELPERS | slot::BAIL
        )
    }

    pub(super) fn arith(&self, at: u32, inst: &Inst, mut state: ThunkState) -> Result<Out, Refused> {
        if !inst.sf {
            return Self::refuse(at, Why::Instruction);
        }
        let go = |s: ThunkState| Ok(Out { falls: Some(s), edge: None });
        // Operations naming `SP`.
        if inst.rd == SP || inst.rn == SP {
            if inst.mode == Mode::Imm {
                match (inst.op, inst.rd, inst.rn, inst.imm) {
                    (Op::Add, 29, SP, 0) if state.sp == SpState::PushedFpLr => {
                        state.set_x(29, Val::FramePtr);
                        state.sp = SpState::FrameBase;
                        return go(state);
                    }
                    (Op::Sub, SP, SP, imm) if state.sp == SpState::FrameBase && imm == i64::from(slot::FRAME) => {
                        state.sp = SpState::Framed;
                        return go(state);
                    }
                    (Op::Sub, SP, SP, imm)
                        if self.kind == ThunkKind::Helper(Helper::Syscall)
                            && state.sp == SpState::HelperRecord
                            && imm == FAST_CLOCK_FRAME =>
                    {
                        state.sp = SpState::HelperFast;
                        state.fast_x = [Val::Any; 18];
                        return go(state);
                    }
                    (Op::Add, SP, SP, imm)
                        if self.kind == ThunkKind::Helper(Helper::Syscall)
                            && state.sp == SpState::HelperFast
                            && imm == FAST_CLOCK_FRAME =>
                    {
                        state.sp = SpState::HelperRecord;
                        return go(state);
                    }
                    (Op::Sub, SP, 29, imm)
                        if matches!(self.kind, ThunkKind::Helper(_))
                            && state.sp == SpState::HelperRecord
                            && state.get_x(29) == Val::FramePtr
                            && state.called
                            && imm == i64::from(slot::FRAME) =>
                    {
                        state.sp = SpState::Framed;
                        return go(state);
                    }
                    (Op::Add, SP, 29, 0) if state.sp == SpState::Framed && state.get_x(29) == Val::FramePtr => {
                        state.sp = SpState::FrameBase;
                        return go(state);
                    }
                    (Op::Sub, rd, SP, imm) if rd < 31 && state.sp == SpState::Framed && imm > 0 => {
                        let ok = state.headroom_checked.is_some_and(|h| (imm as u64) <= h);
                        state.set_x(rd, if ok { Val::CheckedLimit } else { Val::Any });
                        return go(state);
                    }
                    _ => return Self::refuse(at, Why::Stack),
                }
            }
            // `sub rd, sp, rm, uxtx`
            let uxtx = inst.op == Op::Sub
                && inst.mode == Mode::Extended
                && inst.rd < 31
                && inst.rn == SP
                && inst.rm < 31
                && inst.shift == 3
                && inst.amount == 0;
            if uxtx && state.sp == SpState::Framed && state.get_x(inst.rm) == Val::StackLimit {
                state.set_x(inst.rd, Val::StackRoom);
                return go(state);
            }
            return Self::refuse(at, Why::Stack);
        }
        if inst.rd == 29 || inst.rd >= 31 || inst.rn >= 31 {
            return Self::refuse(at, Why::Register);
        }
        let val = match inst.mode {
            Mode::Imm => {
                let imm = inst.imm as u64;
                match (inst.op, state.get_x(inst.rn)) {
                    (Op::Sub, Val::GuestSp) if imm == NULL_PAGE => Val::GuestSpLowered,
                    (Op::Add, Val::GuestSpBased) if imm == NULL_PAGE => Val::ValidStack,
                    (Op::Sub, Val::StackRoom) if imm > 0 => Val::HeadroomTest(imm),
                    (Op::Sub, Val::HeadroomTest(headroom)) if imm > 0 => Val::ReserveTest { headroom, reserve: imm },
                    (Op::Add, Val::StackLimit) if imm > 0 && state.headroom_checked.is_some() => Val::ReserveLimit(imm),
                    (Op::Sub, Val::CodeDirLen) if imm == 1 => Val::CodeDirLast,
                    _ => Val::Any,
                }
            }
            Mode::Shifted if inst.shift == 0 && inst.amount == 0 && inst.rm < 31 => {
                match (inst.op, state.get_x(inst.rn), state.get_x(inst.rm)) {
                    (Op::Add, Val::VmCtx, Val::Const(off)) => u32::try_from(off).map_or(Val::Any, Val::VmCtxOff),
                    (Op::Add, base, Val::Const(delta)) if self.is_globals(base) => u32::try_from(delta).map_or(Val::Any, Val::GlobalPtr),
                    (Op::Add, Val::MemBase, Val::GuestSpCut) => Val::GuestSpBased,
                    (Op::Add, Val::MemBase, Val::GuestBaseCut) => Val::ValidBase,
                    _ => Val::Any,
                }
            }
            _ => return Self::refuse(at, Why::Instruction),
        };
        state.set_x(inst.rd, val);
        go(state)
    }

    pub(super) fn load(&self, at: u32, inst: &Inst, mut state: ThunkState) -> Result<Out, Refused> {
        if inst.size != 3 || inst.mode != Mode::Imm || inst.rd >= 31 || inst.rd == 29 {
            return Self::refuse(at, Why::Access);
        }
        // Frame slot load (`ldur rt, [x29, #slot]`).
        if inst.rn == 29 {
            if state.get_x(29) != Val::FramePtr
                || !matches!(state.sp, SpState::Framed | SpState::HelperEntry | SpState::HelperRecord | SpState::HelperFast)
            {
                return Self::refuse(at, Why::Frame);
            }
            let Some(idx) = Self::slot_index(inst.imm) else { return Self::refuse(at, Why::Frame) };
            state.set_x(inst.rd, state.get_slot(idx));
            return Ok(Out { falls: Some(state), edge: None });
        }
        // Fast-path stack slot load (`ldr rt, [sp, #off]`).
        if inst.rn == SP && state.sp == SpState::HelperFast {
            if inst.imm >= 0 && inst.imm < FAST_X_BYTES && inst.imm % 8 == 0 {
                let val = state.fast_x.get((inst.imm / 8) as usize).copied().unwrap_or(Val::Any);
                state.set_x(inst.rd, val);
                return Ok(Out { falls: Some(state), edge: None });
            }
            if inst.imm == FAST_NZCV_OFF {
                state.set_x(inst.rd, Val::Any);
                return Ok(Out { falls: Some(state), edge: None });
            }
            return Self::refuse(at, Why::Stack);
        }
        if inst.rn >= 31 || inst.imm < 0 {
            return Self::refuse(at, Why::Access);
        }
        let off = u32::try_from(inst.imm).map_err(|_| Refused { at, why: Why::Access })?;
        let base = state.get_x(inst.rn);
        let loaded = match base {
            Val::VmCtx => {
                if Some(off) == self.vm.imported {
                    Val::Globals
                } else if off == self.vm.memory {
                    Val::MemDef
                } else if off == self.vm.store {
                    Val::StoreCtx
                } else if off == self.vm.epoch {
                    Val::EpochPtr
                } else if self.vm.code_directory.is_some_and(|t| t.imported && t.at == off) {
                    Val::TableDef
                } else {
                    return Self::refuse(at, Why::Access);
                }
            }
            Val::StoreCtx => {
                if off == self.vm.deadline {
                    Val::Deadline
                } else if off == self.vm.stack_limit {
                    Val::StackLimit
                } else {
                    return Self::refuse(at, Why::Access);
                }
            }
            Val::MemDef if off == self.vm.memory_base => Val::MemBase,
            Val::EpochPtr if off == 0 => Val::Any,
            Val::GlobalPtr(delta) if off == 0 && self.globals_8.contains(&delta) => {
                if delta == self.sp_global {
                    Val::GuestSp
                } else if self.base_global == Some(delta) {
                    Val::GuestBase
                } else {
                    Val::Any
                }
            }
            _ if self.is_globals(base) && self.globals_8.contains(&off) => {
                if off == self.sp_global {
                    Val::GuestSp
                } else if self.base_global == Some(off) {
                    Val::GuestBase
                } else {
                    Val::Any
                }
            }
            _ if self.is_table_def(base) => match self.vm.code_directory {
                Some(t) if off == t.base => Val::CodeDirBase,
                Some(t) if off == t.length => Val::CodeDirLen,
                _ => return Self::refuse(at, Why::Access),
            },
            _ => return Self::refuse(at, Why::Access),
        };
        state.set_x(inst.rd, loaded);
        Ok(Out { falls: Some(state), edge: None })
    }

    pub(super) fn store(&self, at: u32, inst: &Inst, mut state: ThunkState) -> Result<Out, Refused> {
        if inst.size != 3 || inst.mode != Mode::Imm || inst.rd >= 31 {
            return Self::refuse(at, Why::Access);
        }
        // Frame slot store (`stur rt, [x29, #slot]`).
        if inst.rn == 29 {
            if state.get_x(29) != Val::FramePtr
                || !matches!(state.sp, SpState::Framed | SpState::HelperEntry | SpState::HelperRecord | SpState::HelperFast)
            {
                return Self::refuse(at, Why::Frame);
            }
            let Some(idx) = Self::slot_index(inst.imm) else { return Self::refuse(at, Why::Frame) };
            if matches!(self.kind, ThunkKind::Helper(_)) && Self::is_helper_readonly_slot(idx) {
                return Self::refuse(at, Why::Frame);
            }
            state.set_slot(idx, state.get_x(inst.rd));
            return Ok(Out { falls: Some(state), edge: None });
        }
        // Fast-path stack slot store (`str rt, [sp, #off]`).
        if inst.rn == SP && state.sp == SpState::HelperFast {
            if inst.imm >= 0 && inst.imm < FAST_X_BYTES && inst.imm % 8 == 0 {
                let val = state.get_x(inst.rd);
                if let Some(cell) = state.fast_x.get_mut((inst.imm / 8) as usize) {
                    *cell = val;
                }
                return Ok(Out { falls: Some(state), edge: None });
            }
            if inst.imm == FAST_NZCV_OFF {
                return Ok(Out { falls: Some(state), edge: None });
            }
            return Self::refuse(at, Why::Stack);
        }
        if inst.rn >= 31 || inst.imm < 0 {
            return Self::refuse(at, Why::Access);
        }
        let off = u32::try_from(inst.imm).map_err(|_| Refused { at, why: Why::Access })?;
        if !self.is_globals(state.get_x(inst.rn)) || !self.globals_8.contains(&off) {
            return Self::refuse(at, Why::Access);
        }
        if off == self.sp_global {
            state.guest_sp_checked = false;
        }
        if self.base_global == Some(off) {
            state.guest_base_checked = false;
        }
        Ok(Out { falls: Some(state), edge: None })
    }

    pub(super) fn load_v(&self, at: u32, inst: &Inst, mut state: ThunkState) -> Result<Out, Refused> {
        if inst.size != 4 || inst.mode != Mode::Imm || inst.rn >= 31 || inst.imm < 0 {
            return Self::refuse(at, Why::Access);
        }
        let off = u32::try_from(inst.imm).map_err(|_| Refused { at, why: Why::Access })?;
        if !self.is_globals(state.get_x(inst.rn)) || !self.globals_16.contains(&off) {
            return Self::refuse(at, Why::Access);
        }
        if let Some(idx) = inst.rd.checked_sub(8).filter(|&i| i < 8) {
            if let Some(cell) = state.d_saved.get_mut(usize::from(idx)) {
                *cell = DVal::Any;
            }
        }
        Ok(Out { falls: Some(state), edge: None })
    }

    pub(super) fn store_v(&self, at: u32, inst: &Inst, state: ThunkState) -> Result<Out, Refused> {
        if inst.size != 4 || inst.mode != Mode::Imm || inst.rn >= 31 || inst.imm < 0 {
            return Self::refuse(at, Why::Access);
        }
        let off = u32::try_from(inst.imm).map_err(|_| Refused { at, why: Why::Access })?;
        if !self.is_globals(state.get_x(inst.rn)) || !self.globals_16.contains(&off) {
            return Self::refuse(at, Why::Access);
        }
        Ok(Out { falls: Some(state), edge: None })
    }

    pub(super) fn stp(&self, at: u32, inst: &Inst, mut state: ThunkState) -> Result<Out, Refused> {
        if inst.size != 3 || inst.rn != SP {
            return Self::refuse(at, Why::Access);
        }
        match inst.mode {
            Mode::Pre if inst.imm == -16 => match (self.kind, state.sp, inst.rd, inst.ra) {
                (ThunkKind::Enter | ThunkKind::Run, SpState::Entry, 29, 30)
                    if state.get_x(29) == Val::EntryReg(29) && state.get_x(30) == Val::EntryReg(30) =>
                {
                    state.sp = SpState::PushedFpLr;
                    Ok(Out { falls: Some(state), edge: None })
                }
                (ThunkKind::Helper(_), SpState::HelperEntry, 30, ZR) if state.get_x(30) == Val::EntryReg(30) => {
                    state.sp = SpState::HelperRecord;
                    Ok(Out { falls: Some(state), edge: None })
                }
                _ => Self::refuse(at, Why::Record),
            },
            Mode::Imm if state.sp == SpState::Framed && inst.imm >= 0 && inst.imm % 16 == 0 && inst.imm < 80 => {
                let pair = (inst.imm / 16) as usize;
                let base = pair.saturating_mul(2);
                if inst.rd >= 31 || inst.ra >= 31 {
                    return Self::refuse(at, Why::Register);
                }
                let (v0, v1) = (state.get_x(inst.rd), state.get_x(inst.ra));
                if let Some(c0) = state.saved_x.get_mut(base) {
                    *c0 = v0;
                }
                if let Some(c1) = state.saved_x.get_mut(base.saturating_add(1)) {
                    *c1 = v1;
                }
                Ok(Out { falls: Some(state), edge: None })
            }
            Mode::Imm if state.sp == SpState::HelperFast && inst.imm >= 0 && inst.imm % 16 == 0 && inst.imm < FAST_X_BYTES => {
                let base = ((inst.imm / 16) as usize).saturating_mul(2);
                if inst.rd >= 31 || inst.ra >= 31 {
                    return Self::refuse(at, Why::Register);
                }
                let (v0, v1) = (state.get_x(inst.rd), state.get_x(inst.ra));
                if let Some(c0) = state.fast_x.get_mut(base) {
                    *c0 = v0;
                }
                if let Some(c1) = state.fast_x.get_mut(base.saturating_add(1)) {
                    *c1 = v1;
                }
                Ok(Out { falls: Some(state), edge: None })
            }
            _ => Self::refuse(at, Why::Stack),
        }
    }

    pub(super) fn ldp(&self, at: u32, inst: &Inst, mut state: ThunkState) -> Result<Out, Refused> {
        if inst.size != 3 || inst.rn != SP {
            return Self::refuse(at, Why::Access);
        }
        match inst.mode {
            Mode::Post if inst.imm == 16 => match (self.kind, state.sp, inst.rd, inst.ra) {
                (ThunkKind::Enter | ThunkKind::Run, SpState::FrameBase, 29, 30) => {
                    state.set_x(29, Val::EntryReg(29));
                    state.set_x(30, Val::EntryReg(30));
                    state.sp = SpState::Entry;
                    Ok(Out { falls: Some(state), edge: None })
                }
                (ThunkKind::Helper(_), SpState::HelperRecord, 30, ra) if ra == self.owned.t1 => {
                    state.set_x(30, Val::EntryReg(30));
                    state.set_x(ra, Val::Any);
                    state.sp = SpState::HelperEntry;
                    Ok(Out { falls: Some(state), edge: None })
                }
                _ => Self::refuse(at, Why::Record),
            },
            Mode::Imm if state.sp == SpState::Framed && inst.imm >= 0 && inst.imm % 16 == 0 && inst.imm < 80 => {
                let pair = (inst.imm / 16) as usize;
                let base = pair.saturating_mul(2);
                if inst.rd >= 31 || inst.ra >= 31 || inst.rd == 29 || inst.ra == 29 {
                    return Self::refuse(at, Why::Register);
                }
                let v0 = state.saved_x.get(base).copied().unwrap_or(Val::Any);
                let v1 = state.saved_x.get(base.saturating_add(1)).copied().unwrap_or(Val::Any);
                state.set_x(inst.rd, v0);
                state.set_x(inst.ra, v1);
                Ok(Out { falls: Some(state), edge: None })
            }
            Mode::Imm if state.sp == SpState::HelperFast && inst.imm >= 0 && inst.imm % 16 == 0 && inst.imm < FAST_X_BYTES => {
                let base = ((inst.imm / 16) as usize).saturating_mul(2);
                if inst.rd >= 31 || inst.ra >= 31 || inst.rd == 29 || inst.ra == 29 {
                    return Self::refuse(at, Why::Register);
                }
                let v0 = state.fast_x.get(base).copied().unwrap_or(Val::Any);
                let v1 = state.fast_x.get(base.saturating_add(1)).copied().unwrap_or(Val::Any);
                state.set_x(inst.rd, v0);
                state.set_x(inst.ra, v1);
                Ok(Out { falls: Some(state), edge: None })
            }
            _ => Self::refuse(at, Why::Stack),
        }
    }

    pub(super) fn stp_d(&self, at: u32, inst: &Inst, mut state: ThunkState) -> Result<Out, Refused> {
        if inst.size == 4 && inst.mode == Mode::Imm && inst.rn == SP && state.sp == SpState::HelperFast {
            let ok = inst.imm < FAST_CLOCK_FRAME && inst.imm.checked_sub(FAST_Q_BASE).is_some_and(|d| d >= 0 && d % 32 == 0);
            return if ok { Ok(Out { falls: Some(state), edge: None }) } else { Self::refuse(at, Why::Stack) };
        }
        if inst.size != 3 || inst.mode != Mode::Imm || inst.rn != SP || state.sp != SpState::Framed {
            return Self::refuse(at, Why::Access);
        }
        let Some(rel) = inst.imm.checked_sub(80).filter(|&d| (0..64).contains(&d) && d % 16 == 0) else {
            return Self::refuse(at, Why::Stack);
        };
        let base = ((rel / 16) as usize).saturating_mul(2);
        let read_d = |r: u8| r.checked_sub(8).and_then(|i| state.d_saved.get(usize::from(i)).copied()).unwrap_or(DVal::Any);
        let (v0, v1) = (read_d(inst.rd), read_d(inst.ra));
        if let Some(c0) = state.saved_d.get_mut(base) {
            *c0 = v0;
        }
        if let Some(c1) = state.saved_d.get_mut(base.saturating_add(1)) {
            *c1 = v1;
        }
        Ok(Out { falls: Some(state), edge: None })
    }

    pub(super) fn ldp_d(&self, at: u32, inst: &Inst, mut state: ThunkState) -> Result<Out, Refused> {
        if inst.size == 4 && inst.mode == Mode::Imm && inst.rn == SP && state.sp == SpState::HelperFast {
            let ok = inst.imm < FAST_CLOCK_FRAME && inst.imm.checked_sub(FAST_Q_BASE).is_some_and(|d| d >= 0 && d % 32 == 0);
            return if ok { Ok(Out { falls: Some(state), edge: None }) } else { Self::refuse(at, Why::Stack) };
        }
        if inst.size != 3 || inst.mode != Mode::Imm || inst.rn != SP || state.sp != SpState::Framed {
            return Self::refuse(at, Why::Access);
        }
        let Some(rel) = inst.imm.checked_sub(80).filter(|&d| (0..64).contains(&d) && d % 16 == 0) else {
            return Self::refuse(at, Why::Stack);
        };
        let base = ((rel / 16) as usize).saturating_mul(2);
        let v0 = state.saved_d.get(base).copied().unwrap_or(DVal::Any);
        let v1 = state.saved_d.get(base.saturating_add(1)).copied().unwrap_or(DVal::Any);
        for (reg, val) in [(inst.rd, v0), (inst.ra, v1)] {
            if let Some(idx) = reg.checked_sub(8).filter(|&i| i < 8) {
                if let Some(cell) = state.d_saved.get_mut(usize::from(idx)) {
                    *cell = val;
                }
            }
        }
        Ok(Out { falls: Some(state), edge: None })
    }
}

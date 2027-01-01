//! Independent verifier for native arm64 own-code regions (`docs/arch.md` §8.16, §8.17).
//!
//! Shares ONLY the decoder (`wasmos_aarch64::decode`) with the emitter
//! (`architecture_guards_native.rs`). Walks every reachable path of a region blob with abstract
//! pointer provenance, hart field offset/size checks, host stack discipline, callee-saved
//! register preservation, `FPCR` mode tracking, guest linear-memory bounds/trap-site checks,
//! and tail-call table lookup safety.

use std::collections::{BTreeSet, HashMap};

use wasmos_aarch64::decode::sysreg::SysReg;
use wasmos_aarch64::decode::{decode_word, xbit, Inst, Op, LR, ZR};
use wasmos_aarch64::HartLayout;

use super::{Refused, Why};
use crate::native::buffer::{Blob, Trap};
use crate::native::{region_slot, Host, RegionVm};

/// `FPCR.DN` (default NaNs, matching `wasmos_aarch64::fp`).
pub(super) const GUEST_FPCR: u64 = 1 << 25;
/// Maximum allowed offset on a proven guest linear-memory address (`whole_store` probes).
pub(super) const MAX_MEM_OFFSET: i16 = 2048;
/// Maximum frame size below `x29` (`HEADER = 32` + up to 5 X pairs + 4 D pairs = 176).
pub(super) const MAX_FRAME: u16 = region_slot::HEADER + 9 * 16;

/// Abstract value of a host general-purpose register (`x0`..`x30`) or frame slot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum RVal {
    #[default]
    Any,
    /// Known 64-bit constant (built via `movz`/`movk`/`movn`).
    Const(u64),
    /// Untouched entry value of host register `r`.
    EntryReg(u8),
    /// Trusted `VMContext` pointer (`x2` at entry).
    VmCtx,
    /// Trusted `Cpu` hart pointer (`x4` at entry).
    HartPtr,
    /// Trusted `VMStoreContext` pointer (`*[VmCtx + store]`).
    StoreCtx,
    /// Trusted `VMMemoryDefinition` pointer (`*[VmCtx + memory]`).
    MemDef,
    /// Base address of guest linear memory (`*[MemDef + memory_base]`).
    MemBase,
    /// Guest offset cut to the address space (`rn & mask`, `mask & !space == 0`).
    MemCut,
    /// Proven host address inside guest linear memory (`MemBase + MemCut + off`, `|off| <= MAX_MEM_OFFSET`).
    MemAddr(i16),
    /// Trusted epoch counter pointer (`*[VmCtx + epoch]`).
    EpochPtr,
    /// Trusted `VMTableDefinition` pointer for the imported `regions` table.
    TableDef,
    /// Base address of the `regions` table (`*[TableDef + table_base]`).
    TableBase,
    /// Table slot index proven `< table_slots` (`rn & (table_slots - 1)`).
    TableSlot,
    /// Raw tagged funcref loaded from `TableBase[TableSlot]`.
    RawFuncRef,
    /// Untagged funcref (`RawFuncRef & !1`), possibly null.
    MaybeFuncRef,
    /// Proven non-null `*const VMFuncRef`.
    FuncRef,
    /// Callee `VMContext` loaded from `*[FuncRef + func_ref_vmctx]`.
    FuncVmCtx,
    /// Callee `wasm_call` loaded from `*[FuncRef + func_ref_code]`, possibly null.
    MaybeFuncCode,
    /// Proven non-null callee `wasm_call` entry address.
    FuncCode,
    /// Engine host stack limit (`*[StoreCtx + stack_limit]`).
    StackLimit,
    /// `sp - StackLimit`.
    StackRoom,
    /// `sp - StackLimit - need` (bit 63 == 0 iff `sp - need >= StackLimit`).
    StackCheck(u16),
    /// Host `FPCR` read before switching to guest default-NaN mode.
    HostFpcr,
    /// Frame pointer established by the prologue (`x29`).
    FramePtr,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum DVal {
    #[default]
    Any,
    EntryD(u8),
}

/// What a 16-byte callee-saved stack slot at `[sp, #16 * idx]` holds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum SavedPair {
    #[default]
    Empty,
    X(RVal, RVal),
    D(DVal, DVal),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SpState {
    Entry,
    PushedFpLr,
    FrameBase,
    Framed(u16),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Fpcr {
    Host,
    Guest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RegionState {
    pub x: [RVal; 31],
    pub d_saved: [DVal; 8],
    pub slots: [RVal; region_slot::COUNT as usize],
    pub saved: [SavedPair; 9],
    pub sp: SpState,
    pub fpcr: Fpcr,
    pub stack_checked: u16,
}

impl RegionState {
    fn initial() -> Self {
        let mut x = [RVal::Any; 31];
        x[2] = RVal::VmCtx;
        x[3] = RVal::EntryReg(3);
        x[4] = RVal::HartPtr;
        x[5] = RVal::EntryReg(5);
        for r in 19..=28_u8 {
            if let Some(cell) = x.get_mut(usize::from(r)) {
                *cell = RVal::EntryReg(r);
            }
        }
        x[29] = RVal::EntryReg(29);
        x[30] = RVal::EntryReg(30);
        let mut d_saved = [DVal::Any; 8];
        for i in 0..8_u8 {
            if let Some(cell) = d_saved.get_mut(usize::from(i)) {
                *cell = DVal::EntryD(i.saturating_add(8));
            }
        }
        Self {
            x,
            d_saved,
            slots: [RVal::Any; region_slot::COUNT as usize],
            saved: [SavedPair::Empty; 9],
            sp: SpState::Entry,
            fpcr: Fpcr::Host,
            stack_checked: 0,
        }
    }

    pub(super) fn join(self, other: Self) -> Option<Self> {
        if self.sp != other.sp || self.fpcr != other.fpcr {
            return None;
        }
        let join_r = |a: RVal, b: RVal| if a == b { a } else { RVal::Any };
        let join_d = |a: DVal, b: DVal| if a == b { a } else { DVal::Any };
        let join_pair = |a: SavedPair, b: SavedPair| match (a, b) {
            (SavedPair::X(a0, a1), SavedPair::X(b0, b1)) => SavedPair::X(join_r(a0, b0), join_r(a1, b1)),
            (SavedPair::D(a0, a1), SavedPair::D(b0, b1)) => SavedPair::D(join_d(a0, b0), join_d(a1, b1)),
            _ => SavedPair::Empty,
        };
        let mut x = self.x;
        for (a, &b) in x.iter_mut().zip(&other.x) {
            *a = join_r(*a, b);
        }
        let mut d_saved = self.d_saved;
        for (a, &b) in d_saved.iter_mut().zip(&other.d_saved) {
            *a = join_d(*a, b);
        }
        let mut slots = self.slots;
        for (a, &b) in slots.iter_mut().zip(&other.slots) {
            *a = join_r(*a, b);
        }
        let mut saved = self.saved;
        for (a, &b) in saved.iter_mut().zip(&other.saved) {
            *a = join_pair(*a, b);
        }
        Some(Self {
            x,
            d_saved,
            slots,
            saved,
            sp: self.sp,
            fpcr: self.fpcr,
            stack_checked: self.stack_checked.min(other.stack_checked),
        })
    }

    pub(super) fn get_x(&self, reg: u8) -> RVal {
        self.x.get(usize::from(reg)).copied().unwrap_or(RVal::Any)
    }

    pub(super) fn set_x(&mut self, reg: u8, val: RVal) {
        if let Some(cell) = self.x.get_mut(usize::from(reg)) {
            *cell = val;
        }
    }

    pub(super) fn get_slot(&self, idx: u8) -> RVal {
        self.slots.get(usize::from(idx)).copied().unwrap_or(RVal::Any)
    }

    pub(super) fn set_slot(&mut self, idx: u8, val: RVal) {
        if let Some(cell) = self.slots.get_mut(usize::from(idx)) {
            *cell = val;
        }
    }

    pub(super) fn clobber_defs(&mut self, defs: u128) {
        for r in 0..31_u8 {
            if defs & xbit(r) != 0 {
                self.set_x(r, RVal::Any);
            }
        }
        let vdefs = (defs >> 64) as u32;
        for i in 0..8_u8 {
            if vdefs & (1_u32 << i.saturating_add(8)) != 0 {
                if let Some(cell) = self.d_saved.get_mut(usize::from(i)) {
                    *cell = DVal::Any;
                }
            }
        }
    }
}

pub(super) struct Out {
    pub falls: Option<RegionState>,
    pub edge: Option<(u32, RegionState)>,
}

pub(super) struct RegionChecker<'a> {
    pub words: &'a [u32],
    pub code: u32,
    pub vm: RegionVm,
    pub hart: HartLayout,
    pub host: Host,
    pub traps: HashMap<u32, Trap>,
}

/// Verifies a native arm64 own-code region `blob` independently of the emitter.
///
/// # Errors
///
/// Returns the first word and reason if `blob` violates any host-safety or ABI invariant.
pub fn verify_region(blob: &Blob, vm: RegionVm, hart: HartLayout, host: Host) -> Result<(), Refused> {
    if blob.words.is_empty() || usize::try_from(blob.code).ok() != Some(blob.words.len()) {
        return Err(Refused { at: 0, why: Why::Branch });
    }
    if !(32..=47).contains(&host.address_bits) {
        return Err(Refused { at: 0, why: Why::Stack });
    }
    if !vm.table_slots.is_power_of_two() || vm.table_slots == 0 {
        return Err(Refused { at: 0, why: Why::Table });
    }
    if !blob.calls.is_empty() {
        return Err(Refused { at: 0, why: Why::Branch });
    }
    let mut traps = HashMap::new();
    for &(byte_off, trap) in &blob.traps {
        if byte_off % 4 != 0 || byte_off / 4 >= blob.code {
            return Err(Refused { at: byte_off / 4, why: Why::TrapSite });
        }
        traps.insert(byte_off / 4, trap);
    }
    let checker = RegionChecker { words: &blob.words, code: blob.code, vm, hart, host, traps };
    checker.run()
}

impl RegionChecker<'_> {
    pub(super) fn refuse<T>(at: u32, why: Why) -> Result<T, Refused> {
        Err(Refused { at, why })
    }

    pub(super) fn target(&self, at: u32, imm: i64) -> Result<u32, Refused> {
        let refused = Refused { at, why: Why::Branch };
        let to = i64::from(at).checked_add(imm / 4).ok_or(refused)?;
        u32::try_from(to).ok().filter(|&to| to < self.code && imm % 4 == 0).ok_or(refused)
    }

    fn run(&self) -> Result<(), Refused> {
        let mut states: Vec<Option<RegionState>> = vec![None; self.code as usize];
        let mut pending: BTreeSet<u32> = BTreeSet::new();
        if let Some(first) = states.first_mut() {
            *first = Some(RegionState::initial());
            pending.insert(0);
        }
        while let Some(at) = pending.pop_first() {
            let Some(state) = states.get(at as usize).copied().flatten() else { continue };
            let Some(&word) = self.words.get(at as usize) else { return Self::refuse(at, Why::Instruction) };
            let inst = decode_word(word);
            let out = self.step(at, &inst, state)?;
            if let Some((to, edge)) = out.edge {
                if self.merge(&mut states, at, to, edge)? {
                    pending.insert(to);
                }
            }
            if let Some(falls) = out.falls {
                let next = at.saturating_add(1);
                if next >= self.code {
                    return Self::refuse(self.code, Why::Branch);
                }
                if self.merge(&mut states, at, next, falls)? {
                    pending.insert(next);
                }
            }
        }
        Ok(())
    }

    fn merge(&self, states: &mut [Option<RegionState>], from: u32, to: u32, incoming: RegionState) -> Result<bool, Refused> {
        let Some(cell) = states.get_mut(to as usize) else {
            return Self::refuse(from, Why::Branch);
        };
        match *cell {
            None => {
                *cell = Some(incoming);
                Ok(true)
            }
            Some(prev) => {
                let Some(joined) = prev.join(incoming) else {
                    return Self::refuse(from, Why::Record);
                };
                if joined != prev {
                    *cell = Some(joined);
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
        }
    }

    fn step(&self, at: u32, inst: &Inst, mut state: RegionState) -> Result<Out, Refused> {
        let (uses, defs) = inst.uses_defs();
        // Platform register x18 is never read or written.
        if (uses | defs) & xbit(18) != 0 {
            return Self::refuse(at, Why::Register);
        }
        let go = |s: RegionState| Ok(Out { falls: Some(s), edge: None });
        let end = Ok(Out { falls: None, edge: None });
        match inst.op {
            Op::Add | Op::Sub => self.arith(at, inst, state),
            Op::And => self.and_op(at, inst, state),
            Op::Orr => self.orr_op(at, inst, state),
            Op::MovImm if inst.sf && inst.rd < 29 => {
                state.set_x(inst.rd, RVal::Const(inst.imm as u64));
                go(state)
            }
            Op::Movk if inst.sf && inst.rd < 29 => {
                let next = match state.get_x(inst.rd) {
                    RVal::Const(prev) => {
                        let shift = u32::from(inst.amount);
                        let mask = !(0xffff_u64.wrapping_shl(shift));
                        RVal::Const((prev & mask) | ((inst.imm as u64 & 0xffff).wrapping_shl(shift)))
                    }
                    _ => RVal::Any,
                };
                state.set_x(inst.rd, next);
                go(state)
            }
            Op::Ldr | Op::Ldrs | Op::Str | Op::LdrV | Op::StrV => self.single_mem(at, inst, state),
            Op::Stp | Op::Ldp | Op::Ldpsw | Op::StpV | Op::LdpV => self.pair_mem(at, inst, state),
            Op::Ldar | Op::Stlr => self.guest_mem(at, inst, state),
            Op::Cas | Op::Casp | Op::Swp | Op::Ldadd | Op::Ldclr | Op::Ldeor | Op::Ldset | Op::Ldsmax | Op::Ldsmin
            | Op::Ldumax | Op::Ldumin => {
                if !self.host.lse {
                    return Self::refuse(at, Why::Instruction);
                }
                self.guest_mem(at, inst, state)
            }
            Op::SimdLoad | Op::SimdStore => self.guest_mem(at, inst, state),
            Op::Mrs if inst.rd < 29 || inst.rd == ZR => match inst.imm {
                SysReg::NZCV => {
                    if inst.rd < 29 {
                        state.set_x(inst.rd, RVal::Any);
                    }
                    go(state)
                }
                SysReg::FPCR if state.fpcr == Fpcr::Host => {
                    if inst.rd < 29 {
                        state.set_x(inst.rd, RVal::HostFpcr);
                    }
                    go(state)
                }
                _ => Self::refuse(at, Why::Instruction),
            },
            Op::Msr if inst.rd < 29 || inst.rd == ZR => match inst.imm {
                SysReg::NZCV => go(state),
                SysReg::FPCR => {
                    let v = if inst.rd == ZR { RVal::Const(0) } else { state.get_x(inst.rd) };
                    match v {
                        RVal::Const(GUEST_FPCR) => state.fpcr = Fpcr::Guest,
                        RVal::HostFpcr => state.fpcr = Fpcr::Host,
                        _ => return Self::refuse(at, Why::Instruction),
                    }
                    go(state)
                }
                _ => Self::refuse(at, Why::Instruction),
            },
            Op::B => Ok(Out { falls: None, edge: Some((self.target(at, inst.imm)?, state)) }),
            Op::Bcond => Ok(Out { falls: Some(state), edge: Some((self.target(at, inst.imm)?, state)) }),
            Op::Cbz | Op::Cbnz if inst.rd < 29 || inst.rd == ZR => {
                let mut taken = state;
                if inst.sf && inst.rd < 29 {
                    match state.get_x(inst.rd) {
                        RVal::MaybeFuncRef => {
                            if inst.op == Op::Cbz {
                                state.set_x(inst.rd, RVal::FuncRef);
                            } else {
                                taken.set_x(inst.rd, RVal::FuncRef);
                            }
                        }
                        RVal::MaybeFuncCode => {
                            if inst.op == Op::Cbz {
                                state.set_x(inst.rd, RVal::FuncCode);
                            } else {
                                taken.set_x(inst.rd, RVal::FuncCode);
                            }
                        }
                        _ => {}
                    }
                }
                Ok(Out { falls: Some(state), edge: Some((self.target(at, inst.imm)?, taken)) })
            }
            Op::Tbz | Op::Tbnz if inst.rd < 29 || inst.rd == ZR => {
                let mut taken = state;
                if inst.amount == 63 && inst.rd < 29 {
                    if let RVal::StackCheck(need) = state.get_x(inst.rd) {
                        if inst.op == Op::Tbz {
                            taken.stack_checked = taken.stack_checked.max(need);
                        } else {
                            state.stack_checked = state.stack_checked.max(need);
                        }
                    }
                }
                Ok(Out { falls: Some(state), edge: Some((self.target(at, inst.imm)?, taken)) })
            }
            Op::Ret => {
                if inst.rn != LR {
                    return Self::refuse(at, Why::Indirect);
                }
                self.check_epilogue(at, &state)?;
                end
            }
            Op::Br => {
                if inst.rn >= 29 || state.get_x(inst.rn) != RVal::FuncCode {
                    return Self::refuse(at, Why::Indirect);
                }
                self.check_epilogue(at, &state)?;
                if state.get_x(2) != RVal::FuncVmCtx
                    || state.get_x(3) != RVal::VmCtx
                    || state.get_x(4) != RVal::HartPtr
                {
                    return Self::refuse(at, Why::Register);
                }
                end
            }
            Op::Illegal => match self.traps.get(&at) {
                Some(Trap::Memory | Trap::Stack | Trap::Unreachable) => end,
                None => Self::refuse(at, Why::Instruction),
            },
            _ => self.plain(at, inst, state),
        }
    }

    fn check_epilogue(&self, at: u32, state: &RegionState) -> Result<(), Refused> {
        if state.sp != SpState::Entry {
            return Self::refuse(at, Why::Stack);
        }
        if state.fpcr != Fpcr::Host {
            return Self::refuse(at, Why::Instruction);
        }
        for r in 19..=28_u8 {
            if state.get_x(r) != RVal::EntryReg(r) {
                return Self::refuse(at, Why::Register);
            }
        }
        for i in 0..8_u8 {
            if state.d_saved.get(usize::from(i)).copied() != Some(DVal::EntryD(i.saturating_add(8))) {
                return Self::refuse(at, Why::Register);
            }
        }
        if state.get_x(29) != RVal::EntryReg(29) || state.get_x(30) != RVal::EntryReg(30) {
            return Self::refuse(at, Why::Register);
        }
        Ok(())
    }
}

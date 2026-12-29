//! Independent verifier for the entry thunks, helper thunks, and tail stubs
//! (`docs/arch.md` §8.17).
//!
//! Shares only the decoder with the emitter (`architecture_guards_native.rs`). Walks every
//! reachable path of a thunk blob with abstract pointer provenance, stack-limit and
//! guest-SP checks, frame-slot invariants, `FPCR` mode, callee-saved register preservation,
//! and host stack balance, and refuses any blob that could violate host safety or the
//! native code's entry/return invariants.

use std::collections::{BTreeSet, HashMap, HashSet};

use wasmos_aarch64::decode::sysreg::SysReg;
use wasmos_aarch64::decode::{decode_word, xbit, Inst, Mode, Op, LR, SP, ZR};

use super::thunks_state::{DVal, Fpcr, SpState, ThunkKind, ThunkState, ThunkVm, Val};
use super::{Owned, Refused, Why};
use crate::lower::Layout;
use crate::native::buffer::{Blob, Trap};
use crate::native::{slot, Callee, Helper, Host};

/// `FPCR.DN` (default NaNs, matching `wasmos_aarch64::fp`).
const GUEST_FPCR: u64 = 1 << 25;
/// Engine ABI registers (`VMContext`, caller `VMContext`, first argument).
const ABI_VMCTX: u8 = 2;
const ABI_CALLER: u8 = 3;
const ABI_ARG: u8 = 4;

/// Verifies a single-instruction tail stub (`enter_compiled`, `resume_stub`).
///
/// # Errors
///
/// Returns the word and reason if `blob` is not a single unconditional tail call to `expected`.
pub fn verify_tail_stub(blob: &Blob, expected: Callee) -> Result<(), Refused> {
    if blob.code != 1 || blob.words.len() != 1 {
        return Err(Refused { at: 0, why: Why::Branch });
    }
    if !blob.traps.is_empty() {
        return Err(Refused { at: 0, why: Why::TrapSite });
    }
    if blob.calls.as_slice() != [(0, expected)] {
        return Err(Refused { at: 0, why: Why::Branch });
    }
    let Some(&word) = blob.words.first() else {
        return Err(Refused { at: 0, why: Why::Instruction });
    };
    if decode_word(word).op != Op::B {
        return Err(Refused { at: 0, why: Why::Instruction });
    }
    Ok(())
}

/// Verifies an entry or helper thunk `blob` independently of the emitter.
///
/// # Errors
///
/// Returns the first word whose instruction or invariant check is refused.
pub fn verify_thunk(blob: &Blob, kind: ThunkKind, owned: Owned, vm: &ThunkVm<'_>, host: Host) -> Result<(), Refused> {
    if blob.words.is_empty() || usize::try_from(blob.code).ok() != Some(blob.words.len()) {
        return Err(Refused { at: 0, why: Why::Branch });
    }
    if !(32..=47).contains(&host.address_bits) {
        return Err(Refused { at: 0, why: Why::Stack });
    }
    let first_global = *vm.globals.get(Layout::FIRST_DEFINED_GLOBAL as usize).ok_or(Refused { at: 0, why: Why::Frame })?;
    let sp_global = vm
        .globals
        .get(Layout::x_global(SP) as usize)
        .and_then(|&off| off.checked_sub(first_global))
        .ok_or(Refused { at: 0, why: Why::Frame })?;
    let base_global = match (owned.base, vm.base_reg) {
        (Some(_), Some(reg)) if reg < 31 => Some(
            vm.globals
                .get(Layout::x_global(reg) as usize)
                .and_then(|&off| off.checked_sub(first_global))
                .ok_or(Refused { at: 0, why: Why::Frame })?,
        ),
        (None, None) => None,
        _ => return Err(Refused { at: 0, why: Why::Register }),
    };
    let mut globals_8 = HashSet::new();
    let mut globals_16 = HashSet::new();
    for reg in (0..31_u8).chain([SP]) {
        let delta = vm
            .globals
            .get(Layout::x_global(reg) as usize)
            .and_then(|&off| off.checked_sub(first_global))
            .ok_or(Refused { at: 0, why: Why::Frame })?;
        globals_8.insert(delta);
    }
    for idx in [Layout::NZCV, Layout::FPCR, Layout::FPSR, Layout::TPIDR] {
        let delta = vm
            .globals
            .get(idx as usize)
            .and_then(|&off| off.checked_sub(first_global))
            .ok_or(Refused { at: 0, why: Why::Frame })?;
        globals_8.insert(delta);
    }
    for reg in 0..32_u8 {
        let delta = vm
            .globals
            .get(Layout::v_global(reg) as usize)
            .and_then(|&off| off.checked_sub(first_global))
            .ok_or(Refused { at: 0, why: Why::Frame })?;
        globals_16.insert(delta);
    }
    let mut traps = HashMap::new();
    for &(byte_off, trap) in &blob.traps {
        if byte_off % 4 != 0 || byte_off / 4 >= blob.code {
            return Err(Refused { at: byte_off / 4, why: Why::TrapSite });
        }
        traps.insert(byte_off / 4, trap);
    }
    let mut calls = HashMap::new();
    for &(byte_off, callee) in &blob.calls {
        if byte_off % 4 != 0 || byte_off / 4 >= blob.code {
            return Err(Refused { at: byte_off / 4, why: Why::Branch });
        }
        calls.insert(byte_off / 4, callee);
    }
    let checker = ThunkChecker {
        words: &blob.words,
        code: blob.code,
        kind,
        owned,
        vm,
        host,
        first_global,
        sp_global,
        base_global,
        globals_8,
        globals_16,
        traps,
        calls,
    };
    checker.run()
}

pub(super) struct ThunkChecker<'a> {
    pub words: &'a [u32],
    pub code: u32,
    pub kind: ThunkKind,
    pub owned: Owned,
    pub vm: &'a ThunkVm<'a>,
    pub host: Host,
    pub first_global: u32,
    pub sp_global: u32,
    pub base_global: Option<u32>,
    pub globals_8: HashSet<u32>,
    pub globals_16: HashSet<u32>,
    pub traps: HashMap<u32, Trap>,
    pub calls: HashMap<u32, Callee>,
}

pub(super) struct Out {
    pub falls: Option<ThunkState>,
    pub edge: Option<(u32, ThunkState)>,
}

impl ThunkChecker<'_> {
    pub(super) fn refuse<T>(at: u32, why: Why) -> Result<T, Refused> {
        Err(Refused { at, why })
    }

    fn target(&self, at: u32, imm: i64) -> Result<u32, Refused> {
        let refused = Refused { at, why: Why::Branch };
        let to = i64::from(at).checked_add(imm / 4).ok_or(refused)?;
        u32::try_from(to).ok().filter(|&to| to < self.code && imm % 4 == 0).ok_or(refused)
    }

    fn run(&self) -> Result<(), Refused> {
        let mut states: Vec<Option<ThunkState>> = vec![None; self.code as usize];
        let mut pending: BTreeSet<u32> = BTreeSet::new();
        let init = ThunkState::initial(
            self.kind,
            self.owned.mem,
            self.owned.stack,
            self.owned.base,
            self.vm.code_directory.is_some(),
        );
        if let Some(first) = states.first_mut() {
            *first = Some(init);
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

    fn merge(&self, states: &mut [Option<ThunkState>], from: u32, to: u32, incoming: ThunkState) -> Result<bool, Refused> {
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

    fn step(&self, at: u32, inst: &Inst, mut state: ThunkState) -> Result<Out, Refused> {
        // Platform register x18 is never read or written.
        let (uses, defs) = inst.uses_defs();
        if (uses | defs) & xbit(18) != 0 {
            return Self::refuse(at, Why::Register);
        }
        if let Some(&callee) = self.calls.get(&at) {
            return self.reloc_call(at, inst, callee, state);
        }
        let go = |s: ThunkState| Ok(Out { falls: Some(s), edge: None });
        let end = Ok(Out { falls: None, edge: None });
        match inst.op {
            Op::MovImm if inst.sf && inst.rd < 31 => {
                state.set_x(inst.rd, Val::Const(inst.imm as u64));
                go(state)
            }
            Op::Movk if inst.sf && inst.rd < 31 => {
                let next = match state.get_x(inst.rd) {
                    Val::Const(prev) => {
                        let shift = u32::from(inst.amount);
                        let mask = !(0xffff_u64.wrapping_shl(shift));
                        Val::Const((prev & mask) | ((inst.imm as u64 & 0xffff).wrapping_shl(shift)))
                    }
                    _ => Val::Any,
                };
                state.set_x(inst.rd, next);
                go(state)
            }
            Op::Orr if inst.sf && inst.mode == Mode::Shifted && inst.rn == ZR && inst.shift == 0 && inst.amount == 0 && inst.rd < 31 => {
                let src = if inst.rm == ZR { Val::Const(0) } else { state.get_x(inst.rm) };
                state.set_x(inst.rd, src);
                go(state)
            }
            Op::Adr if inst.rd < 31 => {
                let to = self.target(at, inst.imm)?;
                state.set_x(inst.rd, Val::CodeAddr(to));
                go(state)
            }
            Op::Add | Op::Sub => self.arith(at, inst, state),
            Op::Ubfm if inst.sf && inst.rd < 31 && inst.rn < 31 && inst.flags == 63 => {
                let val = if u32::from(inst.amount) == self.host.address_bits {
                    match state.get_x(inst.rn) {
                        Val::GuestSpLowered => Val::GuestSpTest,
                        Val::GuestBase => Val::GuestBaseTest,
                        _ => Val::Any,
                    }
                } else {
                    Val::Any
                };
                state.set_x(inst.rd, val);
                go(state)
            }
            Op::And if inst.sf && inst.mode == Mode::Imm && inst.rd < 31 && inst.rn < 31 => {
                let val = if inst.imm as u64 == self.host.space() {
                    match state.get_x(inst.rn) {
                        Val::GuestSpLowered if state.guest_sp_checked => Val::GuestSpCut,
                        Val::GuestBase if state.guest_base_checked => Val::GuestBaseCut,
                        _ => Val::Any,
                    }
                } else {
                    Val::Any
                };
                state.set_x(inst.rd, val);
                go(state)
            }
            Op::Lsrv if inst.sf && inst.rd < 31 && inst.rn < 31 && inst.rm < 31 => {
                state.set_x(inst.rd, Val::Any);
                go(state)
            }
            Op::Ldr => self.load(at, inst, state),
            Op::Str => self.store(at, inst, state),
            Op::LdrV => self.load_v(at, inst, state),
            Op::StrV => self.store_v(at, inst, state),
            Op::Stp => self.stp(at, inst, state),
            Op::Ldp => self.ldp(at, inst, state),
            Op::StpV => self.stp_d(at, inst, state),
            Op::LdpV => self.ldp_d(at, inst, state),
            Op::Mrs if inst.rd < 31 => match inst.imm {
                SysReg::NZCV => {
                    state.set_x(inst.rd, Val::Any);
                    go(state)
                }
                SysReg::FPCR if state.fpcr == Fpcr::Host => {
                    state.set_x(inst.rd, Val::HostFpcr);
                    go(state)
                }
                _ => Self::refuse(at, Why::Instruction),
            },
            Op::Msr if inst.rd < 31 => match inst.imm {
                SysReg::NZCV => go(state),
                SysReg::FPCR => {
                    match state.get_x(inst.rd) {
                        Val::Const(GUEST_FPCR) => state.fpcr = Fpcr::Guest,
                        Val::HostFpcr => state.fpcr = Fpcr::Host,
                        _ => return Self::refuse(at, Why::Instruction),
                    }
                    go(state)
                }
                _ => Self::refuse(at, Why::Instruction),
            },
            Op::B => Ok(Out { falls: None, edge: Some((self.target(at, inst.imm)?, state)) }),
            Op::Cbz | Op::Cbnz if inst.sf && inst.rd < 31 => {
                let mut taken = state;
                let tested = state.get_x(inst.rd);
                let zero = if inst.op == Op::Cbz { &mut taken } else { &mut state };
                match tested {
                    Val::GuestSpTest => zero.guest_sp_checked = true,
                    Val::GuestBaseTest => zero.guest_base_checked = true,
                    _ => {}
                }
                Ok(Out { falls: Some(state), edge: Some((self.target(at, inst.imm)?, taken)) })
            }
            Op::Tbz | Op::Tbnz if inst.rd < 31 => {
                let mut taken = state;
                if inst.amount == 63 {
                    match state.get_x(inst.rd) {
                        Val::HeadroomTest(h) => {
                            if inst.op == Op::Tbz {
                                taken.headroom_checked = Some(h);
                            } else {
                                state.headroom_checked = Some(h);
                            }
                        }
                        Val::ReserveTest { reserve, .. } => {
                            if inst.op == Op::Tbz {
                                taken.promote_reserve(reserve);
                            } else {
                                state.promote_reserve(reserve);
                            }
                        }
                        _ => {}
                    }
                }
                Ok(Out { falls: Some(state), edge: Some((self.target(at, inst.imm)?, taken)) })
            }
            Op::Ret => {
                if inst.rn != LR {
                    return Self::refuse(at, Why::Indirect);
                }
                self.check_ret(at, &state)?;
                end
            }
            Op::Illegal => match self.traps.get(&at) {
                Some(Trap::Stack | Trap::Unreachable) => end,
                _ => Self::refuse(at, Why::Instruction),
            },
            _ => Self::refuse(at, Why::Instruction),
        }
    }

    fn check_callee_saved_untouched(&self, at: u32, state: &ThunkState) -> Result<(), Refused> {
        for r in 19..=28_u8 {
            if state.get_x(r) != Val::EntryReg(r) {
                return Self::refuse(at, Why::Register);
            }
        }
        for i in 0..8_u8 {
            if state.d_saved.get(usize::from(i)).copied() != Some(DVal::EntryD(i.saturating_add(8))) {
                return Self::refuse(at, Why::Register);
            }
        }
        if state.get_x(29) != Val::EntryReg(29) || state.get_x(30) != Val::EntryReg(30) {
            return Self::refuse(at, Why::Register);
        }
        Ok(())
    }

    fn reloc_call(&self, at: u32, inst: &Inst, callee: Callee, state: ThunkState) -> Result<Out, Refused> {
        match (self.kind, inst.op, callee) {
            // Entry thunk prelude: guest SP out of range -> tail-call compiled Fallback untouched.
            (ThunkKind::Enter | ThunkKind::Run, Op::B, Callee::Compiled(Helper::Fallback)) => {
                if state.sp != SpState::Entry || state.fpcr != Fpcr::Host {
                    return Self::refuse(at, Why::Stack);
                }
                self.check_callee_saved_untouched(at, &state)?;
                if state.get_x(ABI_VMCTX) != Val::VmCtx
                    || state.get_x(ABI_CALLER) != Val::EntryReg(ABI_CALLER)
                    || state.get_x(ABI_ARG) != Val::EntryReg(ABI_ARG)
                {
                    return Self::refuse(at, Why::Register);
                }
                Ok(Out { falls: None, edge: None })
            }
            // Entry thunk main call into native code.
            (ThunkKind::Enter | ThunkKind::Run, Op::Bl, Callee::Code) => {
                if state.sp != SpState::Framed || state.get_x(29) != Val::FramePtr {
                    return Self::refuse(at, Why::Stack);
                }
                if state.fpcr != Fpcr::Guest {
                    return Self::refuse(at, Why::Instruction);
                }
                if state.get_x(self.owned.mem) != Val::MemBase
                    || state.get_x(self.owned.stack) != Val::ValidStack
                    || self.owned.base.is_some_and(|b| state.get_x(b) != Val::ValidBase)
                {
                    return Self::refuse(at, Why::Stack);
                }
                if state.get_slot(slot::VMCTX) != Val::VmCtx
                    || state.get_slot(slot::EPOCH) != Val::EpochPtr
                    || state.get_slot(slot::DEADLINE) != Val::Deadline
                    || state.get_slot(slot::LIMIT) != Val::CheckedLimit
                    || state.get_slot(slot::MEM) != Val::MemBase
                    || state.get_slot(slot::HOST_FPCR) != Val::HostFpcr
                    || state.get_slot(slot::RETURN) != Val::CodeAddr(at.saturating_add(1))
                {
                    return Self::refuse(at, Why::Frame);
                }
                let Val::CodeAddr(bail_at) = state.get_slot(slot::BAIL) else {
                    return Self::refuse(at, Why::Frame);
                };
                if self.vm.code_directory.is_some()
                    && (state.get_slot(slot::CODE_DIRECTORY) != Val::CodeDirBase
                        || state.get_slot(slot::CODE_DIRECTORY_LAST) != Val::CodeDirLast)
                {
                    return Self::refuse(at, Why::Frame);
                }
                let after = state.after_code_call(self.owned.mem, self.owned.stack, self.owned.base);
                let mut bail_state = after;
                bail_state.set_x(self.owned.stack, Val::Any);
                if let Some(base) = self.owned.base {
                    bail_state.set_x(base, Val::Any);
                }
                Ok(Out { falls: Some(after), edge: Some((bail_at, bail_state)) })
            }
            // Helper thunk calling its compiled Cranelift helper. `Helper::Syscall` runs
            // pure integer kernel/signal-frame code and preserves `Fpcr::Guest` across the
            // call (fiber suspension/exit restores host `FPCR` in `FiberResumeState`).
            (ThunkKind::Helper(expected), Op::Bl, Callee::Compiled(actual)) if actual == expected => {
                if state.sp != SpState::HelperRecord || state.get_x(29) != Val::FramePtr {
                    return Self::refuse(at, Why::Record);
                }
                let want_fpcr = if expected == Helper::Syscall { Fpcr::Guest } else { Fpcr::Host };
                if state.fpcr != want_fpcr {
                    return Self::refuse(at, Why::Instruction);
                }
                if state.get_x(ABI_VMCTX) != Val::VmCtx || state.get_x(ABI_CALLER) != Val::VmCtx {
                    return Self::refuse(at, Why::Register);
                }
                Ok(Out { falls: Some(state.after_helper_call(self.owned.base.is_some(), want_fpcr)), edge: None })
            }
            // Syscall helper fast path calling the compiled fast `clock_gettime` wrapper.
            (ThunkKind::Helper(Helper::Syscall), Op::Bl, Callee::ClockGettime) => {
                if state.sp != SpState::HelperFast || state.get_x(29) != Val::FramePtr {
                    return Self::refuse(at, Why::Record);
                }
                if state.fpcr != Fpcr::Guest {
                    return Self::refuse(at, Why::Instruction);
                }
                if state.get_x(ABI_VMCTX) != Val::VmCtx || state.get_x(ABI_CALLER) != Val::VmCtx {
                    return Self::refuse(at, Why::Register);
                }
                Ok(Out { falls: Some(state.after_clock_call()), edge: None })
            }
            _ => Self::refuse(at, Why::Branch),
        }
    }

    fn check_ret(&self, at: u32, state: &ThunkState) -> Result<(), Refused> {
        if !state.called {
            return Self::refuse(at, Why::Branch);
        }
        match self.kind {
            ThunkKind::Enter | ThunkKind::Run => {
                if state.sp != SpState::Entry {
                    return Self::refuse(at, Why::Stack);
                }
                if state.fpcr != Fpcr::Host {
                    return Self::refuse(at, Why::Instruction);
                }
                self.check_callee_saved_untouched(at, state)
            }
            ThunkKind::Helper(_) => {
                if state.sp == SpState::Framed {
                    if state.get_x(29) != Val::FramePtr || state.get_x(30) != Val::BailAddr {
                        return Self::refuse(at, Why::Record);
                    }
                    if state.fpcr != Fpcr::Guest {
                        return Self::refuse(at, Why::Instruction);
                    }
                    return Ok(());
                }
                if state.sp != SpState::HelperEntry || state.get_x(29) != Val::FramePtr || state.get_x(30) != Val::EntryReg(30) {
                    return Self::refuse(at, Why::Record);
                }
                if state.fpcr != Fpcr::Guest {
                    return Self::refuse(at, Why::Instruction);
                }
                if state.get_x(self.owned.mem) != Val::MemBase
                    || state.get_x(self.owned.stack) != Val::ValidStack
                    || self.owned.base.is_some_and(|b| state.get_x(b) != Val::ValidBase)
                {
                    return Self::refuse(at, Why::Stack);
                }
                if state.get_slot(slot::DEADLINE) != Val::Deadline {
                    return Self::refuse(at, Why::Frame);
                }
                if self.vm.code_directory.is_some()
                    && (state.get_slot(slot::CODE_DIRECTORY) != Val::CodeDirBase
                        || state.get_slot(slot::CODE_DIRECTORY_LAST) != Val::CodeDirLast)
                {
                    return Self::refuse(at, Why::Frame);
                }
                Ok(())
            }
        }
    }
}

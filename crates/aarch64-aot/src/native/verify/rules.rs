//! What each instruction may be.
//!
//! An instruction is first tried as one of the forms the code's own sequences are made of
//! (`sequence`, `host_form`): those are the only ones that name a register of the host's.
//! Anything else is an instruction of the guest's, on registers that are the guest's or
//! the code's two to compute in (`plain`).

use wasmos_aarch64::decode::{xbit, Inst, Mode, Op, RegSet, LR, SP, ZR};

use super::state::{First, Record, Second, State};
use super::{Owned, Refused, Step, TableKind, Verifier, Why, TARGET};
use crate::native::buffer::Trap;
use crate::native::{slot, NULL_PAGE};

/// The most the stack pointer is from an address of the process: the largest constant an
/// instruction adds.
const DRIFT: u32 = 4095;
/// `NZCV`, as `mrs` and `msr` name it.
const NZCV: i64 = 0x5a10;

/// Whether execution goes on behind an instruction, and where it branches to with what.
type Flow = (bool, Option<(u32, State)>);

impl Verifier<'_> {
    pub(super) fn refuse<T>(at: u32, why: Why) -> Result<T, Refused> {
        Err(Refused { at, why })
    }

    /// Registers no instruction of the guest's names.
    fn hosts(&self) -> RegSet {
        xbit(self.owned.mem) | xbit(self.owned.stack) | xbit(18) | xbit(29) | xbit(LR) | xbit(SP)
    }

    /// The instruction `ahead` words on, if it is part of the same sequence: nothing
    /// branches to it, and it is no call.
    pub(super) fn next(&self, at: u32, ahead: u32) -> Option<Inst> {
        let at = at.checked_add(ahead)?;
        (!self.marked(at, TARGET) && !self.calls.contains(&at)).then(|| self.inst(at)).flatten()
    }

    pub(super) fn step(&self, at: u32, state: State) -> Result<Step, Refused> {
        let Some(inst) = self.inst(at) else { return Self::refuse(at, Why::Instruction) };
        if self.calls.contains(&at) {
            return self.call(at, &inst, state);
        }
        if let Some(&stub) = self.safepoints.get(&at) {
            let ok = inst.op == Op::Ldr
                && inst.size == 3
                && inst.mode == Mode::Imm
                && inst.rd == ZR
                && inst.rn == self.owned.mem
                && inst.imm == -256;
            if !ok {
                return Self::refuse(at, Why::Access);
            }
            if state.drift != 0 {
                return Self::refuse(at, Why::Stack);
            }
            return Ok(Step { words: 1, falls: Some(state), edge: Some((stub, state)) });
        }
        if let Some(step) = self.sequence(at, &inst, state)? {
            return Ok(step);
        }
        if let Some(step) = self.far_sequence(at, &inst, state)? {
            return Ok(step);
        }
        let mut next = state;
        let flow = match self.host_form(at, &inst, &mut next)? {
            Some(flow) => flow,
            None => self.plain(at, &inst, &mut next)?,
        };
        Ok(Step { words: 1, falls: flow.0.then_some(next), edge: flow.1 })
    }

    /// A call of, or a jump to, another function of the module: one of the thunks, which
    /// take the stack pointer as it is and test it when they come back (`thunk`).
    fn call(&self, at: u32, inst: &Inst, state: State) -> Result<Step, Refused> {
        match inst.op {
            Op::Bl => {
                if state.record != Record::Framed {
                    return Self::refuse(at, Why::Record);
                }
                Ok(Step { words: 1, falls: Some(State::for_record(Record::Framed)), edge: None })
            }
            Op::B => {
                if state.record != Record::Unframed {
                    return Self::refuse(at, Why::Record);
                }
                Ok(Step { words: 1, falls: None, edge: None })
            }
            _ => Self::refuse(at, Why::Branch),
        }
    }

    /// `rd = rn op #imm`, 64 bits.
    pub(super) fn imm(inst: &Inst, op: Op, rd: u8, rn: u8, imm: u64) -> bool {
        inst.op == op && inst.sf && inst.mode == Mode::Imm && inst.rd == rd && inst.rn == rn && inst.imm as u64 == imm
    }

    /// `rd = rn op rm`, 64 bits, nothing shifted.
    fn reg(inst: &Inst, op: Op, rd: u8, rn: u8, rm: u8) -> bool {
        let unshifted = inst.mode == Mode::Shifted && inst.shift == 0 && inst.amount == 0;
        inst.op == op && inst.sf && unshifted && inst.rd == rd && inst.rn == rn && inst.rm == rm
    }

    /// `rt = [rn + #imm]`, 64 bits.
    pub(super) fn load(inst: &Inst, rt: u8, rn: u8, imm: i64) -> bool {
        inst.op == Op::Ldr && inst.size == 3 && inst.mode == Mode::Imm && inst.rd == rt && inst.rn == rn && inst.imm == imm
    }

    /// Matches a base-relative table lookup sequence at `at`:
    /// `and t0, rn, #mask; (adr | adrp [+ add]) t1, table; ldrsw t0, [t1, t0]`.
    /// Returns `(words, table_start_word, entry_count)` when the table stays 4-byte aligned
    /// inside `words[code..]`.
    pub(super) fn match_table_lookup(&self, at: u32) -> Option<(u32, u32, u32)> {
        let Owned { t0, t1, .. } = self.owned;
        let inst = self.inst(at)?;
        if !(inst.op == Op::And
            && inst.sf
            && inst.mode == Mode::Imm
            && inst.rd == t0
            && xbit(inst.rn) & self.hosts() == 0)
        {
            return None;
        }
        let mask = inst.imm as u64;
        let count = (mask >> 2).wrapping_add(1);
        if !(mask >= 4 && mask & 3 == 0 && count.is_power_of_two()) {
            return None;
        }
        let addr_inst = self.next(at, 1)?;
        let pc1 = u64::from(at.saturating_add(1)) << 2;
        let (table, load_idx) = if addr_inst.op == Op::Adr && addr_inst.rd == t1 {
            (pc1.wrapping_add(addr_inst.imm as u64), 2_u32)
        } else if addr_inst.op == Op::Adrp && addr_inst.rd == t1 {
            let page_base = (pc1 & !0xfff).wrapping_add(addr_inst.imm as u64);
            if let Some(low) = self.next(at, 2).filter(|l| Self::imm(l, Op::Add, t1, t1, l.imm as u64)) {
                (page_base.wrapping_add(low.imm as u64), 3_u32)
            } else {
                (page_base, 2_u32)
            }
        } else {
            return None;
        };
        let table_start = u64::from(self.code) << 2;
        let table_end = (self.words.len() as u64) << 2;
        let in_tables = table & 3 == 0
            && table >= table_start
            && table.checked_add(mask).and_then(|end| end.checked_add(4)).is_some_and(|end| end <= table_end);
        let load = self.next(at, load_idx)?;
        let is_ldrsw_idx = load.op == Op::Ldrs
            && (load.size, load.mode, load.rd, load.rn, load.rm, load.shift, load.amount, load.sf)
                == (2, Mode::Extended, t0, t1, t0, 3, 0, true);
        (in_tables && is_ldrsw_idx).then_some((load_idx.saturating_add(1), (table >> 2) as u32, count as u32))
    }

    /// The sequences of more than one instruction, which are read as one.
    fn sequence(&self, at: u32, inst: &Inst, state: State) -> Result<Option<Step>, Refused> {
        let Owned { mem, stack, t0, t1 } = self.owned;
        let space = self.host.space();
        let done = |words: u32, state: State| Ok(Some(Step { words, falls: Some(state), edge: None }));
        let next = |ahead: u32| self.next(at, ahead);
        // An entry of one of the verified base-relative tables in `words[code..]`.
        if let Some((words, start, count)) = self.match_table_lookup(at) {
            if let Some(&kind) = self.tables.get(&(start, count)) {
                let first = match kind {
                    TableKind::UnframedOnly => First::EntryUnframed,
                    TableKind::FramedOnly => First::EntryFramed,
                    TableKind::Mixed => First::Entry,
                };
                return done(words, State { first, second: Second::Slot, ..state });
            }
        }
        // The stack pointer as a number, and the test that it is an address of the process.
        if (inst.rd == t0 || inst.rd == t1) && Self::reg(inst, Op::Sub, inst.rd, stack, mem) {
            let lowered = next(1).is_some_and(|sub| Self::imm(&sub, Op::Sub, t1, t1, NULL_PAGE));
            let shifted = next(2).is_some_and(|lsr| {
                let all = (lsr.op, lsr.sf, lsr.rd, lsr.rn) == (Op::Ubfm, true, t1, t1);
                all && u32::from(lsr.amount) == self.host.address_bits && lsr.flags == 63
            });
            let mut after = state;
            if inst.rd == t1 && lowered && shifted {
                after.second = Second::StackTest;
                return done(3, after);
            }
            if inst.rd == t0 {
                after.first = First::Anything;
            } else {
                after.second = Second::Anything;
            }
            return done(1, after);
        }
        // The stack pointer written: less the null page, cut, plus the memory and the page.
        if inst.rd == stack && inst.op == Op::Sub && inst.rn != stack {
            let from = Self::imm(inst, Op::Sub, stack, inst.rn, NULL_PAGE) && xbit(inst.rn) & self.hosts() == 0;
            let cut = next(1).is_some_and(|and| Self::imm(&and, Op::And, stack, stack, space));
            let based = next(2).is_some_and(|add| Self::reg(&add, Op::Add, stack, mem, stack));
            let raised = next(3).is_some_and(|add| Self::imm(&add, Op::Add, stack, stack, NULL_PAGE));
            return if from && cut && based && raised { done(4, State { drift: 0, ..state }) } else { Self::refuse(at, Why::Stack) };
        }
        // Back to the function that entered the code, with the host stack as that left it and
        // the place it left in its slot, which nothing else reads or writes: every record on
        // the stack is dropped. `RETURN` may re-enter native code (`thunk::go_on`), so it
        // requires the stack pointer to be settled; `BAIL` always leaves own code.
        if Self::imm(inst, Op::Sub, SP, 29, u64::from(slot::FRAME)) {
            let back = next(1).is_some_and(|load| Self::load(&load, LR, 29, i64::from(slot::offset(slot::RETURN))));
            let bail = next(1).is_some_and(|load| Self::load(&load, LR, 29, i64::from(slot::offset(slot::BAIL))));
            let ret = next(2).is_some_and(|ret| ret.op == Op::Ret && ret.rn == LR);
            return if ret && ((back && state.drift == 0) || bail) {
                Ok(Some(Step { words: 3, falls: None, edge: None }))
            } else {
                Self::refuse(at, Why::Stack)
            };
        }
        Ok(None)
    }

    /// The single instructions that name a register of the host's, and the branches.
    fn host_form(&self, at: u32, inst: &Inst, state: &mut State) -> Result<Option<Flow>, Refused> {
        let Owned { mem, stack, t0, t1 } = self.owned;
        let (uses, defs) = inst.uses_defs();
        let goes_on = Ok(Some((true, None)));
        let ends = Ok(Some((false, None)));
        let settled = |state: &State| if state.drift == 0 { Ok(()) } else { Self::refuse(at, Why::Stack) };
        match inst.op {
            // Turning a cut guest offset in `t0` into a host address of the memory.
            Op::Add if state.first == First::Offset && Self::reg(inst, Op::Add, t0, mem, t0) => {
                state.first = First::Memory;
                goes_on
            }
            // One-word OOB trap stub: reads the unmapped null page at `[mem + 0]` and always traps.
            Op::Ldr if Self::load(inst, ZR, mem, 0) => {
                if self.traps.get(&at) != Some(&Trap::Memory) {
                    return Self::refuse(at, Why::TrapSite);
                }
                ends
            }
            // The stack pointer moved by a constant.
            Op::Add | Op::Sub if inst.rd == stack => {
                let small = inst.sf && inst.mode == Mode::Imm && inst.rn == stack && (0..=i64::from(DRIFT)).contains(&inst.imm);
                state.drift = state.drift.saturating_add(inst.imm as u32);
                if small && state.drift <= DRIFT { goes_on } else { Self::refuse(at, Why::Stack) }
            }
            // A slot of the frame.
            Op::Ldr | Op::Str if inst.rn == 29 => {
                let index = inst.imm.checked_neg().filter(|offset| offset % 8 == 0).map_or(0, |offset| (offset / 8).saturating_sub(1));
                let whole = inst.size == 3 && inst.mode == Mode::Imm && inst.imm < 0;
                let slot = u8::try_from(index).ok().filter(|&slot| whole && slot < slot::COUNT);
                let guests = |slot: u8| matches!(slot, slot::TPIDR | slot::FPCR | slot::FPSR | slot::ARG | slot::ADDR) || slot >= slot::GUEST;
                let moved = xbit(inst.rd) & self.hosts() == 0;
                let allowed = match (inst.op, slot) {
                    (_, Some(slot)) if guests(slot) => moved,
                    // What the engine put there, to compare with.
                    (Op::Ldr, Some(slot::LIMIT)) => inst.rd == t1,
                    _ => false,
                };
                self.computed(inst, state);
                if allowed { goes_on } else { Self::refuse(at, Why::Frame) }
            }
            // The record on the host stack: put on, looked at, taken off.
            Op::Stp if inst.rn == SP => {
                let record = (inst.size, inst.mode, inst.imm, inst.rd) == (3, Mode::Pre, -16, LR);
                let beside = inst.ra == ZR || xbit(inst.ra) & self.hosts() == 0;
                if !record || !beside {
                    return Self::refuse(at, Why::Register);
                }
                if state.record != Record::Unframed {
                    return Self::refuse(at, Why::Record);
                }
                state.record = Record::Framed;
                goes_on
            }
            Op::Ldp if inst.rn == SP => {
                state.second = Second::Anything;
                let record = (inst.size, inst.mode, inst.imm, inst.rd, inst.ra) == (3, Mode::Post, 16, LR, t1);
                if !record {
                    return Self::refuse(at, Why::Register);
                }
                if state.record != Record::Framed {
                    return Self::refuse(at, Why::Record);
                }
                state.record = Record::Unframed;
                goes_on
            }
            Op::Ldr if inst.rn == SP => {
                state.second = Second::Anything;
                if !Self::load(inst, t1, SP, 8) {
                    return Self::refuse(at, Why::Register);
                }
                if state.record != Record::Framed {
                    return Self::refuse(at, Why::Record);
                }
                goes_on
            }
            // How far the host stack is from its limit.
            Op::Sub if inst.rn == SP => {
                state.second = Second::Anything;
                let room = inst.sf && inst.mode == Mode::Extended && (inst.rd, inst.rm, inst.shift, inst.amount) == (t1, t1, 3, 0);
                if !room {
                    return Self::refuse(at, Why::Register);
                }
                if state.record != Record::Framed {
                    return Self::refuse(at, Why::Record);
                }
                goes_on
            }
            Op::B => Ok(Some((false, Some((self.target(at, inst.imm)?, *state))))),
            // What is called finds the registers as they are here with no record of its
            // own, and returns with this activation's record intact and nothing else known.
            Op::Bl => {
                settled(state)?;
                if state.record != Record::Framed {
                    return Self::refuse(at, Why::Record);
                }
                let edge = (self.target(at, inst.imm)?, State { record: Record::Unframed, ..*state });
                *state = State::for_record(Record::Framed);
                Ok(Some((true, Some(edge))))
            }
            Op::Bcond | Op::Cbz | Op::Cbnz | Op::Tbz | Op::Tbnz => {
                if inst.op != Op::Bcond && xbit(inst.rd) & self.hosts() != 0 {
                    return Self::refuse(at, Why::Register);
                }
                let mut taken = *state;
                // The test of the stack pointer: zero is an address of the process.
                if state.second == Second::StackTest && inst.rd == t1 && matches!(inst.op, Op::Cbz | Op::Cbnz) {
                    if inst.op == Op::Cbz {
                        taken.drift = 0;
                    } else {
                        state.drift = 0;
                    }
                }
                // A nonzero table entry tested for bit 0: 1 needs a frame, 0 does not.
                if matches!(state.first, First::Entry | First::EntryUnframed | First::EntryFramed)
                    && inst.rd == t0
                    && inst.amount == 0
                    && matches!(inst.op, Op::Tbz | Op::Tbnz)
                {
                    if inst.op == Op::Tbz {
                        taken.first = First::EntryUnframed;
                        state.first = First::EntryFramed;
                    } else {
                        taken.first = First::EntryFramed;
                        state.first = First::EntryUnframed;
                    }
                }
                Ok(Some((true, Some((self.target(at, inst.imm)?, taken)))))
            }
            Op::Br => {
                settled(state)?;
                if inst.rn != t0 {
                    return Self::refuse(at, Why::Indirect);
                }
                match (state.first, state.record) {
                    (First::CodeUnframed, Record::Unframed) | (First::CodeFramed, Record::Framed) => ends,
                    (First::CodeUnframed | First::CodeFramed, _) => Self::refuse(at, Why::Record),
                    _ => Self::refuse(at, Why::Indirect),
                }
            }
            Op::Blr => {
                settled(state)?;
                if inst.rn != t0 || state.first != First::CodeUnframed {
                    return Self::refuse(at, Why::Indirect);
                }
                if state.record != Record::Framed {
                    return Self::refuse(at, Why::Record);
                }
                *state = State::for_record(Record::Framed);
                goes_on
            }
            Op::Ret => {
                settled(state)?;
                if inst.rn != LR {
                    return Self::refuse(at, Why::Indirect);
                }
                if state.record != Record::Unframed {
                    return Self::refuse(at, Why::Record);
                }
                ends
            }
            // A place where the code ends on purpose.
            Op::Illegal => match self.traps.get(&at) {
                Some(Trap::Stack | Trap::Unreachable) => ends,
                _ => Self::refuse(at, Why::Instruction),
            },
            _ if self.accesses(inst) => {
                let single = matches!(inst.op, Op::Ldr | Op::Ldrs | Op::Str | Op::LdrV | Op::StrV);
                let indexed = single
                    && inst.mode == Mode::Extended
                    && inst.rn == mem
                    && inst.rm == t0
                    && inst.shift == 3
                    && inst.amount == 0
                    && state.first == First::Offset;
                if indexed {
                    if defs & xbit(mem) != 0 || (uses | defs) & !xbit(mem) & self.hosts() != 0 {
                        return Self::refuse(at, Why::Register);
                    }
                    if self.traps.get(&at) != Some(&Trap::Memory) {
                        return Self::refuse(at, Why::TrapSite);
                    }
                    self.computed(inst, state);
                    return goes_on;
                }
                let base = xbit(inst.rn);
                let through =
                    (inst.rn == t0 && state.first == First::Memory && inst.imm >= 0) || inst.rn == stack;
                let others = (uses | defs) & !base & self.hosts() == 0;
                if !through || inst.mode != Mode::Imm || defs & base != 0 {
                    return Self::refuse(at, Why::Access);
                }
                if !others {
                    return Self::refuse(at, Why::Register);
                }
                if self.traps.get(&at) != Some(&Trap::Memory) {
                    return Self::refuse(at, Why::TrapSite);
                }
                self.computed(inst, state);
                goes_on
            }
            _ => Ok(None),
        }
    }

    fn accesses(&self, inst: &Inst) -> bool {
        use Op::*;
        let pairs = matches!(inst.op, Ldr | Ldrs | Str | Ldp | Ldpsw | Stp | LdrV | StrV | LdpV | StpV);
        let exclusive = matches!(inst.op, Ldxr | Stxr | Ldxp | Stxp);
        let lse = matches!(inst.op, Cas | Casp | Swp | Ldadd | Ldclr | Ldeor | Ldset)
            || matches!(inst.op, Ldsmax | Ldsmin | Ldumax | Ldumin);
        pairs || exclusive || (self.host.lse && lse) || matches!(inst.op, SimdLoad | SimdStore)
    }

    /// What is known of the code's two registers after `inst` wrote what it writes.
    fn computed(&self, inst: &Inst, state: &mut State) {
        let (_, defs) = inst.uses_defs();
        if defs & xbit(self.owned.t0) != 0 {
            state.first = First::Anything;
        }
        if defs & xbit(self.owned.t1) != 0 {
            state.second = Second::Anything;
        }
    }

    /// An instruction of the guest's: one that computes with registers, and with none of
    /// the host's.
    fn plain(&self, at: u32, inst: &Inst, state: &mut State) -> Result<Flow, Refused> {
        use Op::*;
        let Owned { t0, t1, .. } = self.owned;
        let (uses, defs) = inst.uses_defs();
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
            SimdV | SimdFromX | SimdToX | Clrex => true,
            // An address of this code, for the code's own use.
            Adr | Adrp => inst.rd == t0 || inst.rd == t1,
            // The flags are the guest's; every other system register is the host's.
            Mrs | Msr => inst.imm == NZCV,
            // Everything that reaches memory or branches was tried before this, and the
            // rest asks something of the host.
            Ldr | Ldrs | Str | Ldp | Ldpsw | Stp | LdrV | StrV | LdpV | StpV => false,
            Ldxr | Stxr | Ldxp | Stxp | Cas | Casp => false,
            Swp | Ldadd | Ldclr | Ldeor | Ldset | Ldsmax | Ldsmin | Ldumax | Ldumin => false,
            SimdLoad | SimdStore => false,
            B | Bl | Bcond | Cbz | Cbnz | Tbz | Tbnz | Br | Blr | Ret => false,
            Svc | Brk | Nop | DcZva | IcIvau | Illegal => false,
        };
        if !allowed {
            return Self::refuse(at, Why::Instruction);
        }
        if (uses | defs) & self.hosts() != 0 {
            return Self::refuse(at, Why::Register);
        }
        // From an entry of the table to the code it stands for, and past the flag in it.
        let code = match (state.first, state.second) {
            (First::EntryUnframed, Second::Slot) if Self::reg(inst, Add, t0, t1, t0) => Some(First::CodeUnframed),
            (First::EntryFramed, Second::Slot) if Self::reg(inst, Add, t0, t1, t0) => Some(First::CodeFlagged),
            (First::CodeFlagged, _) if Self::imm(inst, Sub, t0, t0, 1) => Some(First::CodeFramed),
            _ => None,
        };
        let cut = inst.op == And
            && inst.sf
            && inst.mode == Mode::Imm
            && inst.rd == t0
            && inst.imm as u64 & !self.host.space() == 0;
        self.computed(inst, state);
        if let Some(code) = code {
            state.first = code;
        } else if cut {
            state.first = First::Offset;
        }
        Ok((true, None))
    }
}

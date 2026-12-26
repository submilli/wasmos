//! The sequences by which code reaches what is not its own: a helper, through the stubs the
//! frame names, and the code of another module, through the code directory (`far`).
//!
//! What they jump to is no instruction of this code, so nothing here can show it is one of
//! anybody's: the stubs are the first words of the code of the module whose thunk made the
//! frame, and a slot of the directory holds the code of a module the process maps, which
//! was read here when it was built. What is shown is that the jump is to that and nothing
//! else: the address comes from the slot of the frame or of the directory, plus one of the
//! offsets of the header, and the slot read is inside the directory, also while the test
//! that says so is still being guessed.

use wasmos_aarch64::decode::{Inst, Mode, Op};

use super::state::{Record, State};
use super::{Owned, Refused, Step, Verifier, Why};
use crate::native::header;
use crate::native::{slot, FUNC_REF_CODE};

impl Verifier<'_> {
    /// `rt = [x29 + slot]`.
    fn slot_load(inst: &Inst, rt: u8, slot: u8) -> bool {
        Self::load(inst, rt, 29, i64::from(slot::offset(slot)))
    }

    /// The sequences that read the slots of the frame only they may read.
    pub(super) fn far_sequence(&self, at: u32, inst: &Inst, state: State) -> Result<Option<Step>, Refused> {
        let t1 = self.owned.t1;
        let next = |ahead: u32| self.next(at, ahead);
        // Where the helpers' stubs are, from the code's own first words: only where the
        // code is entered, in the frame its own thunk made (`entered`).
        let entry = self.inst(0).and_then(|first| self.target(0, first.imm).ok());
        if inst.op == Op::Adr && inst.rd == t1 && entry == Some(at) {
            let to = i64::from(at).saturating_mul(4).saturating_add(inst.imm);
            let stored = next(1).is_some_and(|store| store.op == Op::Str && Self::slot_store(&store, t1, slot::HELPERS));
            if to == i64::from(header::HELPERS) && stored {
                return Ok(Some(Step {
                    words: 2,
                    falls: Some(State { second: super::state::Second::Anything, ..state }),
                    edge: None,
                }));
            }
            return Ok(None);
        }
        // A helper: one of the stubs, called as a thunk is (`call`).
        if Self::slot_load(inst, t1, slot::HELPERS) {
            let stubs = u64::from(header::STUBS) * 4;
            let offset = next(1).filter(|add| add.op == Op::Add && add.sf && add.mode == Mode::Imm && add.rd == t1 && add.rn == t1);
            let offset = offset.map(|add| add.imm as u64).filter(|&imm| imm < stubs && imm % 4 == 0);
            let jump = next(2).filter(|jump| matches!(jump.op, Op::Br | Op::Blr) && jump.rn == t1);
            return match (offset, jump) {
                (Some(_), Some(jump)) => {
                    let expected = if jump.op == Op::Blr { Record::Framed } else { Record::Unframed };
                    if state.record != expected {
                        return Self::refuse(at, Why::Record);
                    }
                    let falls = (jump.op == Op::Blr).then(|| State::for_record(Record::Framed));
                    Ok(Some(Step { words: 3, falls, edge: None }))
                }
                _ => Self::refuse(at, Why::Frame),
            };
        }
        // Another module's code, at the address in `t0`.
        if Self::slot_load(inst, t1, slot::CODE_DIRECTORY_LAST) {
            return self.directory(at, state).map(Some);
        }
        Ok(None)
    }

    /// `rt` stored to `[x29 + slot]`.
    fn slot_store(inst: &Inst, rt: u8, slot: u8) -> bool {
        inst.size == 3 && inst.mode == Mode::Imm && inst.rd == rt && inst.rn == 29 && inst.imm == i64::from(slot::offset(slot))
    }

    /// The jump through the code directory (`Emit::far`), whose first word is at `at`.
    fn directory(&self, at: u32, state: State) -> Result<Step, Refused> {
        let Owned { t0, t1, .. } = self.owned;
        let refused = || Self::refuse(at, Why::Indirect);
        let words: Option<Vec<Inst>> = (1..13).map(|ahead| self.next(at, ahead)).collect();
        let Some(words) = words else { return refused() };
        let [sub, test, cut, index, table, slot, back, tag, null, code, entry, jump] = words.as_slice() else { return refused() };
        let shift = u8::try_from(crate::tables::DIRECTORY_SHIFT).unwrap_or(0);
        let shifted = |inst: &Inst, op: Op, rd: u8, rn: u8, rm: u8, kind: u8, amount: u8| {
            (inst.op, inst.sf, inst.mode, inst.rd, inst.rn, inst.rm, inst.shift, inst.amount) == (op, true, Mode::Shifted, rd, rn, rm, kind, amount)
        };
        let way = [header::JUMP, header::FRAMED_JUMP, header::CALL]
            .into_iter()
            .find(|&way| Self::imm(entry, Op::Add, t1, t1, u64::from(way)));
        let well_formed = shifted(sub, Op::Sub, t1, t1, t0, 1, shift)
            && (test.op, test.rd, test.amount) == (Op::Tbnz, t1, 63)
            // Past the end, the slot read is the first: `t1` is all ones there.
            && shifted(cut, Op::Bic, t1, t0, t1, 2, 63)
            && (index.op, index.sf, index.rd, index.rn, u32::from(index.amount), index.flags) == (Op::Ubfm, true, t1, t1, u32::from(shift), 63)
            && Self::slot_load(table, t0, slot::CODE_DIRECTORY)
            && (slot.op, slot.size, slot.mode, slot.rd, slot.rn, slot.rm, slot.amount) == (Op::Ldr, 3, Mode::Extended, t1, t0, t1, 3)
            && Self::slot_load(back, t0, slot::ARG)
            && Self::imm(tag, Op::And, t1, t1, !1)
            && (null.op, null.rd, null.sf) == (Op::Cbz, t1, true)
            && Self::load(code, t1, t1, i64::from(FUNC_REF_CODE))
            && jump.rn == t1;
        let Some(way) = way else { return refused() };
        let expected_op = if way == header::CALL { Op::Blr } else { Op::Br };
        if !well_formed || !state.settled() || jump.op != expected_op {
            return refused();
        }
        let expected_record = if way == header::JUMP { Record::Unframed } else { Record::Framed };
        if state.record != expected_record {
            return Self::refuse(at, Why::Record);
        }
        // Both tests go to the same place, with the address in `t0`.
        let missed = self.target(at.saturating_add(2), test.imm)?;
        if self.target(at.saturating_add(9), null.imm)? != missed {
            return refused();
        }
        let falls = (jump.op == Op::Blr).then(|| State::for_record(Record::Framed));
        Ok(Step { words: 13, falls, edge: Some((missed, State::for_record(state.record))) })
    }

    /// The code is entered at its first word by the thunk that made the frame, which is a
    /// branch to where the frame is told where the helpers' stubs are: whatever module's code
    /// then runs in the frame calls a helper through that slot, and there is nothing before
    /// it is set.
    pub(super) fn entered(&self) -> Result<(), Refused> {
        let refused = Refused { at: 0, why: Why::Header };
        let first = self.inst(0).filter(|b| b.op == Op::B && !self.calls.contains(&0)).ok_or(refused)?;
        let to = self.target(0, first.imm).map_err(|_| refused)?;
        let adr = self.inst(to).filter(|adr| adr.op == Op::Adr && adr.rd == self.owned.t1).ok_or(refused)?;
        let at = i64::from(to).saturating_mul(4).saturating_add(adr.imm);
        let store = self.next(to, 1).filter(|store| store.op == Op::Str && Self::slot_store(store, self.owned.t1, slot::HELPERS));
        if at == i64::from(header::HELPERS) && store.is_some() && !self.calls.contains(&to) {
            Ok(())
        } else {
            Err(refused)
        }
    }
}

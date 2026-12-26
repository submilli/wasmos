//! Reads the code that was built, and refuses it unless it keeps to the memory.
//!
//! The engine runs this code as it is: nothing in it is checked by the compiler that
//! checks every other function of a module. So before it is handed over it is read here,
//! instruction by instruction, by code that shares nothing with what wrote it but the
//! decoder. What is accepted:
//!
//! - **Registers.** The address of the memory, the frame pointer and the platform's
//!   register are never written. The host's stack pointer and link register appear only
//!   in the instructions that keep a function's record (`branch`), so the link register
//!   holds an address of this code at every instruction, and in the way back to the
//!   function that entered the code, which puts both where that function left them.
//! - **Memory.** An access goes through a register that the instructions before it, on
//!   every way to it, left an address of the memory in: the first of the code's own
//!   registers after it was cut to the address space and added to the memory's address,
//!   or the stack pointer, which is kept that way (`value`). Or it is a slot of the frame,
//!   the record on the host stack, the table, the engine's epoch. Each access to the
//!   memory is a trap site.
//! - **Branches.** A branch with a constant target stays in the code. One through a
//!   register takes an address that came out of the table on every way to it, and every
//!   entry of the table is an instruction of the code.
//! - **Instructions.** Only the ones listed here: none that asks the kernel, changes a
//!   system register other than the flags, or is not an instruction.
//!
//! - **Records.** Every path keeps its 16-byte record on the host stack balanced: code
//!   without a record keeps the caller's return address in `x30` (never clobbering it with
//!   a call and never popping), pushes at most one record to become framed, and returns
//!   only after popping its own record (or through the reset sequence that restores `sp`
//!   and `x30` from the entry thunk's frame). Every branch join, table entry, and
//!   cross-module entry agrees on whether a record is on the stack.
//!
//! What a register holds and whether a record is on the host stack are followed across the
//! code's control flow (`State`). Where branches meet, scratch registers take what both
//! paths agree on, while the record state must match. Where a branch comes from further
//! down, or the table leads, nothing is known of the scratch registers, and the stack
//! pointer must be settled. That is why the code is laid out so that whatever relies on a
//! scratch register branches forward (`table`).
//!
//! Not shown here: that no address of the host ends up in a guest register, which gives
//! nothing a way out of the memory.

#[cfg(test)]
mod base_sp_tests;
mod far;
#[cfg(test)]
mod far_tests;
mod plain;
#[cfg(test)]
mod record_tests;
mod regions;
mod regions_ops;
#[cfg(test)]
mod regions_tests;
mod rules;
mod state;
#[cfg(test)]
mod tests;
mod thunks;
mod thunks_ops;
mod thunks_state;
#[cfg(test)]
mod thunks_tests;

pub use self::regions::verify_region;
pub use self::thunks::{verify_tail_stub, verify_thunk};
pub use self::thunks_state::{ThunkKind, ThunkTable, ThunkVm};

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;

use wasmos_aarch64::decode::{decode_word, Inst, Op};

use self::state::{Record, State};
use super::buffer::{Blob, Trap};
use super::{header, Host};

/// Why code was refused, and at which word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused {
    pub at: u32,
    pub why: Why,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// Not an instruction this code may have.
    Instruction,
    /// A register of the host's is used where it may not be.
    Register,
    /// An access through a register that is not known to hold an address of the memory.
    Access,
    /// An access to the memory that is no trap site.
    TrapSite,
    /// A slot of the frame that is not the code's to read or write.
    Frame,
    /// A branch out of the code, or into the middle of a sequence.
    Branch,
    /// A branch through a register that did not come from the table.
    Indirect,
    /// The stack pointer may be outside the memory.
    Stack,
    /// The table is not one, or leads out of the code.
    Table,
    /// The code is shorter than its header, where other modules' code comes in.
    Header,
    /// Records on the host stack do not match across paths, or `ret`/`bl`/`stp`/`ldp`
    /// disagrees with whether this activation holds a record.
    Record,
}

impl Why {
    /// Short machine-readable tag for logs and metadata serialization.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Instruction => "instruction",
            Self::Register => "register",
            Self::Access => "access",
            Self::TrapSite => "trap_site",
            Self::Frame => "frame",
            Self::Branch => "branch",
            Self::Indirect => "indirect",
            Self::Stack => "stack",
            Self::Table => "table",
            Self::Header => "header",
            Self::Record => "record",
        }
    }

    /// Parses a [`Self::tag`] back into a [`Why`].
    #[must_use]
    pub fn from_tag(tag: &str) -> Option<Self> {
        match tag {
            "instruction" => Some(Self::Instruction),
            "register" => Some(Self::Register),
            "access" => Some(Self::Access),
            "trap_site" => Some(Self::TrapSite),
            "frame" => Some(Self::Frame),
            "branch" => Some(Self::Branch),
            "indirect" => Some(Self::Indirect),
            "stack" => Some(Self::Stack),
            "table" => Some(Self::Table),
            "header" => Some(Self::Header),
            "record" => Some(Self::Record),
            _ => None,
        }
    }
}

impl fmt::Display for Why {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.tag())
    }
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "word {} ({})", self.at, self.why)
    }
}

/// The host registers that are neither the guest's nor the host's to the code: the address
/// registers (`mem`, `stack`, optional read-mostly `base`) and the two scratch registers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Owned {
    pub mem: u8,
    pub stack: u8,
    pub base: Option<u8>,
    pub t0: u8,
    pub t1: u8,
}

/// A word a branch with a constant target leads to.
const TARGET: u8 = 1;
/// A word that is reached with nothing known: a branch comes from further down, or the
/// table leads there.
const UNKNOWN: u8 = 2;

/// Entry record-state composition of a verified base-relative dispatch table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TableKind {
    UnframedOnly,
    FramedOnly,
    Mixed,
}

struct Verifier<'a> {
    words: &'a [u32],
    /// How many of them are instructions.
    code: u32,
    owned: Owned,
    host: Host,
    marks: Vec<u8>,
    traps: HashMap<u32, Trap>,
    /// Words that are hardware safepoint polls, mapping `site_word -> stub_word`.
    safepoints: HashMap<u32, u32>,
    /// Words that are a call or jump to another function of the module.
    calls: HashSet<u32>,
    /// Verified base-relative dispatch tables keyed by `(start_word, entry_count)`.
    tables: HashMap<(u32, u32), TableKind>,
    /// External entry points (the header words and table entries) with the record state each expects.
    seeds: Vec<(u32, Record)>,
}

/// How an instruction, or a sequence of them, goes on.
struct Step {
    /// The words it is.
    words: u32,
    /// What holds after it, if execution goes on behind it.
    falls: Option<State>,
    /// Where it branches to, and what holds there.
    edge: Option<(u32, State)>,
}

/// Reads `blob`, the code built with the registers of `owned` for `host`.
///
/// # Errors
///
/// The first word that is not accepted.
pub fn verify(blob: &Blob, owned: Owned, host: Host) -> Result<(), Refused> {
    let code = blob.code.min(blob.words.len() as u32);
    let word = |bytes: u32| bytes / 4;
    let traps: HashMap<u32, Trap> = blob.traps.iter().map(|&(at, trap)| (word(at), trap)).collect();
    let calls: HashSet<u32> = blob.calls.iter().map(|&(at, _)| word(at)).collect();
    let mut safepoints = HashMap::with_capacity(blob.safepoints.len());
    let code_bytes = code.saturating_mul(4);
    let mut prev_site: Option<u32> = None;
    for &(site, stub) in &blob.safepoints {
        let at = word(site).min(code);
        if site % 4 != 0 || stub % 4 != 0 || site >= code_bytes || stub >= code_bytes {
            return Err(Refused { at, why: Why::Branch });
        }
        if prev_site.is_some_and(|prev| site <= prev) {
            return Err(Refused { at, why: Why::Branch });
        }
        prev_site = Some(site);
        let site_w = word(site);
        let stub_w = word(stub);
        if traps.contains_key(&site_w) || calls.contains(&site_w) {
            return Err(Refused { at: site_w, why: Why::TrapSite });
        }
        let Some(&raw) = blob.words.get(site_w as usize) else {
            return Err(Refused { at: site_w, why: Why::Access });
        };
        let inst = decode_word(raw);
        let ok = inst.op == Op::Ldr
            && inst.size == 3
            && inst.mode == wasmos_aarch64::decode::Mode::Imm
            && inst.rd == wasmos_aarch64::decode::ZR
            && inst.rn == owned.mem
            && inst.imm == -256;
        if !ok {
            return Err(Refused { at: site_w, why: Why::Access });
        }
        safepoints.insert(site_w, stub_w);
    }
    let mut verifier = Verifier {
        words: &blob.words,
        code,
        owned,
        host,
        marks: vec![0; code as usize],
        traps,
        safepoints,
        calls,
        tables: HashMap::new(),
        seeds: Vec::new(),
    };
    verifier.mark()?;
    verifier.entered()?;
    verifier.run()
}

impl Verifier<'_> {
    fn inst(&self, at: u32) -> Option<Inst> {
        (at < self.code).then(|| self.words.get(at as usize).map(|&word| decode_word(word))).flatten()
    }

    fn marked(&self, at: u32, mark: u8) -> bool {
        self.marks.get(at as usize).is_some_and(|&marks| marks & mark != 0)
    }

    fn set(&mut self, at: u32, mark: u8) {
        if let Some(marks) = self.marks.get_mut(at as usize) {
            *marks |= mark;
        }
    }

    /// The word a branch at `at` with the offset `imm` leads to, if it is one of the code.
    pub(super) fn target(&self, at: u32, imm: i64) -> Result<u32, Refused> {
        let refused = Refused { at, why: Why::Branch };
        let to = i64::from(at).checked_add(imm / 4).ok_or(refused)?;
        u32::try_from(to).ok().filter(|&to| to < self.code && imm % 4 == 0).ok_or(refused)
    }

    /// Finds where branches lead, and reads the table.
    fn mark(&mut self) -> Result<(), Refused> {
        for at in 0..self.code {
            let Some(inst) = self.inst(at) else { continue };
            let branch = matches!(inst.op, Op::B | Op::Bl | Op::Bcond | Op::Cbz | Op::Cbnz | Op::Tbz | Op::Tbnz);
            if !branch || self.calls.contains(&at) {
                continue;
            }
            let to = self.target(at, inst.imm)?;
            self.set(to, if to <= at { TARGET | UNKNOWN } else { TARGET });
        }
        let sp_edges: Vec<(u32, u32)> = self.safepoints.iter().map(|(&s, &t)| (s, t)).collect();
        for (site, stub) in sp_edges {
            self.set(site, TARGET);
            self.set(stub, if stub <= site { TARGET | UNKNOWN } else { TARGET });
        }
        // The code of another module, and a frame's helpers, come in at the header's words.
        if self.code < header::WORDS {
            return Err(Refused { at: 0, why: Why::Header });
        }
        for at in 0..header::WORDS {
            self.set(at, TARGET | UNKNOWN);
            let record = if at == header::FRAMED_JUMP / 4 { Record::Framed } else { Record::Unframed };
            self.seeds.push((at, record));
        }
        let entries = self.words.get(self.code as usize..).unwrap_or_default();
        // Every dispatch table has a power-of-two size >= 2 (and page alignment is 1024 words).
        if !entries.len().is_multiple_of(2) {
            return Err(Refused { at: self.code, why: Why::Table });
        }
        // Discover every base-relative table lookup in `0..code`, validate all entries in its
        // `(start, count)` slice against `start`, mark targets, and seed their record states.
        for at in 0..self.code {
            let Some((_, start, count)) = self.match_table_lookup(at) else { continue };
            if self.tables.contains_key(&(start, count)) {
                continue;
            }
            let (mut has_unframed, mut has_framed) = (false, false);
            for offset in 0..count {
                let slot = start.saturating_add(offset);
                let entry = self.words.get(slot as usize).copied().unwrap_or(0);
                if entry == 0 {
                    return Err(Refused { at: slot, why: Why::Table });
                }
                let to = self.target(start, i64::from((entry & !1) as i32)).map_err(|_| Refused { at: slot, why: Why::Table })?;
                self.set(to, TARGET | UNKNOWN);
                let record = if entry & 1 != 0 {
                    has_framed = true;
                    Record::Framed
                } else {
                    has_unframed = true;
                    Record::Unframed
                };
                self.seeds.push((to, record));
            }
            let kind = match (has_unframed, has_framed) {
                (true, false) => TableKind::UnframedOnly,
                (false, true) => TableKind::FramedOnly,
                _ => TableKind::Mixed,
            };
            self.tables.insert((start, count), kind);
        }
        Ok(())
    }

    /// Merges `incoming` into `states[to]`. Returns `true` if `to` needs to be (re-)visited.
    fn merge(&self, states: &mut [Option<State>], from: u32, to: u32, mut incoming: State, fallthrough: bool) -> Result<bool, Refused> {
        if self.marked(to, UNKNOWN) {
            if !incoming.settled() {
                return Err(Refused { at: if fallthrough { to } else { from }, why: Why::Stack });
            }
            incoming = State::for_record(incoming.record);
        }
        let Some(slot) = states.get_mut(to as usize) else {
            return Err(Refused { at: from, why: Why::Branch });
        };
        match *slot {
            None => {
                *slot = Some(incoming);
                Ok(true)
            }
            Some(prev) => {
                if prev.record != incoming.record {
                    return Err(Refused { at: if fallthrough { to } else { from }, why: Why::Record });
                }
                let joined = prev.meet(incoming);
                if joined != prev {
                    *slot = Some(joined);
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
        }
    }

    /// Follows every reachable path through the code until all states reach a fixed point.
    fn run(&self) -> Result<(), Refused> {
        let mut states: Vec<Option<State>> = vec![None; self.code as usize];
        let mut pending: BTreeSet<u32> = BTreeSet::new();
        for &(at, record) in &self.seeds {
            if let Some(slot) = states.get_mut(at as usize) {
                match *slot {
                    Some(prev) if prev.record != record => return Err(Refused { at, why: Why::Record }),
                    Some(_) => {}
                    None => {
                        *slot = Some(State::for_record(record));
                        pending.insert(at);
                    }
                }
            }
        }
        let mut cur: Option<u32> = None;
        let pop = |cur: &mut Option<u32>, pending: &mut BTreeSet<u32>| -> Option<u32> {
            match (*cur, pending.first().copied()) {
                (Some(c), Some(p)) if p < c => {
                    pending.insert(c);
                    *cur = None;
                    pending.pop_first()
                }
                (Some(c), Some(p)) if p == c => {
                    *cur = None;
                    pending.pop_first()
                }
                (Some(_), _) => cur.take(),
                (None, Some(_)) => pending.pop_first(),
                (None, None) => None,
            }
        };
        while let Some(at) = pop(&mut cur, &mut pending) {
            let Some(state) = states.get(at as usize).copied().flatten() else { continue };
            let step = self.step(at, state)?;
            if let Some((to, edge_state)) = step.edge {
                if self.merge(&mut states, at, to, edge_state, false)? {
                    pending.insert(to);
                }
            }
            if let Some(fall_state) = step.falls {
                let next = at.saturating_add(step.words.max(1));
                if next >= self.code {
                    return Err(Refused { at: self.code, why: Why::Branch });
                }
                if self.merge(&mut states, at, next, fall_state, true)? {
                    cur = Some(next);
                }
            }
        }
        Ok(())
    }
}

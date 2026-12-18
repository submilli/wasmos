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
//! What a register holds is followed along the code in one pass (`State`). Where branches
//! meet, it is what they agree on; where a branch comes from further down, or the table
//! leads, nothing is known. That is why the code is laid out so that whatever relies on
//! a register branches forward (`table`).
//!
//! Not shown here: that the records on the host stack are taken off as often as they are
//! put on, and that no address of the host ends up in a guest register. The first is the
//! emitter's to keep; the second gives nothing a way out of the memory.

mod far;
#[cfg(test)]
mod far_tests;
mod rules;
mod state;
#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};
use std::fmt;

use wasmos_aarch64::decode::{decode_word, Inst, Op};

use self::state::State;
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

/// The host registers that are neither the guest's nor the host's to the code: the two it
/// keeps an address in, and the two it computes in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Owned {
    pub mem: u8,
    pub stack: u8,
    pub t0: u8,
    pub t1: u8,
}

/// A word a branch with a constant target leads to.
const TARGET: u8 = 1;
/// A word that is reached with nothing known: a branch comes from further down, or the
/// table leads there.
const UNKNOWN: u8 = 2;

struct Verifier<'a> {
    words: &'a [u32],
    /// How many of them are instructions.
    code: u32,
    owned: Owned,
    host: Host,
    marks: Vec<u8>,
    traps: HashMap<u32, Trap>,
    /// Words that are a call or jump to another function of the module.
    calls: HashSet<u32>,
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
    let mut verifier = Verifier {
        words: &blob.words,
        code,
        owned,
        host,
        marks: vec![0; code as usize],
        traps: blob.traps.iter().map(|&(at, trap)| (word(at), trap)).collect(),
        calls: blob.calls.iter().map(|&(at, _)| word(at)).collect(),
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
        // The code of another module, and a frame's helpers, come in at the header's words.
        if self.code < header::WORDS {
            return Err(Refused { at: 0, why: Why::Header });
        }
        for at in 1..header::WORDS {
            self.set(at, TARGET | UNKNOWN);
        }
        let entries = self.words.get(self.code as usize..).unwrap_or_default();
        if !entries.is_empty() && !entries.len().is_power_of_two() {
            return Err(Refused { at: self.code, why: Why::Table });
        }
        for (index, &entry) in entries.iter().enumerate() {
            if entry == 0 {
                continue;
            }
            // How far the code is from the entry, in bytes; bit 0 is a flag.
            let at = self.code.saturating_add(index as u32);
            let to = self.target(at, i64::from((entry & !1) as i32)).map_err(|_| Refused { at, why: Why::Table })?;
            self.set(to, TARGET | UNKNOWN);
        }
        Ok(())
    }

    /// Follows the code from its first word to its last.
    fn run(&self) -> Result<(), Refused> {
        // What forward branches found where they lead.
        let mut arriving: HashMap<u32, State> = HashMap::new();
        // The code is entered at its first word, with nothing known.
        let mut falls = Some(State::default());
        let mut at = 0;
        while at < self.code {
            let state = if self.marked(at, UNKNOWN) {
                if falls.is_some_and(|falls| falls.drift != 0) {
                    return Err(Refused { at, why: Why::Stack });
                }
                State::default()
            } else {
                match (falls, arriving.remove(&at)) {
                    (Some(falls), Some(arrives)) => falls.meet(arrives),
                    (Some(only), None) | (None, Some(only)) => only,
                    // Nothing leads here, so it never runs: no branch with a constant
                    // target, no entry of the table, nothing before it. Those are all the
                    // ways there are, since a return goes behind a call.
                    (None, None) => {
                        at = at.saturating_add(1);
                        continue;
                    }
                }
            };
            let step = self.step(at, state)?;
            if let Some((to, state)) = step.edge {
                if self.marked(to, UNKNOWN) {
                    if state.drift != 0 {
                        return Err(Refused { at, why: Why::Stack });
                    }
                } else {
                    arriving.entry(to).and_modify(|known| *known = known.meet(state)).or_insert(state);
                }
            }
            falls = step.falls;
            at = at.saturating_add(step.words.max(1));
        }
        // The last instruction does not run into the table.
        if falls.is_some() {
            return Err(Refused { at: self.code, why: Why::Branch });
        }
        Ok(())
    }
}

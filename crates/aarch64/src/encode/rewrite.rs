//! A decoded instruction with its general registers renamed.
//!
//! Where an instruction keeps a register is the decoder's knowledge, and it stays there. A
//! field is found by changing five bits of the word and decoding again: if exactly one
//! register of the decoded instruction changed, and with it the general registers the
//! instruction says it reads and writes, those five bits are that register. The renamed
//! word is then decoded once more and must be the instruction asked for.
//!
//! So a mistake here cannot give a wrong word, only none: an instruction this cannot rename
//! is one the caller does not build code from.

use crate::decode::{decode_word, xbit, Inst, Reg, RegSet, SP, ZR};

/// A register of a decoded [`Inst`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    Rd,
    Rn,
    Rm,
    Ra,
}

const FIELDS: [Field; 4] = [Field::Rd, Field::Rn, Field::Rm, Field::Ra];
/// Where an A64 instruction can have a register.
const POSITIONS: [u32; 4] = [0, 5, 10, 16];
/// The half of a [`RegSet`] with the general registers, the stack pointer and the flags.
const GENERAL: RegSet = (1 << 64) - 1;
/// The general registers and the stack pointer.
const NAMED: RegSet = ((1 << 31) - 1) | (1 << 32);

impl Field {
    /// The register `inst` has in this field.
    #[must_use]
    pub const fn of(self, inst: &Inst) -> Reg {
        match self {
            Self::Rd => inst.rd,
            Self::Rn => inst.rn,
            Self::Rm => inst.rm,
            Self::Ra => inst.ra,
        }
    }
}

const fn member(inst: &Inst, field: Field) -> Reg {
    field.of(inst)
}

const fn with(inst: Inst, field: Field, reg: Reg) -> Inst {
    match field {
        Field::Rd => Inst { rd: reg, ..inst },
        Field::Rn => Inst { rn: reg, ..inst },
        Field::Rm => Inst { rm: reg, ..inst },
        Field::Ra => Inst { ra: reg, ..inst },
    }
}

const fn put(word: u32, pos: u32, reg: u32) -> u32 {
    (word & !(31_u32.wrapping_shl(pos))) | (reg & 31).wrapping_shl(pos)
}

/// The bit position of `field` in `inst.word`, if it is a general register other than the
/// zero register.
fn locate(inst: &Inst, field: Field) -> Option<u32> {
    let value = member(inst, field);
    if value == ZR {
        return None;
    }
    let encoded = if value == SP { 31 } else { u32::from(value) };
    let (uses, defs) = inst.uses_defs();
    'positions: for pos in POSITIONS {
        if inst.word.wrapping_shr(pos) & 31 != encoded {
            continue;
        }
        let mut general = false;
        // Another register may hide the change in what is read and written, so three are
        // tried. None is 31, which a field may read as something else.
        for probe in [encoded ^ 1, encoded ^ 2, encoded ^ 4] {
            if probe >= 31 {
                continue;
            }
            let word = put(inst.word, pos, probe);
            let changed = decode_word(word);
            if changed != (Inst { word, ..with(*inst, field, probe as Reg) }) {
                continue 'positions;
            }
            let (uses2, defs2) = changed.uses_defs();
            // A SIMD register is a field too, with the same numbers.
            if (uses2 >> 64, defs2 >> 64) != (uses >> 64, defs >> 64) {
                continue 'positions;
            }
            general |= (uses2 & GENERAL, defs2 & GENERAL) != (uses & GENERAL, defs & GENERAL);
        }
        if general {
            return Some(pos);
        }
    }
    None
}

/// The general registers of `inst` that are fields of its word, with their bit positions.
#[must_use]
pub fn general_fields(inst: &Inst) -> Vec<(Field, u32)> {
    FIELDS.into_iter().filter_map(|field| Some((field, locate(inst, field)?))).collect()
}

/// `inst` with each general register `r` in field `f` replaced by register `to(f, r)`,
/// which is 0 to 30. `None` if that is not an instruction: a register the instruction uses
/// without naming it (the second of a `casp` pair, the link register of `bl`) would have to
/// change, `to` gave something else than a register, or the decoder disagrees.
#[must_use]
pub fn rewrite(inst: &Inst, to: &dyn Fn(Field, Reg) -> u8) -> Option<u32> {
    let (uses, defs) = inst.uses_defs();
    let mut named: RegSet = 0;
    let mut word = inst.word;
    let mut expected = *inst;
    for (field, pos) in general_fields(inst) {
        let value = member(inst, field);
        let host = to(field, value);
        if host > 30 {
            return None;
        }
        named |= xbit(value);
        word = put(word, pos, u32::from(host));
        expected = with(expected, field, host);
    }
    // What no field names keeps its number, so it must be meant to.
    let implicit = (uses | defs) & NAMED & !named;
    for reg in 0..=SP {
        if implicit & xbit(reg) != 0 && (reg == SP || FIELDS.iter().any(|&field| to(field, reg) != reg)) {
            return None;
        }
    }
    expected.word = word;
    (decode_word(word) == expected).then_some(word)
}

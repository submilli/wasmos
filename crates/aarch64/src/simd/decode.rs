//! Tells the encoding groups of the unit apart and hands each word to its group's decoder.

use super::lanes::{bit, field};
use super::plan::{Op, Plan};
use super::{across, copy, diff, element, imm, mem, misc, permute, same, shift};

/// The instruction `word` is, if it is one of the unit.
pub(super) fn decode(word: u32) -> Option<Plan> {
    let (rd, rn, rm) = (field(word, 0, 5) as u8, field(word, 5, 5) as u8, field(word, 16, 5) as u8);
    let plan = |op: Op, binary: bool| Plan { op, rd, rn, rm, binary, pick: None };
    if let Some((access, load)) = mem::decode(word) {
        return Some(plan(if load { Op::Load(access) } else { Op::Store(access) }, false));
    }
    // Vectors are `0 Q U 0111 x`, scalars `0 1 U 1111 x`.
    let scalar = bit(word, 28);
    if bit(word, 31) || field(word, 25, 3) != 0b111 || (scalar && !bit(word, 30)) {
        return None;
    }
    if bit(word, 24) {
        if !bit(word, 10) {
            let (op, rm, pick) = element::decode(word, scalar)?;
            return Some(Plan { rm, pick: Some(pick), ..plan(op, true) });
        }
        if bit(word, 23) {
            return None;
        }
        // Without a size in `immh` the word is a constant, which only vectors have.
        return if field(word, 19, 4) != 0 {
            shift::decode(word, scalar).map(|op| plan(op, false))
        } else if scalar {
            None
        } else {
            imm::decode(word).map(|op| plan(op, false))
        };
    }
    if !bit(word, 21) {
        if bit(word, 15) {
            return None;
        }
        if bit(word, 10) {
            return if field(word, 22, 2) == 0 { copy::decode(word, scalar).map(|op| plan(op, false)) } else { None };
        }
        return if scalar { None } else { permute::decode(word).map(|op| plan(op, true)) };
    }
    if bit(word, 10) {
        return same::decode(word, scalar).map(|op| plan(op, true));
    }
    if !bit(word, 11) {
        return diff::decode(word, scalar).map(|op| plan(op, true));
    }
    match field(word, 17, 4) {
        0b0000 => misc::decode(word, scalar).map(|op| plan(op, false)),
        0b1000 => across::decode(word, scalar).map(|op| plan(op, false)),
        _ => None,
    }
}

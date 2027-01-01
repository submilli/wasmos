//! A load or store without the addressing mode it was written with.
//!
//! Code built from a guest's instructions makes the address itself, in a register, and then
//! needs the access alone: at that register, or at a small constant from it. This gives that
//! form of a decoded instruction and says what the original did to its base register.

use crate::decode::{decode_word, Inst, Mode, Op, Reg, ZR};

/// What an access does to its base register afterwards.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum After {
    Nothing,
    /// Adds a constant.
    Add(i64),
    /// Adds a register.
    AddReg(Reg),
}

/// A single-register load or store of `[base, #offset]`: `op` is `Ldr`, `Ldrs`, `Str`,
/// `LdrV` or `StrV`, `size` and `sf` as the decoder gives them, `rt` and `base` encodings.
/// `None` if no instruction has that offset.
#[must_use]
pub fn single(op: Op, size: u8, sf: bool, rt: u8, base: u8, offset: i64) -> Option<u32> {
    let (vector, bits, opc) = match (op, size) {
        (Op::Str, 0..=3) => (0, size, 0),
        (Op::Ldr, 0..=3) => (0, size, 1),
        (Op::Ldrs, 0..=2) if sf => (0, size, 2),
        (Op::Ldrs, 0..=1) => (0, size, 3),
        (Op::StrV, 0..=3) => (1, size, 0),
        (Op::LdrV, 0..=3) => (1, size, 1),
        (Op::StrV, 4) => (1, 0, 2),
        (Op::LdrV, 4) => (1, 0, 3),
        _ => return None,
    };
    let common = u32::from(bits) << 30 | 0x3800_0000 | vector << 26 | opc << 22 | u32::from(base & 31) << 5 | u32::from(rt & 31);
    let scale = u32::from(size);
    let scaled = offset >> scale;
    if offset >= 0 && scaled << scale == offset && scaled < 4096 {
        return Some(common | 1 << 24 | (scaled as u32) << 10);
    }
    (-256..=255).contains(&offset).then_some(common | (offset as u32 & 0x1ff) << 12)
}

/// A single-register load or store of `[base, index]` (`uxtx #0`, unscaled register offset):
/// `op` is `Ldr`, `Ldrs`, `Str`, `LdrV` or `StrV`, `size` and `sf` as the decoder gives them,
/// `rt`, `base` and `index` encodings.
#[must_use]
pub fn indexed(op: Op, size: u8, sf: bool, rt: u8, base: u8, index: u8) -> Option<u32> {
    let (vector, bits, opc) = match (op, size) {
        (Op::Str, 0..=3) => (0, size, 0),
        (Op::Ldr, 0..=3) => (0, size, 1),
        (Op::Ldrs, 0..=2) if sf => (0, size, 2),
        (Op::Ldrs, 0..=1) => (0, size, 3),
        (Op::StrV, 0..=3) => (1, size, 0),
        (Op::LdrV, 0..=3) => (1, size, 1),
        (Op::StrV, 4) => (1, 0, 2),
        (Op::LdrV, 4) => (1, 0, 3),
        _ => return None,
    };
    Some(
        u32::from(bits) << 30
            | 0x3820_6800
            | vector << 26
            | opc << 22
            | u32::from(index & 31) << 16
            | u32::from(base & 31) << 5
            | u32::from(rt & 31),
    )
}

/// The access `inst` makes, as an instruction that only makes the access: at its base
/// register, at a constant from it for a pre-indexed one, with no write-back. The second
/// value is what `inst` does to the base register after it, and the third whether the
/// address is not the base register at all, but one the caller computes: a register offset
/// or a literal. `None` for anything that is not a load or store this knows.
#[must_use]
pub fn access(inst: &Inst) -> Option<(Inst, After, bool)> {
    let word = inst.word;
    let (plain, after, computed) = match inst.op {
        Op::Ldr | Op::Ldrs | Op::Str | Op::LdrV | Op::StrV => {
            let rn = if inst.rn > 30 { 31 } else { inst.rn };
            let build = |offset: i64| single(inst.op, inst.size, inst.sf, inst.rd, rn, offset);
            match inst.mode {
                Mode::Imm => (build(inst.imm)?, After::Nothing, false),
                Mode::Pre => (build(inst.imm)?, After::Add(inst.imm), false),
                Mode::Post => (build(0)?, After::Add(inst.imm), false),
                Mode::Extended | Mode::Literal => (build(0)?, After::Nothing, true),
                Mode::Shifted => return None,
            }
        }
        // `ldar`, `ldlar`, `ldapr` become base ARMv8.0 `ldar`; `stlr`, `stllr` become `stlr`.
        Op::Ldar | Op::Stlr => {
            let rn = if inst.rn > 30 { 31 } else { inst.rn };
            let op_bits = if inst.op == Op::Ldar { 0x08df_fc00 } else { 0x089f_fc00 };
            let plain = op_bits
                | u32::from(inst.size) << 30
                | u32::from(rn & 31) << 5
                | u32::from(inst.rd & 31);
            (plain, After::Nothing, false)
        }
        Op::Ldp | Op::Ldpsw | Op::Stp | Op::LdpV | Op::StpV => {
            // Bits 24..23: the signed-offset form.
            let offset_form = (word & !(3 << 23)) | 2 << 23;
            match inst.mode {
                Mode::Imm => (word, After::Nothing, false),
                Mode::Pre => (offset_form, After::Add(inst.imm), false),
                Mode::Post => (offset_form & !(0x7f << 15), After::Add(inst.imm), false),
                Mode::Shifted | Mode::Extended | Mode::Literal => return None,
            }
        }
        Op::SimdLoad | Op::SimdStore => match inst.mode {
            Mode::Imm => (word, After::Nothing, false),
            // Without bit 23 and the register, the same structures with no offset.
            Mode::Post => {
                let after = if inst.rm == ZR { After::Add(inst.imm) } else { After::AddReg(inst.rm) };
                (word & !(1 << 23 | 31 << 16), after, false)
            }
            Mode::Shifted | Mode::Extended | Mode::Pre | Mode::Literal => return None,
        },
        Op::Ldxr | Op::Stxr | Op::Ldxp | Op::Stxp | Op::Cas | Op::Casp => (word, After::Nothing, false),
        Op::Swp | Op::Ldadd | Op::Ldclr | Op::Ldeor | Op::Ldset => (word, After::Nothing, false),
        Op::Ldsmax | Op::Ldsmin | Op::Ldumax | Op::Ldumin => (word, After::Nothing, false),
        _ => return None,
    };
    let decoded = decode_word(plain);
    // The same access: only the address differs, and it is a base and a constant now.
    let offset = if matches!(inst.mode, Mode::Imm | Mode::Pre) { inst.imm } else { 0 };
    // A literal had no base register; an index register is gone.
    let rn = if inst.mode == Mode::Literal { decoded.rn } else { inst.rn };
    let indexed = computed || matches!(inst.op, Op::SimdLoad | Op::SimdStore);
    let rm = if indexed { ZR } else { inst.rm };
    let expected = Inst { mode: Mode::Imm, imm: offset, rn, rm, shift: 0, amount: 0, word: plain, ..*inst };
    (decoded == expected).then_some((decoded, after, computed))
}

/// The two accesses a pair makes, as single ones, the one at the lower address first:
/// `plain` is what [`access`] gave for an `ldp`, an `ldpsw` or an `stp`. `None` for
/// anything else, and where no single access has the offset.
#[must_use]
pub fn halves(plain: &Inst) -> Option<[Inst; 2]> {
    let op = match plain.op {
        Op::Ldp => Op::Ldr,
        Op::Ldpsw => Op::Ldrs,
        Op::Stp => Op::Str,
        _ => return None,
    };
    let rn = if plain.rn > 30 { 31 } else { plain.rn };
    let half = |rt: Reg, offset: i64| single(op, plain.size, plain.sf, rt, rn, offset).map(decode_word);
    let second = plain.imm.checked_add(1_i64.checked_shl(u32::from(plain.size))?)?;
    Some([half(plain.rd, plain.imm)?, half(plain.ra, second)?])
}

/// `plain`, an access [`access`] gave, at `by` more than its constant. `None` if no
/// instruction of its form has that offset.
#[must_use]
pub fn shifted(plain: &Inst, by: i64) -> Option<Inst> {
    if by == 0 {
        return Some(*plain);
    }
    let offset = plain.imm.checked_add(by)?;
    let expected = |word: u32| Inst { imm: offset, word, ..*plain };
    let rn = if plain.rn > 30 { 31 } else { plain.rn };
    match plain.op {
        Op::Ldr | Op::Ldrs | Op::Str | Op::LdrV | Op::StrV => {
            let word = single(plain.op, plain.size, plain.sf, plain.rd, rn, offset)?;
            (decode_word(word) == expected(word)).then_some(expected(word))
        }
        // Seven bits, in units the decoder knows: the one that decodes as asked is right.
        Op::Ldp | Op::Ldpsw | Op::Stp | Op::LdpV | Op::StpV => (2..=4).find_map(|scale: u32| {
            let scaled = offset >> scale;
            let fits = scaled << scale == offset && (-64..64).contains(&scaled);
            let word = (plain.word & !(0x7f << 15)) | (scaled as u32 & 0x7f) << 15;
            (fits && decode_word(word) == expected(word)).then_some(expected(word))
        }),
        _ => None,
    }
}

//! Loads and stores.

use super::{bits, or_sp, or_zr, sext, Extend, Inst, Mode, Op, ZR};

pub(super) fn decode(word: u32) -> Inst {
    let vector = bits(word, 26, 1) == 1;
    match bits(word, 28, 2) {
        0b00 if vector => simd(word),
        0b00 if bits(word, 24, 1) == 0 => exclusive(word),
        0b01 if bits(word, 24, 1) == 0 => literal(word),
        0b10 => pair(word),
        0b11 => register(word),
        _ => Inst::illegal(word),
    }
}

/// Advanced SIMD load and store of structures. `crate::simd` decodes the rest.
fn simd(word: u32) -> Inst {
    let ill = Inst::illegal(word);
    if bits(word, 31, 1) != 0 || crate::simd::operands(word).is_none() {
        return ill;
    }
    let op = if bits(word, 22, 1) == 1 { Op::SimdLoad } else { Op::SimdStore };
    let rn = or_sp(bits(word, 5, 5));
    if bits(word, 23, 1) == 0 {
        return Inst { rn, ..Inst::new(op, word) };
    }
    // Post-indexed: by register `rm`, or by the bytes transferred when `rm` is 31.
    let rm = or_zr(bits(word, 16, 5));
    let imm = if rm == ZR { crate::simd::transfer_bytes(word).cast_signed() } else { 0 };
    Inst { rn, rm, imm, mode: Mode::Post, ..Inst::new(op, word) }
}

/// The exclusive, ordered and compare-and-swap instructions.
fn exclusive(word: u32) -> Inst {
    let ill = Inst::illegal(word);
    let size = bits(word, 30, 2) as u8;
    let (o2, load, o1) = (bits(word, 23, 1), bits(word, 22, 1) == 1, bits(word, 21, 1));
    let (rs, rt2) = (or_zr(bits(word, 16, 5)), or_zr(bits(word, 10, 5)));
    let (rn, rt) = (or_sp(bits(word, 5, 5)), or_zr(bits(word, 0, 5)));
    let base = Inst { rd: rt, rn, size, sf: size == 3, ..Inst::new(Op::Illegal, word) };
    match (o2, o1) {
        (0, 0) if load => Inst { op: Op::Ldxr, ..base },
        (0, 0) => Inst { op: Op::Stxr, ra: rs, ..base },
        (0, 1) if rt2 == 31 && size < 2 => {
            // `casp`: the pairs `rs`, `rs + 1` and `rt`, `rt + 1`, which must start even.
            if rs & 1 != 0 || rt & 1 != 0 || rs == ZR || rt == ZR {
                return ill;
            }
            let wide = size == 1;
            Inst { op: Op::Casp, ra: rs, size: if wide { 3 } else { 2 }, sf: wide, ..base }
        }
        (0, 1) if size >= 2 => {
            let op = if load { Op::Ldxp } else { Op::Stxp };
            Inst { op, rm: rt2, ra: if load { ZR } else { rs }, ..base }
        }
        // `stlr`, `stllr`, `ldar`, `ldlar`: a store or a load in order, which every one is.
        (1, 0) => Inst { op: if load { Op::Ldr } else { Op::Str }, ..base },
        (1, 1) if rt2 == 31 => Inst { op: Op::Cas, ra: rs, ..base },
        _ => ill,
    }
}

/// `ldr` of a literal: the address is relative to the instruction.
fn literal(word: u32) -> Inst {
    let imm = sext(bits(word, 5, 19), 19).wrapping_shl(2);
    let rt = bits(word, 0, 5);
    let base = Inst { imm, mode: Mode::Literal, ..Inst::new(Op::Illegal, word) };
    match (bits(word, 26, 1), bits(word, 30, 2)) {
        (0, 0) => Inst { op: Op::Ldr, rd: or_zr(rt), size: 2, sf: false, ..base },
        (0, 1) => Inst { op: Op::Ldr, rd: or_zr(rt), size: 3, sf: true, ..base },
        (0, 2) => Inst { op: Op::Ldrs, rd: or_zr(rt), size: 2, sf: true, ..base },
        // `prfm`.
        (0, _) => Inst::new(Op::Nop, word),
        (_, opc @ 0..=2) => Inst { op: Op::LdrV, rd: rt as u8, size: (opc as u8).saturating_add(2), ..base },
        _ => Inst::illegal(word),
    }
}

fn pair(word: u32) -> Inst {
    let ill = Inst::illegal(word);
    let (opc, vector, load) = (bits(word, 30, 2), bits(word, 26, 1) == 1, bits(word, 22, 1) == 1);
    let mode = match bits(word, 23, 2) {
        // `stnp`, `ldnp`: the hint about caching means nothing here.
        0b00 | 0b10 => Mode::Imm,
        0b01 => Mode::Post,
        _ => Mode::Pre,
    };
    let (rt2, rn, rt) = (bits(word, 10, 5), or_sp(bits(word, 5, 5)), bits(word, 0, 5));
    let (op, size, sf) = match (vector, opc, load) {
        (true, 0..=2, _) => (if load { Op::LdpV } else { Op::StpV }, (opc as u8).saturating_add(2), false),
        (false, 0, _) => (if load { Op::Ldp } else { Op::Stp }, 2, false),
        // `ldpsw` has no no-allocate form.
        (false, 1, true) if bits(word, 23, 2) != 0b00 => (Op::Ldpsw, 2, true),
        (false, 2, _) => (if load { Op::Ldp } else { Op::Stp }, 3, true),
        _ => return ill,
    };
    let imm = sext(bits(word, 15, 7), 7).wrapping_shl(u32::from(size));
    let (rd, ra) = if vector { (rt as u8, rt2 as u8) } else { (or_zr(rt), or_zr(rt2)) };
    Inst { op, rd, ra, rn, imm, mode, size, sf, ..Inst::new(op, word) }
}

/// The operation, access size and result width of a single-register load or store, from
/// `size`, `V` and `opc`. `None` for a prefetch (`Some(None)`) is told apart from a reserved
/// encoding (`None`).
fn access(size: u32, vector: bool, opc: u32) -> Option<Option<(Op, u8, bool)>> {
    let size8 = size as u8;
    Some(Some(match (vector, opc) {
        (true, 0) => (Op::StrV, size8, false),
        (true, 1) => (Op::LdrV, size8, false),
        (true, 2) if size == 0 => (Op::StrV, 4, false),
        (true, 3) if size == 0 => (Op::LdrV, 4, false),
        (true, _) => return None,
        (false, 0) => (Op::Str, size8, size == 3),
        (false, 1) => (Op::Ldr, size8, size == 3),
        (false, 2) if size == 3 => return Some(None),
        (false, 2) => (Op::Ldrs, size8, true),
        (false, _) if size < 2 => (Op::Ldrs, size8, false),
        (false, _) => return None,
    }))
}

fn register(word: u32) -> Inst {
    let ill = Inst::illegal(word);
    let (size, vector, opc) = (bits(word, 30, 2), bits(word, 26, 1) == 1, bits(word, 22, 2));
    let (rn, rt) = (or_sp(bits(word, 5, 5)), bits(word, 0, 5));
    let unsigned_offset = bits(word, 24, 1) == 1;
    let form = bits(word, 10, 2);
    if !unsigned_offset && bits(word, 21, 1) == 1 && form == 0b00 {
        return if vector { ill } else { atomic(word) };
    }
    let Some(access) = access(size, vector, opc) else { return ill };
    let Some((op, size, sf)) = access else {
        // `prfm`, in any addressing form that exists: an unsigned or unscaled offset, or a
        // register whose extension is one a load has.
        let by_register = bits(word, 21, 1) == 1 && form == 2 && bits(word, 14, 1) == 1;
        let exists = unsigned_offset || bits(word, 21, 1) == 0 && form == 0 || by_register;
        return if exists { Inst::new(Op::Nop, word) } else { ill };
    };
    let rd = if vector { rt as u8 } else { or_zr(rt) };
    let base = Inst { op, rd, rn, size, sf, ..Inst::new(op, word) };
    if unsigned_offset {
        return Inst { imm: i64::from(bits(word, 10, 12)).wrapping_shl(u32::from(size)), ..base };
    }
    let imm9 = sext(bits(word, 12, 9), 9);
    match (bits(word, 21, 1), form) {
        // Unscaled, and the unprivileged forms (`ldtr`, `sttr`), which are the same at EL0
        // and which the vector registers do not have.
        (0, 0b10) if vector => ill,
        (0, 0b00 | 0b10) => Inst { imm: imm9, ..base },
        (0, 0b01) => Inst { imm: imm9, mode: Mode::Post, ..base },
        (0, _) => Inst { imm: imm9, mode: Mode::Pre, ..base },
        (_, 0b10) => {
            let option = bits(word, 13, 3) as u8;
            if option & 2 == 0 {
                return ill;
            }
            let amount = if bits(word, 12, 1) == 1 { size } else { 0 };
            let _ = Extend::of(option);
            Inst { rm: or_zr(bits(word, 16, 5)), mode: Mode::Extended, shift: option, amount, ..base }
        }
        _ => ill,
    }
}

/// The LSE atomic memory operations, and `ldapr`.
fn atomic(word: u32) -> Inst {
    let size = bits(word, 30, 2) as u8;
    let (rs, rn, rt) = (or_zr(bits(word, 16, 5)), or_sp(bits(word, 5, 5)), or_zr(bits(word, 0, 5)));
    let base = Inst { rd: rt, rn, ra: rs, size, sf: size == 3, ..Inst::new(Op::Illegal, word) };
    let op = match (bits(word, 15, 1), bits(word, 12, 3)) {
        (0, 0) => Op::Ldadd,
        (0, 1) => Op::Ldclr,
        (0, 2) => Op::Ldeor,
        (0, 3) => Op::Ldset,
        (0, 4) => Op::Ldsmax,
        (0, 5) => Op::Ldsmin,
        (0, 6) => Op::Ldumax,
        (0, _) => Op::Ldumin,
        (_, 0) => Op::Swp,
        // `ldapr`: a load in order.
        (_, 4) if bits(word, 22, 2) == 0b10 && rs == ZR => return Inst { op: Op::Ldr, ra: ZR, ..base },
        _ => return Inst::illegal(word),
    };
    Inst { op, ..base }
}

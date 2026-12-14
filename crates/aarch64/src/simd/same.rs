//! Three registers of the same shape: `0 Q U 01110 size 1 Rm opcode 1 Rn Rd`, and the
//! scalar form `01 U 11110 size 1 Rm opcode 1 Rn Rd`.

use super::elem::Elem;
use super::fpvec::Fp;
use super::int::Int;
use super::lanes::{bit, field, Shape};
use super::plan::Op;
use super::sat::{Sat, Shift};

/// Element sizes an instruction exists for, as a set: bit `size`.
const BYTES: u8 = 0b0001;
const NOT_D: u8 = 0b0111;
const H_S: u8 = 0b0110;
const ALL: u8 = 0b1111;
const D: u8 = 0b1000;

struct Row {
    f: Elem,
    /// The sizes of the vector form, and of the scalar form.
    vector: u8,
    scalar: u8,
    pairwise: bool,
}

fn row(f: impl Into<Elem>, vector: u8, scalar: u8) -> Option<Row> {
    Some(Row { f: f.into(), vector, scalar, pairwise: false })
}

fn pairwise(f: impl Into<Elem>, vector: u8) -> Option<Row> {
    Some(Row { f: f.into(), vector, scalar: 0, pairwise: true })
}

#[rustfmt::skip]
fn integer(u: bool, opcode: u32) -> Option<Row> {
    let signed = !u;
    let shift = |round, saturate| Shift::ByReg { signed, round, saturate };
    match (opcode, u) {
        (0b00000, false) => row(Int::Shadd, NOT_D, 0),
        (0b00000, true) => row(Int::Uhadd, NOT_D, 0),
        (0b00001, false) => row(Sat::Sqadd, ALL, ALL),
        (0b00001, true) => row(Sat::Uqadd, ALL, ALL),
        (0b00010, false) => row(Int::Srhadd, NOT_D, 0),
        (0b00010, true) => row(Int::Urhadd, NOT_D, 0),
        (0b00100, false) => row(Int::Shsub, NOT_D, 0),
        (0b00100, true) => row(Int::Uhsub, NOT_D, 0),
        (0b00101, false) => row(Sat::Sqsub, ALL, ALL),
        (0b00101, true) => row(Sat::Uqsub, ALL, ALL),
        (0b00110, false) => row(Int::Cmgt, ALL, D),
        (0b00110, true) => row(Int::Cmhi, ALL, D),
        (0b00111, false) => row(Int::Cmge, ALL, D),
        (0b00111, true) => row(Int::Cmhs, ALL, D),
        (0b01000, _) => row(shift(false, false), ALL, D),
        (0b01001, _) => row(shift(false, true), ALL, ALL),
        (0b01010, _) => row(shift(true, false), ALL, D),
        (0b01011, _) => row(shift(true, true), ALL, ALL),
        (0b01100, false) => row(Int::Smax, NOT_D, 0),
        (0b01100, true) => row(Int::Umax, NOT_D, 0),
        (0b01101, false) => row(Int::Smin, NOT_D, 0),
        (0b01101, true) => row(Int::Umin, NOT_D, 0),
        (0b01110, false) => row(Int::Sabd, NOT_D, 0),
        (0b01110, true) => row(Int::Uabd, NOT_D, 0),
        (0b01111, false) => row(Int::Saba, NOT_D, 0),
        (0b01111, true) => row(Int::Uaba, NOT_D, 0),
        (0b10000, false) => row(Int::Add, ALL, D),
        (0b10000, true) => row(Int::Sub, ALL, D),
        (0b10001, false) => row(Int::Cmtst, ALL, D),
        (0b10001, true) => row(Int::Cmeq, ALL, D),
        (0b10010, false) => row(Int::Mla, NOT_D, 0),
        (0b10010, true) => row(Int::Mls, NOT_D, 0),
        (0b10011, false) => row(Int::Mul, NOT_D, 0),
        (0b10011, true) => row(Int::Pmul, BYTES, 0),
        (0b10100, false) => pairwise(Int::Smax, NOT_D),
        (0b10100, true) => pairwise(Int::Umax, NOT_D),
        (0b10101, false) => pairwise(Int::Smin, NOT_D),
        (0b10101, true) => pairwise(Int::Umin, NOT_D),
        (0b10110, _) => row(Sat::Sqdmulh { round: u }, H_S, H_S),
        (0b10111, false) => pairwise(Int::Add, ALL),
        _ => None,
    }
}

/// The bitwise instructions, which `size` tells apart.
const fn logical(u: bool, size: u8) -> Int {
    match (u, size) {
        (false, 0) => Int::And,
        (false, 1) => Int::Bic,
        (false, 2) => Int::Orr,
        (false, _) => Int::Orn,
        (true, 0) => Int::Eor,
        (true, 1) => Int::Bsl,
        (true, 2) => Int::Bit,
        (true, _) => Int::Bif,
    }
}

/// The floating-point instructions: the operation, whether it is pairwise, and whether it
/// has a scalar form. `second` is bit 23, which with `U` and the opcode names the operation.
#[rustfmt::skip]
const fn float(u: bool, second: bool, opcode: u32) -> Option<(Fp, bool, bool)> {
    Some(match (opcode, u, second) {
        (0b11000, false, false) => (Fp::Maxnm, false, false),
        (0b11000, false, true) => (Fp::Minnm, false, false),
        (0b11000, true, false) => (Fp::Maxnm, true, false),
        (0b11000, true, true) => (Fp::Minnm, true, false),
        (0b11001, false, false) => (Fp::Mla, false, false),
        (0b11001, false, true) => (Fp::Mls, false, false),
        (0b11010, false, false) => (Fp::Add, false, false),
        (0b11010, false, true) => (Fp::Sub, false, false),
        (0b11010, true, false) => (Fp::Add, true, false),
        (0b11010, true, true) => (Fp::Abd, false, true),
        (0b11011, false, false) => (Fp::Mulx, false, true),
        (0b11011, true, false) => (Fp::Mul, false, false),
        (0b11100, false, false) => (Fp::Cmeq, false, true),
        (0b11100, true, false) => (Fp::Cmge, false, true),
        (0b11100, true, true) => (Fp::Cmgt, false, true),
        (0b11101, true, false) => (Fp::Acge, false, true),
        (0b11101, true, true) => (Fp::Acgt, false, true),
        (0b11110, false, false) => (Fp::Max, false, false),
        (0b11110, false, true) => (Fp::Min, false, false),
        (0b11110, true, false) => (Fp::Max, true, false),
        (0b11110, true, true) => (Fp::Min, true, false),
        (0b11111, false, false) => (Fp::Recps, false, true),
        (0b11111, false, true) => (Fp::Rsqrts, false, true),
        (0b11111, true, false) => (Fp::Div, false, false),
        _ => return None,
    })
}

pub(super) fn decode(word: u32, scalar: bool) -> Option<Op> {
    let (q, u) = (bit(word, 30), bit(word, 29));
    let size = field(word, 22, 2) as u8;
    let opcode = field(word, 11, 5);
    let shape = |size: u8| if scalar { Some(Shape::scalar(size)) } else { (size < 3 || q).then_some(Shape::vector(size, q)) };
    if opcode >= 0b11000 {
        let (op, pairwise, has_scalar) = float(u, size & 2 != 0, opcode)?;
        if scalar && !has_scalar {
            return None;
        }
        let (f, shape) = (Elem::Fp(op), shape(2 | (size & 1))?);
        return Some(if pairwise { Op::Pair { f, shape } } else { Op::Map { f, shape } });
    }
    if opcode == 0b00011 {
        // The bitwise operations work on the register as doublewords.
        return (!scalar).then_some(Op::Map { f: logical(u, size).into(), shape: Shape::vector(3, q) });
    }
    let row = integer(u, opcode)?;
    let sizes = if scalar { row.scalar } else { row.vector };
    if sizes.wrapping_shr(size.into()) & 1 == 0 {
        return None;
    }
    let (f, shape) = (row.f, shape(size)?);
    Some(if row.pairwise { Op::Pair { f, shape } } else { Op::Map { f, shape } })
}

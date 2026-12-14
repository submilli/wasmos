//! One source register: `0 Q U 01110 size 10000 opcode 10 Rn Rd`, and the scalar form
//! `01 U 11110 size 10000 opcode 10 Rn Rd`.

use super::elem::Elem;
use super::fpvec::Fp;
use super::int::Int;
use super::lanes::{bit, field, Shape};
use super::plan::Op;
use super::sat::{ByImm, Clamp, Sat, Shift};
use crate::decode::Rounding;

/// Element sizes an instruction exists for, as a set: bit `size`.
const NONE: u8 = 0;
const BYTES: u8 = 0b0001;
const NOT_D: u8 = 0b0111;
const ALL: u8 = 0b1111;
const D: u8 = 0b1000;

/// What an integer instruction of the group is.
enum Kind {
    Map(Elem),
    /// On the register's bytes, whatever `size` says.
    Bytes(Int),
    Rev(u8),
    PairLong { accumulate: bool },
    /// To elements of half the width: `signed` is how the source is read.
    Narrow { signed: bool, clamp: Clamp },
    Shll,
}

fn map(f: impl Into<Elem>, vector: u8, scalar: u8) -> Option<(Kind, u8, u8)> {
    Some((Kind::Map(f.into()), vector, scalar))
}

/// The instruction, and the sizes of its vector and of its scalar form.
#[rustfmt::skip]
fn integer(u: bool, opcode: u32, size: u8) -> Option<(Kind, u8, u8)> {
    match (opcode, u) {
        (0b00000, false) => Some((Kind::Rev(3), NOT_D, NONE)),
        (0b00000, true) => Some((Kind::Rev(2), 0b0011, NONE)),
        (0b00001, false) => Some((Kind::Rev(1), BYTES, NONE)),
        (0b00010, _) => Some((Kind::PairLong { accumulate: false }, NOT_D, NONE)),
        (0b00110, _) => Some((Kind::PairLong { accumulate: true }, NOT_D, NONE)),
        (0b00011, false) => map(Sat::Suqadd, ALL, ALL),
        (0b00011, true) => map(Sat::Usqadd, ALL, ALL),
        (0b00100, false) => map(Int::Cls, NOT_D, NONE),
        (0b00100, true) => map(Int::Clz, NOT_D, NONE),
        (0b00101, false) => map(Int::Cnt, BYTES, NONE),
        // `not` and `rbit` work on bytes, and `size` tells them apart.
        (0b00101, true) if size == 0 => Some((Kind::Bytes(Int::Not), BYTES, NONE)),
        (0b00101, true) => Some((Kind::Bytes(Int::Rbit), 0b0010, NONE)),
        (0b00111, false) => map(Sat::Sqabs, ALL, ALL),
        (0b00111, true) => map(Sat::Sqneg, ALL, ALL),
        (0b01000, false) => map(Int::Cmgt0, ALL, D),
        (0b01000, true) => map(Int::Cmge0, ALL, D),
        (0b01001, false) => map(Int::Cmeq0, ALL, D),
        (0b01001, true) => map(Int::Cmle0, ALL, D),
        (0b01010, false) => map(Int::Cmlt0, ALL, D),
        (0b01011, false) => map(Int::Abs, ALL, D),
        (0b01011, true) => map(Int::Neg, ALL, D),
        (0b10010, false) => Some((Kind::Narrow { signed: false, clamp: Clamp::Wrap }, NOT_D, NONE)),
        (0b10010, true) => Some((Kind::Narrow { signed: true, clamp: Clamp::Unsigned }, NOT_D, NOT_D)),
        (0b10011, true) => Some((Kind::Shll, NOT_D, NONE)),
        (0b10100, false) => Some((Kind::Narrow { signed: true, clamp: Clamp::Signed }, NOT_D, NOT_D)),
        (0b10100, true) => Some((Kind::Narrow { signed: false, clamp: Clamp::Unsigned }, NOT_D, NOT_D)),
        _ => None,
    }
}

/// How a floating-point instruction of the group is shaped.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    /// Vector only, or vector and scalar.
    Vector,
    Both,
    Scalar,
    /// Single precision only (the estimates of unsigned numbers).
    Words,
    /// `fcvtn`, `fcvtl`, and `fcvtxn`, which exists from doubles only.
    Narrow,
    Widen,
    NarrowOdd,
}

/// The floating-point instructions. `second` is bit 23, which with `U` and the opcode names
/// the operation.
#[rustfmt::skip]
fn float(u: bool, second: bool, opcode: u32) -> Option<(Elem, Form)> {
    use Rounding::{Away, Current, Down, Nearest, Up, Zero};
    let fp = |op: Fp, form: Form| Some((Elem::Fp(op), form));
    match (opcode, u, second) {
        (0b10110, false, false) => fp(Fp::Narrow, Form::Narrow),
        (0b10111, false, false) => fp(Fp::Widen, Form::Widen),
        (0b10110, true, false) => fp(Fp::NarrowOdd, Form::NarrowOdd),
        (0b11000, false, false) => fp(Fp::Rint(Nearest), Form::Vector),
        (0b11000, false, true) => fp(Fp::Rint(Up), Form::Vector),
        (0b11000, true, false) => fp(Fp::Rint(Away), Form::Vector),
        (0b11001, false, false) => fp(Fp::Rint(Down), Form::Vector),
        (0b11001, false, true) => fp(Fp::Rint(Zero), Form::Vector),
        // `frintx` raises Inexact, which is not kept; `frinti` does not.
        (0b11001, true, _) => fp(Fp::Rint(Current), Form::Vector),
        (0b11010, false, false) => fp(Fp::ToSigned(Nearest, 0), Form::Both),
        (0b11010, false, true) => fp(Fp::ToSigned(Up, 0), Form::Both),
        (0b11010, true, false) => fp(Fp::ToUnsigned(Nearest, 0), Form::Both),
        (0b11010, true, true) => fp(Fp::ToUnsigned(Up, 0), Form::Both),
        (0b11011, false, false) => fp(Fp::ToSigned(Down, 0), Form::Both),
        (0b11011, false, true) => fp(Fp::ToSigned(Zero, 0), Form::Both),
        (0b11011, true, false) => fp(Fp::ToUnsigned(Down, 0), Form::Both),
        (0b11011, true, true) => fp(Fp::ToUnsigned(Zero, 0), Form::Both),
        (0b11100, false, false) => fp(Fp::ToSigned(Away, 0), Form::Both),
        (0b11100, true, false) => fp(Fp::ToUnsigned(Away, 0), Form::Both),
        (0b11100, false, true) => Some((Elem::Urecpe, Form::Words)),
        (0b11100, true, true) => Some((Elem::Ursqrte, Form::Words)),
        (0b11101, false, false) => fp(Fp::FromSigned(0), Form::Both),
        (0b11101, true, false) => fp(Fp::FromUnsigned(0), Form::Both),
        (0b11101, false, true) => fp(Fp::Recpe, Form::Both),
        (0b11101, true, true) => fp(Fp::Rsqrte, Form::Both),
        (0b01100, false, true) => fp(Fp::Cmgt0, Form::Both),
        (0b01100, true, true) => fp(Fp::Cmge0, Form::Both),
        (0b01101, false, true) => fp(Fp::Cmeq0, Form::Both),
        (0b01101, true, true) => fp(Fp::Cmle0, Form::Both),
        (0b01110, false, true) => fp(Fp::Cmlt0, Form::Both),
        (0b01111, false, true) => fp(Fp::Abs, Form::Vector),
        (0b01111, true, true) => fp(Fp::Neg, Form::Vector),
        (0b11111, true, true) => fp(Fp::Sqrt, Form::Vector),
        (0b11111, false, true) => fp(Fp::Recpx, Form::Scalar),
        _ => None,
    }
}

pub(super) fn decode(word: u32, scalar: bool) -> Option<Op> {
    let (q, u) = (bit(word, 30), bit(word, 29));
    let size = field(word, 22, 2) as u8;
    let opcode = field(word, 12, 5);
    let Some((kind, vector, in_scalar)) = integer(u, opcode, size) else {
        return decode_float(word, scalar);
    };
    let sizes = if scalar { in_scalar } else { vector };
    if sizes.wrapping_shr(size.into()) & 1 == 0 {
        return None;
    }
    // A narrow or a long instruction works on half a register, whatever its size.
    let halves = if scalar { 1 } else { Shape::vector(size, false).count };
    let shape = if scalar { Shape::scalar(size) } else { Shape::vector(size, q) };
    Some(match kind {
        Kind::Narrow { signed, clamp } => {
            let shift = ByImm { signed, round: false, amount: 0, clamp, narrow: true, accumulate: false };
            Op::Narrow { f: Shift::ByImm(shift).into(), size, count: halves, upper: q && !scalar }
        }
        Kind::Shll => {
            // `shll`: by the width of the source's elements.
            let amount = 8_i8.wrapping_shl(size.into());
            let shift = ByImm { signed: false, round: false, amount, clamp: Clamp::Wrap, narrow: false, accumulate: false };
            let f = Shift::ByImm(shift).into();
            Op::Long { f, size, count: halves, upper: q, signed: false, wide_n: false }
        }
        _ if size == 3 && !q && !scalar => return None,
        Kind::Map(f) => Op::Map { f, shape },
        Kind::Bytes(f) => Op::Map { f: f.into(), shape: Shape::vector(0, q) },
        Kind::Rev(group) => Op::Rev { group, shape },
        Kind::PairLong { accumulate } => Op::PairLong { signed: !u, accumulate, shape },
    })
}

fn decode_float(word: u32, scalar: bool) -> Option<Op> {
    let (q, u) = (bit(word, 30), bit(word, 29));
    let double = bit(word, 22);
    let (f, form) = float(u, bit(word, 23), field(word, 12, 5))?;
    let size: u8 = if double { 3 } else { 2 };
    match form {
        // Between two formats: the bit that says double elsewhere names the wider one here.
        Form::Widen if !scalar => {
            let size = size.wrapping_sub(1);
            let count = Shape::vector(size, false).count;
            return Some(Op::Long { f, size, count, upper: q, signed: false, wide_n: false });
        }
        Form::Narrow if !scalar => {
            let size = size.wrapping_sub(1);
            return Some(Op::Narrow { f, size, count: Shape::vector(size, false).count, upper: q });
        }
        Form::NarrowOdd if double => {
            return Some(Op::Narrow { f, size: 2, count: if scalar { 1 } else { 2 }, upper: q && !scalar });
        }
        Form::Widen | Form::Narrow | Form::NarrowOdd => return None,
        Form::Words if double || scalar => return None,
        Form::Vector if scalar => return None,
        Form::Scalar if !scalar => return None,
        Form::Vector | Form::Both | Form::Scalar | Form::Words => {}
    }
    if scalar {
        Some(Op::Map { f, shape: Shape::scalar(size) })
    } else {
        (!double || q).then_some(Op::Map { f, shape: Shape::vector(size, q) })
    }
}

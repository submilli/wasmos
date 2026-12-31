//! Maps a decoded SIMD `Plan` into the compiler-facing [`Compiled`] [`Form`].

use super::elem::Elem;
use super::form::{Compiled, Form, Fp, Lane, NarrowClamp, Transfer};
use super::fpvec;
use super::int::Int;
use super::lanes::{bits, Shape};
use super::mem::{Access, Elements};
use super::plan::{ImmOp, Op, Plan};
use super::sat::{ByImm, Clamp, Sat, Shift};
use crate::decode::Rounding;

/// What translated code compiles of the instruction `word`, or `None` if the executor runs
/// it.
#[must_use]
pub fn form(word: u32) -> Option<Compiled> {
    let plan = super::decode::decode(word)?;
    if let Some((pick_size, index)) = plan.pick {
        let form = match plan.op {
            Op::Map { f: Elem::Fp(op), shape } if pick_size == shape.size => {
                Form::FpLanes { op: fp_op(op)?, double: fp_double(shape.size)?, count: shape.count, pick: Some(index) }
            }
            Op::Map { f, shape } if pick_size == shape.size => {
                Form::Lanes { op: lane(f, shape.size)?, size: shape.size, count: shape.count, pick: Some(index) }
            }
            Op::Long { f, size, count, upper, signed, wide_n } if pick_size == size => {
                let op = lane(f, size.wrapping_add(1))?;
                long_ok(op, size, count, upper, wide_n)
                    .then_some(Form::Long { op, size, count, upper, signed, wide_n, pick: Some(index) })?
            }
            _ => return None,
        };
        return Some(Compiled { form, rd: plan.rd, rn: plan.rn, rm: plan.rm });
    }
    let form = match plan.op {
        Op::Map { f: Elem::Fp(op), shape } => {
            Form::FpLanes { op: fp_op(op)?, double: fp_double(shape.size)?, count: shape.count, pick: None }
        }
        Op::Map { f, shape } => Form::Lanes { op: lane(f, shape.size)?, size: shape.size, count: shape.count, pick: None },
        Op::Pair { f: Elem::Fp(op), shape } => {
            let op = fp_op(op)?;
            let double = fp_double(shape.size)?;
            matches!(op, Fp::Add | Fp::Max | Fp::Min | Fp::Maxnm | Fp::Minnm)
                .then_some(Form::FpPairs { op, double, q: width(shape)? })?
        }
        Op::Pair { f, shape } => {
            let op = lane(f, shape.size)?;
            matches!(op, Lane::Add | Lane::Smax | Lane::Smin | Lane::Umax | Lane::Umin)
                .then_some(Form::Pairs { op, size: shape.size, q: width(shape)? })?
        }
        Op::PairLong { signed, accumulate, shape } => {
            Form::PairLong { size: shape.size, q: width(shape)?, signed, accumulate }
        }
        Op::Across { f: Elem::Fp(op), shape } => {
            let op = fp_op(op)?;
            let double = fp_double(shape.size)?;
            matches!(op, Fp::Add | Fp::Max | Fp::Min | Fp::Maxnm | Fp::Minnm)
                .then_some(Form::FpReduce { op, double, count: shape.count })?
        }
        Op::Across { f, shape } => {
            let op = lane(f, shape.size)?;
            let q = u32::from(shape.count).wrapping_mul(shape.bits()) == 128;
            matches!(op, Lane::Add | Lane::Smax | Lane::Smin | Lane::Umax | Lane::Umin)
                .then_some(Form::Reduce { op, size: shape.size, q })?
        }
        Op::AcrossLong { signed, shape } => {
            let q = u32::from(shape.count).wrapping_mul(shape.bits()) == 128;
            Form::ReduceLong { size: shape.size, q, signed }
        }
        Op::Table { len, keep, q } => Form::Table { len, keep, q },
        Op::Long { f: Elem::Fp(fpvec::Fp::Widen), size: 2, count: 2, upper, .. } => Form::FpWiden { upper },
        Op::Long { f, size, count, upper, signed, wide_n } => {
            let op = lane(f, size.wrapping_add(1))?;
            long_ok(op, size, count, upper, wide_n)
                .then_some(Form::Long { op, size, count, upper, signed, wide_n, pick: None })?
        }
        Op::Narrow { f: Elem::Fp(fpvec::Fp::Narrow), size: 2, count: 2, upper } => Form::FpNarrow { upper },
        Op::Narrow { f: Elem::Int(Int::HighHalf { sub, round }), size, count, upper } => {
            (u32::from(count).wrapping_mul(bits(size)) == 64).then_some(Form::HighHalf { sub, round, size, upper })?
        }
        Op::Narrow { f: Elem::Shift(Shift::ByImm(shift)), size, count, upper } => {
            narrow_shift(shift, size, count, upper)?
        }
        Op::Uzp { .. } | Op::Trn { .. } | Op::Zip { .. } | Op::Ext { .. } | Op::Rev { .. } => shuffle(&plan)?,
        Op::DupElement { .. } | Op::InsElement { .. } => shuffle(&plan)?,
        Op::Imm { value, how, q } => match how {
            ImmOp::Set => Form::Constant { value },
            ImmOp::Orr => Form::Bits { value, set: true, q },
            ImmOp::Bic => Form::Bits { value, set: false, q },
        },
        Op::DupGeneral { shape } => Form::Splat { size: shape.size, q: width(shape)? },
        Op::InsGeneral { size, to } => Form::Insert { size, index: to },
        Op::Umov { size, index } => Form::Extract { size, index, signed: false, wide: true },
        Op::Smov { size, index, wide } => Form::Extract { size, index, signed: true, wide },
        Op::Load(access) => Form::Load(transfer(access)),
        Op::Store(access) => Form::Store(transfer(access)),
        _ => return None,
    };
    Some(Compiled { form, rd: plan.rd, rn: plan.rn, rm: plan.rm })
}

fn long_ok(op: Lane, size: u8, count: u8, upper: bool, wide_n: bool) -> bool {
    let wide = size.wrapping_add(1);
    let shape_ok = u32::from(count).wrapping_mul(bits(wide)) == 128 || (count == 1 && !upper && !wide_n);
    let op_ok = matches!(
        op,
        Lane::Add
            | Lane::Sub
            | Lane::Mul
            | Lane::Mla
            | Lane::Mls
            | Lane::Pmul
            | Lane::Sabd
            | Lane::Uabd
            | Lane::Saba
            | Lane::Uaba
            | Lane::Sqdmull
            | Lane::Sqdmlal
            | Lane::Sqdmlsl
            | Lane::Shl(_)
    );
    shape_ok && op_ok
}

fn narrow_shift(shift: ByImm, size: u8, count: u8, upper: bool) -> Option<Form> {
    if !shift.narrow || shift.accumulate || shift.amount > 0 {
        return None;
    }
    let whole = u32::from(count).wrapping_mul(bits(size)) == 64;
    if !whole && !(count == 1 && !upper) {
        return None;
    }
    let clamp = match (shift.signed, shift.clamp) {
        (_, Clamp::Wrap) => NarrowClamp::Wrap,
        (true, Clamp::Signed) => NarrowClamp::Signed,
        (false, Clamp::Unsigned) => NarrowClamp::Unsigned,
        (true, Clamp::Unsigned) => NarrowClamp::SignedToUnsigned,
        _ => return None,
    };
    Some(Form::Narrow { shift: shift.amount.unsigned_abs(), size, count, upper, round: shift.round, clamp })
}

/// Whether a shape fills a register (`Some(true)`) or its lower half; `None` for a scalar of
/// less than 64 bits.
fn width(shape: Shape) -> Option<bool> {
    match u32::from(shape.count).wrapping_mul(shape.bits()) {
        128 => Some(true),
        64 => Some(false),
        _ => None,
    }
}

const fn fp_double(size: u8) -> Option<bool> {
    match size {
        2 => Some(false),
        3 => Some(true),
        _ => None,
    }
}

const fn fp_rounding(rounding: Rounding) -> Option<Rounding> {
    match rounding {
        Rounding::Nearest | Rounding::Current => Some(Rounding::Nearest),
        Rounding::Up | Rounding::Down | Rounding::Zero => Some(rounding),
        Rounding::Away => None,
    }
}

#[rustfmt::skip]
fn fp_op(op: fpvec::Fp) -> Option<Fp> {
    Some(match op {
        fpvec::Fp::Add => Fp::Add, fpvec::Fp::Sub => Fp::Sub,
        fpvec::Fp::Mul => Fp::Mul, fpvec::Fp::Div => Fp::Div,
        fpvec::Fp::Mla => Fp::Mla, fpvec::Fp::Mls => Fp::Mls,
        fpvec::Fp::Max => Fp::Max, fpvec::Fp::Min => Fp::Min,
        fpvec::Fp::Maxnm => Fp::Maxnm, fpvec::Fp::Minnm => Fp::Minnm,
        fpvec::Fp::Abd => Fp::Abd,
        fpvec::Fp::Cmeq => Fp::Cmeq, fpvec::Fp::Cmge => Fp::Cmge, fpvec::Fp::Cmgt => Fp::Cmgt,
        fpvec::Fp::Acge => Fp::Acge, fpvec::Fp::Acgt => Fp::Acgt,
        fpvec::Fp::Cmeq0 => Fp::Cmeq0, fpvec::Fp::Cmge0 => Fp::Cmge0, fpvec::Fp::Cmgt0 => Fp::Cmgt0,
        fpvec::Fp::Cmle0 => Fp::Cmle0, fpvec::Fp::Cmlt0 => Fp::Cmlt0,
        fpvec::Fp::Abs => Fp::Abs, fpvec::Fp::Neg => Fp::Neg, fpvec::Fp::Sqrt => Fp::Sqrt,
        fpvec::Fp::Rint(r) => Fp::Rint(fp_rounding(r)?),
        fpvec::Fp::FromSigned(0) => Fp::FromSigned,
        fpvec::Fp::FromUnsigned(0) => Fp::FromUnsigned,
        fpvec::Fp::ToSigned(r, 0) => Fp::ToSigned(fp_rounding(r)?),
        fpvec::Fp::ToUnsigned(r, 0) => Fp::ToUnsigned(fp_rounding(r)?),
        _ => return None,
    })
}

/// The lane operation `f` is on lanes of `size`, if it is one.
fn lane(f: Elem, size: u8) -> Option<Lane> {
    let width = bits(size);
    Some(match f {
        Elem::Int(op) => int(op, size)?,
        Elem::Sat(op) => sat(op, size)?,
        Elem::Shift(Shift::Sli(places)) if u32::from(places) < width => Lane::Sli(places),
        Elem::Shift(Shift::Sri(places)) if u32::from(places) <= width => Lane::Sri(places),
        Elem::Shift(Shift::ByReg { signed, round, saturate }) => Lane::ShiftReg { signed, round, saturate },
        Elem::Shift(Shift::ByImm(shift)) => {
            let ByImm { signed, round, amount, clamp, narrow, accumulate } = shift;
            if narrow {
                return None;
            }
            let places = amount.unsigned_abs();
            if amount >= 0 {
                if round || accumulate || u32::from(places) >= width {
                    return None;
                }
                match (signed, clamp) {
                    (_, Clamp::Wrap) => Lane::Shl(places),
                    (true, Clamp::Signed) => Lane::Sqshl(places),
                    (false, Clamp::Unsigned) => Lane::Uqshl(places),
                    (true, Clamp::Unsigned) => Lane::Sqshlu(places),
                    _ => return None,
                }
            } else {
                if clamp != Clamp::Wrap || u32::from(places) > width {
                    return None;
                }
                match (signed, round, accumulate) {
                    (false, false, false) => Lane::Ushr(places),
                    (true, false, false) => Lane::Sshr(places),
                    (false, false, true) => Lane::Usra(places),
                    (true, false, true) => Lane::Ssra(places),
                    (false, true, false) => Lane::Urshr(places),
                    (true, true, false) => Lane::Srshr(places),
                    (false, true, true) => Lane::Ursra(places),
                    (true, true, true) => Lane::Srsra(places),
                }
            }
        }
        _ => return None,
    })
}

#[rustfmt::skip]
fn int(op: Int, size: u8) -> Option<Lane> {
    Some(match op {
        Int::Add => Lane::Add, Int::Sub => Lane::Sub,
        Int::Mul => Lane::Mul, Int::Mla => Lane::Mla, Int::Mls => Lane::Mls,
        Int::Pmul if size <= 1 => Lane::Pmul,
        Int::And => Lane::And, Int::Bic => Lane::Bic, Int::Orr => Lane::Orr, Int::Orn => Lane::Orn,
        Int::Eor => Lane::Eor, Int::Not => Lane::Not,
        Int::Bsl => Lane::Bsl, Int::Bit => Lane::Bit, Int::Bif => Lane::Bif,
        Int::Cmeq => Lane::Cmeq, Int::Cmge => Lane::Cmge, Int::Cmgt => Lane::Cmgt,
        Int::Cmhi => Lane::Cmhi, Int::Cmhs => Lane::Cmhs, Int::Cmtst => Lane::Cmtst,
        Int::Cmeq0 => Lane::Cmeq0, Int::Cmge0 => Lane::Cmge0, Int::Cmgt0 => Lane::Cmgt0,
        Int::Cmle0 => Lane::Cmle0, Int::Cmlt0 => Lane::Cmlt0,
        Int::Smax => Lane::Smax, Int::Smin => Lane::Smin, Int::Umax => Lane::Umax, Int::Umin => Lane::Umin,
        Int::Sabd => Lane::Sabd, Int::Uabd => Lane::Uabd, Int::Saba => Lane::Saba, Int::Uaba => Lane::Uaba,
        Int::Shadd => Lane::Shadd, Int::Uhadd => Lane::Uhadd, Int::Srhadd => Lane::Srhadd,
        Int::Urhadd => Lane::Urhadd, Int::Shsub => Lane::Shsub, Int::Uhsub => Lane::Uhsub,
        Int::Abs => Lane::Abs, Int::Neg => Lane::Neg,
        Int::Cnt if size == 0 => Lane::Cnt,
        Int::Rbit if size == 0 => Lane::Rbit,
        Int::Cls if size < 3 => Lane::Cls,
        Int::Clz if size < 3 => Lane::Clz,
        _ => return None,
    })
}

#[rustfmt::skip]
fn sat(op: Sat, size: u8) -> Option<Lane> {
    Some(match op {
        Sat::Sqadd => Lane::Sqadd, Sat::Uqadd => Lane::Uqadd,
        Sat::Sqsub => Lane::Sqsub, Sat::Uqsub => Lane::Uqsub,
        Sat::Sqabs => Lane::Sqabs, Sat::Sqneg => Lane::Sqneg,
        Sat::Suqadd => Lane::Suqadd, Sat::Usqadd => Lane::Usqadd,
        Sat::Sqdmulh { round: false } if size == 1 || size == 2 => Lane::Sqdmulh,
        Sat::Sqdmulh { round: true } if size == 1 || size == 2 => Lane::Sqrdmulh,
        Sat::Sqdmull if size == 2 || size == 3 => Lane::Sqdmull,
        Sat::Sqdmlal if size == 2 || size == 3 => Lane::Sqdmlal,
        Sat::Sqdmlsl if size == 2 || size == 3 => Lane::Sqdmlsl,
        _ => return None,
    })
}

/// A form that moves bytes about as a shuffle: which bytes of which registers end where,
/// found by running it on registers whose bytes say where they are. Byte `i` of the first
/// source holds `i + 1` and of the second `i + 17`, so a zero in the result is a cleared
/// byte.
fn shuffle(plan: &Plan) -> Option<Form> {
    let reads = plan.reads();
    let mut sources = [(reads.d, plan.rd), (reads.n, plan.rn), (reads.m, plan.rm)]
        .into_iter()
        .filter_map(|(used, reg)| used.then_some(reg));
    let a = sources.next()?;
    let b = sources.next().unwrap_or(a);
    if sources.next().is_some() {
        return None;
    }
    let marked = |first: u8| u128::from_le_bytes(core::array::from_fn(|i| first.wrapping_add(i as u8)));
    let (first, second) = (marked(1), marked(17));
    let pick = |used: bool, reg: u8| match used {
        true if reg == a => first,
        true => second,
        false => 0,
    };
    let result = plan.vector(pick(reads.d, plan.rd), pick(reads.n, plan.rn), pick(reads.m, plan.rm), 0);
    let mask = result.to_le_bytes().map(|mark| if mark == 0 { 32 } else { mark.wrapping_sub(1) });
    Some(Form::Shuffle { a, b, mask })
}

/// A load or store of structures.
fn transfer(access: Access) -> Transfer {
    let Access { rt, registers, interleave, size, elements } = access;
    match elements {
        Elements::All { count } => {
            let q = u32::from(count).wrapping_mul(bits(size)) == 128;
            if interleave == 1 {
                Transfer::Registers { rt, registers, q }
            } else {
                Transfer::Interleaved { rt, registers, size, q }
            }
        }
        Elements::One { index } => Transfer::Lane { rt, registers, size, index },
        Elements::Replicate { count } => {
            let q = u32::from(count).wrapping_mul(bits(size)) == 128;
            Transfer::Replicate { rt, registers, size, q }
        }
    }
}

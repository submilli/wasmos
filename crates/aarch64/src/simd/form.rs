//! The instructions of the unit translated code compiles itself, described for a compiler.
//!
//! Translated code runs an Advanced SIMD instruction on the executor through a call of the
//! host (`docs/abi.md` §18.9), which is correct and slow. [`form`] tells it which ones it can
//! compile instead, and what each computes in terms a compiler of vectors has: operations on
//! lanes, a permutation of bytes, a constant, a lane to or from a general register, a load or
//! a store of structures. It is the same decoder the executor uses that says so, and every
//! word it describes it describes exactly: `tests::forms_compute_what_the_executor_does`
//! holds the two to one answer. A word it does not describe stays on the executor.

use super::elem::Elem;
use super::fpvec;
use super::int::Int;
use super::lanes::{bits, Shape};
use super::mem::{Access, Elements};
use super::plan::{ImmOp, Op, Plan};
use super::sat::{ByImm, Clamp, Shift};
use crate::decode::Rounding;

/// A floating-point operation on lanes of 32 or 64 bits (`double` false or true), of the
/// destination's `d` and the sources' `n` and `m`. Arithmetic follows the fixed model of
/// `crate::fp` (round to nearest, default NaN, no flags); `Abs` and `Neg` keep a NaN's bits.
/// Comparisons give all ones where they hold and zeros elsewhere; integer conversions
/// saturate at the destination's range and take NaN to zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[rustfmt::skip]
pub enum Fp {
    Add, Sub, Mul, Div,
    /// `d + n * m` and `d - n * m`, rounded once.
    Mla, Mls,
    Max, Min, Maxnm, Minnm,
    /// `|n - m|`.
    Abd,
    Cmeq, Cmge, Cmgt,
    /// `|n| >= |m|` and `|n| > |m|`.
    Acge, Acgt,
    /// `n` against zero: `==`, `>=`, `>`, `<=`, `<`.
    Cmeq0, Cmge0, Cmgt0, Cmle0, Cmlt0,
    Abs, Neg, Sqrt,
    /// Round to an integral value (`Nearest`, `Up`, `Down`, `Zero`).
    Rint(Rounding),
    /// Signed or unsigned integer lane to floating point of the same width.
    FromSigned, FromUnsigned,
    /// Floating point to signed or unsigned integer of the same width (`Nearest`, `Up`,
    /// `Down`, `Zero`), saturating, with NaN to zero.
    ToSigned(Rounding), ToUnsigned(Rounding),
}

/// An operation on the lanes of one size, of the destination's `d` and the sources' `n` and
/// `m`. The comparisons give all ones where they hold and zeros elsewhere.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[rustfmt::skip]
pub enum Lane {
    Add, Sub,
    /// Never of bytes.
    Mul,
    /// `d + n * m`, `d - n * m`; never of bytes.
    Mla, Mls,
    And, Bic, Orr, Orn, Eor,
    /// `!n`.
    Not,
    /// `n` where `d` is set and `m` elsewhere.
    Bsl,
    /// `n` where `m` is set and `d` elsewhere; `Bif`, `d` where `m` is set and `n` elsewhere.
    Bit, Bif,
    Cmeq, Cmge, Cmgt, Cmhi, Cmhs,
    /// `n & m` is not zero.
    Cmtst,
    /// `n` against zero: `==`, `>=`, `>`, `<=`, `<`, signed.
    Cmeq0, Cmge0, Cmgt0, Cmle0, Cmlt0,
    Smax, Smin, Umax, Umin,
    /// `|n - m|`, and `d` plus that.
    Sabd, Uabd, Saba, Uaba,
    /// `(n + m) >> 1` without losing the carry, and rounded up.
    Shadd, Uhadd, Srhadd, Urhadd,
    /// Of `n`; `Cnt` of bytes only.
    Abs, Neg, Cnt,
    /// `n` shifted left, or right with zeros or with its sign, by `1..=width` places (`0..width`
    /// to the left).
    Shl(u8), Ushr(u8), Sshr(u8),
    /// `d` plus `n` shifted right.
    Usra(u8), Ssra(u8),
    /// `n` shifted left, or right with zeros, into `d`, which keeps the bits the shift
    /// vacates: by `0..width` places to the left, `1..=width` to the right.
    Sli(u8), Sri(u8),
}

/// How a structure load or store moves memory (`ld1`..`ld4`, `st1`..`st4`, their one-lane
/// forms, and `ld1r`..`ld4r`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transfer {
    /// `registers` registers from `rt` on, each after the other in memory; `v0` follows
    /// `v31`. Each is sixteen bytes, or eight if not `q`, and a load clears the rest.
    Registers { rt: u8, registers: u8, q: bool },
    /// `registers` (`2..=4`) registers from `rt` on (`v0` follows `v31`), whose elements of
    /// `1 << size` bytes alternate in memory: element `e` of register `r` is at
    /// `(e * registers + r) << size` bytes from the base. Each register holds sixteen bytes,
    /// or eight if not `q`, and a load clears the rest.
    Interleaved { rt: u8, registers: u8, size: u8, q: bool },
    /// Lane `index` of `1 << size` bytes of each of `registers` registers from `rt` on (`v0`
    /// follows `v31`), one after the other in memory. A load keeps the other lanes of each
    /// register.
    Lane { rt: u8, registers: u8, size: u8, index: u8 },
    /// Loads of `1 << size` bytes, one after the other, each into every lane of that size of
    /// one of `registers` registers from `rt` on: sixteen bytes of them, or eight if not `q`
    /// and the rest cleared.
    Replicate { rt: u8, registers: u8, size: u8, q: bool },
}

impl Transfer {
    /// The bytes the instruction moves.
    #[must_use]
    pub const fn bytes(&self) -> u8 {
        match *self {
            Self::Registers { registers, q, .. } | Self::Interleaved { registers, q, .. } => {
                registers.wrapping_mul(if q { 16 } else { 8 })
            }
            Self::Lane { registers, size, .. } | Self::Replicate { registers, size, .. } => {
                registers.wrapping_shl(size as u32 & 3)
            }
        }
    }
}

/// What an instruction computes. Lanes are of `1 << size` bytes. Where the result is a
/// vector of 64 bits (`q` false) the upper half of the destination is cleared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    /// `rd` from the same lanes of `rd`, `rn` and `rm`.
    Lanes { op: Lane, size: u8, q: bool },
    /// Floating-point `op` on `count` lanes of 64 bits if `double` and 32 if not, from `rd`,
    /// `rn` and `rm`; the rest of `rd` is cleared. With `pick`, lane `index` of `rm` supplies
    /// `m` for every lane.
    FpLanes { op: Fp, double: bool, count: u8, pick: Option<u8> },
    /// Lane `i` of `rd` from lanes `2i` and `2i + 1` of `rn` followed by `rm`, as `n` and `m`.
    Pairs { op: Lane, size: u8, q: bool },
    /// Floating-point pairwise `op` (`Add`, `Max`, `Min`, `Maxnm`, `Minnm`) of `rn` followed
    /// by `rm`.
    FpPairs { op: Fp, double: bool, q: bool },
    /// Lane 0 of `rd` from all the lanes of `rn`, combined by `op` (`Add`, `Smax`, `Smin`,
    /// `Umax`, `Umin`); the rest of `rd` cleared.
    Reduce { op: Lane, size: u8, q: bool },
    /// Lane 0 of `rd` from the first `count` lanes of `rn`, combined pairwise in a tree by
    /// floating-point `op` (`Add`, `Max`, `Min`, `Maxnm`, `Minnm`); the rest of `rd` cleared.
    FpReduce { op: Fp, double: bool, count: u8 },
    /// `fcvtl`/`fcvtl2`: the two single-precision lanes in one half of `rn` (the upper if
    /// `upper`) promoted to double precision in `rd`.
    FpWiden { upper: bool },
    /// `fcvtn`/`fcvtn2`: the two double-precision lanes of `rn` demoted to single precision in
    /// the lower half of `rd` (upper cleared), or if `upper` in the upper half (lower kept).
    FpNarrow { upper: bool },
    /// Lane 0 of `rd`, of twice `size`, is the sum of all the lanes of `rn`, each extended
    /// with its sign if `signed`; the rest of `rd` cleared.
    ReduceLong { size: u8, q: bool, signed: bool },
    /// Byte `i` of `rd` is byte `j` of the `len` registers from `rn` on (`v0` follows `v31`),
    /// taken as one table, where `j` is byte `i` of `rm`. Where `j` is past the table it is
    /// zero, or if `keep` what `rd` held.
    Table { len: u8, keep: bool, q: bool },
    /// Lanes of twice `size` from those of `size` in one half of `rn` and of `rm`, the upper
    /// if `upper`, extended with their sign if `signed`; then `op` at the wide size, which
    /// reads the whole `rd`. `wide_n` takes `rn` whole instead, at the wide size.
    Long { op: Lane, size: u8, upper: bool, signed: bool, wide_n: bool },
    /// The lanes of `rn`, of twice `size`, shifted right by `shift` and cut to `size`: into
    /// the lower half of `rd`, which is cleared above them, or if `upper` into its upper half,
    /// which keeps the lower.
    Narrow { shift: u8, size: u8, upper: bool },
    /// Byte `i` of `rd` is byte `mask[i]` of the 32 bytes of `a` followed by `b`, or zero
    /// where `mask[i]` is 32 or more.
    Shuffle { a: u8, b: u8, mask: [u8; 16] },
    /// `rd` is `value`.
    Constant { value: u128 },
    /// `rd` with the bits of `value` set, or cleared if not `set`.
    Bits { value: u128, set: bool, q: bool },
    /// Every lane of `rd` is the general register `rn`, cut to the size.
    Splat { size: u8, q: bool },
    /// Lane `index` of `rd` is the general register `rn`, cut to the size; the others stay.
    Insert { size: u8, index: u8 },
    /// The general register `rd` is lane `index` of `rn`: zero-extended, or if `signed`
    /// sign-extended to 64 bits if `wide` and to 32 if not.
    Extract { size: u8, index: u8, signed: bool, wide: bool },
    /// A load from or a store to the address in the general register `rn`.
    Load(Transfer),
    Store(Transfer),
}

/// An instruction of the unit with its register fields: the SIMD registers, or the general
/// one where its form says so.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Compiled {
    pub form: Form,
    pub rd: u8,
    pub rn: u8,
    pub rm: u8,
}

/// What translated code compiles of the instruction `word`, or `None` if the executor runs
/// it.
#[must_use]
pub fn form(word: u32) -> Option<Compiled> {
    let plan = super::decode::decode(word)?;
    if let Some((pick_size, index)) = plan.pick {
        let Op::Map { f: Elem::Fp(op), shape } = plan.op else { return None };
        let double = fp_double(shape.size)?;
        if pick_size != shape.size {
            return None;
        }
        let form = Form::FpLanes { op: fp_op(op)?, double, count: shape.count, pick: Some(index) };
        return Some(Compiled { form, rd: plan.rd, rn: plan.rn, rm: plan.rm });
    }
    let form = match plan.op {
        Op::Map { f: Elem::Fp(op), shape } => {
            Form::FpLanes { op: fp_op(op)?, double: fp_double(shape.size)?, count: shape.count, pick: None }
        }
        Op::Map { f, shape } => {
            let q = width(shape)?;
            Form::Lanes { op: lane(f, shape.size)?, size: shape.size, q }
        }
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
            let wide = size.wrapping_add(1);
            // Lanes of the whole register; the scalar forms have one.
            if u32::from(count).wrapping_mul(bits(wide)) != 128 {
                return None;
            }
            let op = lane(f, wide)?;
            let fits = matches!(op, Lane::Add | Lane::Sub | Lane::Mul | Lane::Mla | Lane::Mls | Lane::Shl(_));
            fits.then_some(Form::Long { op, size, upper, signed, wide_n })?
        }
        Op::Narrow { f: Elem::Fp(fpvec::Fp::Narrow), size: 2, count: 2, upper } => Form::FpNarrow { upper },
        Op::Narrow { f: Elem::Shift(Shift::ByImm(shift)), size, count, upper } => {
            let plain = ByImm { amount: shift.amount, ..WRAP_NARROW };
            let whole = u32::from(count).wrapping_mul(bits(size)) == 64;
            (shift == plain && shift.amount <= 0 && whole)
                .then_some(Form::Narrow { shift: shift.amount.unsigned_abs(), size, upper })?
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

/// `xtn` and `shrn`: to half the width, the low bits.
const WRAP_NARROW: ByImm =
    ByImm { signed: false, round: false, amount: 0, clamp: Clamp::Wrap, narrow: true, accumulate: false };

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
        Elem::Shift(Shift::Sli(places)) if u32::from(places) < width => Lane::Sli(places),
        Elem::Shift(Shift::Sri(places)) if u32::from(places) <= width => Lane::Sri(places),
        Elem::Shift(Shift::ByImm(shift)) => {
            let ByImm { signed, round, amount, clamp, narrow, accumulate } = shift;
            if round || narrow || clamp != Clamp::Wrap {
                return None;
            }
            let places = amount.unsigned_abs();
            match (amount >= 0, signed, accumulate) {
                (true, _, false) if u32::from(places) < width => Lane::Shl(places),
                (false, false, false) => Lane::Ushr(places),
                (false, true, false) => Lane::Sshr(places),
                (false, false, true) => Lane::Usra(places),
                (false, true, true) => Lane::Ssra(places),
                _ => return None,
            }
        }
        _ => return None,
    })
}

#[rustfmt::skip]
fn int(op: Int, size: u8) -> Option<Lane> {
    Some(match op {
        Int::Add => Lane::Add, Int::Sub => Lane::Sub,
        // Cranelift has no product of bytes on every host.
        Int::Mul if size > 0 => Lane::Mul,
        Int::Mla if size > 0 => Lane::Mla,
        Int::Mls if size > 0 => Lane::Mls,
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
        Int::Urhadd => Lane::Urhadd,
        Int::Abs => Lane::Abs, Int::Neg => Lane::Neg,
        Int::Cnt if size == 0 => Lane::Cnt,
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
    // Each register gets the marks of the source it is; a register that is neither is not
    // read.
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

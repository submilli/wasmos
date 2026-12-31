//! The instructions of the unit translated code compiles itself, described for a compiler.
//!
//! Translated code runs an Advanced SIMD instruction on the executor through a call of the
//! host (`docs/abi.md` §18.9), which is correct and slow. [`form`] tells it which ones it can
//! compile instead, and what each computes in terms a compiler of vectors has: operations on
//! lanes, a permutation of bytes, a constant, a lane to or from a general register, a load or
//! a store of structures. It is the same decoder the executor uses that says so, and every
//! word it describes it describes exactly: `form_tests::forms_compute_what_the_executor_does`
//! holds the two to one answer. A word it does not describe stays on the executor.

use crate::decode::Rounding;

pub use super::form_plan::form;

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
    Add, Sub, Mul,
    /// `d + n * m`, `d - n * m`.
    Mla, Mls,
    /// Carryless product of polynomials over GF(2) (8-bit in `Lanes`, 8x8->16 in `Long`).
    Pmul,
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
    /// `(n + m) >> 1` and `(n - m) >> 1` without losing the carry, and rounded up for adds.
    Shadd, Uhadd, Srhadd, Urhadd, Shsub, Uhsub,
    /// Saturating add, subtract, abs, neg, and mixed-sign accumulate into `d`.
    Sqadd, Uqadd, Sqsub, Uqsub, Sqabs, Sqneg, Suqadd, Usqadd,
    /// Saturating doubling multiply high (`(2*n*m) >> W`), optionally rounded (`sqrdmulh`).
    Sqdmulh, Sqrdmulh,
    /// Saturating doubling multiply long (`2*n*m` of widened lanes) and accumulate into `d`.
    Sqdmull, Sqdmlal, Sqdmlsl,
    /// Of `n`: `Cnt` and `Rbit` of bytes only, `Cls` and `Clz` of 8/16/32-bit lanes.
    Abs, Neg, Cnt, Cls, Clz, Rbit,
    /// `n` shifted left, or right with zeros or with its sign, by `1..=width` places (`0..width`
    /// to the left). `Urshr`/`Srshr` round half up.
    Shl(u8), Ushr(u8), Sshr(u8), Urshr(u8), Srshr(u8),
    /// `d` plus `n` shifted right (optionally rounded).
    Usra(u8), Ssra(u8), Ursra(u8), Srsra(u8),
    /// Saturating left shift by `0..width`: signed->signed, unsigned->unsigned, signed->unsigned.
    Sqshl(u8), Uqshl(u8), Sqshlu(u8),
    /// Shift by the signed low byte of `m` (positive left, negative right).
    ShiftReg { signed: bool, round: bool, saturate: bool },
    /// `n` shifted left, or right with zeros, into `d`, which keeps the bits the shift
    /// vacates: by `0..width` places to the left, `1..=width` to the right.
    Sli(u8), Sri(u8),
}

/// How a narrowing shift brings a wide lane into the narrow width.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NarrowClamp {
    /// Low bits (wrapping).
    Wrap,
    /// Signed source clamped to the signed narrow range.
    Signed,
    /// Unsigned source clamped to the unsigned narrow range.
    Unsigned,
    /// Signed source clamped to the unsigned narrow range (`sqxtun`, `sqshrun`, `sqrshrun`).
    SignedToUnsigned,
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
    /// `rd` from `count` lanes of `1 << size` bytes of `rd`, `rn` and `rm`; the rest of `rd`
    /// is cleared. With `pick`, lane `index` of `rm` supplies `m` for every lane.
    Lanes { op: Lane, size: u8, count: u8, pick: Option<u8> },
    /// Floating-point `op` on `count` lanes of 64 bits if `double` and 32 if not, from `rd`,
    /// `rn` and `rm`; the rest of `rd` is cleared. With `pick`, lane `index` of `rm` supplies
    /// `m` for every lane.
    FpLanes { op: Fp, double: bool, count: u8, pick: Option<u8> },
    /// Lane `i` of `rd` from lanes `2i` and `2i + 1` of `rn` followed by `rm`, as `n` and `m`.
    Pairs { op: Lane, size: u8, q: bool },
    /// Floating-point pairwise `op` (`Add`, `Max`, `Min`, `Maxnm`, `Minnm`) of `rn` followed
    /// by `rm`.
    FpPairs { op: Fp, double: bool, q: bool },
    /// `saddlp`, `uaddlp`, `sadalp`, `uadalp`: adjacent lanes of `size` in `rn` extended to
    /// twice `size` and added, plus `rd` if `accumulate`.
    PairLong { size: u8, q: bool, signed: bool, accumulate: bool },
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
    /// `count` lanes of twice `size` from those of `size` in one half of `rn` and of `rm`,
    /// the upper if `upper`, extended with their sign if `signed`; then `op` at the wide size,
    /// which reads `rd`. `wide_n` takes `rn` whole instead, at the wide size. With `pick`,
    /// lane `index` of `rm` supplies `m`. Bits above `count` wide lanes are cleared.
    Long { op: Lane, size: u8, count: u8, upper: bool, signed: bool, wide_n: bool, pick: Option<u8> },
    /// `count` lanes of `rn` of twice `size`, shifted right by `shift` (rounded if `round`)
    /// and brought to `size` according to `clamp`: into the lower half of `rd` (rest cleared),
    /// or if `upper` into its upper half (lower kept).
    Narrow { shift: u8, size: u8, count: u8, upper: bool, round: bool, clamp: NarrowClamp },
    /// `addhn`, `raddhn`, `subhn`, `rsubhn` (and `2`): high half of `rn +/- rm` (optionally
    /// rounded) at `size + 1`, placed into the lower or upper half of `rd`.
    HighHalf { sub: bool, round: bool, size: u8, upper: bool },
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

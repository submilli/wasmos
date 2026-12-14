//! A decoded instruction: its form, its registers, and what it computes from them.
//!
//! Every instruction but the loads, the stores and the table lookups is a function of at
//! most three registers and a general register, and is executed as one: [`Plan::reads`]
//! says which of them it depends on, and the others are not looked at.

use super::elem::Elem;
use super::lanes::{bits, build, get, half, mask, set, sx, Shape};
use super::mem::Access;

/// The form of an instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Op {
    /// Each element from the same element of the operands.
    Map { f: Elem, shape: Shape },
    /// Each element from two adjacent elements of `n` followed by `m`.
    Pair { f: Elem, shape: Shape },
    /// Elements of twice the size `size`, from one half of the sources extended to it;
    /// `wide_n` takes `n` whole, at the wide size, instead.
    Long { f: Elem, size: u8, count: u8, upper: bool, signed: bool, wide_n: bool },
    /// Elements of `size` from sources of twice that, computed at the wide size and written
    /// to one half of the destination. Writing the upper half keeps the lower.
    Narrow { f: Elem, size: u8, count: u8, upper: bool },
    /// One element from all of `n`'s, combined two by two.
    Across { f: Elem, shape: Shape },
    /// One element of twice the size: the sum of `n`'s.
    AcrossLong { signed: bool, shape: Shape },
    /// Elements of twice the size: the sums of adjacent elements of `n`, added to `d` if
    /// `accumulate`. `shape` is `n`'s.
    PairLong { signed: bool, accumulate: bool, shape: Shape },
    /// `uzp1`/`uzp2`, `trn1`/`trn2`, `zip1`/`zip2`: `second` is the latter of each.
    Uzp { second: bool, shape: Shape },
    Trn { second: bool, shape: Shape },
    Zip { second: bool, shape: Shape },
    /// The bytes of `m:n` from `position` on.
    Ext { position: u8, q: bool },
    /// The elements in reverse order within each group of `1 << group` bytes.
    Rev { group: u8, shape: Shape },
    /// Bytes of the registers from `rn` on, `len` of them, picked by the bytes of `m`. A byte
    /// that picks none is zero, or under `keep` what the destination held.
    Table { len: u8, keep: bool, q: bool },
    /// Element `index` of `n` in every element.
    DupElement { index: u8, shape: Shape },
    DupGeneral { shape: Shape },
    /// Element `from` of `n` into element `to` of the destination, which keeps the rest.
    InsElement { size: u8, to: u8, from: u8 },
    InsGeneral { size: u8, to: u8 },
    /// Element `index` of `n` to a general register, zero-extended; sign-extended in `Smov`,
    /// to 64 bits if `wide` and to 32 if not.
    Umov { size: u8, index: u8 },
    Smov { size: u8, index: u8, wide: bool },
    /// A constant: written, or its bits set or cleared in the destination, of which only
    /// the lower half is kept unless `q`.
    Imm { value: u128, how: ImmOp, q: bool },
    Load(Access),
    Store(Access),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ImmOp {
    Set,
    Orr,
    Bic,
}

/// An instruction: its form and its register fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Plan {
    pub op: Op,
    pub rd: u8,
    pub rn: u8,
    pub rm: u8,
    /// Whether there is a second source register.
    pub binary: bool,
    /// The second source is one element of `rm`, of this size and index, in every place.
    pub pick: Option<(u8, u8)>,
}

/// Which of its three registers an instruction's result depends on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Reads {
    pub d: bool,
    pub n: bool,
    pub m: bool,
}

impl Plan {
    pub(super) const fn reads(&self) -> Reads {
        let (d, n) = match self.op {
            Op::Map { f, .. } | Op::Pair { f, .. } | Op::Long { f, .. } => (f.reads_d(), true),
            Op::Narrow { upper, .. } => (upper, true),
            Op::PairLong { accumulate, .. } => (accumulate, true),
            Op::InsElement { .. } => (true, true),
            Op::InsGeneral { .. } => (true, false),
            Op::Imm { how, .. } => (!matches!(how, ImmOp::Set), false),
            Op::DupGeneral { .. } => (false, false),
            Op::Table { keep, .. } => (keep, true),
            Op::Across { .. } | Op::AcrossLong { .. } | Op::Uzp { .. } | Op::Trn { .. } | Op::Zip { .. } => (false, true),
            Op::Ext { .. } | Op::Rev { .. } | Op::DupElement { .. } | Op::Umov { .. } | Op::Smov { .. } => (false, true),
            Op::Load(_) | Op::Store(_) => (false, false),
        };
        Reads { d, n, m: self.binary }
    }

    /// The register the instruction writes, given the three it may read; `x` is the general
    /// register.
    pub(super) fn vector(&self, d: u128, n: u128, m: u128, x: u64) -> u128 {
        let m = match self.pick {
            Some((size, index)) => build(Shape::vector(size, true), |_| get(m, size, index)),
            None => m,
        };
        match self.op {
            Op::Map { f, shape } => {
                let size = shape.size;
                build(shape, |i| f.apply(get(d, size, i), get(n, size, i), get(m, size, i), shape.bits()))
            }
            Op::Pair { f, shape } => {
                let size = shape.size;
                let pairs = shape.count / 2;
                build(shape, |i| {
                    let (source, pair) = if i < pairs { (n, i) } else { (m, i.wrapping_sub(pairs)) };
                    let first = pair.wrapping_mul(2);
                    f.apply(0, get(source, size, first), get(source, size, first.wrapping_add(1)), shape.bits())
                })
            }
            Op::Long { f, size, count, upper, signed, wide_n } => {
                let wide = size.wrapping_add(1);
                let width = bits(wide);
                let extended = |source: u128, i: u8| {
                    let element = get(half(source, upper), size, i);
                    if signed {
                        sx(element, bits(size)) as u64 & mask(width)
                    } else {
                        element
                    }
                };
                build(Shape { size: wide, count }, |i| {
                    let first = if wide_n { get(n, wide, i) } else { extended(n, i) };
                    f.apply(get(d, wide, i), first, extended(m, i), width)
                })
            }
            Op::Narrow { f, size, count, upper } => {
                let wide = size.wrapping_add(1);
                let narrowed =
                    build(Shape { size, count }, |i| f.apply(0, get(n, wide, i), get(m, wide, i), bits(wide)));
                if upper {
                    half(d, false) | (narrowed << 64)
                } else {
                    narrowed
                }
            }
            Op::Across { f, shape } => reduce(f, n, shape.size, 0, shape.count).into(),
            Op::AcrossLong { signed, shape } => {
                let mut sum: u64 = 0;
                for i in 0..shape.count {
                    sum = sum.wrapping_add(extend(get(n, shape.size, i), shape.bits(), signed));
                }
                (sum & mask(shape.bits().wrapping_mul(2))).into()
            }
            Op::PairLong { signed, accumulate, shape } => {
                let wide = shape.size.wrapping_add(1);
                let element = |i: u8| extend(get(n, shape.size, i), shape.bits(), signed);
                build(Shape { size: wide, count: shape.count / 2 }, |i| {
                    let first = i.wrapping_mul(2);
                    let sum = element(first).wrapping_add(element(first.wrapping_add(1)));
                    if accumulate {
                        sum.wrapping_add(get(d, wide, i))
                    } else {
                        sum
                    }
                })
            }
            Op::Uzp { second, shape } => {
                let pairs = shape.count / 2;
                build(shape, |i| {
                    let (source, pair) = if i < pairs { (n, i) } else { (m, i.wrapping_sub(pairs)) };
                    get(source, shape.size, pair.wrapping_mul(2).wrapping_add(u8::from(second)))
                })
            }
            Op::Trn { second, shape } => {
                build(shape, |i| get(if i & 1 == 0 { n } else { m }, shape.size, (i & !1) | u8::from(second)))
            }
            Op::Zip { second, shape } => {
                let base = if second { shape.count / 2 } else { 0 };
                build(shape, |i| get(if i & 1 == 0 { n } else { m }, shape.size, base.wrapping_add(i / 2)))
            }
            Op::Ext { position, q } => {
                let width: u32 = if q { 128 } else { 64 };
                let (low, high) = if q { (n, m) } else { (half(n, false), half(m, false)) };
                let at = u32::from(position).wrapping_mul(8);
                let joined = low.checked_shr(at).unwrap_or(0) | high.checked_shl(width.wrapping_sub(at)).unwrap_or(0);
                if q {
                    joined
                } else {
                    half(joined, false)
                }
            }
            Op::Rev { group, shape } => {
                let last = 1_u8.wrapping_shl(u32::from(group.wrapping_sub(shape.size))).wrapping_sub(1);
                build(shape, |i| get(n, shape.size, i ^ last))
            }
            Op::DupElement { index, shape } => build(shape, |_| get(n, shape.size, index)),
            Op::DupGeneral { shape } => build(shape, |_| x),
            Op::InsElement { size, to, from } => set(d, size, to, get(n, size, from)),
            Op::InsGeneral { size, to } => set(d, size, to, x),
            Op::Imm { value, how, q } => {
                let d = if q { d } else { half(d, false) };
                match how {
                    ImmOp::Set => value,
                    ImmOp::Orr => d | value,
                    ImmOp::Bic => d & !value,
                }
            }
            // These write no vector register this way.
            Op::Umov { .. } | Op::Smov { .. } | Op::Table { .. } | Op::Load(_) | Op::Store(_) => d,
        }
    }

    /// What `umov` and `smov` put into the general register.
    pub(super) fn general(&self, n: u128) -> Option<u64> {
        match self.op {
            Op::Umov { size, index } => Some(get(n, size, index)),
            Op::Smov { size, index, wide } => {
                let value = sx(get(n, size, index), bits(size)) as u64;
                Some(if wide { value } else { value & 0xffff_ffff })
            }
            _ => None,
        }
    }
}

/// An element of `bits` bits as 64: sign-extended if `signed`.
fn extend(element: u64, bits: u32, signed: bool) -> u64 {
    if signed {
        sx(element, bits) as u64
    } else {
        element
    }
}

/// `count` elements of `vector` from `first` on, combined as the architecture's `Reduce`
/// does: each half first, then the two results.
fn reduce(f: Elem, vector: u128, size: u8, first: u8, count: u8) -> u64 {
    if count <= 1 {
        return get(vector, size, first);
    }
    let lower = count / 2;
    let low = reduce(f, vector, size, first, lower);
    let high = reduce(f, vector, size, first.wrapping_add(lower), count.wrapping_sub(lower));
    f.apply(0, low, high, bits(size)) & mask(bits(size))
}

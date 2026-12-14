//! What an instruction computes in each element.

use super::estimate;
use super::fpvec::Fp;
use super::int::Int;
use super::sat::{Sat, Shift};

/// An operation on one element: a function of the destination's element `d` and the
/// sources' `n` and `m`, each zero-extended, at a width in bits. The instruction's form
/// (`plan::Op`) says which elements these are and where the result goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Elem {
    Int(Int),
    Sat(Sat),
    Shift(Shift),
    Fp(Fp),
    /// The reciprocal estimates of unsigned fixed-point numbers.
    Urecpe,
    Ursqrte,
}

impl Elem {
    /// Whether the result depends on what the destination held.
    pub(super) const fn reads_d(self) -> bool {
        match self {
            Self::Int(op) => op.reads_d(),
            Self::Sat(op) => op.reads_d(),
            Self::Shift(op) => op.reads_d(),
            Self::Fp(op) => op.reads_d(),
            Self::Urecpe | Self::Ursqrte => false,
        }
    }

    /// The result, whose bits above the width mean nothing.
    pub(super) fn apply(self, d: u64, n: u64, m: u64, bits: u32) -> u64 {
        match self {
            Self::Int(op) => op.apply(d, n, m, bits),
            Self::Sat(op) => op.apply(d, n, m, bits),
            Self::Shift(op) => op.apply(d, n, m, bits),
            Self::Fp(op) => op.apply(d, n, m, bits),
            Self::Urecpe => estimate::unsigned_recip(n),
            Self::Ursqrte => estimate::unsigned_recip_sqrt(n),
        }
    }
}

impl From<Int> for Elem {
    fn from(op: Int) -> Self {
        Self::Int(op)
    }
}

impl From<Sat> for Elem {
    fn from(op: Sat) -> Self {
        Self::Sat(op)
    }
}

impl From<Shift> for Elem {
    fn from(op: Shift) -> Self {
        Self::Shift(op)
    }
}

impl From<Fp> for Elem {
    fn from(op: Fp) -> Self {
        Self::Fp(op)
    }
}

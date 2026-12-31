//! The Advanced SIMD unit: the registers `v0`..`v31` and the instructions that compute in
//! them.
//!
//! One implementation serves both ways of running AArch64 code. The executor calls
//! [`execute`] for every SIMD instruction; translated code calls it, through an import, for
//! the ones it does not compile itself (`docs/abi.md` §18.9), which are the ones [`form`]
//! does not describe. The decoder asks [`operands`] which registers an instruction touches,
//! and takes an instruction it does not know there to be illegal.
//!
//! Both go through one decoder (`decode`), so they cannot disagree about what an instruction
//! is. It tells the encoding groups apart and each group's module (`same`, `diff`, `misc`,
//! `across`, `shift`, `element`, `copy`, `imm`, `permute`, `mem`) turns a word into a
//! `plan::Plan`: a form, which says how elements of the sources map to elements of the
//! result, and for most forms an `elem::Elem`, which says what is computed in each
//! (`int`, `sat`, `fpvec`, `estimate`). Apart from the loads, the stores and the table
//! lookups an instruction is a pure function of up to three registers, and `execute` hands
//! it only the ones `operands` names.
//!
//! The unit is ARMv8.0-A Advanced SIMD. The cryptographic extensions, half-precision
//! arithmetic, `sqrdmlah`, dot products and everything later are not instructions here.
//! `tests/native/` compares all of it with a real processor.

mod across;
mod copy;
mod decode;
mod diff;
mod elem;
mod element;
mod estimate;
mod form;
#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing, reason = "a second reading of each form, written plainly")]
mod form_eval;
mod form_plan;
#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing, reason = "a second reading of each form, written plainly")]
mod form_tests;
mod fpvec;
mod imm;
mod int;
mod lanes;
mod mem;
mod misc;
mod permute;
mod plan;
mod same;
mod sat;
mod shift;
#[cfg(test)]
mod tests;

use crate::bus::{Bus, BusFault};
pub use form::{form, Compiled, Form, Fp, Lane, NarrowClamp, Transfer};
use plan::Op;

/// The registers `v0`..`v31`, each 128 bits. Bit 0 of a register is bit 0 of its lowest
/// element; `d<n>`, `s<n>`, `h<n>` and `b<n>` are its low bits.
///
/// Nothing but the registers, in order (`repr(transparent)`): translated regions read and
/// write them in place (`Cpu::LAYOUT`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[repr(transparent)]
pub struct Vregs([u128; 32]);

impl Default for Vregs {
    fn default() -> Self {
        Self::new()
    }
}

impl Vregs {
    /// Bytes of the registers as a block of memory: sixteen little-endian bytes each, in
    /// order.
    pub const STATE_BYTES: usize = 512;

    #[must_use]
    pub const fn new() -> Self {
        Self([0; 32])
    }

    #[must_use]
    pub fn get(&self, reg: u8) -> u128 {
        self.0.get(usize::from(reg & 31)).copied().unwrap_or(0)
    }

    pub fn set(&mut self, reg: u8, value: u128) {
        if let Some(slot) = self.0.get_mut(usize::from(reg & 31)) {
            *slot = value;
        }
    }

    /// The registers as [`Self::STATE_BYTES`] bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; Self::STATE_BYTES] {
        let mut bytes = [0_u8; Self::STATE_BYTES];
        for (chunk, value) in bytes.as_chunks_mut::<16>().0.iter_mut().zip(self.0) {
            *chunk = value.to_le_bytes();
        }
        bytes
    }

    #[must_use]
    pub fn from_bytes(bytes: &[u8; Self::STATE_BYTES]) -> Self {
        let mut regs = Self::new();
        for (slot, chunk) in regs.0.iter_mut().zip(bytes.as_chunks::<16>().0) {
            *slot = u128::from_le_bytes(*chunk);
        }
        regs
    }
}

/// How a SIMD instruction uses a general register, besides the base of a load or store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum General {
    None,
    /// It reads `Rn` (bits 9..5), where 31 is the zero register: `dup` and `ins` from a
    /// general register.
    Reads,
    /// It writes `Rd` (bits 4..0), where 31 is the zero register: `umov`, `smov`.
    Writes,
}

/// The registers a SIMD instruction touches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Operands {
    /// Bit `n` is set if the instruction reads `v<n>`. An instruction that writes part of a
    /// register and keeps the rest reads it.
    pub reads: u32,
    /// Bit `n` is set if it writes `v<n>`.
    pub writes: u32,
    pub general: General,
}

/// Why [`execute`] did not execute an instruction. No register and no memory has changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SimdFault {
    /// Not an instruction of the unit.
    Illegal,
    Load(BusFault),
    Store(BusFault),
}

/// The registers `word` touches, or `None` if it is not an instruction the unit executes.
/// [`execute`] executes exactly the words this accepts.
#[must_use]
pub fn operands(word: u32) -> Option<Operands> {
    let plan = decode::decode(word)?;
    let one = |reg: u8| 1_u32.wrapping_shl(reg.into());
    let (reads, writes) = match plan.op {
        Op::Load(access) => (if access.keeps() { access.registers() } else { 0 }, access.registers()),
        Op::Store(access) => (access.registers(), 0),
        Op::Table { len, keep, .. } => {
            let kept = if keep { one(plan.rd) } else { 0 };
            (permute::table_registers(plan.rn, len) | one(plan.rm) | kept, one(plan.rd))
        }
        _ => {
            let uses = plan.reads();
            let pick = |used: bool, reg: u8| if used { one(reg) } else { 0 };
            let reads = pick(uses.d, plan.rd) | pick(uses.n, plan.rn) | pick(uses.m, plan.rm);
            (reads, if matches!(plan.op, Op::Umov { .. } | Op::Smov { .. }) { 0 } else { one(plan.rd) })
        }
    };
    let general = match plan.op {
        Op::DupGeneral { .. } | Op::InsGeneral { .. } => General::Reads,
        Op::Umov { .. } | Op::Smov { .. } => General::Writes,
        _ => General::None,
    };
    Some(Operands { reads, writes, general })
}

/// Bytes a load or store of structures (`ld1`..`ld4`, `st1`..`st4`, `ld1r`..`ld4r`) moves:
/// what its post-indexed form with an immediate adds to the base register.
#[must_use]
pub fn transfer_bytes(word: u32) -> u64 {
    mem::decode(word).map_or(0, |(access, _)| access.bytes().into())
}

/// Executes the SIMD instruction `word`.
///
/// `x` is the general register the instruction reads: `Rn` for [`General::Reads`], and the
/// base address for a load or store, whose writeback is the caller's. The result is what an
/// instruction of [`General::Writes`] puts into `Rd`, zero-extended, and zero for any other.
///
/// # Errors
///
/// [`SimdFault`]; nothing has changed then.
pub fn execute<B: Bus + ?Sized>(word: u32, regs: &mut Vregs, x: u64, bus: &mut B) -> Result<u64, SimdFault> {
    let plan = decode::decode(word).ok_or(SimdFault::Illegal)?;
    match plan.op {
        Op::Load(access) => access.load(regs, x, bus)?,
        Op::Store(access) => access.store(regs, x, bus)?,
        Op::Table { len, keep, q } => {
            let fallback = if keep { regs.get(plan.rd) } else { 0 };
            let value = permute::table(regs, plan.rn, len, q, regs.get(plan.rm), fallback);
            regs.set(plan.rd, value);
        }
        _ => {
            // A register the result does not depend on is not looked at, so that what
            // `operands` says is all there is.
            let uses = plan.reads();
            let pick = |used: bool, reg: u8| if used { regs.get(reg) } else { 0 };
            let (d, n, m) = (pick(uses.d, plan.rd), pick(uses.n, plan.rn), pick(uses.m, plan.rm));
            if let Some(value) = plan.general(n) {
                return Ok(value);
            }
            regs.set(plan.rd, plan.vector(d, n, m, x));
        }
    }
    Ok(0)
}

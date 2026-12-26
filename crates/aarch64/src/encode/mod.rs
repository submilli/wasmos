//! A64 instruction words, written: the counterpart of [`decode`](crate::decode) for code
//! that is built from a program's own instructions (`docs/arch.md` §8.17).
//!
//! Three things are here, and each is checked against the decoder rather than trusted:
//!
//! - [`asm`]: the few instructions the sequences around a guest instruction are made of.
//! - [`rewrite`]: a decoded instruction with its general registers renamed. Where a register
//!   field is in a word is not written down a second time: it is found by asking the decoder
//!   what changes when the field does, and the result is decoded again and compared.
//! - [`access`]: a load or store at a base register alone, without the addressing mode it
//!   was written with.
//!
//! Nothing here executes or knows what the words are for.

pub mod asm;
mod imm;
mod mem;
mod rewrite;
#[cfg(test)]
mod tests;

pub use imm::{logical_imm, mov_imm, Words};
pub use mem::{access, halves, indexed, shifted, single, After};
pub use rewrite::{general_fields, rewrite, Field};

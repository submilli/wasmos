//! AArch64 for the WasmOS kernel: the A64 instruction decoder, and a reference executor for
//! it (`docs/arch.md` §8.15).
//!
//! - [`decode`] is the one definition of the instruction set. The ahead-of-time translator
//!   (`wasmos-aarch64-aot`) and the executor each dispatch on its [`decode::Op`] in a match
//!   with no wildcard arm, so an instruction added there does not compile until both of them
//!   handle it.
//! - [`run`] executes. It is a resumable state machine: it executes instructions on a
//!   [`Cpu`] against a [`Bus`] until something its caller has to deal with happens, returns
//!   that [`Event`], and can be called again. It never calls back into anything.
//! - [`simd`] is the Advanced SIMD unit. Translated code executes the SIMD instructions it
//!   does not compile itself with it too, so the two ways of running them cannot differ.
//! - [`fp`] is the floating-point model both follow.
//!
//! No dependencies, and nothing here knows about the engine or the kernel.

#![forbid(unsafe_code)]

mod bus;
mod cpu;
pub mod decode;
pub mod fp;
mod interp;
pub mod simd;

pub use bus::{Bus, BusFault};
pub use cpu::Cpu;
pub use interp::{run, step, Event, Fault};

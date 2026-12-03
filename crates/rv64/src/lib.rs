//! RV64 for the WasmOS kernel: the instruction decoder, and the interpreter for code a guest
//! writes into executable memory at run time (`docs/arch.md` §8).
//!
//! - [`decode`] is the one definition of the instruction set. The ahead-of-time translator
//!   (`wasmos-rv64-aot`) and the interpreter each dispatch on its [`decode::Op`] in a match
//!   with no wildcard arm, so an instruction added there does not compile until both of them
//!   handle it.
//! - [`run`] interprets. It is a resumable state machine: it executes instructions on a
//!   [`Cpu`] against a [`Bus`] until something its caller has to deal with happens, returns
//!   that [`Event`], and can be called again. It never calls back into anything.
//! - [`run_cached`] does the same with a [`DecodeCache`]: blocks of decoded instructions that
//!   are checked against memory each time they are entered, so it behaves exactly as `run`
//!   whatever rewrites the code (`docs/arch.md` §8.8).
//!
//! The interpreter executes all of RV64GC: RV64I, M, A, F, D, the floating-point and counter
//! CSRs, and the compressed forms of these, which the decoder expands. Floating point follows
//! the model of translated code (WebAssembly's, with canonical NaNs, `docs/arch.md` §8.4).
//!
//! No dependencies, and nothing here knows about the engine or the kernel.

#![forbid(unsafe_code)]

mod bus;
mod cpu;
pub mod decode;
mod interp;

pub use bus::{Bus, BusFault};
pub use cpu::Cpu;
pub use interp::{run, run_cached, DecodeCache, Event, Fault};

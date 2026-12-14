//! What the differential test of translated AArch64 code is made of.
//!
//! The vector file format and the generator of start states are the executor's own
//! (`crates/aarch64/tests/native_vectors/`): a vector stores a seed, so both sides must make
//! the same state from it.

#[allow(dead_code)]
pub mod cases;
#[allow(dead_code)]
#[path = "../../../aarch64/tests/native_vectors/format.rs"]
pub mod format;
#[allow(dead_code)]
pub mod image;
#[allow(dead_code)]
pub mod run;
#[allow(dead_code)]
#[path = "../../../aarch64/tests/native_vectors/stategen.rs"]
pub mod stategen;

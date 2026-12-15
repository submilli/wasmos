//! Value types carried across the Wasm ↔ AArch64 dynamic-call bridge (`docs/abi.md` §12.2).

#![forbid(unsafe_code)]

/// A value type the bridge can carry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Scalar {
    I32,
    I64,
    F32,
    F64,
}

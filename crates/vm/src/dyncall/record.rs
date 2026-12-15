//! What dynamic code was waiting for when its thread began to unwind for `fork` (`docs/abi.md` §12.6).

#![forbid(unsafe_code)]

/// What dynamic code was in the middle of when its thread began to unwind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Pending {
    /// A call of function-table entry `index`, which has not returned. `callers` is the
    /// `__stack_pointer` of the WebAssembly code that called the dynamic code: what the global
    /// goes back to when the entry does return.
    Call { index: u64, callers: u64 },
    /// An `svc` that forked. The hart is past it, and `x0` waits for the result.
    Fork,
}

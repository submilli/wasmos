//! A trap: compiled code stopped, as the specification says it must
//! (`docs/wasm-engine.md` §7).

use std::fmt;

use wasmos_wasm_compile::TrapCode;

/// Why compiled code stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trap {
    code: TrapCode,
    fault_address: Option<u64>,
}

impl Trap {
    /// A trap with no address, as a host function raises one.
    pub fn new(code: TrapCode) -> Self {
        Self { code, fault_address: None }
    }

    pub(crate) fn at(code: TrapCode, fault_address: Option<u64>) -> Self {
        Self { code, fault_address }
    }

    /// Which trap it is.
    pub fn code(&self) -> TrapCode {
        self.code
    }

    /// For an access outside a memory that the host's page protection caught: the index in
    /// that memory of the byte whose access faulted, offset included. It can be 4 GiB or
    /// more. In a memory indexed by `i64` an index past the memory's reservation is
    /// reported as the reservation's size: the access is made there, not where the index
    /// said. `None` for every other trap, and for an access that a comparison refused
    /// before it was made (`docs/wasm-engine.md` §3.4).
    pub fn fault_address(&self) -> Option<u64> {
        self.fault_address
    }
}

impl fmt::Display for Trap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.code {
            TrapCode::Unreachable => "unreachable",
            TrapCode::MemoryOutOfBounds => "out of bounds memory access",
            TrapCode::IntegerDivideByZero => "integer divide by zero",
            TrapCode::IntegerOverflow => "integer overflow",
            TrapCode::InvalidConversionToInteger => "invalid conversion to integer",
            TrapCode::UndefinedElement => "undefined element",
            TrapCode::UninitializedElement => "uninitialized element",
            TrapCode::IndirectCallTypeMismatch => "indirect call type mismatch",
            TrapCode::StackExhausted => "call stack exhausted",
            TrapCode::Host => "a host function did not return",
            TrapCode::UnalignedAtomic => "unaligned atomic",
            TrapCode::ExpectedSharedMemory => "expected shared memory",
            TrapCode::TableOutOfBounds => "out of bounds table access",
        })?;
        match self.fault_address {
            Some(address) => write!(f, " at {address:#x}"),
            None => Ok(()),
        }
    }
}

impl std::error::Error for Trap {}

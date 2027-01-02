//! A trap: compiled code stopped, as the specification says it must
//! (`docs/wasm-engine.md` §7).

use std::fmt;

use wasmos_wasm_compile::TrapCode;

use crate::capture::{Details, Frame, Registers};

/// Why compiled code stopped, and what the thread was doing when it did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trap {
    code: TrapCode,
    fault_address: Option<u64>,
    details: Option<Box<Details>>,
}

impl Trap {
    /// A trap with no address, as a host function raises one.
    pub fn new(code: TrapCode) -> Self {
        Self { code, fault_address: None, details: None }
    }

    pub(crate) fn at(code: TrapCode, fault_address: Option<u64>) -> Self {
        Self { code, fault_address, details: None }
    }

    /// The same trap with what the thread was doing at its fault.
    pub(crate) fn with(mut self, details: Details) -> Self {
        if self.details.is_none() && details != Details::default() {
            self.details = Some(Box::new(details));
        }
        self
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

    /// The program counter of the instruction that stopped: an address in the code of the
    /// process. `None` for a trap that no compiled code raised, such as a segment that
    /// does not fit at instantiation.
    pub fn pc(&self) -> Option<u64> {
        self.details.as_ref()?.pc
    }

    /// The registers at the fault, if the engine captures them
    /// ([`Capture::registers`](crate::Capture::registers)).
    pub fn registers(&self) -> Option<&Registers> {
        self.details.as_ref()?.registers.as_deref()
    }

    /// The frames of compiled code that were on the stack, innermost first, if the engine
    /// captures them ([`Capture::frames`](crate::Capture::frames)). They end at the host:
    /// where a host function called back into compiled code, the frames before it are not
    /// here.
    pub fn frames(&self) -> &[Frame] {
        self.details.as_ref().map_or(&[], |details| details.frames.as_slice())
    }

    /// The words just below the frame pointer of the innermost frame, nearest first, if
    /// the engine captures them ([`Capture::top_words`](crate::Capture::top_words)): the
    /// word at `fp - 8`, then the one at `fp - 16`, and so on, down to the frame's stack
    /// pointer at most.
    pub fn frame_top(&self) -> &[u64] {
        self.details.as_ref().map_or(&[], |details| details.top.as_slice())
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
            TrapCode::Interrupted => "interrupted",
            TrapCode::NullException => "null exception reference",
        })?;
        match self.fault_address {
            Some(address) => write!(f, " at {address:#x}"),
            None => Ok(()),
        }
    }
}

impl std::error::Error for Trap {}

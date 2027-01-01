//! The traps compiled code can raise, and the code each has in a trap site
//! (`docs/wasm-engine.md` §3.6).

use cranelift_codegen::ir;

/// Why compiled code stopped. One per trap the specification defines, and one of the engine's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum TrapCode {
    /// `unreachable` was executed.
    Unreachable = 1,
    /// An access outside a memory.
    MemoryOutOfBounds = 2,
    /// An integer was divided by zero.
    IntegerDivideByZero = 3,
    /// The result of an integer operation does not fit: `INT_MIN / -1`, or a float too large
    /// to convert.
    IntegerOverflow = 4,
    /// A NaN was converted to an integer.
    InvalidConversionToInteger = 5,
    /// `call_indirect` with an index outside the table.
    UndefinedElement = 6,
    /// `call_indirect` of an element that holds no function.
    UninitializedElement = 7,
    /// `call_indirect` of a function of another type.
    IndirectCallTypeMismatch = 8,
    /// The stack is used up.
    StackExhausted = 9,
    /// A host function did not return normally. What it left is in the thread, not here.
    Host = 10,
    /// An atomic instruction at an address that is not a multiple of the size of its access.
    UnalignedAtomic = 11,
    /// `memory.atomic.wait32` or `wait64` on a memory that is not shared.
    ExpectedSharedMemory = 12,
    /// An access (`table.get`, `table.set`, `table.fill`, `table.copy`, `table.init`, or an
    /// active element segment) outside a table.
    TableOutOfBounds = 13,
    /// The embedder asked for the thread to stop at a safepoint
    /// (`docs/wasm-engine.md` §3.7). Never raised by compiled code itself.
    Interrupted = 14,
    /// `throw_ref` of a null reference.
    NullException = 15,
}

const USER_BASE: u8 = 1;

impl TrapCode {
    /// Every code, for tables and tests.
    pub const ALL: [TrapCode; 15] = [
        TrapCode::Unreachable,
        TrapCode::MemoryOutOfBounds,
        TrapCode::IntegerDivideByZero,
        TrapCode::IntegerOverflow,
        TrapCode::InvalidConversionToInteger,
        TrapCode::UndefinedElement,
        TrapCode::UninitializedElement,
        TrapCode::IndirectCallTypeMismatch,
        TrapCode::StackExhausted,
        TrapCode::Host,
        TrapCode::UnalignedAtomic,
        TrapCode::ExpectedSharedMemory,
        TrapCode::TableOutOfBounds,
        TrapCode::Interrupted,
        TrapCode::NullException,
    ];

    /// The code from its number, as an artifact or a trap record holds it.
    pub fn from_u8(raw: u8) -> Option<Self> {
        Self::ALL.iter().copied().find(|code| *code as u8 == raw)
    }

    /// The Cranelift code a trapping instruction carries for this trap. The ones Cranelift
    /// raises by itself have codes of its own; the rest are user codes.
    pub fn to_ir(self) -> ir::TrapCode {
        match self {
            Self::StackExhausted => ir::TrapCode::STACK_OVERFLOW,
            Self::MemoryOutOfBounds => ir::TrapCode::HEAP_OUT_OF_BOUNDS,
            Self::IntegerDivideByZero => ir::TrapCode::INTEGER_DIVISION_BY_ZERO,
            Self::IntegerOverflow => ir::TrapCode::INTEGER_OVERFLOW,
            Self::InvalidConversionToInteger => ir::TrapCode::BAD_CONVERSION_TO_INTEGER,
            Self::Unreachable
            | Self::UndefinedElement
            | Self::UninitializedElement
            | Self::IndirectCallTypeMismatch
            | Self::Host
            | Self::UnalignedAtomic
            | Self::ExpectedSharedMemory
            | Self::TableOutOfBounds
            | Self::Interrupted
            | Self::NullException => {
                ir::TrapCode::unwrap_user((self as u8).saturating_add(USER_BASE))
            }
        }
    }

    /// The trap a site of compiled code stands for, from the code Cranelift recorded there.
    pub fn from_ir(code: ir::TrapCode) -> Option<Self> {
        Self::ALL.iter().copied().find(|candidate| candidate.to_ir() == code)
    }
}

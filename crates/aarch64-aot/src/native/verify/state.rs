//! What is known of the registers and the host stack's record at a place in the code.

/// Whether this activation has its own 16-byte record on top of the host stack.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Record {
    /// No record of this activation is on the host stack: `x30` holds the caller's return
    /// address and `sp` is where the caller left it.
    #[default]
    Unframed,
    /// One 16-byte record of this activation is on top of the host stack, whose first word
    /// holds the caller's return address; `x30` may be clobbered by calls.
    Framed,
}

/// The first of the code's own registers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum First {
    #[default]
    Anything,
    /// A guest offset in `[0, 2^address_bits)` (cut to the address space).
    Offset,
    /// An address of the memory in `[mem, mem + 2^address_bits)`.
    Memory,
    /// A raw entry loaded from the table (may be zero; bit 0 is not yet tested), with its
    /// slot's address in the second register.
    EntryRaw,
    /// A nonzero entry of the table whose bit 0 is not yet tested, with its slot's address
    /// in the second register.
    Entry,
    /// A nonzero entry of the table with bit 0 clear (unframed code), with its slot's
    /// address in the second register.
    EntryUnframed,
    /// A nonzero entry of the table with bit 0 set (framed code), with its slot's address
    /// in the second register.
    EntryFramed,
    /// An address of unframed code, from the table.
    CodeUnframed,
    /// One byte past an address of framed code (bit 0 still set), from the table.
    CodeFlagged,
    /// An address of framed code, from the table.
    CodeFramed,
}

/// The second.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Second {
    #[default]
    Anything,
    /// The address of the table entry in the first register.
    Slot,
    /// Zero only if the stack pointer is an address of the process.
    StackTest,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct State {
    pub first: First,
    pub second: Second,
    /// How far the stack pointer may be from an address of the process: what was added to
    /// it and taken from it since it was last known to be one.
    pub drift: u32,
    /// Whether this activation has pushed its record onto the host stack.
    pub record: Record,
}

impl State {
    /// Nothing known of the scratch registers, settled stack pointer, in `record`.
    pub const fn for_record(record: Record) -> Self {
        Self { first: First::Anything, second: Second::Anything, drift: 0, record }
    }

    /// What holds where two ways with the same [`Record`] meet: what both say.
    pub fn meet(self, other: Self) -> Self {
        Self {
            first: if self.first == other.first { self.first } else { First::Anything },
            second: if self.second == other.second { self.second } else { Second::Anything },
            drift: self.drift.max(other.drift),
            record: self.record,
        }
    }
}

//! What is known of the registers and the host stack's record at a place in the code.

/// Whether this activation has its own 16-byte record on top of the host stack.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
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
    /// A nonzero entry loaded from a table whose bit 0 is not yet tested, with the table's
    /// base address in the second register.
    Entry,
    /// A nonzero entry with bit 0 clear (unframed code), with the table base in `t1`.
    EntryUnframed,
    /// A nonzero entry with bit 0 set (framed code), with the table base in `t1`.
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
    /// The base address of the table whose entry is in `t0`.
    Slot,
    /// Zero only if the stack pointer is in `[mem + NULL_PAGE, mem + 2^address_bits)`.
    StackTest,
    /// Zero only if the stack pointer is `< mem + 2^address_bits`.
    StackHiTest,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct State {
    pub first: First,
    pub second: Second,
    /// Signed lower-bound slack on `stack`: `stack >= mem + NULL_PAGE - lo_drift`.
    /// `<= 0` means proven at or above `mem + NULL_PAGE` (with `-lo_drift` bytes of margin).
    pub lo_drift: i32,
    /// Signed upper-bound slack on `stack`: `stack < mem + 2^address_bits + hi_drift`.
    /// `<= 0` means proven below `mem + 2^address_bits` (with `-hi_drift` bytes of margin).
    pub hi_drift: i32,
    /// Whether this activation has pushed its record onto the host stack.
    pub record: Record,
}

impl State {
    /// Nothing known of the scratch registers, settled stack pointer, in `record`.
    pub const fn for_record(record: Record) -> Self {
        Self { first: First::Anything, second: Second::Anything, lo_drift: 0, hi_drift: 0, record }
    }

    /// Whether the stack pointer is proven inside `[mem + NULL_PAGE, mem + 2^address_bits)`.
    pub const fn settled(self) -> bool {
        self.lo_drift <= 0 && self.hi_drift <= 0
    }

    /// What holds where two ways with the same [`Record`] meet: what both say.
    pub fn meet(self, other: Self) -> Self {
        Self {
            first: if self.first == other.first { self.first } else { First::Anything },
            second: if self.second == other.second { self.second } else { Second::Anything },
            lo_drift: self.lo_drift.max(other.lo_drift),
            hi_drift: self.hi_drift.max(other.hi_drift),
            record: self.record,
        }
    }
}

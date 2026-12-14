//! What is known of the registers at a place in the code.

/// The first of the code's own registers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum First {
    #[default]
    Anything,
    /// An address of the memory.
    Memory,
    /// An entry of the table, with its address in the second register.
    Entry,
    /// An address of the code, from the table.
    Code,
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
}

impl State {
    /// What holds where two ways meet: what both say.
    pub fn meet(self, other: Self) -> Self {
        Self {
            first: if self.first == other.first { self.first } else { First::Anything },
            second: if self.second == other.second { self.second } else { Second::Anything },
            drift: self.drift.max(other.drift),
        }
    }
}

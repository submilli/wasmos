//! Page access levels and the byte encoding used by the permission table.

/// Table bit: the page may be read.
pub const PERM_READ: u8 = 0b0000_0001;
/// Table bit: the page may be written. Never set without [`PERM_READ`].
pub const PERM_WRITE: u8 = 0b0000_0010;
/// Table bit: the guest may fetch RV64 instructions from the page (`docs/arch.md` §8.1). Never
/// set without [`PERM_READ`]. It is guest metadata only: the host never maps a page of a linear
/// memory executable, so no host protection backs it and [`Access`] does not include it.
pub const PERM_EXEC: u8 = 0b0000_0100;
/// Table bit: the shared page maps a host file ([`crate::SharedObject::from_file`]), which can
/// end before the page does (`docs/arch.md` §11.5). Only set with [`PERM_SHARED`]. Like
/// [`PERM_EXEC`] it is no part of [`PageState`]: it says what a host fault on the page means.
pub const PERM_FILE: u8 = 0b0010_0000;
/// Table bit: the page aliases a [`crate::SharedObject`] (`docs/arch.md` §11.1). Mutually
/// exclusive with [`PERM_COMMITTED`].
pub const PERM_SHARED: u8 = 0b0100_0000;
/// Table bit: the page is a private committed page (it holds content, even if it has no access).
pub const PERM_COMMITTED: u8 = 0b1000_0000;

/// Host access to a committed page.
///
/// There is no execute level: guest code is Wasm or interpreted RV64, so no page of a linear
/// memory is ever host-executable. Whether the guest may execute a page is the separate
/// [`PERM_EXEC`] bit of the table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Access {
    /// No access. A touch faults.
    None,
    /// Read only.
    Read,
    /// Read and write.
    ReadWrite,
}

impl Access {
    /// The access bits of this level in a permission-table entry.
    #[must_use]
    pub const fn bits(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Read => PERM_READ,
            Self::ReadWrite => PERM_READ | PERM_WRITE,
        }
    }

    /// Decodes the access bits of a permission-table entry.
    #[must_use]
    pub const fn from_bits(entry: u8) -> Self {
        if entry & PERM_WRITE != 0 {
            Self::ReadWrite
        } else if entry & PERM_READ != 0 {
            Self::Read
        } else {
            Self::None
        }
    }

    /// Whether a page with this access satisfies a request for `required`.
    #[must_use]
    pub const fn allows(self, required: Self) -> bool {
        self.bits() & required.bits() == required.bits()
    }
}

/// What the permission table records for one page.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PageState {
    /// Address space only: no content, no access. Reads as zeros once committed.
    Reserved,
    /// Private page committed with the given access. `Committed(Access::None)` keeps its content.
    Committed(Access),
    /// Aliased page of a [`crate::SharedObject`] mapped with the given access.
    Shared(Access),
}

impl PageState {
    /// Encodes this state as a permission-table entry.
    #[must_use]
    pub const fn to_entry(self) -> u8 {
        match self {
            Self::Reserved => 0,
            Self::Committed(access) => PERM_COMMITTED | access.bits(),
            Self::Shared(access) => PERM_SHARED | access.bits(),
        }
    }

    /// Decodes a permission-table entry.
    #[must_use]
    pub const fn from_entry(entry: u8) -> Self {
        if entry & PERM_SHARED != 0 {
            Self::Shared(Access::from_bits(entry))
        } else if entry & PERM_COMMITTED != 0 {
            Self::Committed(Access::from_bits(entry))
        } else {
            Self::Reserved
        }
    }

    /// The host access a page in this state has.
    #[must_use]
    pub const fn access(self) -> Access {
        match self {
            Self::Reserved => Access::None,
            Self::Committed(access) | Self::Shared(access) => access,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_round_trip_and_write_implies_read() {
        for state in [
            PageState::Reserved,
            PageState::Committed(Access::None),
            PageState::Committed(Access::Read),
            PageState::Committed(Access::ReadWrite),
            PageState::Shared(Access::None),
            PageState::Shared(Access::Read),
            PageState::Shared(Access::ReadWrite),
        ] {
            assert_eq!(PageState::from_entry(state.to_entry()), state);
        }
        assert_eq!(PageState::Reserved.to_entry(), 0);
        assert_eq!(Access::ReadWrite.bits() & PERM_READ, PERM_READ);
        assert_eq!(Access::from_bits(PERM_COMMITTED), Access::None);
        assert_eq!(Access::from_bits(PERM_SHARED), Access::None);
        // The execute bit is not host access: it decodes to the access beside it.
        let rx = PERM_COMMITTED | PERM_READ | PERM_EXEC;
        assert_eq!(PageState::from_entry(rx), PageState::Committed(Access::Read));
        let srx = PERM_SHARED | PERM_READ | PERM_EXEC;
        assert_eq!(PageState::from_entry(srx), PageState::Shared(Access::Read));
        // Nor is the host-file bit: such a page is a shared page with its access.
        let file = PERM_SHARED | PERM_FILE | PERM_READ | PERM_WRITE;
        assert_eq!(PageState::from_entry(file), PageState::Shared(Access::ReadWrite));
        assert_eq!(Access::ReadWrite.bits() & PERM_FILE, 0);
        assert_eq!(Access::ReadWrite.bits() & PERM_EXEC, 0);
    }

    #[test]
    fn allows_is_a_subset_test() {
        assert!(Access::ReadWrite.allows(Access::Read));
        assert!(Access::ReadWrite.allows(Access::ReadWrite));
        assert!(Access::Read.allows(Access::Read));
        assert!(!Access::Read.allows(Access::ReadWrite));
        assert!(!Access::None.allows(Access::Read));
        assert!(Access::None.allows(Access::None));
        assert_eq!(PageState::Reserved.access(), Access::None);
        assert_eq!(PageState::Committed(Access::Read).access(), Access::Read);
        assert_eq!(PageState::Shared(Access::ReadWrite).access(), Access::ReadWrite);
    }
}

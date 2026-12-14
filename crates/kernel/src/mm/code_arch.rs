//! Which instruction set the code is that a process generates while it runs: a property of
//! its address space (`docs/arch.md` §8.16), set with `prctl` (`docs/abi.md` §12.9).

/// An instruction set of code a program generates while it runs (`docs/abi.md` §12.9).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CodeArch {
    #[default]
    Rv64,
    Aarch64,
}

impl CodeArch {
    /// The ELF machine number that names the instruction set.
    #[must_use]
    pub const fn machine(self) -> u64 {
        match self {
            Self::Rv64 => wasmos_abi::linux::EM_RISCV,
            Self::Aarch64 => wasmos_abi::linux::EM_AARCH64,
        }
    }

    #[must_use]
    pub const fn of_machine(machine: u64) -> Option<Self> {
        match machine {
            wasmos_abi::linux::EM_RISCV => Some(Self::Rv64),
            wasmos_abi::linux::EM_AARCH64 => Some(Self::Aarch64),
            _ => None,
        }
    }
}

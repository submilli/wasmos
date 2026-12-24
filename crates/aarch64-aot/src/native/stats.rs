//! Structured statistics and skip/failure reasons for native AArch64 code generation
//! (`docs/arch.md` §8.17).

use std::fmt;

/// Why a block was left to compiled code instead of being built as own code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Skip {
    /// `ic ivau` (tells the host that generated code changed).
    IcIvau,
    /// A read or write of a system register not handled in own code.
    SysReg,
    /// More frame-resident registers than stand-in scratch registers.
    FrameRegs,
    /// An instruction or access form the encoder cannot rewrite onto other registers.
    Rewrite,
    /// A memory access form the emitter leaves to compiled code.
    Memory,
    /// A move of the stack pointer the emitter cannot bound.
    Stack,
    /// An exclusive load or store whose other half is not in the same function.
    ExclusiveAlone,
    /// An exclusive load-store window spoiled by a memory access of the code's own or
    /// pulled in with another skipped block of the same window.
    ExclusiveWindow,
    /// An Armv8.1 LSE atomic instruction on a host without `FEAT_LSE`.
    LseAtomics,
    /// Control flow the emitter does not build.
    Control,
}

impl Skip {
    /// All skip reasons in stable display order.
    pub const ALL: [Self; 10] = [
        Self::IcIvau,
        Self::SysReg,
        Self::FrameRegs,
        Self::Rewrite,
        Self::Memory,
        Self::Stack,
        Self::ExclusiveAlone,
        Self::ExclusiveWindow,
        Self::LseAtomics,
        Self::Control,
    ];

    /// Short machine-readable name for logs and JSON output.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::IcIvau => "ic_ivau",
            Self::SysReg => "sysreg",
            Self::FrameRegs => "frame_regs",
            Self::Rewrite => "rewrite",
            Self::Memory => "memory",
            Self::Stack => "stack",
            Self::ExclusiveAlone => "exclusive_alone",
            Self::ExclusiveWindow => "exclusive_window",
            Self::LseAtomics => "lse_atomics",
            Self::Control => "control",
        }
    }

    /// Parses a [`Self::name`] back into a [`Skip`].
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|skip| skip.name() == name)
    }

    const fn index(self) -> usize {
        match self {
            Self::IcIvau => 0,
            Self::SysReg => 1,
            Self::FrameRegs => 2,
            Self::Rewrite => 3,
            Self::Memory => 4,
            Self::Stack => 5,
            Self::ExclusiveAlone => 6,
            Self::ExclusiveWindow => 7,
            Self::LseAtomics => 8,
            Self::Control => 9,
        }
    }
}

impl fmt::Display for Skip {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Per-reason counts of blocks left to compiled code.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SkipCounts([u32; Skip::ALL.len()]);

impl SkipCounts {
    /// Increments the count for `reason`.
    pub fn record(&mut self, reason: Skip) {
        if let Some(slot) = self.0.get_mut(reason.index()) {
            *slot = slot.saturating_add(1);
        }
    }

    /// Adds `count` to `reason`.
    pub fn add(&mut self, reason: Skip, count: u32) {
        if let Some(slot) = self.0.get_mut(reason.index()) {
            *slot = slot.saturating_add(count);
        }
    }

    /// Count of blocks skipped for `reason`.
    #[must_use]
    pub fn get(self, reason: Skip) -> u32 {
        self.0.get(reason.index()).copied().unwrap_or(0)
    }

    /// Whether every count is zero.
    #[must_use]
    pub fn is_empty(self) -> bool {
        self.0.iter().all(|&count| count == 0)
    }

    /// Non-zero `(reason, count)` pairs in [`Skip::ALL`] order.
    pub fn iter(&self) -> impl Iterator<Item = (Skip, u32)> + '_ {
        Skip::ALL
            .into_iter()
            .filter_map(|reason| {
                let count = self.get(reason);
                (count > 0).then_some((reason, count))
            })
    }
}

impl fmt::Display for SkipCounts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut first = true;
        for (reason, count) in self.iter() {
            if !first {
                f.write_str(",")?;
            }
            first = false;
            write!(f, "{reason}={count}")?;
        }
        Ok(())
    }
}

/// How much of a program its code was built from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub functions: u32,
    /// Functions that keep a record on the host stack.
    pub framed: u32,
    pub blocks: u32,
    /// Blocks left to compiled code.
    pub skipped: u32,
    /// Loops that have registers in other places than the program has them.
    pub borrowing: u32,
    /// Per-reason counts of blocks left to compiled code.
    pub skip_reasons: SkipCounts,
}

/// Why the emitter could not build a module's code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EmitError {
    /// A block's address fell outside the text span.
    BlockOutOfSpan,
    /// A table lookup sequence could not be encoded for the text span.
    LookupEncode,
    /// The emission pass disagreed with the measurement pass.
    MeasureMismatch,
    /// A branch or label fixup could not be encoded (out of range or unbound).
    Fixup,
}

impl EmitError {
    /// Short machine-readable tag for serialization.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::BlockOutOfSpan => "block_out_of_span",
            Self::LookupEncode => "lookup_encode",
            Self::MeasureMismatch => "measure_mismatch",
            Self::Fixup => "fixup",
        }
    }

    /// Parses a [`Self::tag`] back into an [`EmitError`].
    #[must_use]
    pub fn from_tag(tag: &str) -> Option<Self> {
        match tag {
            "block_out_of_span" => Some(Self::BlockOutOfSpan),
            "lookup_encode" => Some(Self::LookupEncode),
            "measure_mismatch" => Some(Self::MeasureMismatch),
            "fixup" => Some(Self::Fixup),
            _ => None,
        }
    }
}

impl fmt::Display for EmitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BlockOutOfSpan => f.write_str("block outside text span"),
            Self::LookupEncode => f.write_str("table lookup could not be encoded"),
            Self::MeasureMismatch => f.write_str("emit pass disagreed with measurement pass"),
            Self::Fixup => f.write_str("branch or label fixup out of range"),
        }
    }
}

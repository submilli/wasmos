//! What a process did in RV64 code, as `/proc/<pid>/dyncall` shows it (`docs/abi.md` §12.7).
//!
//! The VM layer counts while a gate call runs and adds the counts to the process when the call
//! leaves its import, under the kernel lock it takes then anyway, so counting costs the
//! interpreter nothing it did not pay already. A call that is still running, the one reading
//! the file included, is not in the counts yet.

#![forbid(unsafe_code)]

/// Counts of one process, or of one gate call before they are added to its process.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DyncallCounts {
    /// Calls into RV64 code through a gate (`docs/abi.md` §12.1), each counted once, also
    /// when a `fork` takes the thread out through it and back in.
    pub entries: u64,
    /// RV64 instructions the interpreter completed: a jump out of the code and an `ecall`
    /// included, an instruction that faulted not.
    pub instructions: u64,
    /// Jumps below `DYN_BASE` that called a function-table entry (§12.3).
    pub callouts: u64,
    /// `ecall`s (§12.4).
    pub ecalls: u64,
    /// The part of `instructions` that ran as translated code (`docs/arch.md` §8.13), counted
    /// by the block: a block that a fault or a signal left early counts whole or not at all.
    pub translated: u64,
    /// Regions of the code that were translated for this process.
    pub regions: u64,
    /// Calls of translated regions by the host: each time control came to one from the
    /// interpreter or from outside the code. A region that goes on in another is not one.
    pub region_calls: u64,
    /// Microseconds spent translating and compiling regions.
    pub translate_us: u64,
}

impl DyncallCounts {
    /// Adds `other` to these counts. A count that would overflow stays at `u64::MAX`.
    pub const fn add(&mut self, other: &Self) {
        self.entries = self.entries.saturating_add(other.entries);
        self.instructions = self.instructions.saturating_add(other.instructions);
        self.callouts = self.callouts.saturating_add(other.callouts);
        self.ecalls = self.ecalls.saturating_add(other.ecalls);
        self.translated = self.translated.saturating_add(other.translated);
        self.regions = self.regions.saturating_add(other.regions);
        self.region_calls = self.region_calls.saturating_add(other.region_calls);
        self.translate_us = self.translate_us.saturating_add(other.translate_us);
    }

    /// The text of `/proc/<pid>/dyncall`: one `name value` line per count.
    #[must_use]
    pub fn render(&self) -> String {
        format!(
            "entries {}\ninstructions {}\ncallouts {}\necalls {}\n\
             translated {}\nregions {}\nregion_calls {}\ntranslate_us {}\n",
            self.entries,
            self.instructions,
            self.callouts,
            self.ecalls,
            self.translated,
            self.regions,
            self.region_calls,
            self.translate_us
        )
    }
}

#[cfg(test)]
mod tests {
    use super::DyncallCounts;

    #[test]
    fn counts_add_and_saturate() {
        let mut total = DyncallCounts { entries: 1, instructions: 10, callouts: 2, ecalls: 3, translated: 4, regions: 1, region_calls: 2, translate_us: 9 };
        total.add(&DyncallCounts { entries: 1, instructions: u64::MAX, callouts: 0, ecalls: 1, translated: 1, regions: 1, region_calls: 1, translate_us: 1 });
        assert_eq!(
            total,
            DyncallCounts { entries: 2, instructions: u64::MAX, callouts: 2, ecalls: 4, translated: 5, regions: 2, region_calls: 3, translate_us: 10 }
        );
    }

    #[test]
    fn the_file_has_one_line_per_count() {
        let counts = DyncallCounts { entries: 4, instructions: 1234, callouts: 5, ecalls: 6, translated: 1000, regions: 2, region_calls: 7, translate_us: 800 };
        assert_eq!(
            counts.render(),
            "entries 4\ninstructions 1234\ncallouts 5\necalls 6\n\
             translated 1000\nregions 2\nregion_calls 7\ntranslate_us 800\n"
        );
        assert_eq!(
            DyncallCounts::default().render(),
            "entries 0\ninstructions 0\ncallouts 0\necalls 0\n\
             translated 0\nregions 0\nregion_calls 0\ntranslate_us 0\n"
        );
    }
}

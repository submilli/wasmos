//! Which code is worth translating (`docs/arch.md` §8.13, §8.16).
//!
//! [`run_profiled`](super::run_profiled) counts, for each block it is about to run, the
//! instructions of that block. The count is time: a block that ran a thousand instructions
//! cost a thousand instructions' worth of interpreting, whether in one call of its function or
//! in a thousand. When the count of a block reaches the threshold the executor stops there
//! and says so, and its caller decides: translate the code around it, let it run on, or never
//! ask again.
//!
//! The table is direct-mapped by the block's address, like the decode cache, so it is bounded
//! and nothing is evicted by hand. A block that loses its slot to another starts from zero
//! when it comes back; a translation whose mark was lost is found again when its block gets
//! hot again.
//!
//! It is also where the executor leaves word that the program said its code changed
//! (`ic ivau`): the executor can only note the range, and whoever holds translations takes it
//! from here ([`Heat::take_flushed`]).

/// Slots in the table: 16 bytes each.
const SLOTS: usize = 1 << 15;
const SLOT_MASK: u64 = (1 << 15) - 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mark {
    /// Being counted.
    Counted,
    /// A translation starts here: the executor never runs the block.
    Translated,
    /// Not to be reported again.
    Refused,
}

#[derive(Clone, Copy, Debug)]
struct Slot {
    pc: u64,
    insts: u32,
    mark: Mark,
}

const EMPTY: Slot = Slot { pc: u64::MAX, insts: 0, mark: Mark::Counted };

/// Instructions run per block, and what was decided about the hot ones. One belongs to one
/// address space.
#[derive(Debug)]
pub struct Heat {
    /// Empty until the first block is counted, then [`SLOTS`] long.
    slots: Vec<Slot>,
    threshold: u32,
    /// The addresses the program said changed since [`Heat::take_flushed`], as one range that
    /// holds them all.
    flushed: Option<(u64, u64)>,
}

impl Heat {
    /// A table that reports a block once it has run `threshold` instructions. With zero,
    /// every block is reported before it ever runs, and its caller must then translate it or
    /// refuse it: one that is only given more time ([`Heat::cool`]) is reported again at once.
    #[must_use]
    pub const fn new(threshold: u32) -> Self {
        Self { slots: Vec::new(), threshold, flushed: None }
    }

    #[must_use]
    pub const fn threshold(&self) -> u32 {
        self.threshold
    }

    /// An instruction is at a multiple of four.
    fn index(pc: u64) -> usize {
        usize::try_from((pc >> 2) & SLOT_MASK).unwrap_or(0)
    }

    fn slot(&mut self, pc: u64) -> Option<&mut Slot> {
        if self.slots.is_empty() {
            self.slots.resize(SLOTS, EMPTY);
        }
        let slot = self.slots.get_mut(Self::index(pc))?;
        if slot.pc != pc {
            *slot = Slot { pc, ..EMPTY };
        }
        Some(slot)
    }

    /// The executor is about to run the `insts` instructions of the block at `pc`. Whether
    /// it should stop instead.
    pub(crate) fn arrive(&mut self, pc: u64, insts: usize) -> bool {
        let threshold = self.threshold;
        let Some(slot) = self.slot(pc) else { return false };
        match slot.mark {
            Mark::Translated => true,
            Mark::Refused => false,
            Mark::Counted if slot.insts >= threshold => true,
            Mark::Counted => {
                slot.insts = slot.insts.saturating_add(u32::try_from(insts).unwrap_or(u32::MAX));
                false
            }
        }
    }

    /// The instructions counted for the block at `pc` since it was last given more time.
    #[must_use]
    pub fn insts(&self, pc: u64) -> u32 {
        self.slots.get(Self::index(pc)).filter(|slot| slot.pc == pc).map_or(0, |slot| slot.insts)
    }

    /// Lets the block at `pc` run until it has been counted up to the threshold again.
    pub fn cool(&mut self, pc: u64) {
        if let Some(slot) = self.slot(pc) {
            *slot = Slot { pc, ..EMPTY };
        }
    }

    /// The block at `pc` has a translation: the executor stops there every time.
    pub fn translated(&mut self, pc: u64) {
        if let Some(slot) = self.slot(pc) {
            slot.mark = Mark::Translated;
        }
    }

    /// The block at `pc` is not reported again.
    pub fn refuse(&mut self, pc: u64) {
        if let Some(slot) = self.slot(pc) {
            slot.mark = Mark::Refused;
        }
    }

    /// The program said the code in `[start, end)` changed (`ic ivau`). Nothing is forgotten
    /// here: whoever holds translations takes the range ([`Heat::take_flushed`]) and checks
    /// the ones in it against memory again before it runs one.
    pub fn flush(&mut self, start: u64, end: u64) {
        self.flushed = Some(match self.flushed {
            Some((low, high)) => (low.min(start), high.max(end)),
            None => (start, end),
        });
    }

    /// The range that holds every address flushed since this was last called, if any was.
    pub fn take_flushed(&mut self) -> Option<(u64, u64)> {
        self.flushed.take()
    }

    /// Forgets everything: counts, translations and refusals.
    pub fn clear(&mut self) {
        self.slots.iter_mut().for_each(|slot| *slot = EMPTY);
    }
}

#[cfg(test)]
mod tests {
    use super::Heat;

    #[test]
    fn a_block_is_reported_once_it_has_run_the_threshold() {
        let mut heat = Heat::new(100);
        assert!((0..10).all(|_| !heat.arrive(0x1000, 10)));
        assert_eq!(heat.insts(0x1000), 100);
        assert!(heat.arrive(0x1000, 10), "hot");
        assert!(heat.arrive(0x1000, 10), "and reported until its caller decides");
        assert!(!heat.arrive(0x2000, 10), "another block has its own count");
    }

    #[test]
    fn the_caller_decides_what_a_hot_block_does_next() {
        let mut heat = Heat::new(1);
        assert!(!heat.arrive(0x1000, 4));
        assert!(heat.arrive(0x1000, 4));
        heat.cool(0x1000);
        assert!(!heat.arrive(0x1000, 4), "given more time, it runs");
        assert!(heat.arrive(0x1000, 4));
        heat.refuse(0x1000);
        assert!((0..100).all(|_| !heat.arrive(0x1000, 4)), "refused, it is never reported");
        heat.translated(0x3000);
        assert!(heat.arrive(0x3000, 4), "translated, it never runs here");
        heat.clear();
        assert!(!heat.arrive(0x3000, 4));
    }

    #[test]
    fn a_threshold_of_zero_reports_a_block_before_it_runs() {
        let mut heat = Heat::new(0);
        assert!(heat.arrive(0x1000, 1));
        heat.refuse(0x1000);
        assert!(!heat.arrive(0x1000, 1));
    }

    #[test]
    fn a_block_that_takes_anothers_slot_starts_from_zero() {
        let mut heat = Heat::new(8);
        assert!(!heat.arrive(0x1000, 8));
        let other = 0x1000 + (1 << 17);
        assert!(!heat.arrive(other, 8));
        assert_eq!(heat.insts(0x1000), 0);
        assert_eq!(heat.insts(other), 8);
    }

    #[test]
    fn flushed_lines_are_taken_as_one_range_and_once() {
        let mut heat = Heat::new(8);
        assert_eq!(heat.take_flushed(), None);
        heat.flush(0x2000, 0x2040);
        heat.flush(0x1000, 0x1040);
        assert_eq!(heat.take_flushed(), Some((0x1000, 0x2040)));
        assert_eq!(heat.take_flushed(), None);
    }
}

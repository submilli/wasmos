//! What a crash report reads of the native code on the host stack (`docs/arch.md` §8.17).
//!
//! The code's functions keep no frame pointer: every one of them, and every thunk, has the
//! frame of the function that entered the code, below which the slots are. What is below
//! them is records, 16 bytes each, pushed by a function that calls (the host's return
//! address into its caller, and the guest's link register), around a call of a function
//! without a frame, and by a thunk (`thunk::helper`). The first word of each is a return
//! address into the code, or into a thunk, that a report takes for the instruction that
//! called.

use super::slot;

/// The return addresses of the records between `sp` and the slots of the frame at `fp`,
/// the youngest first, of the words copied from `sp` up.
pub fn returns(sp: usize, fp: usize, words: &[usize]) -> impl Iterator<Item = usize> + '_ {
    let records = fp.checked_sub(usize::from(slot::FRAME)).and_then(|end| end.checked_sub(sp)).unwrap_or(0) / 16;
    words.as_chunks::<2>().0.iter().take(records).map(|&[ret, _]| ret)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FRAME: usize = slot::FRAME as usize;

    #[test]
    fn the_records_are_the_pairs_below_the_slots() {
        let fp = 0x1_0000;
        let sp = fp - FRAME - 32;
        let words = [0x10, 0, 0x20, 0x77, 0xdead, 0xbeef];
        assert_eq!(returns(sp, fp, &words).collect::<Vec<_>>(), [0x10, 0x20]);
    }

    #[test]
    fn a_stack_copied_in_part_gives_what_was_copied() {
        let fp = 0x1_0000;
        let sp = fp - FRAME - 64;
        assert_eq!(returns(sp, fp, &[0x10, 0, 0x20]).collect::<Vec<_>>(), [0x10]);
    }

    #[test]
    fn no_records_and_a_stack_above_the_slots_give_none() {
        let fp = 0x1_0000;
        assert_eq!(returns(fp - FRAME, fp, &[0x10, 0]).count(), 0);
        assert_eq!(returns(fp - 8, fp, &[0x10, 0]).count(), 0);
        assert_eq!(returns(fp + 16, fp, &[0x10, 0]).count(), 0);
        assert_eq!(returns(0, 8, &[0x10, 0]).count(), 0);
    }
}

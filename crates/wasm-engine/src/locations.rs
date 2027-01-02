//! The source locations of a module's code (`docs/wasm-engine.md` §5.4): in memory as the
//! compiler made them, or in the file the module was loaded from.
//!
//! They are asked for only when a trap is described, so a module that is loaded leaves
//! them in its file (`stored.rs`), and a lookup reads the one block it needs.
//!
//! As three words each they were two fifths of a stored module. Nearly every one starts
//! where the one before it ended, or an instruction later, and names a place in the source
//! a few bytes from the last, so a file holds them as differences: blocks of [`BLOCK`]
//! locations, each number in as many bytes as it needs, behind an index of where each
//! block's code and bytes start.
//!
//! ```text
//! blocks: u32 | (start: u32, bytes at: u32) per block | the blocks
//! a block:    | length, place | gap, length, place | ...
//! ```
//!
//! A length is `end - start`, a gap is from the end of the location before, and a place is
//! the difference from the place before (from zero in a block's first), with its sign in
//! the lowest bit.

use wasmos_wasm_compile::Location;

use crate::stored::Kept;

/// How many locations a block holds at most: what a lookup reads after its search.
const BLOCK: usize = 32;

/// The bytes of one block's entry in the index.
const ENTRY: usize = 8;

/// Every source location that was recorded for a piece of code, sorted by offset.
pub(crate) enum Locations {
    /// As the compiler made them.
    Held(Vec<Location>),
    /// As blocks in the module's file.
    Stored(Kept),
}

impl Default for Locations {
    fn default() -> Self {
        Self::Held(Vec::new())
    }
}

/// Writes a number in seven bits a byte, the low ones first.
fn put(bytes: &mut Vec<u8>, mut value: u32) {
    while value >= 0x80 {
        bytes.push((value & 0x7f) as u8 | 0x80);
        value = value.wrapping_shr(7);
    }
    bytes.push(value as u8);
}

/// Reads what [`put`] wrote from the front of `bytes`.
fn take(bytes: &mut &[u8]) -> Option<u32> {
    let mut value = 0_u32;
    for shift in [0, 7, 14, 21, 28] {
        let (&byte, rest) = bytes.split_first()?;
        *bytes = rest;
        value |= u32::from(byte & 0x7f).wrapping_shl(shift);
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

/// The locations of one block, whose first starts at `start`.
struct Block<'a> {
    bytes: &'a [u8],
    start: u32,
    /// The end and the place of the location before.
    before: Option<(u32, u32)>,
}

impl Iterator for Block<'_> {
    type Item = Location;

    fn next(&mut self) -> Option<Location> {
        if self.bytes.is_empty() {
            return None;
        }
        let (start, place) = match self.before {
            None => (self.start, 0),
            Some((end, place)) => (end.checked_add(take(&mut self.bytes)?)?, place),
        };
        let end = start.checked_add(take(&mut self.bytes)?)?;
        let moved = take(&mut self.bytes)?;
        let loc = place.wrapping_add(moved.wrapping_shr(1) ^ (moved & 1).wrapping_neg());
        self.before = Some((end, loc));
        Some(Location { start, end, loc })
    }
}

/// What a file holds: the index and the blocks.
struct Blocks<'a> {
    index: &'a [[u8; ENTRY]],
    blocks: &'a [u8],
}

/// Where the code of a block starts, and where its bytes do.
fn entry(entry: &[u8; ENTRY]) -> (u32, usize) {
    let [a, b, c, d, e, f, g, h] = *entry;
    (u32::from_le_bytes([a, b, c, d]), u32::from_le_bytes([e, f, g, h]) as usize)
}

impl<'a> Blocks<'a> {
    fn of(bytes: &'a [u8]) -> Option<Self> {
        let (count, rest) = bytes.split_first_chunk::<4>()?;
        let index = usize::try_from(u32::from_le_bytes(*count)).ok()?.checked_mul(ENTRY)?;
        let (index, blocks) = rest.split_at_checked(index)?;
        Some(Self { index: index.as_chunks::<ENTRY>().0, blocks })
    }

    fn block(&self, at: usize) -> Option<Block<'a>> {
        let (start, from) = entry(self.index.get(at)?);
        let to = self.index.get(at.saturating_add(1)).map_or(self.blocks.len(), |next| entry(next).1);
        Some(Block { bytes: self.blocks.get(from..to)?, start, before: None })
    }

    fn all(&self) -> impl Iterator<Item = Location> + '_ {
        (0..self.index.len()).filter_map(|at| self.block(at)).flatten()
    }
}

impl Locations {
    /// The location that was recorded for the code at `offset`, if one was.
    pub(crate) fn of(&self, offset: u32) -> Option<u32> {
        // The last that starts at or before the offset.
        let location = match self {
            Self::Held(held) => {
                let after = held.partition_point(|location| location.start <= offset);
                *held.get(after.checked_sub(1)?)?
            }
            Self::Stored(kept) => {
                let blocks = Blocks::of(kept.bytes())?;
                let after = blocks.index.partition_point(|block| entry(block).0 <= offset);
                blocks.block(after.checked_sub(1)?)?.take_while(|location| location.start <= offset).last()?
            }
        };
        (offset < location.end).then_some(location.loc)
    }

    /// All of them, in memory.
    pub(crate) fn to_vec(&self) -> Vec<Location> {
        match self {
            Self::Held(held) => held.clone(),
            Self::Stored(kept) => Blocks::of(kept.bytes()).map(|blocks| blocks.all().collect()).unwrap_or_default(),
        }
    }

    /// Locations as the bytes a file holds them in, or `None` for more of them than a
    /// file's index can say. One that covers nothing (it ends before it starts) is left
    /// out: no offset is in it.
    pub(crate) fn encode(locations: &[Location]) -> Option<Vec<u8>> {
        let (mut index, mut blocks) = (Vec::new(), Vec::new());
        let mut before: Option<(u32, u32)> = None;
        let mut held = 0_usize;
        for location in locations {
            let Some(len) = location.end.checked_sub(location.start) else { continue };
            // A block goes on while it has room and this location starts no earlier than
            // the one before ended, which is all a gap can say.
            let gap = before.filter(|_| held < BLOCK).and_then(|(end, _)| location.start.checked_sub(end));
            let place = match (gap, before) {
                (Some(gap), Some((_, place))) => {
                    put(&mut blocks, gap);
                    held = held.saturating_add(1);
                    place
                }
                _ => {
                    index.extend_from_slice(&location.start.to_le_bytes());
                    index.extend_from_slice(&u32::try_from(blocks.len()).ok()?.to_le_bytes());
                    held = 1;
                    0
                }
            };
            put(&mut blocks, len);
            let moved = location.loc.wrapping_sub(place);
            put(&mut blocks, moved.wrapping_shl(1) ^ moved.wrapping_shr(31).wrapping_neg());
            before = Some((location.end, location.loc));
        }
        if index.is_empty() {
            return Some(Vec::new());
        }
        let mut bytes = u32::try_from(index.len() / ENTRY).ok()?.to_le_bytes().to_vec();
        bytes.append(&mut index);
        bytes.append(&mut blocks);
        Some(bytes)
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::arithmetic_side_effects, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::stored::{Kept, Tail};
    use std::sync::Arc;

    fn stored(locations: &[Location]) -> Locations {
        let bytes = Locations::encode(locations).expect("encodes");
        let len = bytes.len();
        Locations::Stored(Kept::new(&Arc::new(Tail::Read(bytes)), 0, len).expect("fits"))
    }

    /// Locations as a compiler makes them, and as it never would: gaps, overlaps, places
    /// that go back, the largest numbers, and more than a block.
    fn sample() -> Vec<Location> {
        let mut all = Vec::new();
        let (mut at, mut loc, mut seed) = (52_u32, 7_329_u32, 0x9e37_79b9_u32);
        for _ in 0..1_000 {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let len = 4 + (seed >> 28) * 4;
            all.push(Location { start: at, end: at + len, loc });
            at += len + if seed & 0x300 == 0 { 4 } else { 0 };
            loc = loc.wrapping_add((seed >> 12) & 0x3f).wrapping_sub(if seed & 0x40 == 0 { 40 } else { 0 });
        }
        // One that overlaps the one before it, one that covers nothing, and the ends of
        // what a word holds.
        all.push(Location { start: at - 2, end: at + 8, loc: 0 });
        all.push(Location { start: at + 8, end: at + 8, loc: u32::MAX });
        all.push(Location { start: 0x8000_0000, end: u32::MAX, loc: 0x8000_0000 });
        all
    }

    #[test]
    fn stored_locations_are_the_ones_that_were_encoded() {
        let all = sample();
        assert_eq!(stored(&all).to_vec(), all);
        assert_eq!(stored(&[]).to_vec(), Vec::new());
        assert_eq!(stored(&[]).of(0), None);
    }

    #[test]
    fn a_lookup_in_a_file_is_the_lookup_in_memory() {
        let all = sample();
        let (held, stored) = (Locations::Held(all.clone()), stored(&all));
        let edges = all.iter().flat_map(|l| [l.start.saturating_sub(1), l.start, l.start + 1, l.end.saturating_sub(1), l.end]);
        for offset in edges.chain([0, 51, u32::MAX]) {
            assert_eq!(stored.of(offset), held.of(offset), "at {offset}");
        }
        // Far smaller than three words each.
        let bytes = Locations::encode(&all).expect("encodes").len();
        assert!(bytes < all.len() * 4, "{bytes} bytes for {} locations", all.len());
    }

    #[test]
    fn a_location_that_ends_before_it_starts_is_left_out() {
        let odd = [Location { start: 8, end: 4, loc: 1 }, Location { start: 8, end: 12, loc: 2 }];
        assert_eq!(stored(&odd).to_vec(), odd[1..]);
    }

    #[test]
    fn bytes_that_are_no_locations_give_none() {
        let bytes = Locations::encode(&sample()).expect("encodes");
        for cut in [1, 3, 4, 11, 12, bytes.len() / 2, bytes.len() - 1] {
            let part = bytes[..cut].to_vec();
            let kept = Locations::Stored(Kept::new(&Arc::new(Tail::Read(part)), 0, cut).expect("fits"));
            // Whatever is found, nothing is read outside the bytes.
            let _ = (kept.of(60), kept.of(u32::MAX), kept.to_vec());
        }
        let noise: Vec<u8> = (0..4_096_u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8).collect();
        let len = noise.len();
        let kept = Locations::Stored(Kept::new(&Arc::new(Tail::Read(noise)), 0, len).expect("fits"));
        let _ = (kept.of(0), kept.of(1 << 20), kept.to_vec());
    }
}

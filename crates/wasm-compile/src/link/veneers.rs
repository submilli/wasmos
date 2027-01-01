//! Calls that reach their target only by way of a veneer (`docs/wasm-engine.md` §5.2).
//!
//! An arm64 `bl` or `b` goes 128 MiB either way, and a text can be longer. A call whose
//! target is further away goes to a *veneer* within its reach instead: a few instructions
//! that go on to the target, which can be anywhere in a text. Veneers stand between two
//! bodies, in an *island*, where nothing falls into them.
//!
//! The text is laid out once, from its start to its end, so whether a call reaches a body
//! that is not placed yet is not known when the call is. Such a call waits, in the order of
//! the text. Before each body is placed, the calls that could not wait until after it are
//! settled: each goes to its target if that is known to be within reach, to a veneer that is
//! there already, or to a new one. What is decided depends on the bodies and their order
//! only.

use std::collections::{HashMap, VecDeque};

use super::{patch, TOO_LARGE};
use crate::error::CompileError;

/// How the linker makes the calls of arm64 code.
#[derive(Clone, Copy, Debug)]
pub(crate) struct CallReach {
    /// How far a call goes: to less than this many bytes after it, and to at most as many
    /// before it.
    pub(crate) bytes: u32,
    /// Every call goes through a veneer, whether it has to or not.
    pub(crate) force_veneers: bool,
}

impl CallReach {
    /// The reach of `bl` and `b`: 26 bits, signed, in instructions.
    pub(crate) const ARM64: u32 = 1 << 27;

    /// Whether a call at `site` reaches `target`.
    fn covers(self, site: u32, target: i64) -> bool {
        let reach = i64::from(self.bytes.min(Self::ARM64));
        let delta = target.saturating_sub(i64::from(site));
        delta >= reach.saturating_neg() && delta < reach
    }

    /// Where a veneer for a call at `site` has to start before.
    fn deadline(self, site: u32) -> u64 {
        u64::from(site).saturating_add(u64::from(self.bytes.min(Self::ARM64)))
    }
}

/// The instructions of a veneer. They change `x16` and `x17` and nothing else, the two
/// registers the procedure call standard (AAPCS64) leaves to a linker for this. The word
/// after them is how far the target is from that word, which reaches all of a text.
pub(super) const VENEER: [u32; 4] = [
    0x9800_0090, // ldrsw x16, .+16
    0x1000_0071, // adr   x17, .+12
    0x8b11_0210, // add   x16, x16, x17
    0xd61f_0200, // br    x16
];

/// Where in a veneer the distance is.
pub(super) const DISTANCE: u32 = 16;
/// The bytes of a veneer.
pub(super) const SIZE: u32 = 20;
/// The most bytes before an island that align it.
const PADDING: u64 = 3;

/// What a call goes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct Callee {
    /// The position of the body.
    pub(super) body: usize,
    /// Added to where the body is.
    pub(super) addend: i64,
}

impl Callee {
    /// Where it is, if its body is placed already.
    fn place(self, offsets: &[u32]) -> Result<Option<i64>, CompileError> {
        let Some(start) = offsets.get(self.body) else { return Ok(None) };
        i64::from(*start).checked_add(self.addend).map(Some).ok_or(TOO_LARGE)
    }
}

/// The distance from `from` to `to`, both of which have to be instructions.
fn distance(from: u32, to: i64) -> Result<i64, CompileError> {
    let delta = to.checked_sub(i64::from(from)).ok_or(TOO_LARGE)?;
    if delta % 4 != 0 {
        return Err(CompileError::Body("a call to a place between two instructions".to_string()));
    }
    Ok(delta)
}

/// The arm64 calls of a text that is being laid out.
pub(super) struct Calls {
    reach: CallReach,
    /// The calls that are not settled, in the order of the text.
    waiting: VecDeque<(u32, Callee)>,
    /// How many of them go to each callee: an island has at most one veneer for each.
    wanted: HashMap<Callee, u32>,
    /// The last veneer made for each callee.
    veneers: HashMap<Callee, u32>,
    /// Every veneer, which is told its distance when all bodies are placed.
    made: Vec<(u32, Callee)>,
}

impl Calls {
    pub(super) fn new(reach: CallReach) -> Self {
        Self {
            reach,
            waiting: VecDeque::new(),
            wanted: HashMap::new(),
            veneers: HashMap::new(),
            made: Vec::new(),
        }
    }

    /// Takes a call at `site`, which is after every one taken before.
    pub(super) fn push(&mut self, site: u32, callee: Callee) {
        self.waiting.push_back((site, callee));
        let count = self.wanted.entry(callee).or_default();
        *count = count.saturating_add(1);
    }

    /// Settles the calls that have to be before a body of `len` bytes with `calls` calls is
    /// placed at the end of the text. `offsets` has the bodies that are placed.
    pub(super) fn before_body(
        &mut self,
        text: &mut Vec<u8>,
        offsets: &[u32],
        len: usize,
        align: u32,
        calls: usize,
    ) -> Result<(), CompileError> {
        // The next island after this one is behind the body. Where that ends at the latest:
        // every callee that is waited for has a veneer in one of the two, and every call of
        // the body one in the second.
        let island = |veneers: usize| {
            (veneers as u64).saturating_mul(u64::from(SIZE)).saturating_add(PADDING)
        };
        let end = (text.len() as u64)
            .saturating_add(island(self.wanted.len()))
            .checked_next_multiple_of(u64::from(align.max(1)))
            .ok_or(TOO_LARGE)?
            .saturating_add(len as u64)
            .saturating_add(island(calls));
        self.settle(text, offsets, Some(end))
    }

    /// Settles every call and writes the distance of every veneer. All bodies are placed.
    pub(super) fn finish(
        mut self,
        text: &mut Vec<u8>,
        offsets: &[u32],
    ) -> Result<(), CompileError> {
        self.settle(text, offsets, None)?;
        for (veneer, callee) in &self.made {
            let target = callee.place(offsets)?;
            let target = target.ok_or(CompileError::Internal("a veneer to no body"))?;
            let at = veneer.checked_add(DISTANCE).ok_or(TOO_LARGE)?;
            let delta = i32::try_from(distance(at, target)?).map_err(|_| TOO_LARGE)?;
            patch::<4>(text, at, |_| Ok(delta.to_le_bytes()))?;
        }
        Ok(())
    }

    /// Settles the calls that cannot wait for an island that ends at `next`, or all.
    fn settle(
        &mut self,
        text: &mut Vec<u8>,
        offsets: &[u32],
        next: Option<u64>,
    ) -> Result<(), CompileError> {
        while let Some((site, callee)) = self.waiting.front().copied() {
            let waits = next.is_some_and(|next| next <= self.reach.deadline(site));
            if waits && !self.reach.force_veneers {
                break;
            }
            self.waiting.pop_front();
            if let Some(count) = self.wanted.get_mut(&callee) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    self.wanted.remove(&callee);
                }
            }
            let direct = callee
                .place(offsets)?
                .filter(|target| !self.reach.force_veneers && self.reach.covers(site, *target));
            let target = match direct {
                Some(target) => target,
                None => i64::from(self.veneer(text, site, callee)?),
            };
            self.branch(text, site, target)?;
        }
        Ok(())
    }

    /// A veneer to `callee` that a call at `site` reaches: the last one, or a new one at the
    /// end of the text.
    fn veneer(&mut self, text: &mut Vec<u8>, site: u32, callee: Callee) -> Result<u32, CompileError> {
        if let Some(veneer) = self.veneers.get(&callee) {
            if self.reach.covers(site, i64::from(*veneer)) {
                return Ok(*veneer);
            }
        }
        let at = text.len().checked_next_multiple_of(4).ok_or(TOO_LARGE)?;
        let veneer = u32::try_from(at).map_err(|_| TOO_LARGE)?;
        text.resize(at, 0);
        for instruction in VENEER {
            text.extend_from_slice(&instruction.to_le_bytes());
        }
        text.extend_from_slice(&[0; 4]);
        self.veneers.insert(callee, veneer);
        self.made.push((veneer, callee));
        Ok(veneer)
    }

    /// Makes the `bl` or `b` at `site` go to `target`. Out of reach is an error here,
    /// whatever was decided before: a body can be longer than the reach itself, and then a
    /// call in it may have no place for a veneer.
    fn branch(&self, text: &mut [u8], site: u32, target: i64) -> Result<(), CompileError> {
        let delta = distance(site, target)?;
        if !self.reach.covers(site, target) {
            return Err(TOO_LARGE);
        }
        let field = u32::try_from((delta >> 2) & 0x03ff_ffff).map_err(|_| TOO_LARGE)?;
        patch::<4>(text, site, |old| {
            let instruction = (u32::from_le_bytes(old) & 0xfc00_0000) | field;
            Ok(instruction.to_le_bytes())
        })
    }
}

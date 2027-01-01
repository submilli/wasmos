//! The cells of a thread's thread-scoped globals (`docs/wasm-engine.md` §3.8).
//!
//! A thread-scoped global has a value for each thread of its store. Each thread keeps its
//! values in one block that never moves, whose address is in the thread context; a global
//! is a place in it that is the same for every thread, given out by the store. Compiled
//! code reads and writes the block directly, so the host side treats it as it treats a
//! memory: words it copies in and out, never a reference.

use wasmos_wasm_compile::layout::VALUE_SLOT;

use crate::error::Error;
use crate::sys::{self, Mapping};

/// The block of one thread.
pub(crate) struct Cells {
    mapping: Mapping,
    capacity: u32,
}

impl Cells {
    /// A zeroed block for `capacity` globals.
    pub(crate) fn new(capacity: u32) -> Result<Self, Error> {
        let too_large = Error::Internal("more thread-scoped globals than the host can address");
        let bytes = usize::try_from(capacity)
            .ok()
            .and_then(|capacity| capacity.checked_mul(VALUE_SLOT as usize))
            .and_then(|bytes| sys::round_to_pages(bytes.max(1)))
            .ok_or(too_large)?;
        let mapping = Mapping::reserve(bytes)?;
        // The host gives a page memory when it is first touched, so a block costs what its
        // store uses of it.
        mapping.grow_accessible(bytes)?;
        Ok(Self { mapping, capacity })
    }

    /// The address of cell 0, for the thread context.
    pub(crate) fn address(&self) -> usize {
        self.mapping.base()
    }

    /// How far cell `slot` is from cell 0: what an instance context holds for the global.
    pub(crate) fn offset(slot: u32) -> u64 {
        u64::from(slot).saturating_mul(u64::from(VALUE_SLOT))
    }

    fn place(&self, slot: u32) -> Option<usize> {
        let slot = (slot < self.capacity).then_some(slot)?;
        usize::try_from(Self::offset(slot)).ok()
    }

    /// The value in cell `slot`.
    pub(crate) fn get(&self, slot: u32) -> Option<[u64; 2]> {
        let at = self.place(slot)?;
        Some([self.mapping.load_u64(at)?, self.mapping.load_u64(at.checked_add(8)?)?])
    }

    /// Writes cell `slot`.
    pub(crate) fn set(&self, slot: u32, [lo, hi]: [u64; 2]) -> Option<()> {
        let at = self.place(slot)?;
        self.mapping.store_u64(at, lo)?;
        self.mapping.store_u64(at.checked_add(8)?, hi)
    }
}

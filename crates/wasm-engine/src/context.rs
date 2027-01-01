//! The memory of an instance context (`docs/wasm-engine.md` §3.3).
//!
//! A context is an array of 8-byte words that compiled code reads and writes through a
//! pointer. The host keeps it as atomics, so that filling it in and reading a global out of
//! it is safe code whatever compiled code is doing to it at the time.

use std::sync::atomic::{AtomicU64, Ordering};

/// Two words, aligned as a cell of a global is.
#[repr(C, align(16))]
#[derive(Default)]
pub(crate) struct Pair(pub(crate) [AtomicU64; 2]);

/// An instance context, or any other block of words that compiled code is given the
/// address of.
pub(crate) struct Context {
    pairs: Box<[Pair]>,
}

impl Context {
    /// A zeroed context of `bytes` bytes, rounded up to 16.
    pub(crate) fn new(bytes: u32) -> Self {
        let pairs = bytes.div_ceil(16);
        Self { pairs: (0..pairs).map(|_| Pair::default()).collect() }
    }

    /// The address compiled code is given.
    pub(crate) fn address(&self) -> usize {
        self.pairs.as_ptr() as usize
    }

    /// The size in bytes.
    pub(crate) fn len(&self) -> usize {
        self.pairs.len().saturating_mul(16)
    }

    fn word(&self, offset: i32) -> Option<&AtomicU64> {
        let offset = usize::try_from(offset).ok()?;
        if offset % 8 != 0 {
            return None;
        }
        let pair = self.pairs.get(offset / 16)?;
        pair.0.get((offset / 8) % 2)
    }

    /// Writes the word at `offset`, a multiple of 8 inside the context.
    pub(crate) fn set(&self, offset: i32, value: u64) -> Option<()> {
        self.word(offset)?.store(value, Ordering::Release);
        Some(())
    }

    /// Reads the word at `offset`.
    pub(crate) fn get(&self, offset: i32) -> Option<u64> {
        Some(self.word(offset)?.load(Ordering::Acquire))
    }

    /// The address of the word at `offset`.
    pub(crate) fn address_of(&self, offset: i32) -> Option<usize> {
        Some(self.word(offset)?.as_ptr() as usize)
    }
}

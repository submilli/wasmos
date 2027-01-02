//! What an embedder can take over from a store: who provides its memories, and who is
//! asked before the engine allocates for it (`docs/wasm-engine.md` §4.6).

use std::any::Any;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use wasmos_wasm_compile::MemoryType;

use crate::error::Error;

/// Where a memory has to be for compiled code to use it: the engine's plan for every
/// memory of this type (`docs/wasm-engine.md` §3.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryLayout {
    /// The bytes of address space the memory has from its first byte, whatever its length:
    /// a power of two. Nothing else may ever be mapped in it.
    pub reservation: u64,
    /// The bytes after the reservation in which no access may ever succeed.
    pub guard: u64,
}

/// Who provides the memories of a store, in place of the engine.
pub trait MemoryProvider: Send + Sync {
    /// A memory of type `ty`, of the type's minimum length and zeroed, laid out as
    /// `layout` says. The engine checks the layout of what it is given and refuses a
    /// memory that does not have it.
    fn new_memory(&self, ty: &MemoryType, layout: MemoryLayout) -> Result<Box<dyn LinearMemory>, Error>;
}

/// A memory an embedder provides.
///
/// Compiled code reads and writes the memory directly, at `base() + index`. Where the
/// engine's plan leaves the bounds of an access to page protection, which is every access
/// that ends within the guard (`docs/wasm-engine.md` §3.4), every byte from the memory's
/// length to the end of the guard has to fault when it is touched; with a guard of zero
/// compiled code compares every access with the length. The engine itself never reads or writes the
/// memory except through the methods here, so a provider that protects pages inside the
/// memory, or takes a lock around an access, decides what the engine's own accesses
/// (`memory.copy`, `memory.fill`, `memory.init`, a data segment, [`crate::Memory::read`])
/// see.
pub trait LinearMemory: Send + Sync {
    /// The host address of byte 0. Never changes.
    fn base(&self) -> usize;

    /// The address space the memory has from `base`, in bytes. Never changes.
    fn reservation(&self) -> u64;

    /// The inaccessible bytes after the reservation. Never changes.
    fn guard(&self) -> u64;

    /// The length in bytes: a multiple of the page size of WebAssembly.
    fn byte_size(&self) -> u64;

    /// Makes the memory `bytes` long, which is more than it is, with the new bytes zero.
    /// `false`, with nothing changed, if it cannot.
    fn grow_to(&self, bytes: u64) -> bool;

    /// Copies out of the memory. `false`, with nothing read, unless every byte of the
    /// range may be read.
    fn read(&self, offset: u64, bytes: &mut [u8]) -> bool;

    /// Copies into the memory. `false`, with nothing written, unless every byte of the
    /// range may be written.
    fn write(&self, offset: u64, bytes: &[u8]) -> bool;

    /// Fills a range with a byte. `false`, with nothing written, unless every byte of the
    /// range may be written.
    fn fill(&self, offset: u64, byte: u8, len: u64) -> bool;

    /// Copies `len` bytes from `src` to `dst` inside the memory; the ranges may overlap.
    /// `false`, with nothing written, unless the one may be read and the other written.
    fn copy_within(&self, dst: u64, src: u64, len: u64) -> bool;
}

/// What the engine is about to allocate for a store.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Allocation {
    /// An instance: its context and what it keeps of its segments.
    Instance,
    /// A table, at the length it starts with.
    Table,
    /// More elements for a table that grows.
    TableGrowth,
    /// The stack of a thread.
    Stack,
}

/// Who is asked before the engine allocates for a store.
///
/// A store frees nothing while it lives but a thread's stack, so what was allowed is given
/// back in two places: a stack when its thread is dropped, everything else when the store
/// is. What was allowed for something that then was not made is given back at once.
pub trait Limiter: Send + Sync {
    /// Whether the store may have `bytes` more for `what`. A refusal is an
    /// [`Error::Resource`], or for a table that grows the `-1` of `table.grow`.
    fn allow(&self, what: Allocation, bytes: u64) -> bool;

    /// Gives back what [`allow`](Self::allow) allowed.
    fn release(&self, what: Allocation, bytes: u64) {
        let _ = (what, bytes);
    }
}

/// What a store is made with, beyond its engine.
#[derive(Clone, Default)]
pub struct StoreOptions {
    /// Who provides the store's memories. `None`: the engine does.
    pub memory: Option<Arc<dyn MemoryProvider>>,
    /// Who is asked before the engine allocates for the store. `None`: nobody.
    pub limiter: Option<Arc<dyn Limiter>>,
    /// Something of the embedder's that the store keeps and gives back ([`Store::data`](crate::Store::data)):
    /// what its host functions know the store by.
    pub data: Option<Arc<dyn Any + Send + Sync>>,
}

/// What a store's limiter allowed and has not been given back. Shared by the store and by
/// what of it grows on its own, and gives everything back when the last of them is gone.
#[derive(Default)]
pub(crate) struct Ledger {
    limiter: Option<Arc<dyn Limiter>>,
    /// By kind, but for stacks, which their threads give back.
    allowed: [AtomicU64; 3],
}

const KINDS: [Allocation; 3] = [Allocation::Instance, Allocation::Table, Allocation::TableGrowth];

impl Ledger {
    pub(crate) fn new(limiter: Option<Arc<dyn Limiter>>) -> Self {
        Self { limiter, allowed: Default::default() }
    }

    /// Asks the limiter for `bytes` for `what`.
    pub(crate) fn allow(&self, what: Allocation, bytes: u64) -> Result<(), Error> {
        let Some(limiter) = &self.limiter else { return Ok(()) };
        if !limiter.allow(what, bytes) {
            let why = format!("the store's limiter refused {bytes} bytes for {what:?}");
            return Err(Error::Resource(std::io::Error::new(std::io::ErrorKind::OutOfMemory, why)));
        }
        let kept = KINDS.iter().position(|kind| *kind == what).and_then(|at| self.allowed.get(at));
        if let Some(kept) = kept {
            kept.fetch_add(bytes, Ordering::AcqRel);
        }
        Ok(())
    }

    /// Gives back what was allowed for something that is gone, or was not made after all.
    pub(crate) fn release(&self, what: Allocation, bytes: u64) {
        let Some(limiter) = &self.limiter else { return };
        let kept = KINDS.iter().position(|kind| *kind == what).and_then(|at| self.allowed.get(at));
        if let Some(kept) = kept {
            let mut now = kept.load(Ordering::Acquire);
            while let Some(next) = now.checked_sub(bytes) {
                match kept.compare_exchange_weak(now, next, Ordering::AcqRel, Ordering::Acquire) {
                    Ok(_) => break,
                    Err(seen) => now = seen,
                }
            }
        }
        if bytes > 0 {
            limiter.release(what, bytes);
        }
    }

    /// Asks for `bytes` for `what`, to be given back when the result is dropped unless it
    /// is [kept](Charge::keep).
    pub(crate) fn charge(&self, what: Allocation, bytes: u64) -> Result<Charge<'_>, Error> {
        self.allow(what, bytes)?;
        Ok(Charge { ledger: self, what, bytes })
    }
}

/// What was allowed for something that is being made.
pub(crate) struct Charge<'a> {
    ledger: &'a Ledger,
    what: Allocation,
    bytes: u64,
}

impl Charge<'_> {
    /// It was made: what was allowed stays with the store.
    pub(crate) fn keep(mut self) {
        self.bytes = 0;
    }
}

impl Drop for Charge<'_> {
    fn drop(&mut self) {
        self.ledger.release(self.what, self.bytes);
    }
}

impl Drop for Ledger {
    fn drop(&mut self) {
        let Some(limiter) = &self.limiter else { return };
        for (kind, allowed) in KINDS.into_iter().zip(&self.allowed) {
            let bytes = allowed.load(Ordering::Acquire);
            if bytes > 0 {
                limiter.release(kind, bytes);
            }
        }
    }
}

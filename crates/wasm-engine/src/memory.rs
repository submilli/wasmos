//! A memory: a reservation of address space that never moves
//! (`docs/wasm-engine.md` §3.4).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use wasmos_wasm_compile::layout::MemoryPlan;
use wasmos_wasm_compile::{Limits, MemoryType, MAX_PAGES, PAGE_SIZE};

use crate::error::Error;
use crate::registry;
use crate::store::{Handle, Store};
use crate::sys::{self, Mapping};

/// A memory of a store.
pub(crate) struct MemoryData {
    /// The 4 GiB an index can name and the guard after them. What is accessible is the
    /// memory's length from the start; an access anywhere else in it faults, and the fault
    /// is the trap.
    mapping: Mapping,
    /// The length in bytes. Compiled code reads it through its address, for `memory.size`
    /// and where an access has to be compared.
    length: AtomicU64,
    /// The most pages it may have.
    max: u32,
    /// The maximum it was declared with.
    declared_max: Option<u32>,
    /// Taken to grow.
    growing: Mutex<()>,
}

impl MemoryData {
    pub(crate) fn new(ty: &MemoryType, plan: MemoryPlan) -> Result<Self, Error> {
        let max = ty.limits.max.unwrap_or(MAX_PAGES).min(MAX_PAGES);
        if ty.limits.min > max {
            return Err(Error::Arguments("a memory larger than its maximum".to_string()));
        }
        let too_large = || Error::Internal("a memory reservation the host cannot address");
        let reservation = plan
            .reservation()
            .and_then(|bytes| usize::try_from(bytes).ok())
            .and_then(sys::round_to_pages)
            .ok_or_else(too_large)?;
        let bytes = u64::from(ty.limits.min).saturating_mul(PAGE_SIZE);
        let mapping = Mapping::reserve(reservation)?;
        mapping.grow_accessible(usize::try_from(bytes).map_err(|_| too_large())?)?;
        registry::register_memory(mapping.base(), mapping.len());
        Ok(Self {
            mapping,
            length: AtomicU64::new(bytes),
            max,
            declared_max: ty.limits.max,
            growing: Mutex::new(()),
        })
    }

    /// The address of byte 0.
    pub(crate) fn base(&self) -> usize {
        self.mapping.base()
    }

    /// The address of the word that holds the length in bytes.
    pub(crate) fn length_address(&self) -> usize {
        self.length.as_ptr() as usize
    }

    /// The length in bytes.
    pub(crate) fn len(&self) -> u64 {
        self.length.load(Ordering::Acquire)
    }

    /// The length in pages.
    pub(crate) fn pages(&self) -> u32 {
        u32::try_from(self.len() / PAGE_SIZE).unwrap_or(MAX_PAGES)
    }

    /// The type the memory has now: its length and the maximum it was declared with.
    pub(crate) fn ty(&self) -> MemoryType {
        MemoryType { limits: Limits { min: self.pages(), max: self.declared_max } }
    }

    /// Grows by `delta` pages and returns the length before, in pages. `None`, with nothing
    /// changed, past the maximum or when the host has no memory for it.
    pub(crate) fn grow(&self, delta: u64) -> Option<u32> {
        let _growing = self.growing.lock().unwrap_or_else(PoisonError::into_inner);
        let old = self.pages();
        let new = u64::from(old).checked_add(delta).filter(|new| *new <= u64::from(self.max))?;
        let bytes = new.checked_mul(PAGE_SIZE)?;
        // The pages are accessible before the length says so: code that sees the new
        // length never finds a page of it missing.
        self.mapping.grow_accessible(usize::try_from(bytes).ok()?).ok()?;
        self.length.store(bytes, Ordering::Release);
        Some(old)
    }

    /// Copies out of the memory. `None` unless the whole range is inside it.
    pub(crate) fn read(&self, offset: u64, bytes: &mut [u8]) -> Option<()> {
        self.mapping.read(usize::try_from(offset).ok()?, bytes)
    }

    /// Copies into the memory. `None`, with nothing written, unless the whole range is
    /// inside it.
    pub(crate) fn write(&self, offset: u64, bytes: &[u8]) -> Option<()> {
        self.mapping.write(usize::try_from(offset).ok()?, bytes)
    }
}

impl Drop for MemoryData {
    fn drop(&mut self) {
        registry::unregister_memory(self.mapping.base(), self.mapping.len());
    }
}

/// A handle to a memory of a store.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Memory(pub(crate) Handle);

impl Memory {
    /// A new memory, zeroed, of the type's minimum.
    pub fn new(store: &Store, ty: MemoryType) -> Result<Self, Error> {
        let plan = store.engine().compiler().memory_plan();
        let data = Arc::new(MemoryData::new(&ty, plan)?);
        store.add_memory(data).map(Self)
    }

    /// The type of the memory as it is now.
    pub fn ty(&self, store: &Store) -> Result<MemoryType, Error> {
        Ok(store.memory(self.0)?.ty())
    }

    /// The size in pages.
    pub fn size(&self, store: &Store) -> Result<u32, Error> {
        Ok(store.memory(self.0)?.pages())
    }

    /// Grows by `delta` pages and returns the size before, or `None` if it cannot grow
    /// that far.
    pub fn grow(&self, store: &Store, delta: u32) -> Result<Option<u32>, Error> {
        Ok(store.memory(self.0)?.grow(u64::from(delta)))
    }

    /// Copies `bytes.len()` bytes from `offset` out of the memory. An error, with nothing
    /// read, unless the whole range is inside the memory.
    pub fn read(&self, store: &Store, offset: u64, bytes: &mut [u8]) -> Result<(), Error> {
        let outside = || Error::Arguments("a range outside the memory".to_string());
        store.memory(self.0)?.read(offset, bytes).ok_or_else(outside)
    }

    /// Copies `bytes` into the memory at `offset`. An error, with nothing written, unless
    /// the whole range is inside the memory.
    pub fn write(&self, store: &Store, offset: u64, bytes: &[u8]) -> Result<(), Error> {
        let outside = || Error::Arguments("a range outside the memory".to_string());
        store.memory(self.0)?.write(offset, bytes).ok_or_else(outside)
    }
}
